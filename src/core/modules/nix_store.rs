use crate::core::cancel::CancelToken;
use crate::core::command::{CommandSpec, HostPlatform};
use crate::core::error::{CleanerError, Result};
use crate::core::format::parse_human_size;
use crate::core::modules::nix_common::{append_daemon_hint_if_needed, resolve_nix_bin};
use crate::core::platform::{HostCapabilities, LinuxDistro};
use crate::core::safety::safe_remove_file;
use crate::core::session::ModuleCleanSession;
use crate::core::sys::current_uid;
use crate::core::types::{
    CleanContext, CleanReport, CleanerModule, ModuleCategory, OptInKind, RiskLevel, ScanContext,
    ScanItem, ScanReport,
};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use walkdir::{DirEntry, WalkDir};

const PRUNED_DIR_NAMES: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    ".cargo",
    ".cache",
    ".local",
    ".nix-profile",
    ".nix-defexpr",
    ".Trash",
];

/// Top-level `$HOME` directories guarded by macOS TCC or containing large Apple app data.
/// Pruned only at depth 1 directly under `$HOME` so project subdirectories like `~/Projects/app/Library` are unaffected.
const MACOS_TCC_TOP_LEVEL_PRUNED_DIRS: &[&str] = &[
    "Library",
    "Desktop",
    "Documents",
    "Downloads",
    "Movies",
    "Music",
    "Pictures",
    "Public",
    "Applications",
    ".Trash",
];

/// Opaque macOS bundle directories pruned at any depth during `$HOME` GC-root traversal.
const MACOS_PRUNED_BUNDLE_SUFFIXES: &[&str] = &[
    ".app",
    ".framework",
    ".photoslibrary",
    ".musiclibrary",
    ".tvlibrary",
    ".bundle",
    ".xcodeproj",
    ".xcworkspace",
    ".utm",
    ".vmwarevm",
];

/// `(symlink_path, target_path, target_exists)` tuple discovered during GC-root traversal.
pub type ResultSymlinkEntry = (PathBuf, PathBuf, bool);

/// Cleaner module for orphan `result*` Nix GC root symlinks, `nix-collect-garbage`, and `nix store optimise`.
#[derive(Debug, Default)]
pub struct NixStoreModule;

impl NixStoreModule {
    pub fn new() -> Self {
        Self
    }

    fn should_descend(entry: &DirEntry, root: &Path, platform: HostPlatform) -> bool {
        if entry.path() == root {
            return true;
        }
        if !entry.file_type().is_dir() {
            return true;
        }
        let name = entry.file_name().to_string_lossy();
        if PRUNED_DIR_NAMES.contains(&name.as_ref()) {
            return false;
        }
        if platform == HostPlatform::MacOs {
            if entry.depth() == 1
                && MACOS_TCC_TOP_LEVEL_PRUNED_DIRS
                    .iter()
                    .any(|d| name.eq_ignore_ascii_case(d))
            {
                return false;
            }
            let lower = name.to_ascii_lowercase();
            if MACOS_PRUNED_BUNDLE_SUFFIXES
                .iter()
                .any(|suffix| lower.ends_with(suffix))
            {
                return false;
            }
        }
        true
    }

    /// Walks `root` up to `max_depth` looking for symlinks named `result*` pointing to `/nix/store/*`
    /// using platform-aware directory pruning, aborting promptly when `cancel` is triggered.
    pub fn find_result_symlinks_cancellable(
        root: &Path,
        max_depth: usize,
        platform: HostPlatform,
        cancel: &CancelToken,
    ) -> Result<(Vec<ResultSymlinkEntry>, usize)> {
        cancel.check()?;
        if !root.exists() {
            return Ok((Vec::new(), 0));
        }

        let mut found = Vec::new();
        let mut permission_denied_count = 0usize;
        let walker = WalkDir::new(root)
            .max_depth(max_depth)
            .follow_links(false)
            .into_iter()
            .filter_entry(|e| Self::should_descend(e, root, platform));

        for entry_res in walker {
            cancel.check()?;
            let entry = match entry_res {
                Ok(entry) => entry,
                Err(err) => {
                    if err
                        .io_error()
                        .is_some_and(|io_err| io_err.kind() == ErrorKind::PermissionDenied)
                    {
                        permission_denied_count += 1;
                    }
                    continue;
                }
            };
            if !entry.file_type().is_symlink() {
                continue;
            }
            let file_name = entry.file_name().to_string_lossy();
            if !file_name.starts_with("result") {
                continue;
            }
            let path = entry.path().to_path_buf();
            let Ok(target) = fs::read_link(&path) else {
                continue;
            };
            if target.starts_with("/nix/store") {
                let target_exists = target.exists();
                found.push((path, target, target_exists));
            }
        }

        found.sort_by(|a, b| a.0.cmp(&b.0));
        Ok((found, permission_denied_count))
    }

    /// Walks `root` up to `max_depth` looking for symlinks named `result*` pointing to `/nix/store/*`
    /// using platform-aware directory pruning (e.g., avoiding macOS TCC prompts under `$HOME`).
    ///
    /// Returns `(discovered_symlinks, permission_denied_count)`.
    pub fn find_result_symlinks_for_platform(
        root: &Path,
        max_depth: usize,
        platform: HostPlatform,
    ) -> (Vec<ResultSymlinkEntry>, usize) {
        let cancel = CancelToken::new();
        Self::find_result_symlinks_cancellable(root, max_depth, platform, &cancel)
            .unwrap_or_default()
    }

    /// Walks `root` up to `max_depth` looking for symlinks named `result*` pointing to `/nix/store/*`.
    pub fn find_result_symlinks(root: &Path, max_depth: usize) -> Vec<(PathBuf, PathBuf, bool)> {
        Self::find_result_symlinks_for_platform(root, max_depth, HostPlatform::Linux).0
    }

    fn query_closure_sizes(
        ctx: &ScanContext,
        targets: &[PathBuf],
        warnings: &mut Vec<String>,
    ) -> Result<HashMap<String, u64>> {
        let mut sizes = HashMap::new();
        if targets.is_empty() {
            return Ok(sizes);
        }
        let Some(nix_bin) = resolve_nix_bin(
            ctx.runner.as_ref(),
            &ctx.paths.home_dir,
            &ctx.paths.xdg_state_home,
            "nix",
        ) else {
            return Ok(sizes);
        };

        let unique: Vec<PathBuf> = {
            let set: HashSet<&PathBuf> = targets.iter().collect();
            set.into_iter().cloned().collect()
        };

        let parse_lines = |stdout: &str, out: &mut HashMap<String, u64>| {
            for line in stdout.lines() {
                let mut parts = line.split_whitespace();
                let Some(p) = parts.next() else {
                    continue;
                };
                let Some(sz) = parts.next().and_then(|s| s.parse::<u64>().ok()) else {
                    continue;
                };
                out.insert(p.to_string(), sz);
            }
        };

        let mut args = vec![
            "--extra-experimental-features".to_string(),
            "nix-command".to_string(),
            "path-info".to_string(),
            "--closure-size".to_string(),
        ];
        for t in &unique {
            args.push(t.to_string_lossy().into_owned());
        }
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        match ctx.runner.run(&nix_bin, &refs) {
            Ok(out) => parse_lines(&out.stdout, &mut sizes),
            Err(CleanerError::Cancelled) => return Err(CleanerError::Cancelled),
            Err(err) => {
                if unique.len() > 1 {
                    let mut failed_targets = 0usize;
                    for target in &unique {
                        ctx.check_cancelled()?;
                        let t_str = target.to_string_lossy();
                        match ctx.runner.run(
                            &nix_bin,
                            &[
                                "--extra-experimental-features",
                                "nix-command",
                                "path-info",
                                "--closure-size",
                                t_str.as_ref(),
                            ],
                        ) {
                            Ok(out) => parse_lines(&out.stdout, &mut sizes),
                            Err(CleanerError::Cancelled) => return Err(CleanerError::Cancelled),
                            Err(_) => failed_targets += 1,
                        }
                    }
                    if failed_targets > 0 {
                        warnings.push(format!(
                            "Could not query closure size for {failed_targets} GC root target(s)"
                        ));
                    }
                } else {
                    warnings.push(format!("Could not query GC root closure sizes: {err}"));
                }
            }
        }
        Ok(sizes)
    }

    fn is_multi_user_daemon_missing(ctx: &ScanContext) -> bool {
        let daemon_dir_exists = ctx
            .paths
            .nix_daemon_socket
            .parent()
            .is_some_and(Path::is_dir);
        let root_owned_store = fs::metadata(&ctx.paths.nix_store_dir)
            .map(|m| m.uid() == 0 && current_uid() != 0)
            .unwrap_or(false);
        (daemon_dir_exists || root_owned_store)
            && fs::symlink_metadata(&ctx.paths.nix_daemon_socket).is_err()
    }

    /// Attempts to extract freed bytes from `nix-collect-garbage` or `nix store optimise` output.
    pub fn parse_nix_freed_bytes(output: &str) -> u64 {
        // Common lines:
        // "123 store paths deleted, 456.78 MiB freed"
        // "12.34 MiB freed by hard-linking 56 files"
        for line in output.lines() {
            let lower = line.to_ascii_lowercase();
            if let Some(idx) = lower.find(" freed") {
                let prefix = line[..idx].trim();
                let tokens: Vec<&str> = prefix.split_whitespace().collect();
                if tokens.len() >= 2 {
                    let candidate = format!(
                        "{}{}",
                        tokens[tokens.len() - 2].trim_start_matches(','),
                        tokens[tokens.len() - 1]
                    );
                    if let Some(bytes) = parse_human_size(&candidate) {
                        return bytes;
                    }
                }
                if let Some(last) = tokens.last()
                    && let Some(bytes) = parse_human_size(last.trim_start_matches(','))
                {
                    return bytes;
                }
            }
        }
        0
    }
}

impl CleanerModule for NixStoreModule {
    fn id(&self) -> &'static str {
        "nix_store"
    }

    fn name(&self) -> &'static str {
        "Nix Store & Orphan GC Roots"
    }

    fn short_name(&self) -> &'static str {
        "Nix Store & Roots"
    }

    fn description(&self) -> &'static str {
        "Finds forgotten result* GC root symlinks in your home directory and runs Nix garbage collection / store optimisation"
    }

    fn category(&self) -> ModuleCategory {
        ModuleCategory::Nix
    }

    fn risk_level(&self) -> RiskLevel {
        RiskLevel::Moderate
    }

    fn requires_root(&self) -> bool {
        false
    }

    fn is_relevant(&self, caps: &HostCapabilities) -> bool {
        caps.distro == Some(LinuxDistro::NixOs) || caps.has_nix
    }

    fn scan(&self, ctx: &ScanContext) -> Result<ScanReport> {
        let mut items = Vec::new();
        let mut warnings = Vec::new();

        let nix_gc_bin = resolve_nix_bin(
            ctx.runner.as_ref(),
            &ctx.paths.home_dir,
            &ctx.paths.xdg_state_home,
            "nix-collect-garbage",
        );
        let nix_bin = resolve_nix_bin(
            ctx.runner.as_ref(),
            &ctx.paths.home_dir,
            &ctx.paths.xdg_state_home,
            "nix",
        );
        let has_nix_cli = nix_gc_bin.is_some() || nix_bin.is_some();
        let has_nix_store = ctx.paths.nix_store_dir.is_dir();

        if !has_nix_cli || !has_nix_store {
            let reason = match (has_nix_cli, has_nix_store) {
                (false, false) => "Nix is not installed (no /nix/store directory or Nix CLI found)",
                (false, true) => {
                    "Found /nix/store, but Nix CLI tools (nix / nix-collect-garbage) were not found in PATH"
                }
                (true, false) => "Nix CLI found, but /nix/store does not exist",
                (true, true) => unreachable!(),
            };

            return Ok(ScanReport {
                module_id: self.id().to_string(),
                module_name: self.name().to_string(),
                module_description: self.description().to_string(),
                category: self.category(),
                retention_mode: self.retention_mode(),
                risk_level: self.risk_level(),
                requires_root: self.requires_root(),
                available: false,
                unavailable_reason: Some(reason.to_string()),
                items,
                warnings,
            });
        }

        if Self::is_multi_user_daemon_missing(ctx) {
            let start_hint = match ctx.platform {
                HostPlatform::Linux => "sudo systemctl start nix-daemon.socket",
                HostPlatform::MacOs => {
                    "sudo launchctl kickstart -k system/org.nixos.nix-daemon (or systems.determinate.nix-daemon)"
                }
            };
            warnings.push(format!(
                "Multi-user Nix store detected, but nix-daemon socket ({}) is missing; ensure nix-daemon is running (e.g. {start_hint}).",
                ctx.paths.nix_daemon_socket.display()
            ));
        }

        let (symlinks, permission_denied_count) = Self::find_result_symlinks_cancellable(
            &ctx.paths.home_dir,
            ctx.policy.gc_root_max_depth,
            ctx.platform,
            &ctx.cancel,
        )?;
        if permission_denied_count > 0 {
            warnings.push(format!(
                "Skipped {permission_denied_count} unreadable directory(ies) while scanning for GC roots (permission denied)"
            ));
        }
        let live_targets: Vec<PathBuf> = symlinks
            .iter()
            .filter(|(_, _, exists)| *exists)
            .map(|(_, target, _)| target.clone())
            .collect();
        let closure_sizes = Self::query_closure_sizes(ctx, &live_targets, &mut warnings)?;

        for (path, target, exists) in symlinks {
            let key = target.to_string_lossy().into_owned();
            let size_bytes = if exists {
                closure_sizes.get(&key).copied().unwrap_or(0)
            } else {
                0
            };
            let state_note = if exists {
                format!("-> {}", target.display())
            } else {
                format!("-> {} (dangling symlink)", target.display())
            };

            items.push(ScanItem {
                id: format!("nix_store:gc_root:{}", path.display()),
                title: format!("Orphan GC root {}", path.display()),
                description: state_note,
                path: Some(path),
                size_bytes,
                size_estimated: exists,
                risk_level: RiskLevel::Moderate,
                selected_by_default: true,
                opt_in: None,
                requires_root: false,
            });
        }

        if nix_gc_bin.is_some() {
            items.push(ScanItem {
                id: "nix_store:gc".to_string(),
                title: "Run Nix garbage collector (nix-collect-garbage)".to_string(),
                description: "Reclaims unreferenced store paths without touching live GC roots"
                    .to_string(),
                path: None,
                size_bytes: 0,
                size_estimated: true,
                risk_level: RiskLevel::Safe,
                selected_by_default: true,
                opt_in: None,
                requires_root: false,
            });
        }

        if nix_bin.is_some() {
            items.push(ScanItem {
                id: "nix_store:optimise".to_string(),
                title: "Optimise Nix store (nix store optimise)".to_string(),
                description: "Deduplicates identical files in /nix/store using hard links"
                    .to_string(),
                path: None,
                size_bytes: 0,
                size_estimated: true,
                risk_level: RiskLevel::Safe,
                selected_by_default: false,
                opt_in: Some(OptInKind::NixStoreOptimise),
                requires_root: false,
            });
        }

        Ok(ScanReport {
            module_id: self.id().to_string(),
            module_name: self.name().to_string(),
            module_description: self.description().to_string(),
            category: self.category(),
            retention_mode: self.retention_mode(),
            risk_level: self.risk_level(),
            requires_root: self.requires_root(),
            available: true,
            unavailable_reason: None,
            items,
            warnings,
        })
    }

    fn clean(&self, ctx: &CleanContext, dry_run: bool) -> Result<CleanReport> {
        let report = self.scan(&ctx.scan)?;
        let mut session = ModuleCleanSession::new(self, ctx, dry_run);

        if !report.available {
            return Ok(session.finish());
        }

        let mut run_gc_item: Option<ScanItem> = None;
        let mut run_optimise_item: Option<ScanItem> = None;
        let mut gc_root_items: Vec<ScanItem> = Vec::new();

        for item in &report.items {
            if !ctx.is_selected(item) {
                continue;
            }
            if item.id == "nix_store:gc" {
                run_gc_item = Some(item.clone());
            } else if item.id == "nix_store:optimise" {
                run_optimise_item = Some(item.clone());
            } else if item.id.starts_with("nix_store:gc_root:") {
                gc_root_items.push(item.clone());
            }
        }

        // When `nix-collect-garbage` will also run in live mode, avoid double-counting closure
        // estimates on symlink deletion because `nix-collect-garbage` reports actual freed bytes.
        let gc_will_run_live = !dry_run && run_gc_item.is_some();

        for item in &gc_root_items {
            let Some(link_path) = &item.path else {
                continue;
            };
            let meta = match fs::symlink_metadata(link_path) {
                Ok(m) => m,
                Err(err) if err.kind() == ErrorKind::NotFound => {
                    session.log(format!(
                        "Skipped GC root symlink (already removed): {}",
                        link_path.display()
                    ));
                    session.record_skipped(
                        item.id.clone(),
                        item.title.clone(),
                        item.size_estimated,
                        None,
                    );
                    continue;
                }
                Err(err) => {
                    session.record_failed(
                        item.id.clone(),
                        item.title.clone(),
                        true,
                        None,
                        format!("Cannot inspect GC root {}: {err}", link_path.display()),
                    );
                    continue;
                }
            };

            let valid_gc_root = meta.file_type().is_symlink()
                && fs::read_link(link_path)
                    .map(|t| t.starts_with("/nix/store"))
                    .unwrap_or(false);

            if !valid_gc_root {
                session.record_failed(
                    item.id.clone(),
                    item.title.clone(),
                    true,
                    None,
                    format!(
                        "Path is no longer a /nix/store symlink: {}",
                        link_path.display()
                    ),
                );
                continue;
            }

            let rm_cmd = format!("rm {}", link_path.display());
            if dry_run {
                session.record_dry_run(
                    item.id.clone(),
                    item.title.clone(),
                    item.size_bytes,
                    item.size_estimated,
                    Some(rm_cmd),
                    format!(
                        "[dry-run] Would remove GC root symlink: {}",
                        link_path.display()
                    ),
                );
            } else {
                match safe_remove_file(link_path) {
                    Ok(()) => {
                        let reported_bytes = if gc_will_run_live { 0 } else { item.size_bytes };
                        session.record_cleaned(
                            item.id.clone(),
                            item.title.clone(),
                            reported_bytes,
                            item.size_estimated || gc_will_run_live,
                            Some(rm_cmd),
                            format!("Removed orphan GC root symlink: {}", link_path.display()),
                        );
                    }
                    Err(CleanerError::Io { ref source, .. })
                        if source.kind() == ErrorKind::NotFound =>
                    {
                        session.log(format!(
                            "Skipped GC root symlink (already removed): {}",
                            link_path.display()
                        ));
                        session.record_skipped(
                            item.id.clone(),
                            item.title.clone(),
                            item.size_estimated,
                            Some(rm_cmd),
                        );
                    }
                    Err(err) => {
                        session.record_failed(
                            item.id.clone(),
                            item.title.clone(),
                            true,
                            Some(rm_cmd),
                            err.to_string(),
                        );
                    }
                }
            }
        }

        if let Some(gc_item) = run_gc_item {
            let gc_prog = resolve_nix_bin(
                ctx.scan.runner.as_ref(),
                &ctx.scan.paths.home_dir,
                &ctx.scan.paths.xdg_state_home,
                "nix-collect-garbage",
            )
            .unwrap_or_else(|| "nix-collect-garbage".to_string());
            let cmd_display =
                CommandSpec::new(gc_prog.clone(), Vec::<String>::new(), false).display_command();

            if dry_run {
                session.record_dry_run(
                    gc_item.id,
                    gc_item.title,
                    0,
                    true,
                    Some(cmd_display.clone()),
                    format!("[dry-run] Would execute: {cmd_display}"),
                );
            } else {
                match ctx.scan.runner.run(&gc_prog, &[]) {
                    Ok(out) => {
                        let combined = format!("{}\n{}", out.stdout, out.stderr);
                        let freed = Self::parse_nix_freed_bytes(&combined);
                        session.record_cleaned(
                            gc_item.id,
                            gc_item.title,
                            freed,
                            freed == 0,
                            Some(cmd_display.clone()),
                            format!("Executed: {cmd_display}"),
                        );
                        if !combined.trim().is_empty() {
                            session.log(combined.trim().to_string());
                        }
                    }
                    Err(err) => {
                        let msg = append_daemon_hint_if_needed(&err, ctx.scan.platform);
                        session.record_failed(
                            gc_item.id,
                            gc_item.title,
                            true,
                            Some(cmd_display),
                            msg,
                        );
                    }
                }
            }
        }

        if let Some(opt_item) = run_optimise_item {
            let nix_prog = resolve_nix_bin(
                ctx.scan.runner.as_ref(),
                &ctx.scan.paths.home_dir,
                &ctx.scan.paths.xdg_state_home,
                "nix",
            )
            .unwrap_or_else(|| "nix".to_string());
            let opt_args = [
                "--extra-experimental-features",
                "nix-command",
                "store",
                "optimise",
            ];
            let cmd_display = CommandSpec::new(nix_prog.clone(), opt_args, false).display_command();
            if dry_run {
                session.record_dry_run(
                    opt_item.id,
                    opt_item.title,
                    0,
                    true,
                    Some(cmd_display.clone()),
                    format!("[dry-run] Would execute: {cmd_display}"),
                );
            } else {
                match ctx.scan.runner.run(&nix_prog, &opt_args) {
                    Ok(out) => {
                        let combined = format!("{}\n{}", out.stdout, out.stderr);
                        let freed = Self::parse_nix_freed_bytes(&combined);
                        session.record_cleaned(
                            opt_item.id,
                            opt_item.title,
                            freed,
                            freed == 0,
                            Some(cmd_display.clone()),
                            format!("Executed: {cmd_display}"),
                        );
                        if !combined.trim().is_empty() {
                            session.log(combined.trim().to_string());
                        }
                    }
                    Err(err) => {
                        let msg = append_daemon_hint_if_needed(&err, ctx.scan.platform);
                        session.record_failed(
                            opt_item.id,
                            opt_item.title,
                            true,
                            Some(cmd_display),
                            msg,
                        );
                    }
                }
            }
        }

        Ok(session.finish())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::command::{CommandOutput, MockCommandRunner};
    use std::os::unix::fs::symlink;
    use std::sync::Arc;

    #[test]
    fn finds_result_symlinks_respecting_max_depth_and_ignoring_non_nix_links() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path();

        let p1 = home.join("proj1");
        fs::create_dir_all(&p1).unwrap();
        let r1 = p1.join("result");
        let r2 = p1.join("result-man");
        let non_nix = p1.join("result-other");
        symlink("/nix/store/1111-app", &r1).unwrap();
        symlink("/nix/store/2222-doc", &r2).unwrap();
        symlink("/tmp/something", &non_nix).unwrap();

        // Depth 5 (walkdir depth relative to home: a(1)/b(2)/c(3)/d(4)/result(5)) -> excluded at depth 4
        let deep = home.join("a/b/c/d");
        fs::create_dir_all(&deep).unwrap();
        let deep_link = deep.join("result");
        symlink("/nix/store/3333-deep", &deep_link).unwrap();

        // Ignored dir (.git)
        let git_dir = home.join("repo/.git");
        fs::create_dir_all(&git_dir).unwrap();
        symlink("/nix/store/4444-git", git_dir.join("result")).unwrap();

        let found = NixStoreModule::find_result_symlinks(home, 4);
        let paths: Vec<PathBuf> = found.into_iter().map(|(p, _, _)| p).collect();
        assert_eq!(paths, vec![r1, r2]);
    }

    #[test]
    fn parses_nix_freed_bytes_output() {
        assert_eq!(
            NixStoreModule::parse_nix_freed_bytes("42 store paths deleted, 150.5 MiB freed"),
            (150.5 * 1024.0 * 1024.0_f64).round() as u64
        );
        assert_eq!(
            NixStoreModule::parse_nix_freed_bytes("1.5 GiB freed by hard-linking 120 files"),
            (1.5 * 1024.0 * 1024.0 * 1024.0_f64).round() as u64
        );
    }

    #[test]
    fn reports_unavailable_on_non_nixos_host_without_nix() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("home");
        fs::create_dir_all(&home).unwrap();
        // Even if a stray symlink existed, scan skips walking when Nix isn't installed
        symlink("/nix/store/1111-app", home.join("result")).unwrap();

        let ctx = ScanContext::for_home(Arc::new(MockCommandRunner::new()), home);
        let module = NixStoreModule::new();
        let report = module.scan(&ctx).expect("scan");
        assert!(!report.available);
        assert!(report.items.is_empty());
        assert!(
            report
                .unavailable_reason
                .as_deref()
                .unwrap()
                .contains("Nix is not installed")
        );

        let clean = module.clean(&CleanContext::new(ctx), false).expect("clean");
        assert!(clean.actions.is_empty());
        assert!(clean.errors.is_empty());
    }

    #[test]
    fn reports_unavailable_on_partial_nix_installation() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home1 = dir.path().join("home1");
        let home2 = dir.path().join("home2");
        fs::create_dir_all(&home1).unwrap();
        fs::create_dir_all(&home2).unwrap();

        // Case 1: /nix/store exists, but no Nix CLI in PATH
        let ctx_store_only = ScanContext::for_home(Arc::new(MockCommandRunner::new()), home1);
        fs::create_dir_all(&ctx_store_only.paths.nix_store_dir).unwrap();
        let rep1 = NixStoreModule::new().scan(&ctx_store_only).expect("scan");
        assert!(!rep1.available);
        assert!(
            rep1.unavailable_reason
                .as_deref()
                .unwrap()
                .contains("Nix CLI tools")
        );

        // Case 2: CLI exists, but /nix/store directory does not
        let ctx_cli_only = ScanContext::for_home(
            Arc::new(MockCommandRunner::new().with_available("nix")),
            home2,
        );
        let rep2 = NixStoreModule::new().scan(&ctx_cli_only).expect("scan");
        assert!(!rep2.available);
        assert!(
            rep2.unavailable_reason
                .as_deref()
                .unwrap()
                .contains("does not exist")
        );
    }

    #[test]
    fn discovers_standalone_nix_from_default_profile_bin_and_uses_extra_experimental_features() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("home");
        fs::create_dir_all(&home).unwrap();
        let link = home.join("result");
        symlink("/nix/store/1111-app", &link).unwrap();

        let nix_bin = "/nix/var/nix/profiles/default/bin/nix";
        let gc_bin = "/nix/var/nix/profiles/default/bin/nix-collect-garbage";
        let runner = Arc::new(
            MockCommandRunner::new()
                .with_available(nix_bin)
                .with_available(gc_bin)
                .on_command(
                    nix_bin,
                    &[
                        "--extra-experimental-features",
                        "nix-command",
                        "path-info",
                        "--closure-size",
                        "/nix/store/1111-app",
                    ],
                    Ok(CommandOutput::ok("")),
                )
                .on_command(
                    nix_bin,
                    &[
                        "--extra-experimental-features",
                        "nix-command",
                        "store",
                        "optimise",
                    ],
                    Ok(CommandOutput::ok(
                        "2.0 MiB freed by hard-linking 10 files\n",
                    )),
                )
                .on_program(
                    gc_bin,
                    Ok(CommandOutput::ok("3 store paths deleted, 4.0 MiB freed\n")),
                ),
        );

        let ctx = ScanContext::for_home(runner.clone(), home);
        fs::create_dir_all(&ctx.paths.nix_store_dir).unwrap();

        let module = NixStoreModule::new();
        let scan = module.scan(&ctx).expect("scan");
        assert!(scan.available);
        assert!(scan.items.iter().any(|i| i.id == "nix_store:gc"));
        assert!(scan.items.iter().any(|i| i.id == "nix_store:optimise"));

        let clean_ctx = CleanContext::new(ctx).with_opt_in(OptInKind::NixStoreOptimise);
        let clean = module.clean(&clean_ctx, false).expect("clean");
        assert!(clean.errors.is_empty());
        assert!(clean.bytes_reclaimed >= 6 * 1024 * 1024);

        let recorded = runner.recorded_commands();
        assert!(recorded.iter().any(|(prog, args)| prog == nix_bin
            && args
                == &[
                    "--extra-experimental-features",
                    "nix-command",
                    "store",
                    "optimise"
                ]));
    }

    #[test]
    fn warns_when_multi_user_nix_daemon_socket_is_missing_and_hints_on_gc_failure() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("home");
        fs::create_dir_all(&home).unwrap();

        let runner = Arc::new(
            MockCommandRunner::new().on_program(
                "nix-collect-garbage",
                Err("error: cannot connect to socket at '/nix/var/nix/daemon-socket/socket': Connection refused".to_string()),
            ),
        );
        let mut ctx = ScanContext::for_home(runner, home);
        fs::create_dir_all(&ctx.paths.nix_store_dir).unwrap();
        let socket_dir = dir.path().join("daemon-socket");
        fs::create_dir_all(&socket_dir).unwrap();
        ctx.paths.nix_daemon_socket = socket_dir.join("socket");

        let module = NixStoreModule::new();
        let scan = module.scan(&ctx).expect("scan");
        assert!(scan.available);
        assert!(
            scan.warnings
                .iter()
                .any(|w| w.contains("nix-daemon socket"))
        );

        let clean = module.clean(&CleanContext::new(ctx), false).expect("clean");
        assert_eq!(clean.errors.len(), 1);
        assert!(clean.errors[0].contains("systemctl status nix-daemon.socket"));
    }

    #[test]
    fn macos_prunes_tcc_top_level_dirs_and_app_bundles_without_hiding_nested_project_dirs() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path();

        for tcc in [
            "Library",
            "Documents",
            "Desktop",
            "Downloads",
            "Pictures",
            "Music",
            "Movies",
            "Public",
            "Applications",
            ".Trash",
        ] {
            let p = home.join(tcc);
            fs::create_dir_all(&p).unwrap();
            symlink("/nix/store/1111-tcc", p.join("result")).unwrap();
        }

        // Opaque .app bundle at depth 2 should also be pruned
        let app_bundle = home.join("Tools/MyApp.app");
        fs::create_dir_all(&app_bundle).unwrap();
        symlink("/nix/store/2222-bundle", app_bundle.join("result")).unwrap();

        // Legitimate project dirs, including a nested `Library/` inside a project, MUST be found
        let proj_link = home.join("Projects/flake/result");
        let nested_lib_link = home.join("Projects/app/Library/result");
        fs::create_dir_all(proj_link.parent().unwrap()).unwrap();
        fs::create_dir_all(nested_lib_link.parent().unwrap()).unwrap();
        symlink("/nix/store/3333-proj", &proj_link).unwrap();
        symlink("/nix/store/4444-nested-lib", &nested_lib_link).unwrap();

        let (found_mac, denied) =
            NixStoreModule::find_result_symlinks_for_platform(home, 4, HostPlatform::MacOs);
        assert_eq!(denied, 0);
        let paths: Vec<PathBuf> = found_mac.into_iter().map(|(p, _, _)| p).collect();
        assert_eq!(paths, vec![nested_lib_link, proj_link]);

        // Contrast: Linux does NOT prune `Documents` or `Library`
        let found_linux = NixStoreModule::find_result_symlinks(home, 4);
        assert!(
            found_linux
                .iter()
                .any(|(p, _, _)| p == &home.join("Documents/result"))
        );
        assert!(
            !found_linux
                .iter()
                .any(|(p, _, _)| p == &home.join(".Trash/result"))
        );
    }

    #[test]
    fn handles_permission_denied_directories_gracefully_with_single_warning() {
        use crate::core::sys::is_running_as_root;
        use std::os::unix::fs::PermissionsExt;

        if is_running_as_root() {
            return;
        }

        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("home");
        let locked = home.join("Projects/secret");
        let visible = home.join("Projects/visible/result");
        fs::create_dir_all(&locked).unwrap();
        fs::create_dir_all(visible.parent().unwrap()).unwrap();
        symlink("/nix/store/1111-vis", &visible).unwrap();

        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();

        let runner = Arc::new(MockCommandRunner::new().with_available("nix-collect-garbage"));
        let mut ctx = ScanContext::for_macos_home(runner, home.clone());
        fs::create_dir_all(&ctx.paths.nix_store_dir).unwrap();
        ctx.policy.gc_root_max_depth = 4;

        let report = NixStoreModule::new()
            .scan(&ctx)
            .expect("scan should not fail on EPERM");
        // Restore permissions before assertions/cleanup so tempfile drops cleanly
        let _ = fs::set_permissions(&locked, fs::Permissions::from_mode(0o755));

        assert!(report.available);
        assert!(
            report
                .items
                .iter()
                .any(|i| i.path.as_deref() == Some(visible.as_path()))
        );
        assert_eq!(
            report
                .warnings
                .iter()
                .filter(|w| w.contains("permission denied"))
                .count(),
            1
        );
    }

    #[test]
    fn emits_launchctl_daemon_hint_on_macos() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("home");
        fs::create_dir_all(&home).unwrap();

        let runner = Arc::new(
            MockCommandRunner::new().on_program(
                "nix-collect-garbage",
                Err("error: cannot connect to socket at '/nix/var/nix/daemon-socket/socket': Connection refused".to_string()),
            ),
        );
        let mut ctx = ScanContext::for_macos_home(runner, home);
        fs::create_dir_all(&ctx.paths.nix_store_dir).unwrap();
        let socket_dir = dir.path().join("daemon-socket");
        fs::create_dir_all(&socket_dir).unwrap();
        ctx.paths.nix_daemon_socket = socket_dir.join("socket");

        let module = NixStoreModule::new();
        let scan = module.scan(&ctx).expect("scan");
        assert!(
            scan.warnings
                .iter()
                .any(|w| w.contains("launchctl kickstart -k system/org.nixos.nix-daemon"))
        );

        let clean = module.clean(&CleanContext::new(ctx), false).expect("clean");
        assert_eq!(clean.errors.len(), 1);
        assert!(clean.errors[0].contains("launchctl print system/org.nixos.nix-daemon"));
    }

    #[test]
    fn find_result_symlinks_cancellable_returns_cancelled_error() {
        let dir = tempfile::tempdir().expect("tempdir");
        let token = CancelToken::new();
        token.cancel();

        let res = NixStoreModule::find_result_symlinks_cancellable(
            dir.path(),
            4,
            HostPlatform::Linux,
            &token,
        );
        assert!(matches!(res, Err(CleanerError::Cancelled)));
    }

    #[test]
    fn explicit_selection_of_gc_root_only_does_not_force_nix_collect_garbage() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("home");
        fs::create_dir_all(&home).unwrap();
        let link = home.join("result");
        symlink("/nix/store/1111-app", &link).unwrap();

        let runner = Arc::new(
            MockCommandRunner::new()
                .with_available("nix")
                .with_available("nix-collect-garbage"),
        );
        let ctx = ScanContext::for_home(runner.clone(), home);
        fs::create_dir_all(&ctx.paths.nix_store_dir).unwrap();

        let module = NixStoreModule::new();
        let explicit_id = format!("nix_store:gc_root:{}", link.display());
        let clean_ctx = CleanContext::new(ctx).with_explicit_ids(HashSet::from([explicit_id]));
        let report = module.clean(&clean_ctx, false).expect("clean");
        assert!(report.errors.is_empty());
        assert!(fs::symlink_metadata(&link).is_err());
        assert!(
            !runner
                .recorded_commands()
                .iter()
                .any(|(prog, _)| prog == "nix-collect-garbage"),
            "explicitly deselected nix_store:gc must not run"
        );
    }
}
