use crate::core::command::{CommandRunner, CommandSpec};
use crate::core::error::Result;
use crate::core::format::parse_human_size;
use crate::core::safety::safe_remove_file;
use crate::core::types::{
    ActionStatus, CleanActionResult, CleanContext, CleanReport, CleanerModule, RiskLevel,
    ScanContext, ScanItem, ScanReport,
};
use std::collections::{HashMap, HashSet};
use std::fs;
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
];

/// Cleaner module for orphan `result*` Nix GC root symlinks, `nix-collect-garbage`, and `nix store optimise`.
#[derive(Debug, Default)]
pub struct NixStoreModule;

impl NixStoreModule {
    pub fn new() -> Self {
        Self
    }

    fn should_descend(entry: &DirEntry, root: &Path) -> bool {
        if entry.path() == root {
            return true;
        }
        if !entry.file_type().is_dir() {
            return true;
        }
        let name = entry.file_name().to_string_lossy();
        !PRUNED_DIR_NAMES.contains(&name.as_ref())
    }

    /// Walks `root` up to `max_depth` looking for symlinks named `result*` pointing to `/nix/store/*`.
    pub fn find_result_symlinks(root: &Path, max_depth: usize) -> Vec<(PathBuf, PathBuf, bool)> {
        if !root.exists() {
            return Vec::new();
        }

        let mut found = Vec::new();
        let walker = WalkDir::new(root)
            .max_depth(max_depth)
            .follow_links(false)
            .into_iter()
            .filter_entry(|e| Self::should_descend(e, root));

        for entry_res in walker {
            let Ok(entry) = entry_res else {
                continue;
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
        found
    }

    fn query_closure_sizes(
        runner: &dyn CommandRunner,
        targets: &[PathBuf],
        warnings: &mut Vec<String>,
    ) -> HashMap<String, u64> {
        let mut sizes = HashMap::new();
        if targets.is_empty() || !runner.command_exists("nix") {
            return sizes;
        }

        let unique: Vec<PathBuf> = {
            let set: HashSet<&PathBuf> = targets.iter().collect();
            set.into_iter().cloned().collect()
        };

        let mut args = vec!["path-info".to_string(), "--closure-size".to_string()];
        for t in &unique {
            args.push(t.to_string_lossy().into_owned());
        }
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        match runner.run("nix", &refs) {
            Ok(out) => {
                for line in out.stdout.lines() {
                    let mut parts = line.split_whitespace();
                    let Some(p) = parts.next() else {
                        continue;
                    };
                    let Some(sz) = parts.next().and_then(|s| s.parse::<u64>().ok()) else {
                        continue;
                    };
                    sizes.insert(p.to_string(), sz);
                }
            }
            Err(err) => {
                warnings.push(format!("Could not query GC root closure sizes: {err}"));
            }
        }
        sizes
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

    fn description(&self) -> &'static str {
        "Finds forgotten result* GC root symlinks in your home directory and runs Nix garbage collection / store optimisation"
    }

    fn risk_level(&self) -> RiskLevel {
        RiskLevel::Moderate
    }

    fn requires_root(&self) -> bool {
        false
    }

    fn scan(&self, ctx: &ScanContext) -> Result<ScanReport> {
        let mut items = Vec::new();
        let mut warnings = Vec::new();

        let symlinks = Self::find_result_symlinks(&ctx.home_dir, ctx.gc_root_max_depth);
        let live_targets: Vec<PathBuf> = symlinks
            .iter()
            .filter(|(_, _, exists)| *exists)
            .map(|(_, target, _)| target.clone())
            .collect();
        let closure_sizes =
            Self::query_closure_sizes(ctx.runner.as_ref(), &live_targets, &mut warnings);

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
                requires_root: false,
            });
        }

        if ctx.runner.command_exists("nix-collect-garbage") {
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
                requires_root: false,
            });
        }

        if ctx.runner.command_exists("nix") {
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
                requires_root: false,
            });
        }

        Ok(ScanReport {
            module_id: self.id().to_string(),
            module_name: self.name().to_string(),
            module_description: self.description().to_string(),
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
        let mut actions = Vec::new();
        let mut logs = Vec::new();
        let mut errors = Vec::new();
        let mut bytes_reclaimed = 0u64;
        let mut removed_any_gc_root = false;
        let mut run_gc_item: Option<ScanItem> = None;
        let mut run_optimise_item: Option<ScanItem> = None;

        for item in &report.items {
            if !ctx.is_selected(item) {
                continue;
            }

            if item.id == "nix_store:gc" {
                run_gc_item = Some(item.clone());
                continue;
            }
            if item.id == "nix_store:optimise" {
                run_optimise_item = Some(item.clone());
                continue;
            }

            if item.id.starts_with("nix_store:gc_root:")
                && let Some(link_path) = &item.path
            {
                let valid_gc_root = fs::symlink_metadata(link_path)
                    .map(|m| m.file_type().is_symlink())
                    .unwrap_or(false)
                    && fs::read_link(link_path)
                        .map(|t| t.starts_with("/nix/store"))
                        .unwrap_or(false);

                if !valid_gc_root {
                    let msg = format!(
                        "Path is no longer a /nix/store symlink: {}",
                        link_path.display()
                    );
                    errors.push(msg.clone());
                    actions.push(CleanActionResult {
                        item_id: item.id.clone(),
                        description: item.title.clone(),
                        bytes_reclaimed: 0,
                        bytes_estimated: true,
                        command: None,
                        status: ActionStatus::Failed(msg),
                    });
                    continue;
                }

                if dry_run {
                    logs.push(format!(
                        "[dry-run] Would remove GC root symlink: {}",
                        link_path.display()
                    ));
                    removed_any_gc_root = true;
                    bytes_reclaimed = bytes_reclaimed.saturating_add(item.size_bytes);
                    actions.push(CleanActionResult {
                        item_id: item.id.clone(),
                        description: item.title.clone(),
                        bytes_reclaimed: item.size_bytes,
                        bytes_estimated: item.size_estimated,
                        command: Some(format!("rm {}", link_path.display())),
                        status: ActionStatus::DryRun,
                    });
                } else {
                    match safe_remove_file(link_path) {
                        Ok(()) => {
                            removed_any_gc_root = true;
                            logs.push(format!(
                                "Removed orphan GC root symlink: {}",
                                link_path.display()
                            ));
                            bytes_reclaimed = bytes_reclaimed.saturating_add(item.size_bytes);
                            actions.push(CleanActionResult {
                                item_id: item.id.clone(),
                                description: item.title.clone(),
                                bytes_reclaimed: item.size_bytes,
                                bytes_estimated: item.size_estimated,
                                command: Some(format!("rm {}", link_path.display())),
                                status: ActionStatus::Cleaned,
                            });
                        }
                        Err(err) => {
                            let msg = err.to_string();
                            errors.push(msg.clone());
                            actions.push(CleanActionResult {
                                item_id: item.id.clone(),
                                description: item.title.clone(),
                                bytes_reclaimed: 0,
                                bytes_estimated: true,
                                command: Some(format!("rm {}", link_path.display())),
                                status: ActionStatus::Failed(msg),
                            });
                        }
                    }
                }
            }
        }

        if run_gc_item.is_some()
            || (removed_any_gc_root && ctx.scan.runner.command_exists("nix-collect-garbage"))
        {
            let gc_item_id = run_gc_item
                .as_ref()
                .map(|i| i.id.clone())
                .unwrap_or_else(|| "nix_store:gc".to_string());
            let gc_desc = run_gc_item
                .as_ref()
                .map(|i| i.title.clone())
                .unwrap_or_else(|| "Run Nix garbage collector (nix-collect-garbage)".to_string());
            let cmd_display = CommandSpec::new("nix-collect-garbage", Vec::<String>::new(), false)
                .display_command();

            if dry_run {
                logs.push(format!("[dry-run] Would execute: {cmd_display}"));
                actions.push(CleanActionResult {
                    item_id: gc_item_id,
                    description: gc_desc,
                    bytes_reclaimed: 0,
                    bytes_estimated: true,
                    command: Some(cmd_display),
                    status: ActionStatus::DryRun,
                });
            } else {
                match ctx.scan.runner.run("nix-collect-garbage", &[]) {
                    Ok(out) => {
                        let combined = format!("{}\n{}", out.stdout, out.stderr);
                        let freed = Self::parse_nix_freed_bytes(&combined);
                        logs.push(format!("Executed: {cmd_display}"));
                        if !combined.trim().is_empty() {
                            logs.push(combined.trim().to_string());
                        }
                        bytes_reclaimed = bytes_reclaimed.saturating_add(freed);
                        actions.push(CleanActionResult {
                            item_id: gc_item_id,
                            description: gc_desc,
                            bytes_reclaimed: freed,
                            bytes_estimated: freed == 0,
                            command: Some(cmd_display),
                            status: ActionStatus::Cleaned,
                        });
                    }
                    Err(err) => {
                        let msg = err.to_string();
                        errors.push(msg.clone());
                        actions.push(CleanActionResult {
                            item_id: gc_item_id,
                            description: gc_desc,
                            bytes_reclaimed: 0,
                            bytes_estimated: true,
                            command: Some(cmd_display),
                            status: ActionStatus::Failed(msg),
                        });
                    }
                }
            }
        }

        if let Some(opt_item) = run_optimise_item {
            let cmd_display =
                CommandSpec::new("nix", ["store", "optimise"], false).display_command();
            if dry_run {
                logs.push(format!("[dry-run] Would execute: {cmd_display}"));
                actions.push(CleanActionResult {
                    item_id: opt_item.id,
                    description: opt_item.title,
                    bytes_reclaimed: 0,
                    bytes_estimated: true,
                    command: Some(cmd_display),
                    status: ActionStatus::DryRun,
                });
            } else {
                match ctx.scan.runner.run("nix", &["store", "optimise"]) {
                    Ok(out) => {
                        let combined = format!("{}\n{}", out.stdout, out.stderr);
                        let freed = Self::parse_nix_freed_bytes(&combined);
                        logs.push(format!("Executed: {cmd_display}"));
                        if !combined.trim().is_empty() {
                            logs.push(combined.trim().to_string());
                        }
                        bytes_reclaimed = bytes_reclaimed.saturating_add(freed);
                        actions.push(CleanActionResult {
                            item_id: opt_item.id,
                            description: opt_item.title,
                            bytes_reclaimed: freed,
                            bytes_estimated: freed == 0,
                            command: Some(cmd_display),
                            status: ActionStatus::Cleaned,
                        });
                    }
                    Err(err) => {
                        let msg = err.to_string();
                        errors.push(msg.clone());
                        actions.push(CleanActionResult {
                            item_id: opt_item.id,
                            description: opt_item.title,
                            bytes_reclaimed: 0,
                            bytes_estimated: true,
                            command: Some(cmd_display),
                            status: ActionStatus::Failed(msg),
                        });
                    }
                }
            }
        }

        Ok(CleanReport {
            module_id: self.id().to_string(),
            module_name: self.name().to_string(),
            dry_run,
            actions,
            bytes_reclaimed,
            logs,
            errors,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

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
}
