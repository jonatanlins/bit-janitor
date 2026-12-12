use crate::core::command::{CommandSpec, HostPlatform};
use crate::core::error::Result;
use crate::core::format::parse_human_size;
use crate::core::safety::{
    assert_safe_user_clean_dir, measure_path_bytes, safe_remove_dir_contents,
};
use crate::core::types::{
    ActionStatus, CleanActionResult, CleanContext, CleanReport, CleanerModule, ModuleCategory,
    RiskLevel, ScanContext, ScanItem, ScanReport,
};
use std::fs;

/// Cleaner module for macOS Homebrew cache and outdated formulae/casks (`homebrew`).
#[derive(Debug, Default)]
pub struct HomebrewModule;

impl HomebrewModule {
    pub fn new() -> Self {
        Self
    }

    /// Parses `brew cleanup -s -n` dry-run output into `(candidate_count, freed_bytes)`.
    pub fn parse_brew_cleanup_dry_run(output: &str) -> (usize, u64) {
        let mut count = 0usize;
        let mut freed_bytes = 0u64;

        for raw_line in output.lines() {
            let line = raw_line.trim();
            if line.is_empty() {
                continue;
            }
            if line.starts_with("Would remove:") {
                count += 1;
            }

            let lower = line.to_ascii_lowercase();
            if let Some(idx) = lower.find("would free approximately ") {
                let rest = &line[idx + "would free approximately ".len()..];
                let size_slice = rest.split(" of ").next().unwrap_or(rest).trim();
                let size_slice = size_slice.trim_end_matches(['.', ',', ';']).trim();
                if let Some(bytes) = parse_human_size(size_slice) {
                    freed_bytes = freed_bytes.max(bytes);
                } else {
                    let mut tokens = size_slice.split_whitespace();
                    if let Some(first) = tokens.next() {
                        let first_clean = first.trim_end_matches(['.', ',', ';']);
                        if let Some(bytes) = parse_human_size(first_clean) {
                            freed_bytes = freed_bytes.max(bytes);
                        } else if let Some(second) = tokens.next() {
                            let combined = format!(
                                "{first_clean} {}",
                                second.trim_end_matches(['.', ',', ';'])
                            );
                            if let Some(bytes) = parse_human_size(&combined) {
                                freed_bytes = freed_bytes.max(bytes);
                            }
                        }
                    }
                }
            }
        }

        (count, freed_bytes)
    }

    fn inspect_cache_dir(ctx: &ScanContext, warnings: &mut Vec<String>) -> (bool, u64) {
        let dir = &ctx.homebrew_cache_dir;
        match fs::symlink_metadata(dir) {
            Ok(meta) if meta.file_type().is_symlink() => {
                warnings.push(format!(
                    "Skipping Homebrew cache directory {} because it is a symlink",
                    dir.display()
                ));
                (false, 0)
            }
            Ok(meta) if meta.is_dir() => {
                if let Err(err) = assert_safe_user_clean_dir(dir, &ctx.home_dir) {
                    warnings.push(format!(
                        "Skipped unsafe Homebrew cache directory {}: {err}",
                        dir.display()
                    ));
                    (false, 0)
                } else {
                    (true, measure_path_bytes(dir))
                }
            }
            _ => (false, 0),
        }
    }

    fn scan_report(
        &self,
        available: bool,
        unavailable_reason: Option<String>,
        items: Vec<ScanItem>,
        warnings: Vec<String>,
    ) -> ScanReport {
        ScanReport {
            module_id: self.id().to_string(),
            module_name: self.name().to_string(),
            module_description: self.description().to_string(),
            category: self.category(),
            retention_mode: self.retention_mode(),
            risk_level: self.risk_level(),
            requires_root: false,
            available,
            unavailable_reason,
            items,
            warnings,
        }
    }
}

impl CleanerModule for HomebrewModule {
    fn id(&self) -> &'static str {
        "homebrew"
    }

    fn name(&self) -> &'static str {
        "Homebrew Cache & Cleanup"
    }

    fn short_name(&self) -> &'static str {
        "Homebrew"
    }

    fn description(&self) -> &'static str {
        "Removes outdated Homebrew formula downloads, cask installers, and orphaned cache files"
    }

    fn category(&self) -> ModuleCategory {
        ModuleCategory::PackageManager
    }

    fn risk_level(&self) -> RiskLevel {
        RiskLevel::Safe
    }

    fn requires_root(&self) -> bool {
        false
    }

    fn scan(&self, ctx: &ScanContext) -> Result<ScanReport> {
        if ctx.platform != HostPlatform::MacOs {
            return Ok(self.scan_report(
                false,
                Some("Homebrew module is only enabled on macOS".to_string()),
                Vec::new(),
                Vec::new(),
            ));
        }

        let has_brew = ctx.runner.command_exists("brew");
        let mut warnings = Vec::new();
        let (cache_valid, cache_bytes) = Self::inspect_cache_dir(ctx, &mut warnings);

        if !has_brew && !cache_valid && warnings.is_empty() {
            return Ok(self.scan_report(
                false,
                Some("Homebrew (`brew`) is not installed".to_string()),
                Vec::new(),
                Vec::new(),
            ));
        }

        let mut items = Vec::new();

        if has_brew {
            let mut dry_count = 0usize;
            let mut dry_bytes = 0u64;
            match ctx
                .runner
                .run_allow_nonzero("brew", &["cleanup", "-s", "-n"])
            {
                Ok(out) => {
                    let combined = format!("{}\n{}", out.stdout, out.stderr);
                    if out.success() {
                        (dry_count, dry_bytes) = Self::parse_brew_cleanup_dry_run(&combined);
                    } else if !combined.trim().is_empty() {
                        warnings.push(format!(
                            "Homebrew dry-run check returned status {}: {}",
                            out.status_code,
                            combined.lines().next().unwrap_or("").trim()
                        ));
                    }
                }
                Err(err) => {
                    warnings.push(format!("Failed to inspect Homebrew cleanup state: {err}"));
                }
            }

            let est_bytes = dry_bytes.max(cache_bytes);
            if dry_count > 0 || cache_bytes > 0 {
                let title = if dry_count > 0 {
                    format!("Homebrew outdated bottles & downloads ({dry_count} item(s))")
                } else {
                    "Homebrew download cache (`brew cleanup -s`)".to_string()
                };
                items.push(ScanItem {
                    id: "homebrew:cleanup".to_string(),
                    title,
                    description: format!(
                        "Runs `brew cleanup -s` (cache: {}; preserves installed formulae and casks)",
                        ctx.homebrew_cache_dir.display()
                    ),
                    path: cache_valid.then(|| ctx.homebrew_cache_dir.clone()),
                    size_bytes: est_bytes,
                    size_estimated: dry_bytes > 0 && cache_bytes == 0,
                    risk_level: RiskLevel::Safe,
                    selected_by_default: true,
                    requires_root: false,
                });
            }
        } else if cache_valid && cache_bytes > 0 {
            items.push(ScanItem {
                id: "homebrew:cache_dir".to_string(),
                title: "Homebrew download cache directory".to_string(),
                description: format!(
                    "Cached bottles and downloads in {} (preserves installed formulae/casks)",
                    ctx.homebrew_cache_dir.display()
                ),
                path: Some(ctx.homebrew_cache_dir.clone()),
                size_bytes: cache_bytes,
                size_estimated: false,
                risk_level: RiskLevel::Safe,
                selected_by_default: true,
                requires_root: false,
            });
        }

        Ok(self.scan_report(true, None, items, warnings))
    }

    fn clean(&self, ctx: &CleanContext, dry_run: bool) -> Result<CleanReport> {
        let scan_report = self.scan(&ctx.scan)?;
        let mut actions = Vec::new();
        let mut logs = Vec::new();
        let mut errors = Vec::new();
        let mut bytes_reclaimed = 0u64;

        if !scan_report.available {
            return Ok(CleanReport {
                module_id: self.id().to_string(),
                module_name: self.name().to_string(),
                dry_run,
                actions,
                bytes_reclaimed,
                logs,
                errors,
            });
        }

        for item in &scan_report.items {
            if !ctx.is_selected(item) {
                continue;
            }
            match item.id.as_str() {
                "homebrew:cleanup" => {
                    let spec = CommandSpec::new("brew", ["cleanup", "-s"], false);
                    let cmd_display = spec.display_command();
                    if dry_run {
                        logs.push(format!("[dry-run] Would execute: {cmd_display}"));
                        bytes_reclaimed = bytes_reclaimed.saturating_add(item.size_bytes);
                        actions.push(CleanActionResult {
                            item_id: item.id.clone(),
                            description: item.title.clone(),
                            bytes_reclaimed: item.size_bytes,
                            bytes_estimated: item.size_estimated,
                            command: Some(cmd_display),
                            status: ActionStatus::DryRun,
                        });
                    } else {
                        match ctx.scan.runner.run("brew", &["cleanup", "-s"]) {
                            Ok(out) => {
                                logs.push(format!("Executed: {cmd_display}"));
                                if !out.stdout.trim().is_empty() {
                                    logs.push(out.stdout.trim().to_string());
                                }
                                let mut check_warnings = Vec::new();
                                let (_, remaining) =
                                    Self::inspect_cache_dir(&ctx.scan, &mut check_warnings);
                                let freed = item.size_bytes.saturating_sub(remaining);
                                let reported = if freed > 0 { freed } else { item.size_bytes };
                                bytes_reclaimed = bytes_reclaimed.saturating_add(reported);
                                actions.push(CleanActionResult {
                                    item_id: item.id.clone(),
                                    description: item.title.clone(),
                                    bytes_reclaimed: reported,
                                    bytes_estimated: freed == 0,
                                    command: Some(cmd_display),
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
                                    bytes_estimated: item.size_estimated,
                                    command: Some(cmd_display),
                                    status: ActionStatus::Failed(msg),
                                });
                            }
                        }
                    }
                }
                "homebrew:cache_dir" => {
                    let dir = &ctx.scan.homebrew_cache_dir;
                    let note = format!("clear contents of {}", dir.display());
                    if dry_run {
                        logs.push(format!("[dry-run] Would {note}"));
                        bytes_reclaimed = bytes_reclaimed.saturating_add(item.size_bytes);
                        actions.push(CleanActionResult {
                            item_id: item.id.clone(),
                            description: item.title.clone(),
                            bytes_reclaimed: item.size_bytes,
                            bytes_estimated: false,
                            command: Some(note),
                            status: ActionStatus::DryRun,
                        });
                    } else {
                        let check = fs::symlink_metadata(dir)
                            .map_err(|e| crate::core::error::CleanerError::io(dir, e))
                            .and_then(|meta| {
                                if meta.file_type().is_symlink() {
                                    Err(crate::core::error::CleanerError::UnsafePath {
                                        path: dir.clone(),
                                        reason: "refusing to clear symlinked Homebrew cache"
                                            .to_string(),
                                    })
                                } else {
                                    assert_safe_user_clean_dir(dir, &ctx.scan.home_dir)
                                }
                            });
                        match check.and_then(|()| safe_remove_dir_contents(dir)) {
                            Ok(freed) => {
                                logs.push(format!("Cleared: {}", dir.display()));
                                bytes_reclaimed = bytes_reclaimed.saturating_add(freed);
                                actions.push(CleanActionResult {
                                    item_id: item.id.clone(),
                                    description: item.title.clone(),
                                    bytes_reclaimed: freed,
                                    bytes_estimated: false,
                                    command: Some(note),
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
                                    bytes_estimated: false,
                                    command: Some(note),
                                    status: ActionStatus::Failed(msg),
                                });
                            }
                        }
                    }
                }
                _ => {}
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
    use crate::core::command::{CommandOutput, MockCommandRunner};
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;
    use std::sync::Arc;

    #[test]
    fn parses_brew_cleanup_dry_run_output() {
        let sample = "\
Would remove: /Users/alice/Library/Caches/Homebrew/downloads/foo.tar.gz (2 files, 120MB)
Would remove: /Users/alice/Library/Caches/Homebrew/Cask/bar.dmg (292.5MB)
==> This operation would free approximately 412.5MB of disk space.
";
        assert_eq!(
            HomebrewModule::parse_brew_cleanup_dry_run(sample),
            (2, 412_500_000)
        );

        let spaced = "Would remove: /tmp/a\nThis operation would free approximately 1.2 GiB of disk space.\n";
        assert_eq!(
            HomebrewModule::parse_brew_cleanup_dry_run(spaced),
            (1, (1.2 * 1024.0 * 1024.0 * 1024.0_f64).round() as u64)
        );
    }

    #[test]
    fn scans_and_cleans_homebrew_unprivileged_with_brew_cli() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("Users/alice");
        let brew_cache = home.join("Library/Caches/Homebrew/downloads");
        fs::create_dir_all(&brew_cache).unwrap();
        fs::write(brew_cache.join("pkg.tar.gz"), vec![0u8; 4096]).unwrap();

        let runner = Arc::new(
            MockCommandRunner::new()
                .with_available("brew")
                .on_command(
                    "brew",
                    &["cleanup", "-s", "-n"],
                    Ok(CommandOutput::ok(
                        "Would remove: /Users/alice/Library/Caches/Homebrew/downloads/pkg.tar.gz\n==> This operation would free approximately 50MB of disk space.\n",
                    )),
                )
                .on_command("brew", &["cleanup", "-s"], Ok(CommandOutput::ok("Pruned\n"))),
        );

        let ctx = ScanContext::for_macos_home(runner.clone(), home);
        let module = HomebrewModule::new();
        let scan = module.scan(&ctx).expect("scan");
        assert!(scan.available);
        assert!(!scan.requires_root);
        assert_eq!(scan.items.len(), 1);
        assert_eq!(scan.items[0].id, "homebrew:cleanup");
        assert_eq!(scan.items[0].size_bytes, 50_000_000);
        assert_eq!(scan.items[0].risk_level, RiskLevel::Safe);
        assert!(!scan.items[0].requires_root);

        let dry = module
            .clean(&CleanContext::new(ctx.clone()), true)
            .expect("dry");
        assert_eq!(dry.actions[0].status, ActionStatus::DryRun);
        assert!(
            runner
                .recorded_commands()
                .iter()
                .all(|(_, args)| args != &["cleanup", "-s"])
        );

        let live = module.clean(&CleanContext::new(ctx), false).expect("live");
        assert!(live.errors.is_empty());
        assert_eq!(live.actions[0].status, ActionStatus::Cleaned);
        assert!(runner.recorded_privileged_batches().is_empty());
        assert!(
            runner
                .recorded_commands()
                .iter()
                .any(|(prog, args)| prog == "brew" && args == &["cleanup", "-s"])
        );
    }

    #[test]
    fn falls_back_to_cache_dir_when_brew_missing_and_refuses_symlinks() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("Users/alice");
        let brew_file = home.join("Library/Caches/Homebrew/downloads/bottle.tar.gz");
        fs::create_dir_all(brew_file.parent().unwrap()).unwrap();
        fs::write(&brew_file, vec![0u8; 2048]).unwrap();

        let ctx = ScanContext::for_macos_home(Arc::new(MockCommandRunner::new()), home.clone());
        let module = HomebrewModule::new();
        let scan = module.scan(&ctx).expect("scan");
        assert_eq!(scan.items.len(), 1);
        assert_eq!(scan.items[0].id, "homebrew:cache_dir");
        assert_eq!(scan.items[0].size_bytes, 2048);

        let clean = module.clean(&CleanContext::new(ctx), false).expect("clean");
        assert_eq!(clean.bytes_reclaimed, 2048);
        assert!(!brew_file.exists());
        assert!(home.join("Library/Caches/Homebrew").is_dir());

        // Symlinked cache dir is refused
        let sym_home = dir.path().join("Users/sym");
        let outside = dir.path().join("outside");
        let outside_file = outside.join("keep.tar.gz");
        fs::create_dir_all(&outside).unwrap();
        fs::write(&outside_file, b"keep").unwrap();
        fs::create_dir_all(sym_home.join("Library/Caches")).unwrap();
        symlink(&outside, sym_home.join("Library/Caches/Homebrew")).unwrap();

        let sym_ctx = ScanContext::for_macos_home(Arc::new(MockCommandRunner::new()), sym_home);
        let sym_scan = module.scan(&sym_ctx).expect("sym scan");
        assert!(sym_scan.items.is_empty());
        assert!(sym_scan.warnings.iter().any(|w| w.contains("symlink")));
        let _ = module
            .clean(&CleanContext::new(sym_ctx), false)
            .expect("clean");
        assert!(outside_file.exists());
    }

    #[test]
    fn reports_unavailable_on_linux_and_when_absent_on_macos() {
        let linux_ctx = ScanContext::for_home(
            Arc::new(MockCommandRunner::new().with_available("brew")),
            PathBuf::from("/tmp"),
        );
        assert!(!HomebrewModule::new().scan(&linux_ctx).unwrap().available);

        let dir = tempfile::tempdir().expect("tempdir");
        let mac_ctx = ScanContext::for_macos_home(
            Arc::new(MockCommandRunner::new()),
            dir.path().to_path_buf(),
        );
        assert!(!HomebrewModule::new().scan(&mac_ctx).unwrap().available);
    }
}
