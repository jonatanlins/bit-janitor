use crate::core::command::{CommandSpec, HostPlatform};
use crate::core::error::Result;
use crate::core::format::{format_bytes, parse_human_size};
use crate::core::safety::{
    canonical_or_normalized, measure_path_bytes, safe_remove_dir_all, safe_remove_file,
};
use crate::core::sys::current_uid;
use crate::core::types::{
    ActionStatus, CleanActionResult, CleanContext, CleanReport, CleanerModule, ModuleCategory,
    PrivilegedTask, RiskLevel, ScanContext, ScanItem, ScanReport,
};
use chrono::{DateTime, Duration, Utc};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

const PROTECTED_TMP_PREFIXES: &[&str] = &[
    "systemd-private-",
    "ssh-",
    "tmux-",
    "com.apple.",
    "launch-",
    "launchd-",
];
const PROTECTED_TMP_EXACT_NAMES: &[&str] = &["TemporaryItems", "Cleanup At Startup"];

/// Cleaner module for systemd journal logs and stale temporary files (`system_temp`).
#[derive(Debug, Default)]
pub struct SystemTempModule;

impl SystemTempModule {
    pub fn new() -> Self {
        Self
    }

    /// Parses `journalctl --disk-usage` output into total journal bytes.
    pub fn parse_journal_disk_usage(output: &str) -> Option<u64> {
        // Example: "Archived and active journals take up 307.6M in the file system."
        let marker = "take up ";
        let start = output.find(marker)? + marker.len();
        let rest = output[start..].trim_start();
        let size_token = rest.split_whitespace().next()?;
        parse_human_size(size_token)
    }

    fn is_skipped_tmp_name(name: &str) -> bool {
        if name.starts_with('.') {
            return true;
        }
        PROTECTED_TMP_EXACT_NAMES.contains(&name)
            || PROTECTED_TMP_PREFIXES
                .iter()
                .any(|prefix| name.starts_with(prefix))
    }

    fn scan_tmp_dir(
        dir: &Path,
        uid: u32,
        now: DateTime<Utc>,
        cutoff: DateTime<Utc>,
        items: &mut Vec<ScanItem>,
        warnings: &mut Vec<String>,
    ) {
        if !dir.exists() {
            return;
        }
        let entries = match fs::read_dir(dir) {
            Ok(rd) => rd,
            Err(err) => {
                warnings.push(format!("Cannot read {}: {err}", dir.display()));
                return;
            }
        };

        for entry_res in entries {
            let Ok(entry) = entry_res else {
                continue;
            };
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            if Self::is_skipped_tmp_name(&name_str) {
                continue;
            }

            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            let ft = meta.file_type();
            if !ft.is_file() && !ft.is_dir() && !ft.is_symlink() {
                continue;
            }
            if meta.uid() != uid {
                continue;
            }

            let Ok(modified) = meta.modified() else {
                continue;
            };
            let mtime = DateTime::<Utc>::from(modified);
            if mtime >= cutoff {
                continue;
            }

            let size = measure_path_bytes(&path);
            let age_days = (now - mtime).num_days().max(0);
            items.push(ScanItem {
                id: format!("system_temp:tmp:{}", path.display()),
                title: format!("Stale temp item: {}", path.display()),
                description: format!(
                    "Modified {} ({} days old)",
                    mtime.format("%Y-%m-%d"),
                    age_days
                ),
                path: Some(path),
                size_bytes: size,
                size_estimated: false,
                risk_level: RiskLevel::Safe,
                selected_by_default: true,
                requires_root: false,
            });
        }
    }
}

impl CleanerModule for SystemTempModule {
    fn id(&self) -> &'static str {
        "system_temp"
    }

    fn name(&self) -> &'static str {
        match HostPlatform::current() {
            HostPlatform::Linux => "System Logs & Temp Files",
            HostPlatform::MacOs => "Temporary Files",
        }
    }

    fn short_name(&self) -> &'static str {
        match HostPlatform::current() {
            HostPlatform::Linux => "Logs & Temp",
            HostPlatform::MacOs => "Temp Files",
        }
    }

    fn description(&self) -> &'static str {
        match HostPlatform::current() {
            HostPlatform::Linux => {
                "Vacuums systemd journal logs above target size and removes old user-owned files from /tmp and /var/tmp"
            }
            HostPlatform::MacOs => {
                "Removes stale user-owned temporary files from /tmp, /var/tmp, and $TMPDIR"
            }
        }
    }

    fn category(&self) -> ModuleCategory {
        ModuleCategory::System
    }

    fn risk_level(&self) -> RiskLevel {
        RiskLevel::Safe
    }

    fn requires_root(&self) -> bool {
        HostPlatform::current() == HostPlatform::Linux
    }

    fn scan(&self, ctx: &ScanContext) -> Result<ScanReport> {
        let mut items = Vec::new();
        let mut warnings = Vec::new();
        let has_journalctl = ctx.runner.command_exists("journalctl");

        if has_journalctl {
            match ctx.runner.run("journalctl", &["--disk-usage"]) {
                Ok(out) => {
                    let combined = format!("{}\n{}", out.stdout, out.stderr);
                    if let Some(current_bytes) = Self::parse_journal_disk_usage(&combined) {
                        let target_bytes =
                            parse_human_size(&ctx.journal_vacuum_size).unwrap_or(200 * 1024 * 1024);
                        let reclaimable = current_bytes.saturating_sub(target_bytes);
                        if reclaimable > 0 {
                            items.push(ScanItem {
                                id: "system_temp:journal".to_string(),
                                title: format!(
                                    "Systemd journal logs (vacuum to {})",
                                    ctx.journal_vacuum_size
                                ),
                                description: format!(
                                    "Currently using {}, vacuuming to {} frees ~{}",
                                    format_bytes(current_bytes),
                                    ctx.journal_vacuum_size,
                                    format_bytes(reclaimable)
                                ),
                                path: Some("/var/log/journal".into()),
                                size_bytes: reclaimable,
                                size_estimated: true,
                                risk_level: RiskLevel::Safe,
                                selected_by_default: true,
                                requires_root: true,
                            });
                        }
                    }
                }
                Err(err) => {
                    warnings.push(format!("Could not query journalctl disk usage: {err}"));
                }
            }
        }

        let uid = current_uid();
        let cutoff = ctx.now - Duration::days(ctx.tmp_min_age_days as i64);
        for tmp_dir in &ctx.tmp_dirs {
            Self::scan_tmp_dir(tmp_dir, uid, ctx.now, cutoff, &mut items, &mut warnings);
        }

        Ok(ScanReport {
            module_id: self.id().to_string(),
            module_name: self.name().to_string(),
            module_description: self.description().to_string(),
            category: self.category(),
            retention_mode: self.retention_mode(),
            risk_level: self.risk_level(),
            requires_root: has_journalctl,
            available: true,
            unavailable_reason: None,
            items,
            warnings,
        })
    }

    fn clean(&self, ctx: &CleanContext, dry_run: bool) -> Result<CleanReport> {
        let scan_report = self.scan(&ctx.scan)?;
        let mut actions = Vec::new();
        let mut logs = Vec::new();
        let mut errors = Vec::new();
        let mut bytes_reclaimed = 0u64;

        for item in &scan_report.items {
            if !ctx.is_selected(item) {
                continue;
            }

            if item.id == "system_temp:journal" {
                let vacuum_arg = format!("--vacuum-size={}", ctx.scan.journal_vacuum_size);
                let spec = CommandSpec::new("journalctl", [vacuum_arg.as_str()], true);
                let cmd_display = spec.display_command();
                let backend = ctx.scan.runner.privilege_backend_label();

                if dry_run {
                    logs.push(format!(
                        "[dry-run] Would execute ({backend}): {cmd_display}"
                    ));
                    bytes_reclaimed = bytes_reclaimed.saturating_add(item.size_bytes);
                    actions.push(CleanActionResult {
                        item_id: item.id.clone(),
                        description: item.title.clone(),
                        bytes_reclaimed: item.size_bytes,
                        bytes_estimated: true,
                        command: Some(cmd_display),
                        status: ActionStatus::DryRun,
                    });
                } else if let Some(queue) = &ctx.privileged_queue {
                    let mut q = queue.lock().expect("lock privileged queue");
                    q.push(PrivilegedTask {
                        module_id: self.id().to_string(),
                        item_id: item.id.clone(),
                        item_ids: vec![item.id.clone()],
                        description: item.title.clone(),
                        estimated_bytes: item.size_bytes,
                        commands: vec![spec],
                    });
                    logs.push(format!(
                        "Queued privileged journal vacuum ({cmd_display}) for single {backend} batch"
                    ));
                    actions.push(CleanActionResult {
                        item_id: item.id.clone(),
                        description: item.title.clone(),
                        bytes_reclaimed: item.size_bytes,
                        bytes_estimated: true,
                        command: Some(cmd_display),
                        status: ActionStatus::Skipped,
                    });
                } else {
                    match ctx.scan.runner.run_privileged_batch(&[spec]) {
                        Ok(_) => {
                            logs.push(format!("Executed ({backend}): {cmd_display}"));
                            bytes_reclaimed = bytes_reclaimed.saturating_add(item.size_bytes);
                            actions.push(CleanActionResult {
                                item_id: item.id.clone(),
                                description: item.title.clone(),
                                bytes_reclaimed: item.size_bytes,
                                bytes_estimated: true,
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
                                bytes_estimated: true,
                                command: Some(cmd_display),
                                status: ActionStatus::Failed(msg),
                            });
                        }
                    }
                }
            } else if item.id.starts_with("system_temp:tmp:")
                && let Some(path) = &item.path
            {
                let parent_allowed = path.parent().is_some_and(|p| {
                    let canon_p = canonical_or_normalized(p);
                    ctx.scan
                        .tmp_dirs
                        .iter()
                        .any(|allowed| allowed == p || canonical_or_normalized(allowed) == canon_p)
                });
                if !parent_allowed {
                    let msg = format!(
                        "Refusing to remove tmp item outside configured tmp_dirs: {}",
                        path.display()
                    );
                    errors.push(msg.clone());
                    actions.push(CleanActionResult {
                        item_id: item.id.clone(),
                        description: item.title.clone(),
                        bytes_reclaimed: 0,
                        bytes_estimated: false,
                        command: None,
                        status: ActionStatus::Failed(msg),
                    });
                    continue;
                }

                if dry_run {
                    logs.push(format!("[dry-run] Would remove {}", path.display()));
                    bytes_reclaimed = bytes_reclaimed.saturating_add(item.size_bytes);
                    actions.push(CleanActionResult {
                        item_id: item.id.clone(),
                        description: item.title.clone(),
                        bytes_reclaimed: item.size_bytes,
                        bytes_estimated: false,
                        command: Some(format!("rm -rf {}", path.display())),
                        status: ActionStatus::DryRun,
                    });
                } else {
                    let res = match fs::symlink_metadata(path) {
                        Ok(m) if m.is_dir() && !m.file_type().is_symlink() => {
                            safe_remove_dir_all(path)
                        }
                        Ok(_) => safe_remove_file(path),
                        Err(e) => Err(crate::core::error::CleanerError::io(path, e)),
                    };

                    match res {
                        Ok(()) => {
                            logs.push(format!("Removed stale temp item: {}", path.display()));
                            bytes_reclaimed = bytes_reclaimed.saturating_add(item.size_bytes);
                            actions.push(CleanActionResult {
                                item_id: item.id.clone(),
                                description: item.title.clone(),
                                bytes_reclaimed: item.size_bytes,
                                bytes_estimated: false,
                                command: Some(format!("rm -rf {}", path.display())),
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
                                command: Some(format!("rm -rf {}", path.display())),
                                status: ActionStatus::Failed(msg),
                            });
                        }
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

    #[test]
    fn parses_journal_disk_usage_line() {
        let out = "Archived and active journals take up 307.6M in the file system.\n";
        let bytes = SystemTempModule::parse_journal_disk_usage(out).expect("parse journal");
        assert_eq!(bytes, (307.6_f64 * 1024.0 * 1024.0).round() as u64);
    }

    #[test]
    fn filters_hidden_and_runtime_tmp_names() {
        assert!(SystemTempModule::is_skipped_tmp_name(".X11-unix"));
        assert!(SystemTempModule::is_skipped_tmp_name("systemd-private-abc"));
        assert!(SystemTempModule::is_skipped_tmp_name("ssh-123"));
        assert!(SystemTempModule::is_skipped_tmp_name("tmux-1000"));
        assert!(SystemTempModule::is_skipped_tmp_name(
            "com.apple.launchd.abc"
        ));
        assert!(SystemTempModule::is_skipped_tmp_name("launch-123"));
        assert!(SystemTempModule::is_skipped_tmp_name("launchd-456"));
        assert!(SystemTempModule::is_skipped_tmp_name("TemporaryItems"));
        assert!(SystemTempModule::is_skipped_tmp_name("Cleanup At Startup"));
        assert!(!SystemTempModule::is_skipped_tmp_name("old-build-dir"));
    }

    #[test]
    fn cleans_macos_tmpdir_without_journalctl_or_root() {
        use crate::core::command::MockCommandRunner;
        use std::fs::File;
        use std::sync::Arc;
        use std::time::SystemTime;

        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("home");
        let tmpdir = dir.path().join("var_folders/ab/cdef/T");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&tmpdir).unwrap();

        let stale = tmpdir.join("stale-artifact.log");
        let fresh = tmpdir.join("active-session.log");
        let apple_tmp = tmpdir.join("TemporaryItems");
        let launchd_sock = tmpdir.join("com.apple.launchd.xyz");
        fs::write(&stale, vec![0u8; 1024]).unwrap();
        fs::write(&fresh, vec![0u8; 256]).unwrap();
        fs::create_dir_all(&apple_tmp).unwrap();
        fs::create_dir_all(&launchd_sock).unwrap();

        let old_time = SystemTime::now() - std::time::Duration::from_secs(10 * 24 * 3600);
        File::options()
            .write(true)
            .open(&stale)
            .unwrap()
            .set_modified(old_time)
            .unwrap();

        let runner = Arc::new(MockCommandRunner::new());
        let mut ctx = ScanContext::for_macos_home(runner.clone(), home);
        ctx.tmp_dirs = vec![tmpdir];

        let module = SystemTempModule::new();
        let scan = module.scan(&ctx).expect("scan");
        assert!(scan.available);
        assert!(!scan.requires_root);
        assert!(scan.warnings.is_empty());
        assert_eq!(scan.items.len(), 1);
        assert_eq!(scan.items[0].path.as_deref(), Some(stale.as_path()));

        let clean = module.clean(&CleanContext::new(ctx), false).expect("clean");
        assert!(clean.errors.is_empty());
        assert_eq!(clean.bytes_reclaimed, 1024);
        assert!(!stale.exists());
        assert!(fresh.exists());
        assert!(apple_tmp.exists());
        assert!(launchd_sock.exists());
        assert!(runner.recorded_privileged_batches().is_empty());
    }
}
