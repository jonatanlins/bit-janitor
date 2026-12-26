use crate::core::command::{CommandSpec, HostPlatform};
use crate::core::error::{CleanerError, Result};
use crate::core::format::{checked_cutoff_days, format_bytes, parse_human_size};
use crate::core::safety::{canonical_or_normalized, safe_remove_dir_all, safe_remove_file};
use crate::core::session::{ModuleCleanSession, PendingAction};
use crate::core::sys::current_uid;
use crate::core::types::{
    CleanContext, CleanReport, CleanerModule, ModuleCategory, RiskLevel, ScanContext, ScanItem,
    ScanReport,
};
use chrono::{DateTime, Utc};
use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::Path;
use walkdir::WalkDir;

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

    fn platform_name(platform: HostPlatform) -> &'static str {
        match platform {
            HostPlatform::Linux => "System Logs & Temp Files",
            HostPlatform::MacOs => "Temporary Files",
        }
    }

    fn platform_short_name(platform: HostPlatform) -> &'static str {
        match platform {
            HostPlatform::Linux => "Logs & Temp",
            HostPlatform::MacOs => "Temp Files",
        }
    }

    fn platform_description(platform: HostPlatform) -> &'static str {
        match platform {
            HostPlatform::Linux => {
                "Vacuums systemd journal logs above target size and removes old user-owned files from /tmp and /var/tmp"
            }
            HostPlatform::MacOs => {
                "Removes stale user-owned temporary files from /tmp, /var/tmp, and $TMPDIR"
            }
        }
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

    /// Inspects a candidate temporary directory tree without following symlinks.
    ///
    /// Returns `Ok(Some((newest_mtime, total_bytes)))` only if every nested entry is owned by
    /// `uid`, is older than `cutoff`, and contains no Unix sockets or FIFOs; returns `Ok(None)`
    /// if the directory appears active or unsafe to delete.
    fn inspect_stale_tmp_dir(
        path: &Path,
        uid: u32,
        cutoff: DateTime<Utc>,
        initial_mtime: DateTime<Utc>,
        cancel: &crate::core::cancel::CancelToken,
    ) -> Result<Option<(DateTime<Utc>, u64)>> {
        let mut newest_mtime = initial_mtime;
        let mut total_bytes = 0u64;

        for entry_res in WalkDir::new(path).follow_links(false) {
            cancel.check()?;
            let Ok(entry) = entry_res else {
                // Unreadable nested entry -> treat directory conservatively as unsafe to remove
                return Ok(None);
            };
            let Ok(meta) = fs::symlink_metadata(entry.path()) else {
                continue;
            };
            let ft = meta.file_type();
            if ft.is_socket() || ft.is_fifo() || meta.uid() != uid {
                return Ok(None);
            }
            if let Ok(modified) = meta.modified() {
                let mtime = DateTime::<Utc>::from(modified);
                if mtime >= cutoff {
                    return Ok(None);
                }
                if mtime > newest_mtime {
                    newest_mtime = mtime;
                }
            }
            if !ft.is_dir() {
                total_bytes = total_bytes.saturating_add(meta.len());
            }
        }

        Ok(Some((newest_mtime, total_bytes)))
    }

    fn scan_tmp_dir(
        dir: &Path,
        uid: u32,
        now: DateTime<Utc>,
        cutoff: DateTime<Utc>,
        cancel: &crate::core::cancel::CancelToken,
        items: &mut Vec<ScanItem>,
        warnings: &mut Vec<String>,
    ) -> Result<()> {
        cancel.check()?;
        if !dir.exists() {
            return Ok(());
        }
        let entries = match fs::read_dir(dir) {
            Ok(rd) => rd,
            Err(err) => {
                warnings.push(format!("Cannot read {}: {err}", dir.display()));
                return Ok(());
            }
        };

        for entry_res in entries {
            cancel.check()?;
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

            let (effective_mtime, size) = if ft.is_dir() && !ft.is_symlink() {
                let Some((newest, bytes)) =
                    Self::inspect_stale_tmp_dir(&path, uid, cutoff, mtime, cancel)?
                else {
                    continue;
                };
                (newest, bytes)
            } else {
                (mtime, meta.len())
            };

            let age_days = (now - effective_mtime).num_days().max(0);
            items.push(ScanItem {
                id: format!("system_temp:tmp:{}", path.display()),
                title: format!("Stale temp item: {}", path.display()),
                description: format!(
                    "Modified {} ({} days old)",
                    effective_mtime.format("%Y-%m-%d"),
                    age_days
                ),
                path: Some(path),
                size_bytes: size,
                size_estimated: false,
                risk_level: RiskLevel::Safe,
                selected_by_default: true,
                opt_in: None,
                requires_root: false,
            });
        }
        Ok(())
    }
}

impl CleanerModule for SystemTempModule {
    fn id(&self) -> &'static str {
        "system_temp"
    }

    fn name(&self) -> &'static str {
        Self::platform_name(HostPlatform::current())
    }

    fn short_name(&self) -> &'static str {
        Self::platform_short_name(HostPlatform::current())
    }

    fn description(&self) -> &'static str {
        Self::platform_description(HostPlatform::current())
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
        let has_journalctl =
            ctx.platform == HostPlatform::Linux && ctx.runner.command_exists("journalctl");

        if has_journalctl {
            match ctx.runner.run("journalctl", &["--disk-usage"]) {
                Ok(out) => {
                    let combined = format!("{}\n{}", out.stdout, out.stderr);
                    if let Some(current_bytes) = Self::parse_journal_disk_usage(&combined) {
                        let target_bytes = parse_human_size(&ctx.policy.journal_vacuum_size)
                            .unwrap_or(200 * 1024 * 1024);
                        let reclaimable = current_bytes.saturating_sub(target_bytes);
                        if reclaimable > 0 {
                            items.push(ScanItem {
                                id: "system_temp:journal".to_string(),
                                title: format!(
                                    "Systemd journal logs (vacuum to {})",
                                    ctx.policy.journal_vacuum_size
                                ),
                                description: format!(
                                    "Currently using {}, vacuuming to {} frees ~{}",
                                    format_bytes(current_bytes),
                                    ctx.policy.journal_vacuum_size,
                                    format_bytes(reclaimable)
                                ),
                                path: Some("/var/log/journal".into()),
                                size_bytes: reclaimable,
                                size_estimated: true,
                                risk_level: RiskLevel::Safe,
                                selected_by_default: true,
                                opt_in: None,
                                requires_root: true,
                            });
                        }
                    }
                }
                Err(CleanerError::Cancelled) => return Err(CleanerError::Cancelled),
                Err(err) => {
                    warnings.push(format!("Could not query journalctl disk usage: {err}"));
                }
            }
        }

        let uid = current_uid();
        if let Some(cutoff) = checked_cutoff_days(ctx.now, ctx.policy.tmp_min_age_days) {
            for tmp_dir in &ctx.paths.tmp_dirs {
                Self::scan_tmp_dir(
                    tmp_dir,
                    uid,
                    ctx.now,
                    cutoff,
                    &ctx.cancel,
                    &mut items,
                    &mut warnings,
                )?;
            }
        }

        let mut report = ScanReport::for_module(self, true, None, items, warnings);
        report.module_name = Self::platform_name(ctx.platform).to_string();
        report.module_description = Self::platform_description(ctx.platform).to_string();
        Ok(report)
    }

    fn clean(&self, ctx: &CleanContext, dry_run: bool) -> Result<CleanReport> {
        let scan_report = self.scan(&ctx.scan)?;
        let mut session = ModuleCleanSession::new(self, ctx, dry_run);

        for item in &scan_report.items {
            if !ctx.is_selected(item) {
                continue;
            }

            if item.id == "system_temp:journal" {
                let vacuum_arg = format!("--vacuum-size={}", ctx.scan.policy.journal_vacuum_size);
                let spec = CommandSpec::new("journalctl", [vacuum_arg.as_str()], true);
                let cmd_display = spec.display_command();
                let backend = session.privilege_backend();
                session.submit_privileged(
                    item.id.clone(),
                    item.title.clone(),
                    vec![spec],
                    vec![PendingAction {
                        item_id: item.id.clone(),
                        description: item.title.clone(),
                        bytes_reclaimed: item.size_bytes,
                        bytes_estimated: true,
                    }],
                    Some(format!(
                        "Queued privileged journal vacuum ({cmd_display}) for single {backend} batch"
                    )),
                );
            } else if item.id.starts_with("system_temp:tmp:")
                && let Some(path) = &item.path
            {
                let parent_allowed =
                    path.parent().is_some_and(|p| {
                        let canon_p = canonical_or_normalized(p);
                        ctx.scan.paths.tmp_dirs.iter().any(|allowed| {
                            allowed == p || canonical_or_normalized(allowed) == canon_p
                        })
                    });
                if !parent_allowed {
                    session.record_failed(
                        item.id.clone(),
                        item.title.clone(),
                        false,
                        None,
                        format!(
                            "Refusing to remove tmp item outside configured tmp_dirs: {}",
                            path.display()
                        ),
                    );
                    continue;
                }

                if dry_run {
                    session.record_dry_run(
                        item.id.clone(),
                        item.title.clone(),
                        item.size_bytes,
                        false,
                        Some(format!("rm -rf {}", path.display())),
                        format!("[dry-run] Would remove {}", path.display()),
                    );
                } else {
                    let uid = current_uid();
                    let meta = match fs::symlink_metadata(path) {
                        Ok(m) => m,
                        Err(e) if e.kind() == ErrorKind::NotFound => {
                            session.log(format!(
                                "Skipped temp item (already removed): {}",
                                path.display()
                            ));
                            session.record_skipped(
                                item.id.clone(),
                                item.title.clone(),
                                false,
                                Some(format!("rm -rf {}", path.display())),
                            );
                            continue;
                        }
                        Err(e) => {
                            session.record_failed(
                                item.id.clone(),
                                item.title.clone(),
                                false,
                                Some(format!("rm -rf {}", path.display())),
                                CleanerError::io(path, e).to_string(),
                            );
                            continue;
                        }
                    };

                    if meta.uid() != uid {
                        session.record_failed(
                            item.id.clone(),
                            item.title.clone(),
                            false,
                            Some(format!("rm -rf {}", path.display())),
                            format!(
                                "Refusing to remove temp item not owned by current user: {}",
                                path.display()
                            ),
                        );
                        continue;
                    }

                    let res = if meta.is_dir() && !meta.file_type().is_symlink() {
                        safe_remove_dir_all(path)
                    } else {
                        safe_remove_file(path)
                    };

                    match res {
                        Ok(()) => session.record_cleaned(
                            item.id.clone(),
                            item.title.clone(),
                            item.size_bytes,
                            false,
                            Some(format!("rm -rf {}", path.display())),
                            format!("Removed stale temp item: {}", path.display()),
                        ),
                        Err(CleanerError::Io { ref source, .. })
                            if source.kind() == ErrorKind::NotFound =>
                        {
                            session.log(format!(
                                "Skipped temp item (already removed): {}",
                                path.display()
                            ));
                            session.record_skipped(
                                item.id.clone(),
                                item.title.clone(),
                                false,
                                Some(format!("rm -rf {}", path.display())),
                            );
                        }
                        Err(err) => session.record_failed(
                            item.id.clone(),
                            item.title.clone(),
                            false,
                            Some(format!("rm -rf {}", path.display())),
                            err.to_string(),
                        ),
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
        ctx.paths.tmp_dirs = vec![tmpdir];

        let module = SystemTempModule::new();
        let scan = module.scan(&ctx).expect("scan");
        assert!(scan.available);
        assert_eq!(scan.module_name, "Temporary Files");
        assert!(scan.module_description.contains("$TMPDIR"));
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

    #[test]
    fn skips_tmp_dir_with_recent_nested_file_or_socket_and_handles_extreme_tmp_days() {
        use crate::core::command::MockCommandRunner;
        use std::fs::File;
        use std::os::unix::net::UnixListener;
        use std::sync::Arc;
        use std::time::SystemTime;

        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("home");
        let tmpdir = dir.path().join("tmp");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&tmpdir).unwrap();

        let old_time = SystemTime::now() - std::time::Duration::from_secs(14 * 24 * 3600);

        // Directory with old top-level mtime, but fresh nested file inside subdir
        let active_dir = tmpdir.join("active-session");
        let nested_sub = active_dir.join("sub");
        fs::create_dir_all(&nested_sub).unwrap();
        let nested_fresh = nested_sub.join("state.db");
        fs::write(&nested_fresh, vec![0u8; 512]).unwrap();
        File::open(&active_dir)
            .unwrap()
            .set_modified(old_time)
            .unwrap();

        // Directory with old mtime containing a live Unix socket
        let sock_dir = tmpdir.join("sock-dir");
        fs::create_dir_all(&sock_dir).unwrap();
        let _listener = UnixListener::bind(sock_dir.join("app.sock")).unwrap();
        File::open(&sock_dir)
            .unwrap()
            .set_modified(old_time)
            .unwrap();

        // Truly stale directory (both dir and nested file are old)
        let stale_dir = tmpdir.join("old-cache");
        fs::create_dir_all(&stale_dir).unwrap();
        let old_file = stale_dir.join("blob.bin");
        fs::write(&old_file, vec![0u8; 256]).unwrap();
        File::options()
            .write(true)
            .open(&old_file)
            .unwrap()
            .set_modified(old_time)
            .unwrap();
        File::open(&stale_dir)
            .unwrap()
            .set_modified(old_time)
            .unwrap();

        let mut ctx = ScanContext::for_home(Arc::new(MockCommandRunner::new()), home);
        ctx.paths.tmp_dirs = vec![tmpdir];

        let scan = SystemTempModule::new().scan(&ctx).expect("scan");
        assert_eq!(scan.items.len(), 1);
        assert_eq!(scan.items[0].path.as_deref(), Some(stale_dir.as_path()));
        assert!(!scan.requires_root);

        // Extreme tmp_min_age_days must never panic or wrap negative
        ctx.policy.tmp_min_age_days = u64::MAX;
        let overflow_scan = SystemTempModule::new().scan(&ctx).expect("overflow scan");
        assert!(overflow_scan.items.is_empty());
    }
}
