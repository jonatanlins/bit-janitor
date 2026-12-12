use crate::core::command::{CommandSpec, HostPlatform};
use crate::core::error::Result;
use crate::core::safety::assert_safe_direct_delete;
use crate::core::types::{
    ActionStatus, CleanActionResult, CleanContext, CleanReport, CleanerModule, ModuleCategory,
    PrivilegedTask, RiskLevel, ScanContext, ScanItem, ScanReport,
};
use std::fs;
use std::io::ErrorKind;

/// Cleaner module for systemd coredumps stored in `/var/lib/systemd/coredump` (`coredumps`).
#[derive(Debug, Default)]
pub struct CoredumpsModule;

impl CoredumpsModule {
    pub fn new() -> Self {
        Self
    }

    /// Counts coredump entries returned by `coredumpctl list --no-pager --no-legend`.
    pub fn parse_coredumpctl_list_count(output: &str) -> usize {
        output
            .lines()
            .map(str::trim)
            .filter(|line| {
                !line.is_empty()
                    && !line.eq_ignore_ascii_case("no coredumps found.")
                    && !line.starts_with("TIME ")
            })
            .count()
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
            requires_root: available && !items.is_empty(),
            available,
            unavailable_reason,
            items,
            warnings,
        }
    }
}

impl CleanerModule for CoredumpsModule {
    fn id(&self) -> &'static str {
        "coredumps"
    }

    fn name(&self) -> &'static str {
        "Systemd Coredumps"
    }

    fn short_name(&self) -> &'static str {
        "Coredumps"
    }

    fn description(&self) -> &'static str {
        "Measures and clears systemd crash coredump files under /var/lib/systemd/coredump"
    }

    fn category(&self) -> ModuleCategory {
        ModuleCategory::System
    }

    fn risk_level(&self) -> RiskLevel {
        RiskLevel::Safe
    }

    fn requires_root(&self) -> bool {
        true
    }

    fn scan(&self, ctx: &ScanContext) -> Result<ScanReport> {
        if ctx.platform != HostPlatform::Linux {
            return Ok(self.scan_report(
                false,
                Some("Systemd coredumps are only supported on Linux".to_string()),
                Vec::new(),
                Vec::new(),
            ));
        }

        let dir_meta = fs::symlink_metadata(&ctx.coredump_dir);
        let has_coredumpctl = ctx.runner.command_exists("coredumpctl");

        if dir_meta.is_err() && !has_coredumpctl {
            return Ok(self.scan_report(
                false,
                Some("Neither /var/lib/systemd/coredump nor `coredumpctl` is present".to_string()),
                Vec::new(),
                Vec::new(),
            ));
        }

        let mut items = Vec::new();
        let mut warnings = Vec::new();
        let mut count = 0usize;
        let mut total_bytes = 0u64;
        let mut size_estimated = false;

        match dir_meta {
            Ok(meta) if meta.file_type().is_symlink() => {
                warnings.push(format!(
                    "Skipping {} because it is a symlink",
                    ctx.coredump_dir.display()
                ));
                return Ok(self.scan_report(true, None, items, warnings));
            }
            Ok(meta) if meta.is_dir() => match fs::read_dir(&ctx.coredump_dir) {
                Ok(entries) => {
                    for entry_res in entries {
                        let Ok(entry) = entry_res else {
                            continue;
                        };
                        let name = entry.file_name();
                        if !name.to_string_lossy().starts_with("core.") {
                            continue;
                        }
                        let path = entry.path();
                        let Ok(file_meta) = fs::symlink_metadata(&path) else {
                            continue;
                        };
                        if !file_meta.file_type().is_symlink() && file_meta.is_file() {
                            count += 1;
                            total_bytes = total_bytes.saturating_add(file_meta.len());
                        }
                    }
                }
                Err(err) if err.kind() == ErrorKind::PermissionDenied => {
                    if has_coredumpctl {
                        size_estimated = true;
                        match ctx.runner.run_allow_nonzero(
                            "coredumpctl",
                            &["list", "--no-pager", "--no-legend"],
                        ) {
                            Ok(out) if out.success() => {
                                count = Self::parse_coredumpctl_list_count(&out.stdout);
                            }
                            Ok(out) => {
                                let combined = format!("{}\n{}", out.stdout, out.stderr);
                                if !combined.to_ascii_lowercase().contains("no coredumps") {
                                    warnings.push(format!(
                                        "Could not list coredumps via coredumpctl: {}",
                                        combined.trim()
                                    ));
                                }
                            }
                            Err(e) => warnings.push(format!("coredumpctl fallback failed: {e}")),
                        }
                    } else {
                        warnings.push(format!(
                            "Permission denied reading {}; elevate during clean to inspect",
                            ctx.coredump_dir.display()
                        ));
                    }
                }
                Err(err) => {
                    warnings.push(format!(
                        "Cannot inspect {}: {err}",
                        ctx.coredump_dir.display()
                    ));
                }
            },
            Ok(_) => {
                warnings.push(format!(
                    "Skipping {} because it is not a directory",
                    ctx.coredump_dir.display()
                ));
            }
            Err(_) => {
                if has_coredumpctl {
                    size_estimated = true;
                    if let Ok(out) = ctx
                        .runner
                        .run_allow_nonzero("coredumpctl", &["list", "--no-pager", "--no-legend"])
                        && out.success()
                    {
                        count = Self::parse_coredumpctl_list_count(&out.stdout);
                    }
                }
            }
        }

        if count > 0 {
            items.push(ScanItem {
                id: "coredumps:systemd".to_string(),
                title: format!("Systemd coredumps ({count} file(s))"),
                description: format!("Crash dumps in {}", ctx.coredump_dir.display()),
                path: Some(ctx.coredump_dir.clone()),
                size_bytes: total_bytes,
                size_estimated,
                risk_level: RiskLevel::Safe,
                selected_by_default: true,
                requires_root: true,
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

        for item in &scan_report.items {
            if !ctx.is_selected(item) || item.id != "coredumps:systemd" {
                continue;
            }

            if let Err(err) = assert_safe_direct_delete(&ctx.scan.coredump_dir) {
                let msg = err.to_string();
                errors.push(msg.clone());
                actions.push(CleanActionResult {
                    item_id: item.id.clone(),
                    description: item.title.clone(),
                    bytes_reclaimed: 0,
                    bytes_estimated: item.size_estimated,
                    command: None,
                    status: ActionStatus::Failed(msg),
                });
                continue;
            }

            if let Ok(meta) = fs::symlink_metadata(&ctx.scan.coredump_dir)
                && meta.file_type().is_symlink()
            {
                let msg = format!(
                    "Refusing to clear coredumps through symlinked directory {}",
                    ctx.scan.coredump_dir.display()
                );
                errors.push(msg.clone());
                actions.push(CleanActionResult {
                    item_id: item.id.clone(),
                    description: item.title.clone(),
                    bytes_reclaimed: 0,
                    bytes_estimated: item.size_estimated,
                    command: None,
                    status: ActionStatus::Failed(msg),
                });
                continue;
            }

            let dir_str = ctx.scan.coredump_dir.to_string_lossy().into_owned();
            let spec = CommandSpec::new(
                "find",
                [
                    &dir_str,
                    "-maxdepth",
                    "1",
                    "-type",
                    "f",
                    "-name",
                    "core.*",
                    "-delete",
                ],
                true,
            );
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
                    bytes_estimated: item.size_estimated,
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
                    "Queued privileged coredump cleanup ({cmd_display}) for single {backend} batch"
                ));
                actions.push(CleanActionResult {
                    item_id: item.id.clone(),
                    description: item.title.clone(),
                    bytes_reclaimed: item.size_bytes,
                    bytes_estimated: item.size_estimated,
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
                            bytes_estimated: item.size_estimated,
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
    use std::sync::Arc;

    #[test]
    fn scans_only_regular_core_files_and_batches_safe_find_command() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("home");
        let coredump_dir = home.join("var_lib_systemd_coredump");
        fs::create_dir_all(&coredump_dir).unwrap();

        fs::write(coredump_dir.join("core.foo.1000.zst"), vec![0u8; 4096]).unwrap();
        fs::write(coredump_dir.join("core.bar.1000.lz4"), vec![0u8; 2048]).unwrap();
        fs::write(coredump_dir.join("readme.txt"), vec![0u8; 999]).unwrap();
        symlink(
            coredump_dir.join("readme.txt"),
            coredump_dir.join("core.symlink"),
        )
        .unwrap();

        let runner = Arc::new(MockCommandRunner::new());
        let ctx = ScanContext::for_home(runner.clone(), home);
        let module = CoredumpsModule::new();

        let scan = module.scan(&ctx).expect("scan");
        assert!(scan.available);
        assert!(scan.requires_root);
        assert_eq!(scan.items.len(), 1);
        assert_eq!(scan.items[0].id, "coredumps:systemd");
        assert_eq!(scan.items[0].size_bytes, 6144);
        assert!(!scan.items[0].size_estimated);

        let clean_ctx = CleanContext::new(ctx);
        let dry = module.clean(&clean_ctx, true).expect("dry-run");
        assert_eq!(dry.bytes_reclaimed, 6144);
        assert!(runner.recorded_privileged_batches().is_empty());

        let live = module.clean(&clean_ctx, false).expect("clean");
        assert!(live.errors.is_empty());
        let batches = runner.recorded_privileged_batches();
        assert_eq!(batches.len(), 1);
        assert_eq!(batches[0][0].program, "find");
        assert!(batches[0][0].args.contains(&"core.*".to_string()));
        assert!(batches[0][0].args.contains(&"-delete".to_string()));
    }

    #[test]
    fn refuses_symlinked_coredump_directory() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("home");
        let real = dir.path().join("real");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&real).unwrap();
        fs::write(real.join("core.fake"), b"data").unwrap();
        symlink(&real, home.join("var_lib_systemd_coredump")).unwrap();

        let ctx = ScanContext::for_home(Arc::new(MockCommandRunner::new()), home);
        let scan = CoredumpsModule::new().scan(&ctx).expect("scan");
        assert!(scan.items.is_empty());
        assert!(!scan.warnings.is_empty());
    }

    #[test]
    fn parses_coredumpctl_list_fallback_on_permission_denied() {
        assert_eq!(
            CoredumpsModule::parse_coredumpctl_list_count("No coredumps found.\n"),
            0
        );
        let list_out = "\
Mon 2026-12-09 10:00:00 UTC 1234 1000 1000 SIGSEGV present /usr/bin/foo 1.2M
Mon 2026-12-09 11:00:00 UTC 5678 1000 1000 SIGABRT present /usr/bin/bar 2.3M
";
        assert_eq!(CoredumpsModule::parse_coredumpctl_list_count(list_out), 2);

        use crate::core::sys::is_running_as_root;
        use std::os::unix::fs::PermissionsExt;
        if is_running_as_root() {
            return;
        }
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("home");
        let coredump_dir = home.join("var_lib_systemd_coredump");
        fs::create_dir_all(&coredump_dir).unwrap();
        fs::set_permissions(&coredump_dir, fs::Permissions::from_mode(0o000)).unwrap();

        let runner = Arc::new(MockCommandRunner::new().on_command(
            "coredumpctl",
            &["list", "--no-pager", "--no-legend"],
            Ok(CommandOutput::ok(list_out)),
        ));
        let ctx = ScanContext::for_home(runner, home);
        let scan = CoredumpsModule::new().scan(&ctx).expect("scan");
        let _ = fs::set_permissions(&coredump_dir, fs::Permissions::from_mode(0o755));

        assert!(scan.available);
        assert_eq!(scan.items.len(), 1);
        assert!(scan.items[0].title.contains("2 file(s)"));
        assert!(scan.items[0].size_estimated);
    }
}
