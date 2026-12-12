use crate::core::command::{CommandSpec, HostPlatform};
use crate::core::error::Result;
use crate::core::types::{
    ActionStatus, CleanActionResult, CleanContext, CleanReport, CleanerModule, ModuleCategory,
    PrivilegedTask, RiskLevel, ScanContext, ScanItem, ScanReport,
};
use chrono::NaiveDateTime;

/// Cleaner module for macOS APFS local Time Machine snapshots (`apfs_snapshots`).
#[derive(Debug, Default)]
pub struct ApfsSnapshotsModule;

impl ApfsSnapshotsModule {
    pub fn new() -> Self {
        Self
    }

    /// Strictly validates a `tmutil` local Time Machine date token (`YYYY-MM-DD-HHMMSS`).
    pub fn is_valid_tm_snapshot_date(token: &str) -> bool {
        let bytes = token.as_bytes();
        if bytes.len() != 17 || bytes[4] != b'-' || bytes[7] != b'-' || bytes[10] != b'-' {
            return false;
        }
        if !bytes
            .iter()
            .enumerate()
            .all(|(idx, b)| matches!(idx, 4 | 7 | 10) || b.is_ascii_digit())
        {
            return false;
        }
        NaiveDateTime::parse_from_str(token, "%Y-%m-%d-%H%M%S").is_ok()
    }

    /// Parses `tmutil listlocalsnapshots /` output into validated `YYYY-MM-DD-HHMMSS` tokens.
    ///
    /// Strictly accepts only `com.apple.TimeMachine.<YYYY-MM-DD-HHMMSS>[.local]` snapshots and
    /// ignores macOS OS update snapshots (`com.apple.os.update-*`), headers, and malformed tokens.
    pub fn parse_tmutil_local_snapshots(output: &str) -> Vec<String> {
        let mut tokens = Vec::new();
        for raw_line in output.lines() {
            let line = raw_line.trim();
            let Some(after_prefix) = line.strip_prefix("com.apple.TimeMachine.") else {
                continue;
            };
            let date_token = after_prefix.strip_suffix(".local").unwrap_or(after_prefix);
            if Self::is_valid_tm_snapshot_date(date_token)
                && !tokens.iter().any(|t| t == date_token)
            {
                tokens.push(date_token.to_string());
            }
        }
        tokens.sort();
        tokens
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

impl CleanerModule for ApfsSnapshotsModule {
    fn id(&self) -> &'static str {
        "apfs_snapshots"
    }

    fn name(&self) -> &'static str {
        "APFS Local Time Machine Snapshots"
    }

    fn short_name(&self) -> &'static str {
        "APFS Snapshots"
    }

    fn description(&self) -> &'static str {
        "Inspects and optionally prunes local APFS Time Machine snapshots while preserving macOS OS update snapshots"
    }

    fn category(&self) -> ModuleCategory {
        ModuleCategory::System
    }

    fn risk_level(&self) -> RiskLevel {
        RiskLevel::Moderate
    }

    fn requires_root(&self) -> bool {
        true
    }

    fn scan(&self, ctx: &ScanContext) -> Result<ScanReport> {
        if ctx.platform != HostPlatform::MacOs {
            return Ok(self.scan_report(
                false,
                Some("APFS Time Machine snapshots are only available on macOS".to_string()),
                Vec::new(),
                Vec::new(),
            ));
        }

        if !ctx.runner.command_exists("tmutil") {
            return Ok(self.scan_report(
                false,
                Some("macOS `tmutil` binary is not available".to_string()),
                Vec::new(),
                Vec::new(),
            ));
        }

        let mut warnings = Vec::new();
        let mut items = Vec::new();

        match ctx
            .runner
            .run_allow_nonzero("tmutil", &["listlocalsnapshots", "/"])
        {
            Ok(out) if out.success() => {
                let tokens = Self::parse_tmutil_local_snapshots(&out.stdout);
                for token in tokens {
                    items.push(ScanItem {
                        id: format!("apfs_snapshots:tm:{token}"),
                        title: format!("Local Time Machine snapshot ({token})"),
                        description:
                            "Opt-in APFS local Time Machine snapshot purge via `tmutil deletelocalsnapshots` (--include-apfs-snapshots)"
                                .to_string(),
                        path: None,
                        size_bytes: 0,
                        size_estimated: true,
                        risk_level: RiskLevel::Moderate,
                        selected_by_default: false,
                        requires_root: true,
                    });
                }
            }
            Ok(out) => {
                let combined = format!("{}\n{}", out.stdout, out.stderr);
                if !combined.trim().is_empty() {
                    warnings.push(format!(
                        "Could not list APFS local snapshots: {}",
                        combined.lines().next().unwrap_or("").trim()
                    ));
                }
            }
            Err(err) => {
                warnings.push(format!(
                    "Failed to invoke `tmutil listlocalsnapshots /`: {err}"
                ));
            }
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

        let backend = ctx.scan.runner.privilege_backend_label();
        let mut local_tasks: Vec<PrivilegedTask> = Vec::new();

        for item in &scan_report.items {
            if !ctx.is_selected(item) {
                continue;
            }
            let Some(token) = item.id.strip_prefix("apfs_snapshots:tm:") else {
                continue;
            };
            if !Self::is_valid_tm_snapshot_date(token) {
                let msg = format!("Refusing invalid Time Machine snapshot token `{token}`");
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

            let spec = CommandSpec::new(
                "tmutil",
                ["deletelocalsnapshots".to_string(), token.to_string()],
                true,
            );
            let cmd_display = spec.display_command();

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
            } else {
                let task = PrivilegedTask {
                    module_id: self.id().to_string(),
                    item_id: item.id.clone(),
                    item_ids: vec![item.id.clone()],
                    description: item.title.clone(),
                    estimated_bytes: item.size_bytes,
                    commands: vec![spec],
                };
                if let Some(queue) = &ctx.privileged_queue {
                    let mut q = queue.lock().expect("lock privileged queue");
                    q.push(task);
                    logs.push(format!(
                        "Queued privileged APFS snapshot purge ({cmd_display}) for single {backend} batch"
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
                    local_tasks.push(task);
                    actions.push(CleanActionResult {
                        item_id: item.id.clone(),
                        description: item.title.clone(),
                        bytes_reclaimed: item.size_bytes,
                        bytes_estimated: true,
                        command: Some(cmd_display),
                        status: ActionStatus::Skipped,
                    });
                }
            }
        }

        if !dry_run && !local_tasks.is_empty() {
            match ctx.scan.runner.run_privileged_tasks(&local_tasks) {
                Ok(outcomes) => {
                    for (idx, task) in local_tasks.iter().enumerate() {
                        let cmd_display = task
                            .commands
                            .iter()
                            .map(CommandSpec::display_command)
                            .collect::<Vec<_>>()
                            .join("; ");
                        let outcome = outcomes.get(idx);
                        if outcome.is_some_and(|o| o.success()) {
                            logs.push(format!("Executed ({backend}): {cmd_display}"));
                            for action in &mut actions {
                                if action.item_id == task.item_id {
                                    action.status = ActionStatus::Cleaned;
                                    bytes_reclaimed =
                                        bytes_reclaimed.saturating_add(action.bytes_reclaimed);
                                }
                            }
                        } else {
                            let msg = match outcome {
                                Some(o) if !o.output.trim().is_empty() => format!(
                                    "command `{cmd_display}` failed (exit {}): {}",
                                    o.exit_code,
                                    o.output.trim()
                                ),
                                Some(o) => {
                                    format!("command `{cmd_display}` failed (exit {})", o.exit_code)
                                }
                                None => format!("missing outcome for `{cmd_display}`"),
                            };
                            errors.push(msg.clone());
                            for action in &mut actions {
                                if action.item_id == task.item_id {
                                    action.status = ActionStatus::Failed(msg.clone());
                                    action.bytes_reclaimed = 0;
                                }
                            }
                        }
                    }
                }
                Err(err) => {
                    let msg = err.to_string();
                    errors.push(msg.clone());
                    for action in &mut actions {
                        if action.status == ActionStatus::Skipped {
                            action.status = ActionStatus::Failed(msg.clone());
                            action.bytes_reclaimed = 0;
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
    use crate::core::command::{CommandOutput, MockCommandRunner};
    use std::path::PathBuf;
    use std::sync::Arc;

    #[test]
    fn parses_tmutil_snapshots_and_rejects_os_updates_or_malformed_tokens() {
        let sample = "\
Snapshots for disk /:
com.apple.os.update-9A8B7C6D5E4F
com.apple.TimeMachine.2026-12-02-141522.local
com.apple.TimeMachine.2026-12-01-093000
com.apple.TimeMachine.2026-13-99-000000.local
com.apple.TimeMachine.2026-12-01-093000;rm
com.apple.TimeMachine.2026-12-02-141522.local
";
        let tokens = ApfsSnapshotsModule::parse_tmutil_local_snapshots(sample);
        assert_eq!(
            tokens,
            vec![
                "2026-12-01-093000".to_string(),
                "2026-12-02-141522".to_string()
            ]
        );
        assert!(ApfsSnapshotsModule::is_valid_tm_snapshot_date(
            "2026-12-01-093000"
        ));
        assert!(!ApfsSnapshotsModule::is_valid_tm_snapshot_date(
            "2026-02-31-093000"
        ));
        assert!(!ApfsSnapshotsModule::is_valid_tm_snapshot_date(
            "2026-12-01-093000;id"
        ));
    }

    #[test]
    fn keeps_apfs_snapshots_opt_in_and_queues_tmutil_when_enabled() {
        let tm_out = "\
Snapshots for disk /:
com.apple.TimeMachine.2026-12-01-093000.local
com.apple.os.update-DEADBEAF
";
        let runner = Arc::new(
            MockCommandRunner::new()
                .with_available("tmutil")
                .on_command(
                    "tmutil",
                    &["listlocalsnapshots", "/"],
                    Ok(CommandOutput::ok(tm_out)),
                ),
        );
        let ctx = ScanContext::for_macos_home(runner.clone(), PathBuf::from("/Users/alice"));
        let module = ApfsSnapshotsModule::new();

        let scan = module.scan(&ctx).expect("scan");
        assert!(scan.available);
        assert!(scan.requires_root);
        assert_eq!(scan.items.len(), 1);
        assert_eq!(scan.items[0].id, "apfs_snapshots:tm:2026-12-01-093000");
        assert!(!scan.items[0].selected_by_default);

        // Default clean does nothing
        let default_clean = module
            .clean(&CleanContext::new(ctx.clone()), false)
            .expect("default clean");
        assert!(default_clean.actions.is_empty());
        assert!(runner.recorded_privileged_batches().is_empty());

        // Opt-in dry-run & live clean
        let mut opt_ctx = CleanContext::new(ctx);
        opt_ctx.include_apfs_snapshots = true;
        let dry = module.clean(&opt_ctx, true).expect("dry");
        assert_eq!(dry.actions.len(), 1);
        assert_eq!(dry.actions[0].status, ActionStatus::DryRun);
        assert!(runner.recorded_privileged_batches().is_empty());

        let live = module.clean(&opt_ctx, false).expect("live");
        assert!(live.errors.is_empty());
        assert_eq!(live.actions[0].status, ActionStatus::Cleaned);
        let batches = runner.recorded_privileged_batches();
        assert_eq!(batches.len(), 1);
        assert_eq!(batches[0][0].program, "tmutil");
        assert_eq!(
            batches[0][0].args,
            vec!["deletelocalsnapshots", "2026-12-01-093000"]
        );
    }

    #[test]
    fn reports_unavailable_on_linux_and_when_tmutil_missing() {
        let linux_ctx = ScanContext::for_home(
            Arc::new(MockCommandRunner::new().with_available("tmutil")),
            PathBuf::from("/tmp"),
        );
        assert!(
            !ApfsSnapshotsModule::new()
                .scan(&linux_ctx)
                .unwrap()
                .available
        );

        let mac_no_tm = ScanContext::for_macos_home(
            Arc::new(MockCommandRunner::new()),
            PathBuf::from("/Users/alice"),
        );
        assert!(
            !ApfsSnapshotsModule::new()
                .scan(&mac_no_tm)
                .unwrap()
                .available
        );
    }
}
