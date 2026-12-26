use crate::core::command::{CommandSpec, HostPlatform};
use crate::core::error::{CleanerError, Result};
use crate::core::platform::HostCapabilities;
use crate::core::session::{ModuleCleanSession, PendingAction};
use crate::core::types::{
    CleanContext, CleanReport, CleanerModule, ModuleCategory, OptInKind, RiskLevel, ScanContext,
    ScanItem, ScanReport,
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

    fn is_relevant(&self, caps: &HostCapabilities) -> bool {
        caps.platform == HostPlatform::MacOs && caps.has_tmutil
    }

    fn scan(&self, ctx: &ScanContext) -> Result<ScanReport> {
        if ctx.platform != HostPlatform::MacOs {
            return Ok(ScanReport::unavailable(
                self,
                "APFS Time Machine snapshots are only available on macOS",
                Vec::new(),
            ));
        }

        if !ctx.runner.command_exists("tmutil") {
            return Ok(ScanReport::unavailable(
                self,
                "macOS `tmutil` binary is not available",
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
                        opt_in: Some(OptInKind::ApfsSnapshots),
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
            Err(CleanerError::Cancelled) => return Err(CleanerError::Cancelled),
            Err(err) => {
                warnings.push(format!(
                    "Failed to invoke `tmutil listlocalsnapshots /`: {err}"
                ));
            }
        }

        Ok(ScanReport::for_module(self, true, None, items, warnings))
    }

    fn clean(&self, ctx: &CleanContext, dry_run: bool) -> Result<CleanReport> {
        let scan_report = self.scan(&ctx.scan)?;
        let mut session = ModuleCleanSession::new(self, ctx, dry_run);

        if !scan_report.available {
            return Ok(session.finish());
        }

        let backend = session.privilege_backend();

        for item in &scan_report.items {
            if !ctx.is_selected(item) {
                continue;
            }
            let Some(token) = item.id.strip_prefix("apfs_snapshots:tm:") else {
                continue;
            };
            if !Self::is_valid_tm_snapshot_date(token) {
                session.record_failed(
                    item.id.clone(),
                    item.title.clone(),
                    true,
                    None,
                    format!("Refusing invalid Time Machine snapshot token `{token}`"),
                );
                continue;
            }

            let spec = CommandSpec::new(
                "tmutil",
                ["deletelocalsnapshots".to_string(), token.to_string()],
                true,
            );
            let cmd_display = spec.display_command();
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
                    "Queued privileged APFS snapshot purge ({cmd_display}) for single {backend} batch"
                )),
            );
        }

        Ok(session.finish())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::command::{CommandOutput, MockCommandRunner};
    use crate::core::types::ActionStatus;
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
        let opt_ctx = CleanContext::new(ctx).with_opt_in(OptInKind::ApfsSnapshots);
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
