#[cfg(test)]
mod tests;

use crate::core::command::{CommandSpec, HostPlatform};
use crate::core::error::{CleanerError, Result};
use crate::core::platform::HostCapabilities;
use crate::core::session::ModuleCleanSession;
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

    fn snapshot_token_to_item(token: String) -> ScanItem {
        ScanItem {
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
                items.extend(
                    Self::parse_tmutil_local_snapshots(&out.stdout)
                        .into_iter()
                        .map(Self::snapshot_token_to_item),
                );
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
            session.submit_privileged_item(
                item,
                spec,
                Some(format!(
                    "Queued privileged APFS snapshot purge ({cmd_display}) for single {backend} batch"
                )),
            );
        }

        Ok(session.finish())
    }
}
