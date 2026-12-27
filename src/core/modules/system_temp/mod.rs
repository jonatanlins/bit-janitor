#[cfg(test)]
mod tests;
mod tmp_scan;

use crate::core::command::{CommandSpec, HostPlatform};
use crate::core::error::{CleanerError, Result};
use crate::core::format::{checked_cutoff_days, format_bytes, parse_human_size};
use crate::core::session::ModuleCleanSession;
use crate::core::sys::current_uid;
use crate::core::types::{
    CleanContext, CleanReport, CleanerModule, ModuleCategory, RiskLevel, ScanContext, ScanItem,
    ScanReport,
};
use tmp_scan::{TmpScanConfig, clean_tmp_item, scan_tmp_dir};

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

    #[cfg(test)]
    fn is_skipped_tmp_name(name: &str) -> bool {
        tmp_scan::is_skipped_tmp_name(name)
    }

    fn scan_journal(
        ctx: &ScanContext,
        items: &mut Vec<ScanItem>,
        warnings: &mut Vec<String>,
    ) -> Result<()> {
        if ctx.platform != HostPlatform::Linux || !ctx.runner.command_exists("journalctl") {
            return Ok(());
        }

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
            Err(err) => warnings.push(format!("Could not query journalctl disk usage: {err}")),
        }
        Ok(())
    }

    fn queue_journal_vacuum(ctx: &CleanContext, item: &ScanItem, session: &mut ModuleCleanSession) {
        let vacuum_arg = format!("--vacuum-size={}", ctx.scan.policy.journal_vacuum_size);
        let spec = CommandSpec::new("journalctl", [vacuum_arg.as_str()], true);
        let cmd_display = spec.display_command();
        let backend = session.privilege_backend();
        session.submit_privileged_item(
            item,
            spec,
            Some(format!(
                "Queued privileged journal vacuum ({cmd_display}) for single {backend} batch"
            )),
        );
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
        Self::scan_journal(ctx, &mut items, &mut warnings)?;

        if let Some(cutoff) = checked_cutoff_days(ctx.now, ctx.policy.tmp_min_age_days) {
            let cfg = TmpScanConfig {
                uid: current_uid(),
                now: ctx.now,
                cutoff,
                cancel: &ctx.cancel,
            };
            for tmp_dir in &ctx.paths.tmp_dirs {
                scan_tmp_dir(tmp_dir, &cfg, &mut items, &mut warnings)?;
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
                Self::queue_journal_vacuum(ctx, item, &mut session);
            } else if item.id.starts_with("system_temp:tmp:")
                && let Some(path) = &item.path
            {
                clean_tmp_item(ctx, item, path, &mut session);
            }
        }

        Ok(session.finish())
    }
}
