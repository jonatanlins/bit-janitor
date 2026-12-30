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
    ScanReport, UnattendedSupport,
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

    fn validate_journal_vacuum_size(raw: &str) -> Result<(&str, u64)> {
        let trimmed = raw.trim();
        if trimmed.is_empty()
            || trimmed.starts_with('-')
            || trimmed.chars().any(char::is_whitespace)
        {
            return Err(CleanerError::InvalidConfig(format!(
                "invalid journal_vacuum_size `{raw}` (expected a positive size like 200M, 512K, or 1G)"
            )));
        }
        let Some(bytes) = parse_human_size(trimmed).filter(|&b| b > 0) else {
            return Err(CleanerError::InvalidConfig(format!(
                "invalid journal_vacuum_size `{raw}` (expected a positive size like 200M, 512K, or 1G)"
            )));
        };
        Ok((trimmed, bytes))
    }

    fn scan_journal(
        ctx: &ScanContext,
        items: &mut Vec<ScanItem>,
        warnings: &mut Vec<String>,
    ) -> Result<()> {
        if ctx.platform != HostPlatform::Linux || !ctx.runner.command_exists("journalctl") {
            return Ok(());
        }

        let (size_label, target_bytes) =
            match Self::validate_journal_vacuum_size(&ctx.policy.journal_vacuum_size) {
                Ok(parsed) => parsed,
                Err(err) => {
                    warnings.push(format!("{err}; skipping systemd journal scan"));
                    return Ok(());
                }
            };

        match ctx.runner.run("journalctl", &["--disk-usage"]) {
            Ok(out) => {
                let combined = out.combined();
                if let Some(current_bytes) = Self::parse_journal_disk_usage(&combined) {
                    let reclaimable = current_bytes.saturating_sub(target_bytes);
                    if reclaimable > 0 {
                        items.push(
                            ScanItem::new(
                                "system_temp:journal",
                                format!("Systemd journal logs (vacuum to {size_label})"),
                                format!(
                                    "Currently using {}, vacuuming to {size_label} frees ~{}",
                                    format_bytes(current_bytes),
                                    format_bytes(reclaimable)
                                ),
                                reclaimable,
                            )
                            .with_path("/var/log/journal")
                            .with_estimated(true)
                            .with_requires_root(true),
                        );
                    }
                }
            }
            Err(CleanerError::Cancelled) => return Err(CleanerError::Cancelled),
            Err(err) => warnings.push(format!("Could not query journalctl disk usage: {err}")),
        }
        Ok(())
    }

    fn queue_journal_vacuum(ctx: &CleanContext, item: &ScanItem, session: &mut ModuleCleanSession) {
        let (size_label, _) =
            match Self::validate_journal_vacuum_size(&ctx.scan.policy.journal_vacuum_size) {
                Ok(parsed) => parsed,
                Err(err) => {
                    session.record_failed(
                        item.id.clone(),
                        item.title.clone(),
                        true,
                        None,
                        err.to_string(),
                    );
                    return;
                }
            };
        let vacuum_arg = format!("--vacuum-size={size_label}");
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

    fn name_for(&self, platform: HostPlatform) -> &'static str {
        Self::platform_name(platform)
    }

    fn short_name(&self) -> &'static str {
        Self::platform_short_name(HostPlatform::current())
    }

    fn short_name_for(&self, platform: HostPlatform) -> &'static str {
        Self::platform_short_name(platform)
    }

    fn description(&self) -> &'static str {
        Self::platform_description(HostPlatform::current())
    }

    fn description_for(&self, platform: HostPlatform) -> &'static str {
        Self::platform_description(platform)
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

    fn requires_root_for(&self, platform: HostPlatform) -> bool {
        platform == HostPlatform::Linux
    }

    fn unattended_support(&self, platform: HostPlatform) -> UnattendedSupport {
        UnattendedSupport {
            safe_items: true,
            moderate_items: false,
            has_root_only_items: platform == HostPlatform::Linux,
        }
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

        Ok(ScanReport::for_module_on(
            self,
            ctx.platform,
            true,
            None,
            items,
            warnings,
        ))
    }

    fn clean(&self, ctx: &CleanContext, dry_run: bool) -> Result<CleanReport> {
        let (scan_report, mut session) = ModuleCleanSession::start(self, ctx, dry_run)?;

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
