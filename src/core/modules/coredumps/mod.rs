mod parse;
mod scan;
#[cfg(test)]
mod tests;

use crate::core::command::{CommandSpec, HostPlatform};
use crate::core::error::Result;
use crate::core::platform::HostCapabilities;
use crate::core::safety::assert_safe_direct_delete;
use crate::core::session::ModuleCleanSession;
use crate::core::types::{
    CleanContext, CleanReport, CleanerModule, ModuleCategory, RiskLevel, ScanContext, ScanItem,
    ScanReport,
};
use std::fs;

/// Cleaner module for systemd coredumps stored in `/var/lib/systemd/coredump` (`coredumps`).
#[derive(Debug, Default)]
pub struct CoredumpsModule;

impl CoredumpsModule {
    pub fn new() -> Self {
        Self
    }

    /// Parses `coredumpctl list --no-pager --no-legend` output into
    /// `(on_disk_count, estimated_bytes)`.
    ///
    /// Entries whose `COREFILE` column is `missing`, `none`, or `journal` do not correspond
    /// to removable files in `/var/lib/systemd/coredump` and are excluded.
    pub fn parse_coredumpctl_list_summary(output: &str) -> (usize, u64) {
        parse::parse_coredumpctl_list_summary(output)
    }

    /// Counts on-disk coredump entries returned by `coredumpctl list --no-pager --no-legend`.
    pub fn parse_coredumpctl_list_count(output: &str) -> usize {
        parse::parse_coredumpctl_list_count(output)
    }

    fn clean_coredump_item(ctx: &CleanContext, item: &ScanItem, session: &mut ModuleCleanSession) {
        let coredump_dir = &ctx.scan.paths.coredump_dir;
        if let Err(err) = assert_safe_direct_delete(coredump_dir) {
            session.record_failed(
                item.id.clone(),
                item.title.clone(),
                item.size_estimated,
                None,
                err.to_string(),
            );
            return;
        }

        if let Ok(meta) = fs::symlink_metadata(coredump_dir)
            && meta.file_type().is_symlink()
        {
            session.record_failed(
                item.id.clone(),
                item.title.clone(),
                item.size_estimated,
                None,
                format!(
                    "Refusing to clear coredumps through symlinked directory {}",
                    coredump_dir.display()
                ),
            );
            return;
        }

        let dir_str = coredump_dir.to_string_lossy().into_owned();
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
        let backend = session.privilege_backend();
        session.submit_privileged_item(
            item,
            spec,
            Some(format!(
                "Queued privileged coredump cleanup ({cmd_display}) for single {backend} batch"
            )),
        );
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

    fn is_relevant(&self, caps: &HostCapabilities) -> bool {
        caps.platform == HostPlatform::Linux && caps.has_systemd_coredump
    }

    fn scan(&self, ctx: &ScanContext) -> Result<ScanReport> {
        scan::scan_coredumps(self, ctx)
    }

    fn clean(&self, ctx: &CleanContext, dry_run: bool) -> Result<CleanReport> {
        let scan_report = self.scan(&ctx.scan)?;
        let mut session = ModuleCleanSession::new(self, ctx, dry_run);

        for item in &scan_report.items {
            if !ctx.is_selected(item) || item.id != "coredumps:systemd" {
                continue;
            }
            Self::clean_coredump_item(ctx, item, &mut session);
        }

        Ok(session.finish())
    }
}
