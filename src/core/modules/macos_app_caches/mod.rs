mod allowlist;
#[cfg(test)]
mod tests;

use crate::core::command::HostPlatform;
use crate::core::error::Result;
use crate::core::platform::HostCapabilities;
use crate::core::safety::{measure_path_bytes_cancellable, safe_remove_user_dir_contents};
use crate::core::session::ModuleCleanSession;
use crate::core::types::{
    CleanContext, CleanReport, CleanerModule, ModuleCategory, RiskLevel, ScanContext, ScanItem,
    ScanReport,
};
use allowlist::{ALLOWLISTED_TARGETS, find_target, resolve_target_dirs};
use std::path::PathBuf;

/// Cleaner module for strictly allowlisted macOS application caches and logs (`macos_caches`).
#[derive(Debug, Default)]
pub struct MacOsAppCachesModule;

impl MacOsAppCachesModule {
    pub fn new() -> Self {
        Self
    }

    fn clean_allowlisted_item(
        ctx: &CleanContext,
        item: &ScanItem,
        dirs: &[PathBuf],
        session: &mut ModuleCleanSession,
    ) -> Result<()> {
        let dir_list = dirs
            .iter()
            .map(|d| d.display().to_string())
            .collect::<Vec<_>>()
            .join(", ");
        let note = format!("clear allowlisted cache contents of {dir_list}");

        if session.dry_run() {
            session.record_dry_run(
                item.id.clone(),
                item.title.clone(),
                item.size_bytes,
                false,
                Some(note.clone()),
                format!("[dry-run] Would {note}"),
            );
            return Ok(());
        }

        let mut freed = 0u64;
        let mut failed_msgs = Vec::new();
        for dir in dirs {
            ctx.scan.check_cancelled()?;
            match safe_remove_user_dir_contents(dir, &ctx.scan.paths.home_dir) {
                Ok(n) => freed = freed.saturating_add(n),
                Err(err) => failed_msgs.push(format!("{}: {err}", dir.display())),
            }
        }
        if !failed_msgs.is_empty() {
            session.record_failed_with_bytes(
                item.id.clone(),
                item.title.clone(),
                freed,
                false,
                Some(note),
                failed_msgs.join("; "),
            );
        } else {
            session.record_cleaned(
                item.id.clone(),
                item.title.clone(),
                freed,
                false,
                Some(note),
                format!("Cleared: {dir_list}"),
            );
        }
        Ok(())
    }
}

impl CleanerModule for MacOsAppCachesModule {
    fn id(&self) -> &'static str {
        "macos_caches"
    }

    fn name(&self) -> &'static str {
        "macOS App Caches & Logs"
    }

    fn short_name(&self) -> &'static str {
        "macOS Caches"
    }

    fn description(&self) -> &'static str {
        "Safely cleans allowlisted browser, IDE, app, and diagnostic caches/logs without touching ~/Library/Caches as a whole"
    }

    fn category(&self) -> ModuleCategory {
        ModuleCategory::User
    }

    fn risk_level(&self) -> RiskLevel {
        RiskLevel::Safe
    }

    fn requires_root(&self) -> bool {
        false
    }

    fn is_relevant(&self, caps: &HostCapabilities) -> bool {
        caps.platform == HostPlatform::MacOs
    }

    fn scan(&self, ctx: &ScanContext) -> Result<ScanReport> {
        if ctx.platform != HostPlatform::MacOs {
            return Ok(ScanReport::unavailable(
                self,
                "macOS app cache allowlist is only enabled on macOS",
                Vec::new(),
            ));
        }

        let mut items = Vec::new();
        let mut warnings = Vec::new();

        for target in ALLOWLISTED_TARGETS {
            ctx.check_cancelled()?;
            let dirs = resolve_target_dirs(ctx, target, &mut warnings);
            if dirs.is_empty() {
                continue;
            }
            let mut total_bytes = 0u64;
            for d in &dirs {
                total_bytes =
                    total_bytes.saturating_add(measure_path_bytes_cancellable(d, &ctx.cancel)?);
            }
            if total_bytes == 0 {
                continue;
            }
            items.push(ScanItem {
                id: format!("macos_caches:{}", target.id_suffix),
                title: target.title.to_string(),
                description: target.description.to_string(),
                path: dirs.first().cloned(),
                size_bytes: total_bytes,
                size_estimated: false,
                risk_level: RiskLevel::Safe,
                selected_by_default: true,
                opt_in: None,
                requires_root: false,
            });
        }

        Ok(ScanReport::for_module(self, true, None, items, warnings))
    }

    fn clean(&self, ctx: &CleanContext, dry_run: bool) -> Result<CleanReport> {
        let scan_report = self.scan(&ctx.scan)?;
        let mut session = ModuleCleanSession::new(self, ctx, dry_run);

        if !scan_report.available {
            return Ok(session.finish());
        }

        for item in &scan_report.items {
            ctx.scan.check_cancelled()?;
            if !ctx.is_selected(item) {
                continue;
            }
            let Some(suffix) = item.id.strip_prefix("macos_caches:") else {
                continue;
            };
            let Some(target) = find_target(suffix) else {
                continue;
            };

            // TODO(audit): `resolve_warnings` collected during `clean()` are silently discarded
            // instead of logged to `session`.
            let mut resolve_warnings = Vec::new();
            let dirs = resolve_target_dirs(&ctx.scan, target, &mut resolve_warnings);
            if dirs.is_empty() {
                continue;
            }

            Self::clean_allowlisted_item(ctx, item, &dirs, &mut session)?;
        }

        Ok(session.finish())
    }
}
