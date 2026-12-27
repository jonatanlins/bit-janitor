mod linux;
mod macos;
#[cfg(test)]
mod tests;

use crate::core::command::HostPlatform;
use crate::core::error::Result;
use crate::core::session::ModuleCleanSession;
use crate::core::types::{
    CleanContext, CleanReport, CleanerModule, ModuleCategory, RiskLevel, ScanContext, ScanReport,
};
use std::path::{Path, PathBuf};

/// Cleaner module for user Trash (`$XDG_DATA_HOME/Trash` on Linux, `~/.Trash` on macOS).
#[derive(Debug, Default)]
pub struct TrashModule;

impl TrashModule {
    pub fn new() -> Self {
        Self
    }

    fn trash_dir(ctx: &ScanContext) -> PathBuf {
        match ctx.platform {
            HostPlatform::Linux => ctx.paths.xdg_data_home.join("Trash"),
            HostPlatform::MacOs => ctx.paths.home_dir.join(".Trash"),
        }
    }

    fn platform_description(platform: HostPlatform) -> &'static str {
        match platform {
            HostPlatform::Linux => {
                "Permanently empties the user Trash directory ($XDG_DATA_HOME/Trash or ~/.local/share/Trash)"
            }
            HostPlatform::MacOs => "Permanently empties the macOS user Trash (~/.Trash)",
        }
    }

    pub(super) fn format_item_description(files_count: usize, trash_dir: &Path) -> String {
        match files_count {
            0 => format!(
                "Residual Trash metadata in {} (permanently deleted)",
                trash_dir.display()
            ),
            1 => format!("1 item in {} (permanently deleted)", trash_dir.display()),
            n => format!("{n} items in {} (permanently deleted)", trash_dir.display()),
        }
    }
}

impl CleanerModule for TrashModule {
    fn id(&self) -> &'static str {
        "trash"
    }

    fn name(&self) -> &'static str {
        "User Trash"
    }

    fn short_name(&self) -> &'static str {
        "User Trash"
    }

    fn description(&self) -> &'static str {
        Self::platform_description(HostPlatform::current())
    }

    fn category(&self) -> ModuleCategory {
        ModuleCategory::User
    }

    fn risk_level(&self) -> RiskLevel {
        RiskLevel::Moderate
    }

    fn requires_root(&self) -> bool {
        false
    }

    fn scan(&self, ctx: &ScanContext) -> Result<ScanReport> {
        let trash_dir = Self::trash_dir(ctx);
        let mut report = match ctx.platform {
            HostPlatform::MacOs => macos::scan_macos_trash(self, &trash_dir, &ctx.cancel)?,
            HostPlatform::Linux => linux::scan_linux_trash(self, &trash_dir, &ctx.cancel)?,
        };
        report.module_description = Self::platform_description(ctx.platform).to_string();
        Ok(report)
    }

    fn clean(&self, ctx: &CleanContext, dry_run: bool) -> Result<CleanReport> {
        let scan_report = self.scan(&ctx.scan)?;
        let mut session = ModuleCleanSession::new(self, ctx, dry_run);

        for item in &scan_report.items {
            if !ctx.is_selected(item) || item.id != "trash:user" {
                continue;
            }

            let trash_dir = Self::trash_dir(&ctx.scan);
            let cmd_note = format!("empty Trash at {}", trash_dir.display());

            if dry_run {
                session.record_dry_run(
                    item.id.clone(),
                    item.title.clone(),
                    item.size_bytes,
                    false,
                    Some(cmd_note.clone()),
                    format!("[dry-run] Would {cmd_note}"),
                );
                continue;
            }

            let empty_res = match ctx.scan.platform {
                HostPlatform::Linux => linux::empty_trash_dir(&trash_dir, &ctx.scan.paths.home_dir),
                HostPlatform::MacOs => {
                    macos::empty_macos_trash_dir(&trash_dir, &ctx.scan.paths.home_dir)
                }
            };
            match empty_res {
                Ok(freed) => session.record_cleaned(
                    item.id.clone(),
                    item.title.clone(),
                    freed,
                    false,
                    Some(cmd_note),
                    format!("Emptied Trash: {}", trash_dir.display()),
                ),
                Err(err) => session.record_failed(
                    item.id.clone(),
                    item.title.clone(),
                    false,
                    Some(cmd_note),
                    err.to_string(),
                ),
            }
        }

        Ok(session.finish())
    }
}
