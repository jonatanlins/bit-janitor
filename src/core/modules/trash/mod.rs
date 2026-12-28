mod linux;
mod macos;
#[cfg(test)]
mod tests;

use crate::core::cancel::CancelToken;
use crate::core::command::HostPlatform;
use crate::core::error::Result;
use crate::core::safety::measure_path_bytes_cancellable;
use crate::core::session::ModuleCleanSession;
use crate::core::types::{
    CleanContext, CleanReport, CleanerModule, ModuleCategory, RiskLevel, ScanContext, ScanItem,
    ScanReport,
};
use std::fs::{self, ReadDir};
use std::io::ErrorKind;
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

    pub(super) fn build_trash_item(
        files_count: usize,
        trash_dir: &Path,
        total_bytes: u64,
    ) -> ScanItem {
        ScanItem::new(
            "trash:user",
            "User Trash",
            Self::format_item_description(files_count, trash_dir),
            total_bytes,
        )
        .with_path(trash_dir)
        .with_risk(RiskLevel::Moderate)
    }

    pub(super) fn measure_dir_entries(
        entries: ReadDir,
        cancel: &CancelToken,
        skip: impl Fn(&std::ffi::OsStr) -> bool,
    ) -> Result<(usize, u64)> {
        let mut count = 0usize;
        let mut total_bytes = 0u64;
        for entry_res in entries {
            cancel.check()?;
            let Ok(entry) = entry_res else {
                continue;
            };
            if skip(&entry.file_name()) {
                continue;
            }
            count += 1;
            total_bytes =
                total_bytes.saturating_add(measure_path_bytes_cancellable(&entry.path(), cancel)?);
        }
        Ok((count, total_bytes))
    }

    pub(super) fn check_trash_dir(
        dir: &Path,
        warnings: &mut Vec<String>,
    ) -> Result<Option<ReadDir>> {
        match fs::symlink_metadata(dir) {
            Ok(meta) if !meta.file_type().is_symlink() && meta.is_dir() => {}
            Ok(_) => {
                warnings.push(format!(
                    "Skipping {} because it is a symlink or not a directory",
                    dir.display()
                ));
                return Ok(None);
            }
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
            Err(err) => {
                warnings.push(format!("Cannot inspect {}: {err}", dir.display()));
                return Ok(None);
            }
        }
        match fs::read_dir(dir) {
            Ok(rd) => Ok(Some(rd)),
            Err(err) => {
                warnings.push(format!("Cannot read {}: {err}", dir.display()));
                Ok(None)
            }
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

    fn description_for(&self, platform: HostPlatform) -> &'static str {
        Self::platform_description(platform)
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
        match ctx.platform {
            HostPlatform::MacOs => macos::scan_macos_trash(self, &trash_dir, &ctx.cancel),
            HostPlatform::Linux => linux::scan_linux_trash(self, &trash_dir, &ctx.cancel),
        }
    }

    fn clean(&self, ctx: &CleanContext, dry_run: bool) -> Result<CleanReport> {
        let (scan_report, mut session) = ModuleCleanSession::start(self, ctx, dry_run)?;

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
