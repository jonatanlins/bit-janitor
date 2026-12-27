mod simctl;
#[cfg(test)]
mod tests;

use crate::core::command::HostPlatform;
use crate::core::error::Result;
use crate::core::platform::HostCapabilities;
use crate::core::safety::{
    DirInspectOutcome, inspect_user_clean_dir_cancellable, safe_remove_user_dir_contents,
};
use crate::core::session::ModuleCleanSession;
use crate::core::types::{
    CleanContext, CleanReport, CleanerModule, ModuleCategory, OptInKind, RiskLevel, ScanContext,
    ScanItem, ScanReport,
};
use std::fs;
use std::path::{Path, PathBuf};

/// Cleaner module for macOS Xcode DerivedData, Archives (opt-in), and unavailable simulators (`xcode`).
#[derive(Debug, Default)]
pub struct XcodeModule;

impl XcodeModule {
    pub fn new() -> Self {
        Self
    }

    /// Parses `xcrun simctl list devices unavailable -j` JSON into `(device_name, data_path)` entries.
    pub fn parse_simctl_unavailable_json(json: &str) -> Result<Vec<(String, Option<PathBuf>)>> {
        simctl::parse_simctl_unavailable_json(json)
    }

    fn inspect_xcode_subdir(
        ctx: &ScanContext,
        dir: &Path,
        label: &str,
        warnings: &mut Vec<String>,
    ) -> Result<Option<u64>> {
        let full_label = format!("Xcode {label}");
        match inspect_user_clean_dir_cancellable(
            dir,
            &ctx.paths.home_dir,
            &full_label,
            |_| false,
            &ctx.cancel,
        )? {
            DirInspectOutcome::Safe(info) => Ok(Some(info.bytes)),
            DirInspectOutcome::Warning(w) => {
                warnings.push(w);
                Ok(None)
            }
            DirInspectOutcome::Missing => Ok(None),
        }
    }

    fn check_xcode_root(xcode_root: &Path, warnings: &mut Vec<String>) -> bool {
        match fs::symlink_metadata(xcode_root) {
            Ok(meta) if meta.file_type().is_symlink() => {
                warnings.push(format!(
                    "Skipping {} because it is a symlink",
                    xcode_root.display()
                ));
                false
            }
            Ok(meta) if meta.is_dir() => true,
            _ => false,
        }
    }

    fn scan_xcode_subdirs(
        ctx: &ScanContext,
        xcode_root: &Path,
        items: &mut Vec<ScanItem>,
        warnings: &mut Vec<String>,
    ) -> Result<()> {
        let derived = xcode_root.join("DerivedData");
        if let Some(bytes) = Self::inspect_xcode_subdir(ctx, &derived, "DerivedData", warnings)?
            && bytes > 0
        {
            items.push(ScanItem {
                id: "xcode:derived_data".to_string(),
                title: "Xcode DerivedData build caches".to_string(),
                description: format!(
                    "Intermediate build products and index stores in {} (safe to rebuild)",
                    derived.display()
                ),
                path: Some(derived),
                size_bytes: bytes,
                size_estimated: false,
                risk_level: RiskLevel::Safe,
                selected_by_default: true,
                opt_in: None,
                requires_root: false,
            });
        }

        let archives = xcode_root.join("Archives");
        if let Some(bytes) = Self::inspect_xcode_subdir(ctx, &archives, "Archives", warnings)?
            && bytes > 0
        {
            items.push(ScanItem {
                id: "xcode:archives".to_string(),
                title: "Xcode signed app Archives (.xcarchive)".to_string(),
                description: format!(
                    "Release build archives and dSYM symbolication bundles in {} (opt-in via --include-xcode-archives)",
                    archives.display()
                ),
                path: Some(archives),
                size_bytes: bytes,
                size_estimated: false,
                risk_level: RiskLevel::Caution,
                selected_by_default: false,
                opt_in: Some(OptInKind::XcodeArchives),
                requires_root: false,
            });
        }
        Ok(())
    }

    fn clean_xcode_dir_item(ctx: &CleanContext, item: &ScanItem, session: &mut ModuleCleanSession) {
        let Some(dir) = &item.path else {
            return;
        };
        let note = format!("clear contents of {}", dir.display());
        if session.dry_run() {
            session.record_dry_run(
                item.id.clone(),
                item.title.clone(),
                item.size_bytes,
                false,
                Some(note.clone()),
                format!("[dry-run] Would {note}"),
            );
            return;
        }

        match safe_remove_user_dir_contents(dir, &ctx.scan.paths.home_dir) {
            Ok(freed) => session.record_cleaned(
                item.id.clone(),
                item.title.clone(),
                freed,
                false,
                Some(note),
                format!("Cleared: {}", dir.display()),
            ),
            Err(err) => session.record_failed(
                item.id.clone(),
                item.title.clone(),
                false,
                Some(note),
                err.to_string(),
            ),
        }
    }
}

impl CleanerModule for XcodeModule {
    fn id(&self) -> &'static str {
        "xcode"
    }

    fn name(&self) -> &'static str {
        "Xcode Artifacts & Simulators"
    }

    fn short_name(&self) -> &'static str {
        "Xcode"
    }

    fn description(&self) -> &'static str {
        "Clears Xcode DerivedData build caches, unavailable iOS/tvOS/watchOS simulators, and opt-in Archives"
    }

    fn category(&self) -> ModuleCategory {
        ModuleCategory::Developer
    }

    fn risk_level(&self) -> RiskLevel {
        RiskLevel::Safe
    }

    fn requires_root(&self) -> bool {
        false
    }

    fn is_relevant(&self, caps: &HostCapabilities) -> bool {
        caps.platform == HostPlatform::MacOs && caps.has_xcode
    }

    fn scan(&self, ctx: &ScanContext) -> Result<ScanReport> {
        if ctx.platform != HostPlatform::MacOs {
            return Ok(ScanReport::unavailable(
                self,
                "Xcode cleaner is only available on macOS",
                Vec::new(),
            ));
        }

        let mut warnings = Vec::new();
        let xcode_root = &ctx.paths.xcode_dir;
        let xcode_root_exists = Self::check_xcode_root(xcode_root, &mut warnings);
        let simctl_scan = simctl::probe_unavailable_simulators(ctx, &mut warnings)?;

        if !xcode_root_exists && !simctl_scan.available {
            return Ok(ScanReport::unavailable(
                self,
                "Xcode is not installed (~/Library/Developer/Xcode and simctl unavailable)",
                warnings,
            ));
        }

        let mut items = Vec::new();
        if xcode_root_exists {
            Self::scan_xcode_subdirs(ctx, xcode_root, &mut items, &mut warnings)?;
        }
        if let Some(sim_item) = simctl_scan.into_scan_item() {
            items.push(sim_item);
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
            match item.id.as_str() {
                "xcode:derived_data" | "xcode:archives" => {
                    Self::clean_xcode_dir_item(ctx, item, &mut session);
                }
                "xcode:simulators_unavailable" => {
                    simctl::clean_unavailable_simulators(ctx, item, &mut session)?;
                }
                _ => {}
            }
        }

        Ok(session.finish())
    }
}
