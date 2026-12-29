mod parse;
#[cfg(test)]
mod tests;

use crate::core::command::{CommandOutput, CommandSpec, HostPlatform};
use crate::core::error::{CleanerError, Result};
use crate::core::platform::HostCapabilities;
use crate::core::safety::{inspect_user_clean_dir_opt, safe_remove_user_dir_contents};
use crate::core::session::ModuleCleanSession;
use crate::core::types::{
    CleanContext, CleanReport, CleanerModule, ModuleCategory, RiskLevel, ScanContext, ScanItem,
    ScanReport,
};

/// Cleaner module for macOS Homebrew cache and outdated formulae/casks (`homebrew`).
#[derive(Debug, Default)]
pub struct HomebrewModule;

impl HomebrewModule {
    pub fn new() -> Self {
        Self
    }

    /// Parses `brew cleanup -s -n` dry-run output into `(candidate_count, freed_bytes)`.
    pub fn parse_brew_cleanup_dry_run(output: &str) -> (usize, u64) {
        parse::parse_brew_cleanup_dry_run(output)
    }

    fn inspect_cache_dir(ctx: &ScanContext, warnings: &mut Vec<String>) -> Result<(bool, u64)> {
        Ok(inspect_user_clean_dir_opt(
            &ctx.paths.homebrew_cache_dir,
            &ctx.paths.home_dir,
            "Homebrew cache",
            |_| false,
            &ctx.cancel,
            warnings,
        )?
        .map_or((false, 0), |info| (true, info.bytes)))
    }

    fn query_brew_dry_run(ctx: &ScanContext, warnings: &mut Vec<String>) -> Result<(usize, u64)> {
        match ctx
            .runner
            .run_allow_nonzero("brew", &["cleanup", "-s", "-n"])
        {
            Ok(out) => {
                let combined = out.combined();
                if out.success() {
                    Ok(Self::parse_brew_cleanup_dry_run(&combined))
                } else {
                    if !combined.trim().is_empty() {
                        warnings.push(format!(
                            "Homebrew dry-run check returned status {}: {}",
                            out.status_code,
                            CommandOutput::first_line(&combined)
                        ));
                    }
                    Ok((0, 0))
                }
            }
            Err(CleanerError::Cancelled) => Err(CleanerError::Cancelled),
            Err(err) => {
                warnings.push(format!("Failed to inspect Homebrew cleanup state: {err}"));
                Ok((0, 0))
            }
        }
    }

    fn clean_brew_cli_item(
        ctx: &CleanContext,
        item: &ScanItem,
        session: &mut ModuleCleanSession,
    ) -> Result<()> {
        let spec = CommandSpec::new("brew", ["cleanup", "-s"], false);
        let cmd_display = spec.display_command();
        if session.dry_run() {
            session.record_dry_run(
                item.id.clone(),
                item.title.clone(),
                item.size_bytes,
                item.size_estimated,
                Some(cmd_display.clone()),
                format!("[dry-run] Would execute: {cmd_display}"),
            );
            return Ok(());
        }

        let mut before_warnings = Vec::new();
        let (before_valid, before_bytes) =
            Self::inspect_cache_dir(&ctx.scan, &mut before_warnings)?;
        for w in before_warnings {
            session.log(w);
        }

        match ctx.scan.runner.run("brew", &["cleanup", "-s"]) {
            Ok(out) => {
                let mut after_warnings = Vec::new();
                let (after_valid, remaining) =
                    Self::inspect_cache_dir(&ctx.scan, &mut after_warnings)?;
                for w in after_warnings {
                    session.log(w);
                }

                let combined = out.combined();
                let (reported, estimated) = parse::parse_freed_line(&combined).map_or_else(
                    || {
                        if before_valid && after_valid {
                            (before_bytes.saturating_sub(remaining), false)
                        } else {
                            (0, true)
                        }
                    },
                    |parsed| (parsed, true),
                );
                session.record_cleaned(
                    item.id.clone(),
                    item.title.clone(),
                    reported,
                    estimated,
                    Some(cmd_display.clone()),
                    format!("Executed: {cmd_display}"),
                );
                if !out.stdout.trim().is_empty() {
                    session.log(out.stdout.trim().to_string());
                }
                Ok(())
            }
            Err(CleanerError::Cancelled) => Err(CleanerError::Cancelled),
            Err(err) => {
                session.record_failed(
                    item.id.clone(),
                    item.title.clone(),
                    item.size_estimated,
                    Some(cmd_display),
                    err.to_string(),
                );
                Ok(())
            }
        }
    }

    fn clean_cache_dir_item(ctx: &CleanContext, item: &ScanItem, session: &mut ModuleCleanSession) {
        let dir = &ctx.scan.paths.homebrew_cache_dir;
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

impl CleanerModule for HomebrewModule {
    fn id(&self) -> &'static str {
        "homebrew"
    }

    fn name(&self) -> &'static str {
        "Homebrew Cache & Cleanup"
    }

    fn short_name(&self) -> &'static str {
        "Homebrew"
    }

    fn description(&self) -> &'static str {
        "Removes outdated Homebrew formula downloads, cask installers, and orphaned cache files"
    }

    fn category(&self) -> ModuleCategory {
        ModuleCategory::PackageManager
    }

    fn risk_level(&self) -> RiskLevel {
        RiskLevel::Safe
    }

    fn requires_root(&self) -> bool {
        false
    }

    fn is_relevant(&self, caps: &HostCapabilities) -> bool {
        caps.platform == HostPlatform::MacOs && caps.has_homebrew
    }

    fn scan(&self, ctx: &ScanContext) -> Result<ScanReport> {
        if ctx.platform != HostPlatform::MacOs {
            return Ok(ScanReport::unavailable(
                self,
                "Homebrew module is only enabled on macOS",
                Vec::new(),
            ));
        }

        let has_brew = ctx.runner.command_exists("brew");
        let mut warnings = Vec::new();
        let (cache_valid, cache_bytes) = Self::inspect_cache_dir(ctx, &mut warnings)?;

        if !has_brew && !cache_valid && warnings.is_empty() {
            return Ok(ScanReport::unavailable(
                self,
                "Homebrew (`brew`) is not installed",
                Vec::new(),
            ));
        }

        let mut items = Vec::new();
        if has_brew {
            let dry_info = Self::query_brew_dry_run(ctx, &mut warnings)?;
            if let Some(item) = parse::build_brew_cleanup_item(
                &ctx.paths.homebrew_cache_dir,
                dry_info,
                (cache_valid, cache_bytes),
            ) {
                items.push(item);
            }
        } else if cache_valid && cache_bytes > 0 {
            items.push(
                ScanItem::new(
                    "homebrew:cache_dir",
                    "Homebrew download cache directory",
                    format!(
                        "Cached bottles and downloads in {} (preserves installed formulae/casks)",
                        ctx.paths.homebrew_cache_dir.display()
                    ),
                    cache_bytes,
                )
                .with_path(ctx.paths.homebrew_cache_dir.clone()),
            );
        }

        Ok(ScanReport::for_module(self, true, None, items, warnings))
    }

    fn clean(&self, ctx: &CleanContext, dry_run: bool) -> Result<CleanReport> {
        let (scan_report, mut session) = ModuleCleanSession::start(self, ctx, dry_run)?;

        if !scan_report.available {
            return Ok(session.finish());
        }

        for item in &scan_report.items {
            ctx.scan.cancel.check()?;
            if !ctx.is_selected(item) {
                continue;
            }
            match item.id.as_str() {
                "homebrew:cleanup" => Self::clean_brew_cli_item(ctx, item, &mut session)?,
                "homebrew:cache_dir" => Self::clean_cache_dir_item(ctx, item, &mut session),
                _ => {}
            }
        }

        Ok(session.finish())
    }
}
