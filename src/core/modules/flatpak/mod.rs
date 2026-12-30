mod parse;
#[cfg(test)]
mod tests;

use crate::core::command::{CommandOutput, CommandSpec, HostPlatform};
use crate::core::error::{CleanerError, Result};
use crate::core::platform::HostCapabilities;
use crate::core::session::ModuleCleanSession;
use crate::core::types::{
    CleanContext, CleanReport, CleanerModule, ModuleCategory, RiskLevel, ScanContext, ScanItem,
    ScanReport, UnattendedSupport,
};
use parse::FlatpakScope;
use std::collections::HashMap;

/// Cleaner module for unused Flatpak runtimes (`flatpak`).
#[derive(Debug, Default)]
pub struct FlatpakModule;

impl FlatpakModule {
    pub fn new() -> Self {
        Self
    }

    /// Parses `flatpak uninstall [--user|--system] --unused` table output into `(app_id, branch)` pairs.
    ///
    /// Ignores informational pinned-runtime notices and returns empty when nothing unused is listed.
    pub fn parse_flatpak_unused_output(output: &str) -> Vec<(String, String)> {
        parse::parse_flatpak_unused_output(output)
    }

    /// Parses `flatpak list --runtime --columns=application,branch,size` output into `(app_id, branch) -> bytes`.
    pub fn parse_flatpak_runtime_sizes(output: &str) -> HashMap<(String, String), u64> {
        parse::parse_flatpak_runtime_sizes(output)
    }

    fn query_unused_refs(
        ctx: &ScanContext,
        scope: FlatpakScope,
        warnings: &mut Vec<String>,
    ) -> Result<Vec<(String, String)>> {
        // Flatpak provides no `--dry-run` flag for `--unused`; running with `LC_ALL=C` and
        // `Stdio::null()` lists candidates before exiting at the interactive confirmation prompt.
        let out = match ctx
            .runner
            .run_allow_nonzero("flatpak", &["uninstall", scope.flag(), "--unused"])
        {
            Ok(out) => out,
            Err(CleanerError::Cancelled) => return Err(CleanerError::Cancelled),
            Err(err) => {
                warnings.push(format!(
                    "Failed to inspect unused Flatpak ({}) runtimes: {err}",
                    scope.label()
                ));
                return Ok(Vec::new());
            }
        };

        let combined = out.combined();
        let unused_refs = Self::parse_flatpak_unused_output(&combined);
        if unused_refs.is_empty() && !out.success() && !parse::is_prompt_or_empty_output(&combined)
        {
            let snippet = CommandOutput::first_line(&combined);
            warnings.push(format!(
                "Flatpak ({}) check returned status {}: {}",
                scope.label(),
                out.status_code,
                snippet
            ));
        }
        Ok(unused_refs)
    }

    fn query_runtime_sizes(
        ctx: &ScanContext,
        scope: FlatpakScope,
        warnings: &mut Vec<String>,
    ) -> Result<HashMap<(String, String), u64>> {
        match ctx.runner.run_allow_nonzero(
            "flatpak",
            &[
                "list",
                scope.flag(),
                "--runtime",
                "--columns=application,branch,size",
            ],
        ) {
            Ok(list_out) if list_out.success() => {
                Ok(Self::parse_flatpak_runtime_sizes(&list_out.stdout))
            }
            Ok(list_out) => {
                let err_msg = list_out.stderr.trim();
                if !err_msg.is_empty() {
                    warnings.push(format!(
                        "Could not estimate Flatpak ({}) runtime sizes: {err_msg}",
                        scope.label()
                    ));
                }
                Ok(HashMap::new())
            }
            Err(CleanerError::Cancelled) => Err(CleanerError::Cancelled),
            Err(err) => {
                warnings.push(format!(
                    "Could not estimate Flatpak ({}) runtime sizes: {err}",
                    scope.label()
                ));
                Ok(HashMap::new())
            }
        }
    }

    fn scan_scope(
        ctx: &ScanContext,
        scope: FlatpakScope,
        items: &mut Vec<ScanItem>,
        warnings: &mut Vec<String>,
    ) -> Result<()> {
        ctx.cancel.check()?;
        let unused_refs = Self::query_unused_refs(ctx, scope, warnings)?;
        if unused_refs.is_empty() {
            return Ok(());
        }

        let size_map = Self::query_runtime_sizes(ctx, scope, warnings)?;
        let total_bytes = parse::sum_unused_runtime_bytes(&unused_refs, &size_map);

        items.push(
            ScanItem::new(
                scope.item_id(),
                format!(
                    "Unused Flatpak {} runtimes ({})",
                    scope.label(),
                    unused_refs.len()
                ),
                parse::format_ref_sample(&unused_refs),
                total_bytes,
            )
            .with_estimated(true)
            .with_requires_root(scope.requires_root()),
        );
        Ok(())
    }

    fn clean_user_item(
        ctx: &CleanContext,
        item: &ScanItem,
        args: &[&str],
        session: &mut ModuleCleanSession,
    ) -> Result<()> {
        let cmd_display =
            CommandSpec::new("flatpak", args.iter().copied(), false).display_command();
        if session.dry_run() {
            session.record_dry_run(
                item.id.clone(),
                item.title.clone(),
                item.size_bytes,
                true,
                Some(cmd_display.clone()),
                format!("[dry-run] Would execute: {cmd_display}"),
            );
            return Ok(());
        }

        match ctx.scan.runner.run("flatpak", args) {
            Ok(out) => {
                session.record_cleaned(
                    item.id.clone(),
                    item.title.clone(),
                    item.size_bytes,
                    true,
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
                    true,
                    Some(cmd_display),
                    err.to_string(),
                );
                Ok(())
            }
        }
    }
}

impl CleanerModule for FlatpakModule {
    fn id(&self) -> &'static str {
        "flatpak"
    }

    fn name(&self) -> &'static str {
        "Flatpak Unused Runtimes"
    }

    fn short_name(&self) -> &'static str {
        "Flatpak"
    }

    fn description(&self) -> &'static str {
        "Detects and uninstalls unused Flatpak user and system runtimes"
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

    fn unattended_support(&self, _platform: HostPlatform) -> UnattendedSupport {
        UnattendedSupport {
            safe_items: true,
            moderate_items: false,
            has_root_only_items: true,
        }
    }

    fn is_relevant(&self, caps: &HostCapabilities) -> bool {
        caps.platform == HostPlatform::Linux && caps.has_flatpak
    }

    fn scan(&self, ctx: &ScanContext) -> Result<ScanReport> {
        if ctx.platform != HostPlatform::Linux {
            return Ok(ScanReport::unavailable(
                self,
                "Flatpak is only supported on Linux",
                Vec::new(),
            ));
        }
        if !ctx.runner.command_exists("flatpak") {
            return Ok(ScanReport::unavailable(
                self,
                "Flatpak CLI (`flatpak`) is not installed",
                Vec::new(),
            ));
        }

        let mut items = Vec::new();
        let mut warnings = Vec::new();
        Self::scan_scope(ctx, FlatpakScope::User, &mut items, &mut warnings)?;
        Self::scan_scope(ctx, FlatpakScope::System, &mut items, &mut warnings)?;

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
            let Some(scope) = FlatpakScope::from_item_id(&item.id) else {
                continue;
            };

            let args = [
                "uninstall",
                scope.flag(),
                "--unused",
                "-y",
                "--noninteractive",
            ];
            if !scope.requires_root() {
                Self::clean_user_item(ctx, item, &args, &mut session)?;
            } else {
                let spec = CommandSpec::new("flatpak", args, true);
                let cmd_display = spec.display_command();
                let backend = session.privilege_backend();
                session.submit_privileged_item(
                    item,
                    spec,
                    Some(format!(
                        "Queued privileged Flatpak system runtime cleanup ({cmd_display}) for single {backend} batch"
                    )),
                );
            }
        }

        Ok(session.finish())
    }
}
