mod targets;
#[cfg(test)]
mod tests;

use crate::core::command::{CommandSpec, HostPlatform};
use crate::core::error::Result;
use crate::core::safety::{
    measure_path_bytes, measure_path_bytes_cancellable, safe_remove_user_dir_contents,
};
use crate::core::session::ModuleCleanSession;
use crate::core::types::{
    CleanContext, CleanReport, CleanerModule, ModuleCategory, RiskLevel, ScanContext, ScanItem,
    ScanReport,
};
use std::path::PathBuf;
use targets::{CACHE_TARGETS, CacheTarget, find_target, resolve_target_dirs};

struct TargetClean<'a> {
    item: &'a ScanItem,
    dirs: &'a [PathBuf],
}

/// Cleaner module for user & developer caches (`dev_caches`).
#[derive(Debug, Default)]
pub struct DevCachesModule;

impl DevCachesModule {
    pub fn new() -> Self {
        Self
    }

    fn platform_description(platform: HostPlatform) -> &'static str {
        match platform {
            HostPlatform::Linux => {
                "Clears Nix evaluation, thumbnail, uv, npm, pnpm, Yarn, Cargo, Go, and pip caches safely"
            }
            HostPlatform::MacOs => {
                "Clears Nix evaluation, uv, npm, pnpm, Yarn, Cargo, Go, and pip caches safely"
            }
        }
    }

    fn resolve_native_cmd<'a>(
        ctx: &ScanContext,
        target: &'a CacheTarget,
    ) -> Option<(&'a str, &'a [&'static str])> {
        let (programs, args) = target.native_cmd?;
        programs
            .iter()
            .copied()
            .find(|prog| ctx.runner.command_exists(prog))
            .map(|prog| (prog, args))
    }

    fn clean_via_native_cmd(
        ctx: &CleanContext,
        target: &TargetClean<'_>,
        cmd: (&str, &[&str]),
        session: &mut ModuleCleanSession,
    ) {
        let (prog, args) = cmd;
        let item = target.item;
        let spec = CommandSpec::new(prog, args.iter().copied(), false);
        let cmd_display = spec.display_command();

        if session.dry_run() {
            session.record_dry_run(
                item.id.clone(),
                item.title.clone(),
                item.size_bytes,
                true,
                Some(cmd_display.clone()),
                format!("[dry-run] Would execute: {cmd_display}"),
            );
            return;
        }

        match ctx.scan.runner.run(prog, args) {
            Ok(out) => {
                let remaining: u64 = target
                    .dirs
                    .iter()
                    .fold(0u64, |acc, d| acc.saturating_add(measure_path_bytes(d)));
                let freed = item.size_bytes.saturating_sub(remaining);
                session.record_cleaned(
                    item.id.clone(),
                    item.title.clone(),
                    freed,
                    false,
                    Some(cmd_display.clone()),
                    format!("Executed: {cmd_display}"),
                );
                if !out.stdout.trim().is_empty() {
                    session.log(out.stdout.trim().to_string());
                }
            }
            Err(err) => {
                session.record_failed(
                    item.id.clone(),
                    item.title.clone(),
                    false,
                    Some(cmd_display),
                    err.to_string(),
                );
            }
        }
    }

    fn clean_via_dir_removal(
        ctx: &CleanContext,
        target: &TargetClean<'_>,
        session: &mut ModuleCleanSession,
    ) {
        let item = target.item;
        let dir_list = target
            .dirs
            .iter()
            .map(|d| d.display().to_string())
            .collect::<Vec<_>>()
            .join(", ");
        let cmd_note = format!("clear contents of {dir_list}");

        if session.dry_run() {
            session.record_dry_run(
                item.id.clone(),
                item.title.clone(),
                item.size_bytes,
                false,
                Some(cmd_note.clone()),
                format!("[dry-run] Would {cmd_note}"),
            );
            return;
        }

        let mut dir_freed = 0u64;
        let mut dir_errors = Vec::new();
        for d in target.dirs {
            match safe_remove_user_dir_contents(d, &ctx.scan.paths.home_dir) {
                Ok(n) => dir_freed = dir_freed.saturating_add(n),
                Err(err) => dir_errors.push(err.to_string()),
            }
        }

        if !dir_errors.is_empty() {
            session.record_failed_with_bytes(
                item.id.clone(),
                item.title.clone(),
                dir_freed,
                false,
                Some(cmd_note),
                dir_errors.join("; "),
            );
        } else {
            session.record_cleaned(
                item.id.clone(),
                item.title.clone(),
                dir_freed,
                false,
                Some(cmd_note),
                format!("Cleared: {dir_list}"),
            );
        }
    }
}

impl CleanerModule for DevCachesModule {
    fn id(&self) -> &'static str {
        "dev_caches"
    }

    fn name(&self) -> &'static str {
        "Developer & User Caches"
    }

    fn short_name(&self) -> &'static str {
        "Dev Caches"
    }

    fn description(&self) -> &'static str {
        Self::platform_description(HostPlatform::current())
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

    fn scan(&self, ctx: &ScanContext) -> Result<ScanReport> {
        let mut items = Vec::new();
        let mut warnings = Vec::new();

        for target in CACHE_TARGETS {
            ctx.check_cancelled()?;
            let dirs = resolve_target_dirs(ctx, target, &mut warnings);
            if dirs.is_empty() {
                continue;
            }
            let mut total_size = 0u64;
            for d in &dirs {
                total_size =
                    total_size.saturating_add(measure_path_bytes_cancellable(d, &ctx.cancel)?);
            }
            if total_size == 0 {
                continue;
            }

            items.push(ScanItem {
                id: format!("dev_caches:{}", target.id_suffix),
                title: target.title.to_string(),
                description: target.description.to_string(),
                path: dirs.first().cloned(),
                size_bytes: total_size,
                size_estimated: false,
                risk_level: RiskLevel::Safe,
                selected_by_default: true,
                opt_in: None,
                requires_root: false,
            });
        }

        let mut report = ScanReport::for_module(self, true, None, items, warnings);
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
            let Some(suffix) = item.id.strip_prefix("dev_caches:") else {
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

            let clean_target = TargetClean { item, dirs: &dirs };
            if let Some(cmd) = Self::resolve_native_cmd(&ctx.scan, target) {
                Self::clean_via_native_cmd(ctx, &clean_target, cmd, &mut session);
            } else {
                Self::clean_via_dir_removal(ctx, &clean_target, &mut session);
            }
        }

        Ok(session.finish())
    }
}
