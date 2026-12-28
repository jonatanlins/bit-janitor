mod df;
#[cfg(test)]
mod tests;

use crate::core::command::{CommandRunner, CommandSpec};
use crate::core::error::{CleanerError, Result};
use crate::core::session::ModuleCleanSession;
use crate::core::types::{
    CleanContext, CleanReport, CleanerModule, ModuleCategory, RiskLevel, ScanContext, ScanItem,
    ScanReport,
};
use df::{ContainerEngine, map_kind_to_meta, plan_engine_commands};
use std::collections::HashSet;

/// Cleaner module for Docker and Podman unused images, containers, build cache, and opt-in volumes (`containers`).
#[derive(Debug, Default)]
pub struct ContainersModule;

impl ContainersModule {
    pub fn new() -> Self {
        Self
    }

    /// Parses `docker system df --format '{{json .}}'` (NDJSON) or Podman JSON arrays.
    pub fn parse_system_df(raw: &str) -> Result<Vec<(String, u64, String)>> {
        let (rows, _) = df::parse_system_df(raw)?;
        Ok(rows
            .into_iter()
            .map(|r| (r.kind, r.reclaimable_bytes, r.detail))
            .collect())
    }

    fn scan_engine(
        runner: &dyn CommandRunner,
        engine: ContainerEngine,
        items: &mut Vec<ScanItem>,
        warnings: &mut Vec<String>,
    ) -> Result<bool> {
        if !runner.command_exists(engine.program()) {
            return Ok(false);
        }

        let output = match runner.run(
            engine.program(),
            &["system", "df", "--format", "{{json .}}"],
        ) {
            Ok(out) => out,
            Err(CleanerError::Cancelled) => return Err(CleanerError::Cancelled),
            Err(err) => {
                warnings.push(format!(
                    "{} is installed but daemon is unreachable: {err}",
                    engine.display_name()
                ));
                return Ok(false);
            }
        };

        let (parsed, parse_warnings) = match df::parse_system_df(&output.stdout) {
            Ok(res) => res,
            Err(err) => {
                warnings.push(format!(
                    "Failed to parse {} df output: {err}",
                    engine.display_name()
                ));
                return Ok(true);
            }
        };
        warnings.extend(parse_warnings);

        for entry in parsed {
            if entry.reclaimable_bytes == 0 {
                continue;
            }
            let Some(meta) = map_kind_to_meta(&entry.kind) else {
                continue;
            };
            let mut item = ScanItem::new(
                format!("containers:{}:{}", engine.program(), meta.suffix),
                format!("{} {}", engine.display_name(), meta.label),
                format!("{} ({})", entry.kind, entry.detail),
                entry.reclaimable_bytes,
            )
            .with_estimated(true)
            .with_risk(meta.risk)
            .with_selected_by_default(meta.default_selected);
            if let Some(opt_in) = meta.opt_in {
                item = item.with_opt_in(opt_in);
            }
            items.push(item);
        }

        Ok(true)
    }

    fn clean_engine(
        ctx: &CleanContext,
        engine: ContainerEngine,
        items: &[ScanItem],
        session: &mut ModuleCleanSession,
    ) {
        let prefix = format!("containers:{}:", engine.program());
        let engine_items: Vec<ScanItem> = items
            .iter()
            .filter(|item| item.id.starts_with(&prefix) && ctx.is_selected(item))
            .cloned()
            .collect();

        if engine_items.is_empty() {
            return;
        }

        let suffixes: HashSet<&str> = engine_items
            .iter()
            .filter_map(|item| item.id.strip_prefix(&prefix))
            .collect();

        for (covered_suffixes, spec) in plan_engine_commands(engine, &suffixes) {
            let covered_items: Vec<&ScanItem> = engine_items
                .iter()
                .filter(|item| {
                    item.id
                        .strip_prefix(&prefix)
                        .is_some_and(|s| covered_suffixes.contains(&s))
                })
                .collect();
            Self::execute_prune_spec(ctx, &spec, &covered_items, session);
        }
    }

    fn execute_prune_spec(
        ctx: &CleanContext,
        spec: &CommandSpec,
        covered_items: &[&ScanItem],
        session: &mut ModuleCleanSession,
    ) {
        let cmd_display = spec.display_command();
        if session.dry_run() {
            session.log(format!("[dry-run] Would execute: {cmd_display}"));
            for item in covered_items {
                session.record_dry_run(
                    item.id.clone(),
                    item.title.clone(),
                    item.size_bytes,
                    true,
                    Some(cmd_display.clone()),
                    format!("[dry-run] Would prune {}", item.title),
                );
            }
            return;
        }

        let arg_refs: Vec<&str> = spec.args.iter().map(String::as_str).collect();
        match ctx.scan.runner.run(&spec.program, &arg_refs) {
            Ok(out) => {
                session.log(format!("Executed: {cmd_display}"));
                if !out.stdout.trim().is_empty() {
                    session.log(out.stdout.trim().to_string());
                }
                for item in covered_items {
                    session.record_cleaned(
                        item.id.clone(),
                        item.title.clone(),
                        item.size_bytes,
                        true,
                        Some(cmd_display.clone()),
                        format!("Pruned {}", item.title),
                    );
                }
            }
            Err(err) => {
                let msg = err.to_string();
                for item in covered_items {
                    session.record_failed(
                        item.id.clone(),
                        item.title.clone(),
                        true,
                        Some(cmd_display.clone()),
                        msg.clone(),
                    );
                }
            }
        }
    }
}

impl CleanerModule for ContainersModule {
    fn id(&self) -> &'static str {
        "containers"
    }

    fn name(&self) -> &'static str {
        "Containers (Docker / Podman)"
    }

    fn short_name(&self) -> &'static str {
        "Containers"
    }

    fn description(&self) -> &'static str {
        "Reclaims space from unused container images, stopped containers, build cache, and optional volumes"
    }

    fn category(&self) -> ModuleCategory {
        ModuleCategory::Developer
    }

    fn risk_level(&self) -> RiskLevel {
        RiskLevel::Moderate
    }

    fn requires_root(&self) -> bool {
        false
    }

    fn scan(&self, ctx: &ScanContext) -> Result<ScanReport> {
        let mut items = Vec::new();
        let mut warnings = Vec::new();

        let docker_active = Self::scan_engine(
            ctx.runner.as_ref(),
            ContainerEngine::Docker,
            &mut items,
            &mut warnings,
        )?;
        ctx.cancel.check()?;
        let podman_active = Self::scan_engine(
            ctx.runner.as_ref(),
            ContainerEngine::Podman,
            &mut items,
            &mut warnings,
        )?;

        let available = docker_active || podman_active;
        let unavailable_reason = if available {
            None
        } else if warnings.is_empty() {
            Some("Neither Docker nor Podman is installed".to_string())
        } else {
            Some(warnings.join("; "))
        };

        Ok(ScanReport::for_module(
            self,
            available,
            unavailable_reason,
            items,
            warnings,
        ))
    }

    fn clean(&self, ctx: &CleanContext, dry_run: bool) -> Result<CleanReport> {
        let (scan_report, mut session) = ModuleCleanSession::start(self, ctx, dry_run)?;

        if !scan_report.available {
            return Ok(session.finish());
        }

        for engine in [ContainerEngine::Docker, ContainerEngine::Podman] {
            Self::clean_engine(ctx, engine, &scan_report.items, &mut session);
        }

        Ok(session.finish())
    }
}
