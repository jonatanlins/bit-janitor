use crate::core::command::{CommandRunner, CommandSpec};
use crate::core::error::{CleanerError, Result};
use crate::core::format::{format_bytes, parse_human_size};
use crate::core::session::ModuleCleanSession;
use crate::core::types::{
    CleanContext, CleanReport, CleanerModule, ModuleCategory, OptInKind, RiskLevel, ScanContext,
    ScanItem, ScanReport,
};
use serde::Deserialize;
use std::collections::HashSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum ContainerEngine {
    Docker,
    Podman,
}

impl ContainerEngine {
    fn program(self) -> &'static str {
        match self {
            Self::Docker => "docker",
            Self::Podman => "podman",
        }
    }

    fn display_name(self) -> &'static str {
        match self {
            Self::Docker => "Docker",
            Self::Podman => "Podman",
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct DfRow {
    #[serde(rename = "Type")]
    kind: String,
    #[serde(default)]
    reclaimable: Option<serde_json::Value>,
    #[serde(default)]
    size: Option<serde_json::Value>,
    #[serde(default)]
    total_count: Option<serde_json::Value>,
}

fn parse_df_size_value(val: Option<&serde_json::Value>) -> u64 {
    match val {
        Some(serde_json::Value::String(s)) => parse_human_size(s).unwrap_or(0),
        Some(serde_json::Value::Number(n)) => n
            .as_u64()
            .or_else(|| {
                n.as_f64()
                    .filter(|f| f.is_finite() && *f >= 0.0)
                    .map(|f| f.round() as u64)
            })
            .unwrap_or(0),
        _ => 0,
    }
}

fn format_df_size_value(val: Option<&serde_json::Value>) -> String {
    match val {
        Some(serde_json::Value::String(s)) if !s.trim().is_empty() => s.clone(),
        Some(serde_json::Value::Number(n)) => n
            .as_u64()
            .map(format_bytes)
            .unwrap_or_else(|| n.to_string()),
        _ => "0B".to_string(),
    }
}

/// Cleaner module for Docker and Podman unused images, containers, build cache, and opt-in volumes (`containers`).
#[derive(Debug, Default)]
pub struct ContainersModule;

impl ContainersModule {
    pub fn new() -> Self {
        Self
    }

    /// Parses `docker system df --format '{{json .}}'` (NDJSON) or Podman JSON arrays.
    pub fn parse_system_df(raw: &str) -> Result<Vec<(String, u64, String)>> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(Vec::new());
        }

        let rows: Vec<DfRow> = if trimmed.starts_with('[') {
            serde_json::from_str(trimmed).map_err(|e| {
                CleanerError::ParseError(format!("invalid container df JSON array: {e}"))
            })?
        } else {
            let mut parsed = Vec::new();
            for line in trimmed.lines() {
                let line = line.trim();
                if line.is_empty() {
                    continue;
                }
                let row: DfRow = serde_json::from_str(line).map_err(|e| {
                    CleanerError::ParseError(format!("invalid container df NDJSON line: {e}"))
                })?;
                parsed.push(row);
            }
            parsed
        };

        let mut out = Vec::new();
        for row in rows {
            let reclaimable = parse_df_size_value(row.reclaimable.as_ref());
            let size_label = format_df_size_value(row.size.as_ref());
            let count_note = match row.total_count {
                Some(serde_json::Value::String(s)) => format!("total {s}, size {size_label}"),
                Some(serde_json::Value::Number(n)) => format!("total {n}, size {size_label}"),
                _ => format!("size {size_label}"),
            };
            out.push((row.kind, reclaimable, count_note));
        }
        Ok(out)
    }

    fn map_kind_to_suffix(
        kind: &str,
    ) -> Option<(
        &'static str,
        &'static str,
        RiskLevel,
        bool,
        Option<OptInKind>,
    )> {
        let lower = kind.to_ascii_lowercase();
        if lower.contains("image") {
            Some(("images", "Unused images", RiskLevel::Moderate, true, None))
        } else if lower.contains("container") {
            Some((
                "containers",
                "Stopped containers",
                RiskLevel::Moderate,
                true,
                None,
            ))
        } else if lower.contains("build") {
            Some((
                "build_cache",
                "Build cache",
                RiskLevel::Moderate,
                true,
                None,
            ))
        } else if lower.contains("volume") {
            Some((
                "volumes",
                "Unused local volumes (opt-in)",
                RiskLevel::Caution,
                false,
                Some(OptInKind::ContainerVolumes),
            ))
        } else {
            None
        }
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

        let parsed = match Self::parse_system_df(&output.stdout) {
            Ok(rows) => rows,
            Err(err) => {
                warnings.push(format!(
                    "Failed to parse {} df output: {err}",
                    engine.display_name()
                ));
                return Ok(true);
            }
        };

        for (kind, bytes, detail) in parsed {
            if bytes == 0 {
                continue;
            }
            let Some((suffix, label, risk, default_selected, opt_in)) =
                Self::map_kind_to_suffix(&kind)
            else {
                continue;
            };
            items.push(ScanItem {
                id: format!("containers:{}:{suffix}", engine.program()),
                title: format!("{} {}", engine.display_name(), label),
                description: format!("{kind} ({detail})"),
                path: None,
                size_bytes: bytes,
                size_estimated: true,
                risk_level: risk,
                selected_by_default: default_selected,
                opt_in,
                requires_root: false,
            });
        }

        Ok(true)
    }

    fn plan_engine_commands(
        engine: ContainerEngine,
        selected_suffixes: &HashSet<&str>,
    ) -> Vec<(Vec<&'static str>, CommandSpec)> {
        let prog = engine.program();
        let mut cmds = Vec::new();

        let has_images = selected_suffixes.contains("images");
        let has_containers = selected_suffixes.contains("containers");
        let has_build = selected_suffixes.contains("build_cache");
        let has_volumes = selected_suffixes.contains("volumes");

        // Always prune stopped containers BEFORE unused images so images held only by stopped
        // containers become reclaimable—and avoid `system prune -af`, which would also silently
        // wipe unchecked build cache and custom networks.
        if has_containers {
            cmds.push((
                vec!["containers"],
                CommandSpec::new(prog, ["container", "prune", "-f"], false),
            ));
        }
        if has_images {
            cmds.push((
                vec!["images"],
                CommandSpec::new(prog, ["image", "prune", "-af"], false),
            ));
        }

        if has_build {
            cmds.push((
                vec!["build_cache"],
                CommandSpec::new(prog, ["builder", "prune", "-af"], false),
            ));
        }

        if has_volumes {
            let args = match engine {
                ContainerEngine::Docker => vec!["volume", "prune", "-af"],
                ContainerEngine::Podman => vec!["volume", "prune", "-f"],
            };
            cmds.push((vec!["volumes"], CommandSpec::new(prog, args, false)));
        }

        cmds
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
        ctx.check_cancelled()?;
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

        Ok(ScanReport {
            module_id: self.id().to_string(),
            module_name: self.name().to_string(),
            module_description: self.description().to_string(),
            category: self.category(),
            retention_mode: self.retention_mode(),
            risk_level: self.risk_level(),
            requires_root: self.requires_root(),
            available,
            unavailable_reason,
            items,
            warnings,
        })
    }

    fn clean(&self, ctx: &CleanContext, dry_run: bool) -> Result<CleanReport> {
        let scan_report = self.scan(&ctx.scan)?;
        let mut session = ModuleCleanSession::new(self, ctx, dry_run);

        if !scan_report.available {
            return Ok(session.finish());
        }

        for engine in [ContainerEngine::Docker, ContainerEngine::Podman] {
            let prefix = format!("containers:{}:", engine.program());
            let engine_items: Vec<ScanItem> = scan_report
                .items
                .iter()
                .filter(|item| item.id.starts_with(&prefix) && ctx.is_selected(item))
                .cloned()
                .collect();

            if engine_items.is_empty() {
                continue;
            }

            let suffixes: HashSet<&str> = engine_items
                .iter()
                .filter_map(|item| item.id.strip_prefix(&prefix))
                .collect();

            let planned = Self::plan_engine_commands(engine, &suffixes);
            for (covered_suffixes, spec) in planned {
                let cmd_display = spec.display_command();
                let covered_items: Vec<&ScanItem> = engine_items
                    .iter()
                    .filter(|item| {
                        item.id
                            .strip_prefix(&prefix)
                            .is_some_and(|s| covered_suffixes.contains(&s))
                    })
                    .collect();

                if dry_run {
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
                } else {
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
        }

        Ok(session.finish())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::command::{CommandOutput, MockCommandRunner};
    use std::path::PathBuf;
    use std::sync::Arc;

    #[test]
    fn parses_docker_ndjson_and_keeps_volumes_opt_in() {
        let docker_out = concat!(
            r#"{"Active":"8","Reclaimable":"13.92GB (58%)","Size":"23.94GB","TotalCount":"35","Type":"Images"}"#,
            "\n",
            r#"{"Active":"3","Reclaimable":"8.192kB (0%)","Size":"4.093GB","TotalCount":"8","Type":"Containers"}"#,
            "\n",
            r#"{"Active":"5","Reclaimable":"75.82MB (49%)","Size":"153.2MB","TotalCount":"10","Type":"Local Volumes"}"#,
            "\n",
            r#"{"Active":"0","Reclaimable":"11.6GB","Size":"17.88GB","TotalCount":"226","Type":"Build Cache"}"#,
            "\n"
        );

        let runner = Arc::new(MockCommandRunner::new().on_command(
            "docker",
            &["system", "df", "--format", "{{json .}}"],
            Ok(CommandOutput::ok(docker_out)),
        ));

        let ctx = ScanContext::for_home(runner, PathBuf::from("/tmp"));

        let report = ContainersModule::new().scan(&ctx).expect("scan");
        assert!(report.available);
        assert_eq!(report.items.len(), 4);

        let vol = report
            .items
            .iter()
            .find(|i| i.id == "containers:docker:volumes")
            .unwrap();
        assert_eq!(vol.risk_level, RiskLevel::Caution);
        assert!(!vol.selected_by_default);
        assert_eq!(vol.size_bytes, 75_820_000);
    }

    #[test]
    fn parses_podman_json_array() {
        let podman_out = r#"[
            {"Type":"Images","TotalCount":4,"Active":1,"Size":"2.5GB","Reclaimable":"1.5GB (60%)"},
            {"Type":"Containers","TotalCount":1,"Active":1,"Size":"10MB","Reclaimable":"0B (0%)"}
        ]"#;
        let parsed = ContainersModule::parse_system_df(podman_out).expect("parse podman");
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].0, "Images");
        assert_eq!(parsed[0].1, 1_500_000_000);
        assert_eq!(parsed[1].1, 0);
    }

    #[test]
    fn handles_null_and_numeric_df_fields_and_does_not_overprune_unchecked_build_cache() {
        let numeric_or_null = r#"[
            {"Type":"Images","TotalCount":2,"Size":2048,"Reclaimable":1024},
            {"Type":"Containers","TotalCount":1,"Size":null,"Reclaimable":512},
            {"Type":"Build Cache","TotalCount":5,"Size":"500MB","Reclaimable":"500MB"}
        ]"#;
        let parsed =
            ContainersModule::parse_system_df(numeric_or_null).expect("parse numeric/null");
        assert_eq!(parsed[0].1, 1024);
        assert_eq!(parsed[1].1, 512);

        let runner = Arc::new(MockCommandRunner::new().on_command(
            "docker",
            &["system", "df", "--format", "{{json .}}"],
            Ok(CommandOutput::ok(numeric_or_null)),
        ));
        let scan_ctx = ScanContext::for_home(runner.clone(), PathBuf::from("/tmp"));
        // Select ONLY containers + images, explicitly leaving out build_cache
        let clean_ctx = CleanContext::new(scan_ctx).with_explicit_ids(HashSet::from([
            "containers:docker:containers".to_string(),
            "containers:docker:images".to_string(),
        ]));
        let report = ContainersModule::new()
            .clean(&clean_ctx, false)
            .expect("clean");
        assert!(report.errors.is_empty());

        let prune_cmds: Vec<Vec<String>> = runner
            .recorded_commands()
            .into_iter()
            .filter(|(p, a)| p == "docker" && a.iter().any(|s| s == "prune"))
            .map(|(_, a)| a)
            .collect();
        assert_eq!(
            prune_cmds,
            vec![
                vec!["container", "prune", "-f"],
                vec!["image", "prune", "-af"],
            ],
            "must prune containers before images without touching unchecked build cache or networks"
        );
    }
}
