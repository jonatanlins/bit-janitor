use crate::core::command::CommandSpec;
use crate::core::error::{CleanerError, Result};
use crate::core::format::{format_bytes, parse_human_size};
use crate::core::types::{OptInKind, RiskLevel};
use serde::Deserialize;
use std::collections::HashSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum ContainerEngine {
    Docker,
    Podman,
}

impl ContainerEngine {
    pub(super) fn program(self) -> &'static str {
        match self {
            Self::Docker => "docker",
            Self::Podman => "podman",
        }
    }

    pub(super) fn display_name(self) -> &'static str {
        match self {
            Self::Docker => "Docker",
            Self::Podman => "Podman",
        }
    }
}

pub(super) struct DfKindMeta {
    pub(super) suffix: &'static str,
    pub(super) label: &'static str,
    pub(super) risk: RiskLevel,
    pub(super) default_selected: bool,
    pub(super) opt_in: Option<OptInKind>,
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ParsedDfEntry {
    pub(super) kind: String,
    pub(super) reclaimable_bytes: u64,
    pub(super) detail: String,
}

fn parse_df_size_value(val: Option<&serde_json::Value>, warnings: &mut Vec<String>) -> u64 {
    match val {
        Some(serde_json::Value::String(s)) => {
            if s.trim().is_empty() {
                return 0;
            }
            match parse_human_size(s) {
                Some(bytes) => bytes,
                None => {
                    warnings.push(format!("Could not parse container df size value `{s}`"));
                    0
                }
            }
        }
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

/// Parses `docker system df --format '{{json .}}'` (NDJSON) or Podman JSON arrays.
pub(super) fn parse_system_df(raw: &str) -> Result<(Vec<ParsedDfEntry>, Vec<String>)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok((Vec::new(), Vec::new()));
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
    let mut warnings = Vec::new();
    for row in rows {
        let reclaimable_bytes = parse_df_size_value(row.reclaimable.as_ref(), &mut warnings);
        let size_label = format_df_size_value(row.size.as_ref());
        let detail = match row.total_count {
            Some(serde_json::Value::String(s)) => format!("total {s}, size {size_label}"),
            Some(serde_json::Value::Number(n)) => format!("total {n}, size {size_label}"),
            _ => format!("size {size_label}"),
        };
        out.push(ParsedDfEntry {
            kind: row.kind,
            reclaimable_bytes,
            detail,
        });
    }
    Ok((out, warnings))
}

pub(super) fn map_kind_to_meta(kind: &str) -> Option<DfKindMeta> {
    let lower = kind.to_ascii_lowercase();
    if lower.contains("image") {
        Some(DfKindMeta {
            suffix: "images",
            label: "Unused images",
            risk: RiskLevel::Moderate,
            default_selected: true,
            opt_in: None,
        })
    } else if lower.contains("container") {
        Some(DfKindMeta {
            suffix: "containers",
            label: "Stopped containers",
            risk: RiskLevel::Moderate,
            default_selected: true,
            opt_in: None,
        })
    } else if lower.contains("build") {
        Some(DfKindMeta {
            suffix: "build_cache",
            label: "Build cache",
            risk: RiskLevel::Moderate,
            default_selected: true,
            opt_in: None,
        })
    } else if lower.contains("volume") {
        Some(DfKindMeta {
            suffix: "volumes",
            label: "Unused local volumes (opt-in)",
            risk: RiskLevel::Caution,
            default_selected: false,
            opt_in: Some(OptInKind::ContainerVolumes),
        })
    } else {
        None
    }
}

pub(super) fn plan_engine_commands(
    engine: ContainerEngine,
    selected_suffixes: &HashSet<&str>,
) -> Vec<(Vec<&'static str>, CommandSpec)> {
    let prog = engine.program();
    let mut cmds = Vec::new();

    // Always prune stopped containers BEFORE unused images so images held only by stopped
    // containers become reclaimable—and avoid `system prune -af`, which would also silently
    // wipe unchecked build cache and custom networks.
    if selected_suffixes.contains("containers") {
        cmds.push((
            vec!["containers"],
            CommandSpec::new(prog, ["container", "prune", "-f"], false),
        ));
    }
    if selected_suffixes.contains("images") {
        cmds.push((
            vec!["images"],
            CommandSpec::new(prog, ["image", "prune", "-af"], false),
        ));
    }
    if selected_suffixes.contains("build_cache") {
        cmds.push((
            vec!["build_cache"],
            CommandSpec::new(prog, ["builder", "prune", "-af"], false),
        ));
    }
    if selected_suffixes.contains("volumes") {
        let args = match engine {
            ContainerEngine::Docker => vec!["volume", "prune", "-af"],
            ContainerEngine::Podman => vec!["volume", "prune", "-f"],
        };
        cmds.push((vec!["volumes"], CommandSpec::new(prog, args, false)));
    }

    cmds
}
