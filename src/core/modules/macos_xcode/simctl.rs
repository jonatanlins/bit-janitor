use crate::core::command::CommandSpec;
use crate::core::error::{CleanerError, Result};
use crate::core::safety::{canonical_or_normalized, measure_path_bytes_cancellable};
use crate::core::session::ModuleCleanSession;
use crate::core::types::{CleanContext, RiskLevel, ScanContext, ScanItem};
use serde::Deserialize;
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;

#[derive(Deserialize)]
struct SimctlListOutput {
    #[serde(default)]
    devices: HashMap<String, Vec<SimctlDevice>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SimctlDevice {
    #[serde(default)]
    name: String,
    data_path: Option<String>,
}

pub(super) struct SimctlScan {
    pub(super) available: bool,
    pub(super) unavailable_count: usize,
    pub(super) unavailable_bytes: u64,
}

impl SimctlScan {
    pub(super) fn into_scan_item(self) -> Option<ScanItem> {
        if !self.available || self.unavailable_count == 0 {
            return None;
        }
        Some(ScanItem {
            id: "xcode:simulators_unavailable".to_string(),
            title: format!(
                "Unavailable Xcode simulators ({} device(s))",
                self.unavailable_count
            ),
            description:
                "Removes unusable CoreSimulator devices via `xcrun simctl delete unavailable`"
                    .to_string(),
            path: None,
            size_bytes: self.unavailable_bytes,
            size_estimated: true,
            risk_level: RiskLevel::Safe,
            selected_by_default: true,
            opt_in: None,
            requires_root: false,
        })
    }
}

/// Parses `xcrun simctl list devices unavailable -j` JSON into `(device_name, data_path)` entries.
pub(super) fn parse_simctl_unavailable_json(json: &str) -> Result<Vec<(String, Option<PathBuf>)>> {
    let parsed: SimctlListOutput = serde_json::from_str(json)
        .map_err(|e| CleanerError::ParseError(format!("invalid simctl JSON: {e}")))?;

    let mut devices = Vec::new();
    for (_runtime, entries) in parsed.devices {
        for dev in entries {
            let data_path = dev
                .data_path
                .map(|p| p.trim().to_string())
                .filter(|p| !p.is_empty())
                .map(PathBuf::from);
            devices.push((dev.name, data_path));
        }
    }
    Ok(devices)
}

pub(super) fn probe_unavailable_simulators(
    ctx: &ScanContext,
    warnings: &mut Vec<String>,
) -> Result<SimctlScan> {
    let mut scan = SimctlScan {
        available: false,
        unavailable_count: 0,
        unavailable_bytes: 0,
    };
    if !ctx.runner.command_exists("xcrun") {
        return Ok(scan);
    }

    match ctx
        .runner
        .run_allow_nonzero("xcrun", &["simctl", "list", "devices", "unavailable", "-j"])
    {
        Err(CleanerError::Cancelled) => return Err(CleanerError::Cancelled),
        Err(_) => {}
        Ok(out) if out.success() => {
            scan.available = true;
            match parse_simctl_unavailable_json(&out.stdout) {
                Ok(devices) => {
                    scan.unavailable_count = devices.len();
                    scan.unavailable_bytes = measure_simulator_paths(ctx, &devices)?;
                }
                Err(err) => warnings.push(format!("Could not parse `xcrun simctl` output: {err}")),
            }
        }
        Ok(out) => {
            let combined = format!("{}\n{}", out.stdout, out.stderr);
            if !is_clt_only_message(&combined) && !combined.trim().is_empty() {
                warnings.push(format!(
                    "Could not inspect Xcode simulators: {}",
                    combined.lines().next().unwrap_or("").trim()
                ));
            }
        }
    }

    Ok(scan)
}

fn measure_simulator_paths(
    ctx: &ScanContext,
    devices: &[(String, Option<PathBuf>)],
) -> Result<u64> {
    let mut total_bytes = 0u64;
    let mut seen_paths = Vec::new();
    for (_, data_path) in devices {
        ctx.check_cancelled()?;
        if let Some(path) = data_path
            && fs::symlink_metadata(path).is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
        {
            let canon = canonical_or_normalized(path);
            if !seen_paths.contains(&canon) {
                seen_paths.push(canon);
                total_bytes =
                    total_bytes.saturating_add(measure_path_bytes_cancellable(path, &ctx.cancel)?);
            }
        }
    }
    Ok(total_bytes)
}

fn is_clt_only_message(combined: &str) -> bool {
    let lower = combined.to_ascii_lowercase();
    lower.contains("unable to find utility")
        || lower.contains("not a developer tool")
        || lower.contains("requires xcode")
}

pub(super) fn clean_unavailable_simulators(
    ctx: &CleanContext,
    item: &ScanItem,
    session: &mut ModuleCleanSession,
) -> Result<()> {
    let spec = CommandSpec::new("xcrun", ["simctl", "delete", "unavailable"], false);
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
        return Ok(());
    }

    match ctx
        .scan
        .runner
        .run("xcrun", &["simctl", "delete", "unavailable"])
    {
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
