use crate::core::command::{CommandOutput, CommandSpec};
use crate::core::error::{CleanerError, Result};
use crate::core::safety::{canonical_or_normalized, measure_path_bytes_cancellable};
use crate::core::session::ModuleCleanSession;
use crate::core::types::{CleanContext, ScanContext, ScanItem};
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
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
    pub(super) measured_dir_count: usize,
    pub(super) unavailable_bytes: u64,
    pub(super) device_paths: Vec<PathBuf>,
}

impl SimctlScan {
    pub(super) fn into_scan_item(self) -> Option<ScanItem> {
        if !self.available || self.unavailable_count == 0 {
            return None;
        }
        let desc = if self.measured_dir_count < self.unavailable_count {
            format!(
                "Removes unusable CoreSimulator devices via `xcrun simctl delete unavailable` ({} of {} with on-disk data measured)",
                self.measured_dir_count, self.unavailable_count
            )
        } else {
            "Removes unusable CoreSimulator devices via `xcrun simctl delete unavailable`"
                .to_string()
        };
        Some(
            ScanItem::new(
                "xcode:simulators_unavailable",
                format!(
                    "Unavailable Xcode simulators ({} device(s))",
                    self.unavailable_count
                ),
                desc,
                self.unavailable_bytes,
            )
            .with_estimated(true),
        )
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
        measured_dir_count: 0,
        unavailable_bytes: 0,
        device_paths: Vec::new(),
    };
    if !ctx.runner.command_exists("xcrun") {
        return Ok(scan);
    }

    match ctx
        .runner
        .run_allow_nonzero("xcrun", &["simctl", "list", "devices", "unavailable", "-j"])
    {
        Err(CleanerError::Cancelled) => return Err(CleanerError::Cancelled),
        Err(err) => {
            warnings.push(format!("Could not run `xcrun simctl`: {err}"));
        }
        Ok(out) if out.success() => {
            scan.available = true;
            match parse_simctl_unavailable_json(&out.stdout) {
                Ok(devices) => {
                    scan.unavailable_count = devices.len();
                    let (paths, bytes) = collect_and_measure_simulator_paths(ctx, &devices)?;
                    scan.measured_dir_count = paths.len();
                    scan.device_paths = paths;
                    scan.unavailable_bytes = bytes;
                }
                Err(err) => warnings.push(format!("Could not parse `xcrun simctl` output: {err}")),
            }
        }
        Ok(out) => {
            let combined = out.combined();
            if !is_clt_only_message(&combined) && !combined.trim().is_empty() {
                warnings.push(format!(
                    "Could not inspect Xcode simulators: {}",
                    CommandOutput::first_line(&combined)
                ));
            }
        }
    }

    Ok(scan)
}

fn collect_and_measure_simulator_paths(
    ctx: &ScanContext,
    devices: &[(String, Option<PathBuf>)],
) -> Result<(Vec<PathBuf>, u64)> {
    let mut total_bytes = 0u64;
    let mut seen_paths = HashSet::new();
    let mut unique_paths = Vec::new();
    for (_, data_path) in devices {
        ctx.cancel.check()?;
        if let Some(path) = data_path
            && fs::symlink_metadata(path).is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
        {
            let canon = canonical_or_normalized(path);
            if seen_paths.insert(canon) {
                total_bytes =
                    total_bytes.saturating_add(measure_path_bytes_cancellable(path, &ctx.cancel)?);
                unique_paths.push(path.clone());
            }
        }
    }
    Ok((unique_paths, total_bytes))
}

fn measure_paths_remaining(ctx: &ScanContext, paths: &[PathBuf]) -> Result<u64> {
    let mut remaining = 0u64;
    for path in paths {
        ctx.cancel.check()?;
        if fs::symlink_metadata(path).is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir()) {
            remaining =
                remaining.saturating_add(measure_path_bytes_cancellable(path, &ctx.cancel)?);
        }
    }
    Ok(remaining)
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

    let mut probe_warnings = Vec::new();
    let pre_scan = probe_unavailable_simulators(&ctx.scan, &mut probe_warnings)?;
    for w in probe_warnings {
        session.log(w);
    }

    match ctx
        .scan
        .runner
        .run("xcrun", &["simctl", "delete", "unavailable"])
    {
        Ok(out) => {
            let remaining = measure_paths_remaining(&ctx.scan, &pre_scan.device_paths)?;
            let freed = pre_scan.unavailable_bytes.saturating_sub(remaining);
            session.record_cleaned(
                item.id.clone(),
                item.title.clone(),
                freed,
                !pre_scan.device_paths.is_empty(),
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
