use crate::core::command::{CommandSpec, HostPlatform};
use crate::core::error::{CleanerError, Result};
use crate::core::safety::{
    assert_safe_user_clean_dir, canonical_or_normalized, measure_path_bytes,
    safe_remove_dir_contents,
};
use crate::core::types::{
    ActionStatus, CleanActionResult, CleanContext, CleanReport, CleanerModule, ModuleCategory,
    RiskLevel, ScanContext, ScanItem, ScanReport,
};
use serde::Deserialize;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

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

/// Cleaner module for macOS Xcode DerivedData, Archives (opt-in), and unavailable simulators (`xcode`).
#[derive(Debug, Default)]
pub struct XcodeModule;

impl XcodeModule {
    pub fn new() -> Self {
        Self
    }

    /// Parses `xcrun simctl list devices unavailable -j` JSON into `(device_name, data_path)` entries.
    pub fn parse_simctl_unavailable_json(json: &str) -> Result<Vec<(String, Option<PathBuf>)>> {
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

    fn inspect_xcode_subdir(
        dir: &Path,
        home_dir: &Path,
        label: &str,
        warnings: &mut Vec<String>,
    ) -> Option<u64> {
        match fs::symlink_metadata(dir) {
            Ok(meta) if meta.file_type().is_symlink() => {
                warnings.push(format!(
                    "Skipping Xcode {label} directory {} because it is a symlink",
                    dir.display()
                ));
                None
            }
            Ok(meta) if meta.is_dir() => {
                if let Err(err) = assert_safe_user_clean_dir(dir, home_dir) {
                    warnings.push(format!(
                        "Skipped unsafe Xcode {label} directory {}: {err}",
                        dir.display()
                    ));
                    None
                } else {
                    Some(measure_path_bytes(dir))
                }
            }
            _ => None,
        }
    }

    fn scan_report(
        &self,
        available: bool,
        unavailable_reason: Option<String>,
        items: Vec<ScanItem>,
        warnings: Vec<String>,
    ) -> ScanReport {
        ScanReport {
            module_id: self.id().to_string(),
            module_name: self.name().to_string(),
            module_description: self.description().to_string(),
            category: self.category(),
            retention_mode: self.retention_mode(),
            risk_level: self.risk_level(),
            requires_root: false,
            available,
            unavailable_reason,
            items,
            warnings,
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

    fn scan(&self, ctx: &ScanContext) -> Result<ScanReport> {
        if ctx.platform != HostPlatform::MacOs {
            return Ok(self.scan_report(
                false,
                Some("Xcode cleaner is only available on macOS".to_string()),
                Vec::new(),
                Vec::new(),
            ));
        }

        let mut warnings = Vec::new();
        let xcode_root = ctx.home_dir.join("Library/Developer/Xcode");
        let xcode_root_exists = match fs::symlink_metadata(&xcode_root) {
            Ok(meta) if meta.file_type().is_symlink() => {
                warnings.push(format!(
                    "Skipping {} because it is a symlink",
                    xcode_root.display()
                ));
                false
            }
            Ok(meta) if meta.is_dir() => true,
            _ => false,
        };

        let mut simctl_available = false;
        let mut unavailable_sim_count = 0usize;
        let mut unavailable_sim_bytes = 0u64;

        if ctx.runner.command_exists("xcrun")
            && let Ok(out) = ctx
                .runner
                .run_allow_nonzero("xcrun", &["simctl", "list", "devices", "unavailable", "-j"])
        {
            if out.success() {
                simctl_available = true;
                match Self::parse_simctl_unavailable_json(&out.stdout) {
                    Ok(devices) => {
                        unavailable_sim_count = devices.len();
                        let mut seen_paths = Vec::new();
                        for (_, data_path) in devices {
                            if let Some(path) = data_path
                                && fs::symlink_metadata(&path)
                                    .is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
                            {
                                let canon = canonical_or_normalized(&path);
                                if !seen_paths.contains(&canon) {
                                    seen_paths.push(canon);
                                    unavailable_sim_bytes = unavailable_sim_bytes
                                        .saturating_add(measure_path_bytes(&path));
                                }
                            }
                        }
                    }
                    Err(err) => {
                        warnings.push(format!("Could not parse `xcrun simctl` output: {err}"))
                    }
                }
            } else {
                let combined = format!("{}\n{}", out.stdout, out.stderr);
                let lower = combined.to_ascii_lowercase();
                let is_clt_only = lower.contains("unable to find utility")
                    || lower.contains("not a developer tool")
                    || lower.contains("requires xcode");
                if !is_clt_only && !combined.trim().is_empty() {
                    warnings.push(format!(
                        "Could not inspect Xcode simulators: {}",
                        combined.lines().next().unwrap_or("").trim()
                    ));
                }
            }
        }

        if !xcode_root_exists && !simctl_available {
            return Ok(self.scan_report(
                false,
                Some(
                    "Xcode is not installed (~/Library/Developer/Xcode and simctl unavailable)"
                        .to_string(),
                ),
                Vec::new(),
                warnings,
            ));
        }

        let mut items = Vec::new();

        if xcode_root_exists {
            let derived = xcode_root.join("DerivedData");
            if let Some(bytes) =
                Self::inspect_xcode_subdir(&derived, &ctx.home_dir, "DerivedData", &mut warnings)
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
                    requires_root: false,
                });
            }

            let archives = xcode_root.join("Archives");
            if let Some(bytes) =
                Self::inspect_xcode_subdir(&archives, &ctx.home_dir, "Archives", &mut warnings)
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
                    requires_root: false,
                });
            }
        }

        if simctl_available && unavailable_sim_count > 0 {
            items.push(ScanItem {
                id: "xcode:simulators_unavailable".to_string(),
                title: format!("Unavailable Xcode simulators ({unavailable_sim_count} device(s))"),
                description:
                    "Removes unusable CoreSimulator devices via `xcrun simctl delete unavailable`"
                        .to_string(),
                path: None,
                size_bytes: unavailable_sim_bytes,
                size_estimated: true,
                risk_level: RiskLevel::Safe,
                selected_by_default: true,
                requires_root: false,
            });
        }

        Ok(self.scan_report(true, None, items, warnings))
    }

    fn clean(&self, ctx: &CleanContext, dry_run: bool) -> Result<CleanReport> {
        let scan_report = self.scan(&ctx.scan)?;
        let mut actions = Vec::new();
        let mut logs = Vec::new();
        let mut errors = Vec::new();
        let mut bytes_reclaimed = 0u64;

        if !scan_report.available {
            return Ok(CleanReport {
                module_id: self.id().to_string(),
                module_name: self.name().to_string(),
                dry_run,
                actions,
                bytes_reclaimed,
                logs,
                errors,
            });
        }

        for item in &scan_report.items {
            if !ctx.is_selected(item) {
                continue;
            }
            match item.id.as_str() {
                "xcode:derived_data" | "xcode:archives" => {
                    let Some(dir) = &item.path else {
                        continue;
                    };
                    let note = format!("clear contents of {}", dir.display());
                    if dry_run {
                        logs.push(format!("[dry-run] Would {note}"));
                        bytes_reclaimed = bytes_reclaimed.saturating_add(item.size_bytes);
                        actions.push(CleanActionResult {
                            item_id: item.id.clone(),
                            description: item.title.clone(),
                            bytes_reclaimed: item.size_bytes,
                            bytes_estimated: false,
                            command: Some(note),
                            status: ActionStatus::DryRun,
                        });
                    } else {
                        let check = fs::symlink_metadata(dir)
                            .map_err(|e| CleanerError::io(dir, e))
                            .and_then(|meta| {
                                if meta.file_type().is_symlink() {
                                    Err(CleanerError::UnsafePath {
                                        path: dir.clone(),
                                        reason: "refusing to clear symlinked Xcode directory"
                                            .to_string(),
                                    })
                                } else {
                                    assert_safe_user_clean_dir(dir, &ctx.scan.home_dir)
                                }
                            });
                        match check.and_then(|()| safe_remove_dir_contents(dir)) {
                            Ok(freed) => {
                                logs.push(format!("Cleared: {}", dir.display()));
                                bytes_reclaimed = bytes_reclaimed.saturating_add(freed);
                                actions.push(CleanActionResult {
                                    item_id: item.id.clone(),
                                    description: item.title.clone(),
                                    bytes_reclaimed: freed,
                                    bytes_estimated: false,
                                    command: Some(note),
                                    status: ActionStatus::Cleaned,
                                });
                            }
                            Err(err) => {
                                let msg = err.to_string();
                                errors.push(msg.clone());
                                actions.push(CleanActionResult {
                                    item_id: item.id.clone(),
                                    description: item.title.clone(),
                                    bytes_reclaimed: 0,
                                    bytes_estimated: false,
                                    command: Some(note),
                                    status: ActionStatus::Failed(msg),
                                });
                            }
                        }
                    }
                }
                "xcode:simulators_unavailable" => {
                    let spec =
                        CommandSpec::new("xcrun", ["simctl", "delete", "unavailable"], false);
                    let cmd_display = spec.display_command();
                    if dry_run {
                        logs.push(format!("[dry-run] Would execute: {cmd_display}"));
                        bytes_reclaimed = bytes_reclaimed.saturating_add(item.size_bytes);
                        actions.push(CleanActionResult {
                            item_id: item.id.clone(),
                            description: item.title.clone(),
                            bytes_reclaimed: item.size_bytes,
                            bytes_estimated: true,
                            command: Some(cmd_display),
                            status: ActionStatus::DryRun,
                        });
                    } else {
                        match ctx
                            .scan
                            .runner
                            .run("xcrun", &["simctl", "delete", "unavailable"])
                        {
                            Ok(out) => {
                                logs.push(format!("Executed: {cmd_display}"));
                                if !out.stdout.trim().is_empty() {
                                    logs.push(out.stdout.trim().to_string());
                                }
                                bytes_reclaimed = bytes_reclaimed.saturating_add(item.size_bytes);
                                actions.push(CleanActionResult {
                                    item_id: item.id.clone(),
                                    description: item.title.clone(),
                                    bytes_reclaimed: item.size_bytes,
                                    bytes_estimated: true,
                                    command: Some(cmd_display),
                                    status: ActionStatus::Cleaned,
                                });
                            }
                            Err(err) => {
                                let msg = err.to_string();
                                errors.push(msg.clone());
                                actions.push(CleanActionResult {
                                    item_id: item.id.clone(),
                                    description: item.title.clone(),
                                    bytes_reclaimed: 0,
                                    bytes_estimated: true,
                                    command: Some(cmd_display),
                                    status: ActionStatus::Failed(msg),
                                });
                            }
                        }
                    }
                }
                _ => {}
            }
        }

        Ok(CleanReport {
            module_id: self.id().to_string(),
            module_name: self.name().to_string(),
            dry_run,
            actions,
            bytes_reclaimed,
            logs,
            errors,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::command::{CommandOutput, MockCommandRunner};
    use std::os::unix::fs::symlink;
    use std::sync::Arc;

    #[test]
    fn parses_simctl_unavailable_json_payload() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sim_data = dir.path().join("sim-uuid/data");
        fs::create_dir_all(&sim_data).unwrap();
        let json = format!(
            r#"{{
              "devices": {{
                "com.apple.CoreSimulator.SimRuntime.iOS-16-4": [
                  {{"name": "iPhone 14", "udid": "UUID-1", "isAvailable": false, "dataPath": "{}"}},
                  {{"name": "iPhone SE", "udid": "UUID-2", "isAvailable": false}}
                ]
              }}
            }}"#,
            sim_data.display()
        );
        let parsed = XcodeModule::parse_simctl_unavailable_json(&json).expect("parse simctl");
        assert_eq!(parsed.len(), 2);
        assert!(
            parsed
                .iter()
                .any(|(n, p)| n == "iPhone 14" && p.as_deref() == Some(sim_data.as_path()))
        );
        assert!(XcodeModule::parse_simctl_unavailable_json("{bad").is_err());
    }

    #[test]
    fn treats_clt_only_mac_without_xcode_dir_as_unavailable_without_warnings() {
        let dir = tempfile::tempdir().expect("tempdir");
        let runner = Arc::new(MockCommandRunner::new().with_available("xcrun").on_command_status(
            "xcrun",
            &["simctl", "list", "devices", "unavailable", "-j"],
            CommandOutput {
                status_code: 72,
                stdout: String::new(),
                stderr: "xcrun: error: unable to find utility \"simctl\", not a developer tool or in PATH\n".to_string(),
            },
        ));
        let ctx = ScanContext::for_macos_home(runner, dir.path().join("Users/alice"));
        let scan = XcodeModule::new().scan(&ctx).expect("scan");
        assert!(!scan.available);
        assert!(scan.warnings.is_empty());
    }

    #[test]
    fn cleans_derived_data_and_unavailable_simulators_while_keeping_archives_opt_in() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("Users/alice");
        let derived_file = home.join("Library/Developer/Xcode/DerivedData/MyApp-abc/Build.o");
        let archive_file =
            home.join("Library/Developer/Xcode/Archives/2026-12-01/App.xcarchive/Info.plist");
        let sim_dir = home.join("Library/Developer/CoreSimulator/Devices/OLD-UUID/data");
        fs::create_dir_all(derived_file.parent().unwrap()).unwrap();
        fs::create_dir_all(archive_file.parent().unwrap()).unwrap();
        fs::create_dir_all(&sim_dir).unwrap();
        fs::write(&derived_file, vec![0u8; 4096]).unwrap();
        fs::write(&archive_file, vec![0u8; 8192]).unwrap();
        fs::write(sim_dir.join("device.plist"), vec![0u8; 2048]).unwrap();

        let simctl_json = format!(
            r#"{{"devices":{{"com.apple.CoreSimulator.SimRuntime.iOS-16-0":[{{"name":"iPhone 13","dataPath":"{}"}}]}}}}"#,
            sim_dir.display()
        );
        let runner = Arc::new(
            MockCommandRunner::new()
                .with_available("xcrun")
                .on_command(
                    "xcrun",
                    &["simctl", "list", "devices", "unavailable", "-j"],
                    Ok(CommandOutput::ok(&simctl_json)),
                )
                .on_command(
                    "xcrun",
                    &["simctl", "delete", "unavailable"],
                    Ok(CommandOutput::ok("")),
                ),
        );

        let ctx = ScanContext::for_macos_home(runner.clone(), home.clone());
        let module = XcodeModule::new();
        let scan = module.scan(&ctx).expect("scan");
        assert!(scan.available);
        assert_eq!(scan.items.len(), 3);
        let archives = scan
            .items
            .iter()
            .find(|i| i.id == "xcode:archives")
            .unwrap();
        assert_eq!(archives.risk_level, RiskLevel::Caution);
        assert!(!archives.selected_by_default);

        // Default clean clears DerivedData & unavailable simulators, leaves Archives intact
        let default_clean = module
            .clean(&CleanContext::new(ctx.clone()), false)
            .expect("default clean");
        assert!(default_clean.errors.is_empty());
        assert!(!derived_file.exists());
        assert!(archive_file.exists());
        assert!(runner.recorded_privileged_batches().is_empty());
        assert!(
            runner
                .recorded_commands()
                .iter()
                .any(|(prog, args)| prog == "xcrun" && args == &["simctl", "delete", "unavailable"])
        );

        // Opt-in clean removes Archives
        let mut opt_ctx = CleanContext::new(ctx);
        opt_ctx.include_xcode_archives = true;
        let opt_clean = module.clean(&opt_ctx, false).expect("opt clean");
        assert_eq!(opt_clean.bytes_reclaimed, 8192 + 2048);
        assert!(!archive_file.exists());
    }

    #[test]
    fn refuses_symlinked_xcode_subdirs_and_reports_unavailable_on_linux() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("Users/alice");
        let outside = dir.path().join("precious");
        let keep = outside.join("file.o");
        fs::create_dir_all(&outside).unwrap();
        fs::write(&keep, b"keep").unwrap();
        fs::create_dir_all(home.join("Library/Developer/Xcode")).unwrap();
        symlink(&outside, home.join("Library/Developer/Xcode/DerivedData")).unwrap();

        let ctx = ScanContext::for_macos_home(Arc::new(MockCommandRunner::new()), home);
        let module = XcodeModule::new();
        let scan = module.scan(&ctx).expect("scan");
        assert!(scan.items.is_empty());
        assert!(scan.warnings.iter().any(|w| w.contains("symlink")));
        let _ = module.clean(&CleanContext::new(ctx), false).unwrap();
        assert!(keep.exists());

        let linux_ctx = ScanContext::for_home(
            Arc::new(MockCommandRunner::new().with_available("xcrun")),
            PathBuf::from("/tmp"),
        );
        assert!(!module.scan(&linux_ctx).unwrap().available);
    }
}
