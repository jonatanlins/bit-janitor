use crate::core::command::{CommandSpec, HostPlatform};
use crate::core::error::Result;
use crate::core::format::parse_human_size;
use crate::core::safety::measure_path_bytes;
use crate::core::types::{
    ActionStatus, CleanActionResult, CleanContext, CleanReport, CleanerModule, ModuleCategory,
    PrivilegedTask, RiskLevel, ScanContext, ScanItem, ScanReport,
};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

/// Cleaner module for openSUSE Zypper package cache and multiversion kernel pruning (`opensuse_zypper`).
#[derive(Debug, Default)]
pub struct OpenSuseZypperModule;

impl OpenSuseZypperModule {
    pub fn new() -> Self {
        Self
    }

    /// Parses `zypper --non-interactive --no-refresh purge-kernels --dry-run` output into
    /// `Some((package_count, freed_bytes))`.
    pub fn parse_zypper_purge_kernels_dry_run(output: &str) -> Option<(usize, u64)> {
        if output.contains("Nothing to do.") {
            return Some((0, 0));
        }

        let mut count: Option<usize> = None;
        let mut freed_bytes: u64 = 0;

        for raw_line in output.lines() {
            let line = raw_line.trim();
            if let Some(rest) = line.strip_prefix("The following ")
                && line.contains("REMOVED:")
            {
                if rest.starts_with("package ") {
                    count = Some(1);
                } else if let Some(num_tok) = rest.split_whitespace().next()
                    && let Ok(n) = num_tok.parse::<usize>()
                {
                    count = Some(n);
                }
            } else if line.ends_with("packages to remove.") || line.ends_with("package to remove.")
            {
                if let Some(num_tok) = line.split_whitespace().next()
                    && let Ok(n) = num_tok.parse::<usize>()
                {
                    count = Some(n);
                }
            } else if let Some(after) = line.strip_prefix("After the operation, ")
                && let Some(size_part) = after.split(" will be freed").next()
                && let Some(bytes) = parse_human_size(size_part.trim())
            {
                freed_bytes = bytes;
            }
        }

        count.map(|c| (c, freed_bytes))
    }

    /// Estimates surplus multiversion kernels (> 2 per kernel flavor) from `rpm -qa --qf '%{NAME}\t%{VERSION}-%{RELEASE}\t%{SIZE}\n'`.
    pub fn parse_rpm_kernel_surplus(output: &str) -> (usize, u64) {
        let mut by_flavor: BTreeMap<String, Vec<u64>> = BTreeMap::new();
        for raw_line in output.lines() {
            let line = raw_line.trim();
            if line.is_empty() {
                continue;
            }
            let parts: Vec<&str> = line.split('\t').collect();
            if parts.len() < 3 {
                continue;
            }
            let name = parts[0].trim();
            if !name.starts_with("kernel-") {
                continue;
            }
            let size = parts[2].trim().parse::<u64>().unwrap_or(0);
            by_flavor.entry(name.to_string()).or_default().push(size);
        }

        let mut surplus_count = 0usize;
        let mut surplus_bytes = 0u64;
        for (_, mut sizes) in by_flavor {
            if sizes.len() > 2 {
                let extra = sizes.len() - 2;
                sizes.sort_unstable();
                surplus_count += extra;
                for s in sizes.into_iter().take(extra) {
                    surplus_bytes = surplus_bytes.saturating_add(s);
                }
            }
        }
        (surplus_count, surplus_bytes)
    }

    fn measure_cache_dir(dir: &Path, warnings: &mut Vec<String>) -> u64 {
        match fs::symlink_metadata(dir) {
            Ok(meta) if meta.file_type().is_symlink() => {
                warnings.push(format!(
                    "Skipping cache directory {} because it is a symlink",
                    dir.display()
                ));
                0
            }
            Ok(meta) if meta.is_dir() => measure_path_bytes(dir),
            _ => 0,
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
            requires_root: available && !items.is_empty(),
            available,
            unavailable_reason,
            items,
            warnings,
        }
    }
}

impl CleanerModule for OpenSuseZypperModule {
    fn id(&self) -> &'static str {
        "opensuse_zypper"
    }

    fn name(&self) -> &'static str {
        "openSUSE Packages (Zypper)"
    }

    fn short_name(&self) -> &'static str {
        "Zypper"
    }

    fn description(&self) -> &'static str {
        "Clears Zypper repository/package caches and purges superseded multiversion kernels safely"
    }

    fn category(&self) -> ModuleCategory {
        ModuleCategory::PackageManager
    }

    fn risk_level(&self) -> RiskLevel {
        RiskLevel::Safe
    }

    fn requires_root(&self) -> bool {
        true
    }

    fn scan(&self, ctx: &ScanContext) -> Result<ScanReport> {
        if ctx.platform != HostPlatform::Linux {
            return Ok(self.scan_report(
                false,
                Some("openSUSE Zypper is only supported on Linux".to_string()),
                Vec::new(),
                Vec::new(),
            ));
        }

        if !ctx.runner.command_exists("zypper") {
            return Ok(self.scan_report(
                false,
                Some("Zypper (`zypper`) is not installed".to_string()),
                Vec::new(),
                Vec::new(),
            ));
        }

        let mut items = Vec::new();
        let mut warnings = Vec::new();

        let cache_bytes = Self::measure_cache_dir(&ctx.zypper_cache_dir, &mut warnings);
        if cache_bytes > 0 {
            items.push(ScanItem {
                id: "opensuse_zypper:cache".to_string(),
                title: "Zypper package & repository cache".to_string(),
                description: format!(
                    "Cached metadata and RPMs in {} (`zypper clean --all`)",
                    ctx.zypper_cache_dir.display()
                ),
                path: Some(ctx.zypper_cache_dir.clone()),
                size_bytes: cache_bytes,
                size_estimated: false,
                risk_level: RiskLevel::Safe,
                selected_by_default: true,
                requires_root: true,
            });
        }

        match ctx.runner.run_allow_nonzero(
            "zypper",
            &[
                "--non-interactive",
                "--no-refresh",
                "purge-kernels",
                "--dry-run",
            ],
        ) {
            Ok(out) => {
                let combined = format!("{}\n{}", out.stdout, out.stderr);
                if let Some((count, freed_bytes)) =
                    Self::parse_zypper_purge_kernels_dry_run(&combined)
                {
                    if count > 0 {
                        items.push(ScanItem {
                            id: "opensuse_zypper:purge_kernels".to_string(),
                            title: format!("Old kernel packages (purge-kernels, {count} pkg(s))"),
                            description:
                                "Prunes superseded multiversion kernels via `zypper purge-kernels`"
                                    .to_string(),
                            path: None,
                            size_bytes: freed_bytes,
                            size_estimated: true,
                            risk_level: RiskLevel::Moderate,
                            selected_by_default: true,
                            requires_root: true,
                        });
                    }
                } else {
                    let lower = combined.to_ascii_lowercase();
                    let needs_fallback = lower.contains("root privileges")
                        || lower.contains("must be root")
                        || lower.contains("system management is locked");
                    if needs_fallback && ctx.runner.command_exists("rpm") {
                        if let Ok(rpm_out) = ctx.runner.run_allow_nonzero(
                            "rpm",
                            &[
                                "-qa",
                                "--qf",
                                "%{NAME}\\t%{VERSION}-%{RELEASE}\\t%{SIZE}\\n",
                                "kernel-default",
                                "kernel-longterm",
                                "kernel-vanilla",
                                "kernel-rt",
                            ],
                        ) && rpm_out.success()
                        {
                            let (count, est_bytes) =
                                Self::parse_rpm_kernel_surplus(&rpm_out.stdout);
                            if count > 0 {
                                items.push(ScanItem {
                                    id: "opensuse_zypper:purge_kernels".to_string(),
                                    title: format!(
                                        "Old kernel packages (estimated {count} surplus pkg(s))"
                                    ),
                                    description:
                                        "Prunes superseded multiversion kernels via `zypper purge-kernels`"
                                            .to_string(),
                                    path: None,
                                    size_bytes: est_bytes,
                                    size_estimated: true,
                                    risk_level: RiskLevel::Moderate,
                                    selected_by_default: true,
                                    requires_root: true,
                                });
                            }
                        }
                    } else if !combined.trim().is_empty() {
                        warnings.push(format!(
                            "Could not check `zypper purge-kernels --dry-run`: {}",
                            combined.lines().next().unwrap_or("").trim()
                        ));
                    }
                }
            }
            Err(err) => {
                warnings.push(format!("Failed to inspect `zypper purge-kernels`: {err}"));
            }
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

        let backend = ctx.scan.runner.privilege_backend_label();
        let mut local_tasks: Vec<PrivilegedTask> = Vec::new();

        for item in &scan_report.items {
            if !ctx.is_selected(item) {
                continue;
            }
            let spec = match item.id.as_str() {
                "opensuse_zypper:cache" => {
                    CommandSpec::new("zypper", ["--non-interactive", "clean", "--all"], true)
                }
                "opensuse_zypper:purge_kernels" => {
                    CommandSpec::new("zypper", ["--non-interactive", "purge-kernels"], true)
                }
                _ => continue,
            };

            let cmd_display = spec.display_command();
            if dry_run {
                logs.push(format!(
                    "[dry-run] Would execute ({backend}): {cmd_display}"
                ));
                bytes_reclaimed = bytes_reclaimed.saturating_add(item.size_bytes);
                actions.push(CleanActionResult {
                    item_id: item.id.clone(),
                    description: item.title.clone(),
                    bytes_reclaimed: item.size_bytes,
                    bytes_estimated: item.size_estimated,
                    command: Some(cmd_display),
                    status: ActionStatus::DryRun,
                });
            } else {
                let task = PrivilegedTask {
                    module_id: self.id().to_string(),
                    item_id: item.id.clone(),
                    item_ids: vec![item.id.clone()],
                    description: item.title.clone(),
                    estimated_bytes: item.size_bytes,
                    commands: vec![spec],
                };
                if let Some(queue) = &ctx.privileged_queue {
                    let mut q = queue.lock().expect("lock privileged queue");
                    q.push(task);
                    logs.push(format!(
                        "Queued privileged Zypper task ({cmd_display}) for single {backend} batch"
                    ));
                    actions.push(CleanActionResult {
                        item_id: item.id.clone(),
                        description: item.title.clone(),
                        bytes_reclaimed: item.size_bytes,
                        bytes_estimated: item.size_estimated,
                        command: Some(cmd_display),
                        status: ActionStatus::Skipped,
                    });
                } else {
                    local_tasks.push(task);
                    actions.push(CleanActionResult {
                        item_id: item.id.clone(),
                        description: item.title.clone(),
                        bytes_reclaimed: item.size_bytes,
                        bytes_estimated: item.size_estimated,
                        command: Some(cmd_display),
                        status: ActionStatus::Skipped,
                    });
                }
            }
        }

        if !dry_run && !local_tasks.is_empty() {
            match ctx.scan.runner.run_privileged_tasks(&local_tasks) {
                Ok(outcomes) => {
                    for (idx, task) in local_tasks.iter().enumerate() {
                        let cmd_display = task
                            .commands
                            .iter()
                            .map(CommandSpec::display_command)
                            .collect::<Vec<_>>()
                            .join("; ");
                        let outcome = outcomes.get(idx);
                        if outcome.is_some_and(|o| o.success()) {
                            logs.push(format!("Executed ({backend}): {cmd_display}"));
                            for action in &mut actions {
                                if action.item_id == task.item_id {
                                    action.status = ActionStatus::Cleaned;
                                    bytes_reclaimed =
                                        bytes_reclaimed.saturating_add(action.bytes_reclaimed);
                                }
                            }
                        } else {
                            let msg = match outcome {
                                Some(o) if !o.output.trim().is_empty() => format!(
                                    "command `{cmd_display}` failed (exit {}): {}",
                                    o.exit_code,
                                    o.output.trim()
                                ),
                                Some(o) => {
                                    format!("command `{cmd_display}` failed (exit {})", o.exit_code)
                                }
                                None => format!("missing outcome for `{cmd_display}`"),
                            };
                            errors.push(msg.clone());
                            for action in &mut actions {
                                if action.item_id == task.item_id {
                                    action.status = ActionStatus::Failed(msg.clone());
                                    action.bytes_reclaimed = 0;
                                }
                            }
                        }
                    }
                }
                Err(err) => {
                    let msg = err.to_string();
                    errors.push(msg.clone());
                    for action in &mut actions {
                        if action.status == ActionStatus::Skipped {
                            action.status = ActionStatus::Failed(msg.clone());
                            action.bytes_reclaimed = 0;
                        }
                    }
                }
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
    use std::path::PathBuf;
    use std::sync::Arc;

    #[test]
    fn parses_zypper_purge_kernels_dry_run_outputs() {
        assert_eq!(
            OpenSuseZypperModule::parse_zypper_purge_kernels_dry_run("Nothing to do.\n"),
            Some((0, 0))
        );

        let sample = "\
Reading installed packages...
The following 2 packages are going to be REMOVED:
  kernel-default-6.11.0-1.1  kernel-default-6.11.1-1.1

2 packages to remove.
After the operation, 312.5 MiB will be freed.
";
        assert_eq!(
            OpenSuseZypperModule::parse_zypper_purge_kernels_dry_run(sample),
            Some((2, (312.5 * 1024.0 * 1024.0_f64).round() as u64))
        );
    }

    #[test]
    fn falls_back_to_rpm_multiversion_kernel_check_when_zypper_needs_root() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("home");
        let zypp_dir = home.join("var_cache_zypp");
        fs::create_dir_all(zypp_dir.join("packages")).unwrap();
        fs::write(zypp_dir.join("packages/foo.rpm"), vec![0u8; 4096]).unwrap();

        let rpm_out = "\
kernel-default\t6.10.1-1.1\t100000000
kernel-default\t6.11.0-1.1\t120000000
kernel-default\t6.12.1-1.1\t130000000
kernel-longterm\t6.6.1-1.1\t90000000
";
        let runner = Arc::new(
            MockCommandRunner::new()
                .on_command_status(
                    "zypper",
                    &[
                        "--non-interactive",
                        "--no-refresh",
                        "purge-kernels",
                        "--dry-run",
                    ],
                    CommandOutput {
                        status_code: 4,
                        stdout: String::new(),
                        stderr: "Root privileges are required for purging kernels.".to_string(),
                    },
                )
                .on_command(
                    "rpm",
                    &[
                        "-qa",
                        "--qf",
                        "%{NAME}\\t%{VERSION}-%{RELEASE}\\t%{SIZE}\\n",
                        "kernel-default",
                        "kernel-longterm",
                        "kernel-vanilla",
                        "kernel-rt",
                    ],
                    Ok(CommandOutput::ok(rpm_out)),
                ),
        );

        let ctx = ScanContext::for_home(runner.clone(), home);
        let module = OpenSuseZypperModule::new();
        let scan = module.scan(&ctx).expect("scan");
        assert!(scan.available);
        assert_eq!(scan.items.len(), 2);
        let kernels = scan
            .items
            .iter()
            .find(|i| i.id == "opensuse_zypper:purge_kernels")
            .expect("kernels");
        assert_eq!(kernels.size_bytes, 100_000_000);
        assert_eq!(kernels.risk_level, RiskLevel::Moderate);

        let live = module.clean(&CleanContext::new(ctx), false).expect("clean");
        assert!(live.errors.is_empty());
        let batches = runner.recorded_privileged_batches();
        assert_eq!(batches.len(), 1);
        assert!(
            batches[0]
                .iter()
                .any(|c| c.program == "zypper" && c.args == ["--non-interactive", "clean", "--all"])
        );
        assert!(
            batches[0]
                .iter()
                .any(|c| c.program == "zypper" && c.args == ["--non-interactive", "purge-kernels"])
        );
    }

    #[test]
    fn reports_unavailable_when_zypper_missing_or_macos() {
        let ctx = ScanContext::for_home(Arc::new(MockCommandRunner::new()), PathBuf::from("/tmp"));
        assert!(!OpenSuseZypperModule::new().scan(&ctx).unwrap().available);

        let mac_ctx = ScanContext::for_macos_home(
            Arc::new(MockCommandRunner::new().with_available("zypper")),
            PathBuf::from("/tmp"),
        );
        assert!(
            !OpenSuseZypperModule::new()
                .scan(&mac_ctx)
                .unwrap()
                .available
        );
    }
}
