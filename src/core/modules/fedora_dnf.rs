use crate::core::command::{CommandSpec, HostPlatform};
use crate::core::error::Result;
use crate::core::safety::measure_path_bytes;
use crate::core::types::{
    ActionStatus, CleanActionResult, CleanContext, CleanReport, CleanerModule, ModuleCategory,
    PrivilegedTask, RiskLevel, ScanContext, ScanItem, ScanReport,
};
use serde::Deserialize;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Default)]
struct DnfBins {
    dnf5: Option<String>,
    dnf4: Option<String>,
}

impl DnfBins {
    fn primary(&self) -> Option<&str> {
        self.dnf5.as_deref().or(self.dnf4.as_deref())
    }

    fn any(&self) -> bool {
        self.dnf5.is_some() || self.dnf4.is_some()
    }
}

/// Summary of an `rpm-ostree` deployment parsed from `rpm-ostree status --json`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct OstreeDeployment {
    #[serde(default)]
    pub booted: bool,
    #[serde(default)]
    pub pinned: bool,
    #[serde(default)]
    pub staged: bool,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub checksum: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RpmOstreeStatus {
    #[serde(default)]
    deployments: Vec<OstreeDeployment>,
}

/// Cleaner module for Fedora Linux (`dnf`, `dnf5`, and `rpm-ostree` on Silverblue/Kinoite).
#[derive(Debug, Default)]
pub struct FedoraDnfModule;

impl FedoraDnfModule {
    pub fn new() -> Self {
        Self
    }

    fn detect_dnf_bins(ctx: &ScanContext) -> DnfBins {
        let mut bins = DnfBins::default();

        if ctx.runner.command_exists("dnf5") {
            bins.dnf5 = Some("dnf5".to_string());
        }
        if ctx.runner.command_exists("dnf4") {
            bins.dnf4 = Some("dnf4".to_string());
        }

        if (bins.dnf5.is_none() || bins.dnf4.is_none()) && ctx.runner.command_exists("dnf") {
            let is_dnf5 = ctx
                .runner
                .run_allow_nonzero("dnf", &["--version"])
                .map(|out| out.stdout.to_ascii_lowercase().contains("dnf5"))
                .unwrap_or(false);
            if is_dnf5 {
                if bins.dnf5.is_none() {
                    bins.dnf5 = Some("dnf".to_string());
                }
            } else if bins.dnf4.is_none() {
                bins.dnf4 = Some("dnf".to_string());
            }
        }

        bins
    }

    /// Parses `<name>\t<installsize>` (or plain `<name>`) lines from `dnf repoquery --unneeded`.
    pub fn parse_dnf_unneeded_output(output: &str) -> Vec<(String, u64)> {
        let mut pkgs = Vec::new();
        for raw_line in output.lines() {
            let line = raw_line.trim();
            if line.is_empty()
                || line.starts_with("Updating ")
                || line.starts_with("Last metadata ")
                || line.starts_with("Repositories ")
            {
                continue;
            }
            let mut parts = line.split_whitespace();
            let Some(name) = parts.next() else {
                continue;
            };
            if name.is_empty() || name.ends_with(':') {
                continue;
            }
            let size = parts
                .next()
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
            pkgs.push((name.to_string(), size));
        }
        pkgs
    }

    /// Parses `deployments` from `rpm-ostree status --json`.
    pub fn parse_rpm_ostree_deployments(raw_json: &str) -> Result<Vec<OstreeDeployment>> {
        let parsed: RpmOstreeStatus = serde_json::from_str(raw_json).map_err(|e| {
            crate::core::error::CleanerError::ParseError(format!(
                "invalid rpm-ostree status JSON: {e}"
            ))
        })?;
        Ok(parsed.deployments)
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
            Ok(_) => 0,
            Err(_) => 0,
        }
    }

    fn format_pkg_sample(pkgs: &[(String, u64)]) -> String {
        const MAX_SHOWN: usize = 5;
        let shown: Vec<&str> = pkgs
            .iter()
            .take(MAX_SHOWN)
            .map(|(n, _)| n.as_str())
            .collect();
        if pkgs.len() > MAX_SHOWN {
            format!("{} (+{} more)", shown.join(", "), pkgs.len() - MAX_SHOWN)
        } else {
            shown.join(", ")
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

impl CleanerModule for FedoraDnfModule {
    fn id(&self) -> &'static str {
        "fedora_dnf"
    }

    fn name(&self) -> &'static str {
        "Fedora Packages (DNF / rpm-ostree)"
    }

    fn short_name(&self) -> &'static str {
        "Fedora / DNF"
    }

    fn description(&self) -> &'static str {
        "Cleans DNF4/DNF5 caches, optional unneeded autoremove packages, and Silverblue/Kinoite rpm-ostree deployments"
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
                Some("Fedora DNF / rpm-ostree is only supported on Linux".to_string()),
                Vec::new(),
                Vec::new(),
            ));
        }

        let dnf_bins = Self::detect_dnf_bins(ctx);
        let has_rpm_ostree_bin = ctx.runner.command_exists("rpm-ostree");

        let mut warnings = Vec::new();
        let mut ostree_active = false;
        let mut ostree_deployments: Vec<OstreeDeployment> = Vec::new();

        if has_rpm_ostree_bin {
            match ctx
                .runner
                .run_allow_nonzero("rpm-ostree", &["status", "--json"])
            {
                Ok(out) if out.success() => {
                    ostree_active = true;
                    match Self::parse_rpm_ostree_deployments(&out.stdout) {
                        Ok(deps) => ostree_deployments = deps,
                        Err(err) => warnings.push(err.to_string()),
                    }
                }
                Ok(out) => {
                    if ctx.capabilities.is_ostree || ctx.ostree_booted_path.exists() {
                        ostree_active = true;
                        let msg = out.stderr.trim();
                        if !msg.is_empty() {
                            warnings.push(format!("Could not query rpm-ostree status: {msg}"));
                        }
                    }
                }
                Err(err) => {
                    if ctx.capabilities.is_ostree || ctx.ostree_booted_path.exists() {
                        ostree_active = true;
                        warnings.push(format!("Could not run rpm-ostree status: {err}"));
                    }
                }
            }
        } else if ctx.capabilities.is_ostree || ctx.ostree_booted_path.exists() {
            ostree_active = true;
            warnings.push(
                "Detected OSTree-booted host, but `rpm-ostree` binary was not found in PATH"
                    .to_string(),
            );
        }

        if !dnf_bins.any() && !ostree_active {
            return Ok(self.scan_report(
                false,
                Some("Neither DNF (dnf/dnf4/dnf5) nor rpm-ostree is installed".to_string()),
                Vec::new(),
                warnings,
            ));
        }

        let mut items = Vec::new();

        if dnf_bins.dnf5.is_some() {
            let bytes = Self::measure_cache_dir(&ctx.dnf5_cache_dir, &mut warnings);
            if bytes > 0 {
                items.push(ScanItem {
                    id: "fedora_dnf:cache_dnf5".to_string(),
                    title: "DNF5 package & metadata cache".to_string(),
                    description: format!(
                        "Cached metadata and RPMs in {} (cleaned via clean all)",
                        ctx.dnf5_cache_dir.display()
                    ),
                    path: Some(ctx.dnf5_cache_dir.clone()),
                    size_bytes: bytes,
                    size_estimated: false,
                    risk_level: RiskLevel::Safe,
                    selected_by_default: true,
                    requires_root: true,
                });
            }
        }

        let dnf4_bytes = Self::measure_cache_dir(&ctx.dnf4_cache_dir, &mut warnings);
        if dnf4_bytes > 0 {
            if dnf_bins.dnf4.is_some() {
                items.push(ScanItem {
                    id: "fedora_dnf:cache_dnf4".to_string(),
                    title: "DNF4 package & metadata cache".to_string(),
                    description: format!(
                        "Cached metadata and RPMs in {} (cleaned via clean all)",
                        ctx.dnf4_cache_dir.display()
                    ),
                    path: Some(ctx.dnf4_cache_dir.clone()),
                    size_bytes: dnf4_bytes,
                    size_estimated: false,
                    risk_level: RiskLevel::Safe,
                    selected_by_default: true,
                    requires_root: true,
                });
            } else if dnf_bins.dnf5.is_some() {
                warnings.push(format!(
                    "Legacy DNF4 cache at {} occupies {} bytes, but `dnf4` is not installed to clean it safely",
                    ctx.dnf4_cache_dir.display(),
                    dnf4_bytes
                ));
            }
        }

        if let Some(primary_dnf) = dnf_bins.primary() {
            match ctx.runner.run_allow_nonzero(
                primary_dnf,
                &[
                    "--cacheonly",
                    "repoquery",
                    "--unneeded",
                    "--queryformat",
                    "%{name}\\t%{installsize}\\n",
                ],
            ) {
                Ok(out) if out.success() => {
                    let unneeded = Self::parse_dnf_unneeded_output(&out.stdout);
                    if !unneeded.is_empty() {
                        let total_bytes: u64 = unneeded
                            .iter()
                            .fold(0u64, |acc, (_, sz)| acc.saturating_add(*sz));
                        items.push(ScanItem {
                            id: "fedora_dnf:autoremove".to_string(),
                            title: format!(
                                "Unneeded DNF packages (autoremove, {} pkg(s))",
                                unneeded.len()
                            ),
                            description: format!(
                                "Opt-in removal via `{primary_dnf} autoremove`: {}",
                                Self::format_pkg_sample(&unneeded)
                            ),
                            path: None,
                            size_bytes: total_bytes,
                            size_estimated: true,
                            risk_level: RiskLevel::Caution,
                            selected_by_default: false,
                            requires_root: true,
                        });
                    }
                }
                Ok(out) => {
                    let err_txt = out.stderr.trim();
                    if !err_txt.is_empty() {
                        warnings.push(format!(
                            "Could not query unneeded DNF packages (--cacheonly): {err_txt}"
                        ));
                    }
                }
                Err(err) => {
                    warnings.push(format!("Failed to query unneeded DNF packages: {err}"));
                }
            }
        }

        if ostree_active && has_rpm_ostree_bin {
            let meta_bytes = Self::measure_cache_dir(&ctx.rpm_ostree_cache_dir, &mut warnings);
            if meta_bytes > 0 {
                items.push(ScanItem {
                    id: "fedora_dnf:ostree_metadata".to_string(),
                    title: "rpm-ostree base & repomd cache".to_string(),
                    description: format!(
                        "Clears OSTree repo metadata and base cache in {} (`rpm-ostree cleanup --base --repomd`)",
                        ctx.rpm_ostree_cache_dir.display()
                    ),
                    path: Some(ctx.rpm_ostree_cache_dir.clone()),
                    size_bytes: meta_bytes,
                    size_estimated: true,
                    risk_level: RiskLevel::Safe,
                    selected_by_default: true,
                    requires_root: true,
                });
            }

            let removable_rollbacks: Vec<&OstreeDeployment> = ostree_deployments
                .iter()
                .filter(|d| !d.booted && !d.pinned && !d.staged)
                .collect();
            if !removable_rollbacks.is_empty() {
                let versions: Vec<String> = removable_rollbacks
                    .iter()
                    .map(|d| {
                        d.version
                            .clone()
                            .or_else(|| d.checksum.as_ref().map(|c| c.chars().take(12).collect()))
                            .unwrap_or_else(|| "deployment".to_string())
                    })
                    .collect();
                items.push(ScanItem {
                    id: "fedora_dnf:ostree_rollback".to_string(),
                    title: format!(
                        "rpm-ostree rollback deployment(s) ({})",
                        removable_rollbacks.len()
                    ),
                    description: format!(
                        "Opt-in removal via `rpm-ostree cleanup --rollback` (booted/pinned/staged protected): {}",
                        versions.join(", ")
                    ),
                    path: None,
                    size_bytes: 0,
                    size_estimated: true,
                    risk_level: RiskLevel::Caution,
                    selected_by_default: false,
                    requires_root: true,
                });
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

        let dnf_bins = Self::detect_dnf_bins(&ctx.scan);
        let backend = ctx.scan.runner.privilege_backend_label();
        let mut local_tasks: Vec<PrivilegedTask> = Vec::new();

        for item in &scan_report.items {
            if !ctx.is_selected(item) {
                continue;
            }

            let spec = match item.id.as_str() {
                "fedora_dnf:cache_dnf5" => {
                    let Some(bin) = &dnf_bins.dnf5 else {
                        continue;
                    };
                    CommandSpec::new(bin, ["clean", "all"], true)
                }
                "fedora_dnf:cache_dnf4" => {
                    let Some(bin) = &dnf_bins.dnf4 else {
                        continue;
                    };
                    CommandSpec::new(bin, ["clean", "all"], true)
                }
                "fedora_dnf:autoremove" => {
                    let Some(bin) = dnf_bins.primary() else {
                        continue;
                    };
                    CommandSpec::new(bin, ["autoremove", "-y"], true)
                }
                "fedora_dnf:ostree_metadata" => {
                    CommandSpec::new("rpm-ostree", ["cleanup", "--base", "--repomd"], true)
                }
                "fedora_dnf:ostree_rollback" => {
                    CommandSpec::new("rpm-ostree", ["cleanup", "--rollback"], true)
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
                        "Queued privileged Fedora task ({cmd_display}) for single {backend} batch"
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
    fn scans_dnf5_via_dnf_version_warns_on_legacy_dnf4_dir_and_keeps_autoremove_opt_in() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("home");
        let dnf5_dir = home.join("var_cache_libdnf5");
        let dnf4_dir = home.join("var_cache_dnf");
        fs::create_dir_all(dnf5_dir.join("fedora-abc")).unwrap();
        fs::create_dir_all(dnf4_dir.join("legacy")).unwrap();
        fs::write(dnf5_dir.join("fedora-abc/pkg.rpm"), vec![0u8; 4096]).unwrap();
        fs::write(dnf4_dir.join("legacy/old.rpm"), vec![0u8; 2048]).unwrap();

        let runner = Arc::new(
            MockCommandRunner::new()
                .on_command(
                    "dnf",
                    &["--version"],
                    Ok(CommandOutput::ok("dnf5 version 5.2.6.2\n")),
                )
                .on_command(
                    "dnf",
                    &[
                        "--cacheonly",
                        "repoquery",
                        "--unneeded",
                        "--queryformat",
                        "%{name}\\t%{installsize}\\n",
                    ],
                    Ok(CommandOutput::ok(
                        "unused-lib\t1048576\nold-plugin\t524288\n",
                    )),
                ),
        );

        let ctx = ScanContext::for_home(runner.clone(), home);
        let module = FedoraDnfModule::new();
        let scan = module.scan(&ctx).expect("scan");
        assert!(scan.available);
        assert!(scan.requires_root);
        assert!(
            scan.warnings
                .iter()
                .any(|w| w.contains("Legacy DNF4 cache"))
        );

        let cache5 = scan
            .items
            .iter()
            .find(|i| i.id == "fedora_dnf:cache_dnf5")
            .expect("dnf5 cache");
        assert_eq!(cache5.size_bytes, 4096);
        assert_eq!(cache5.risk_level, RiskLevel::Safe);
        assert!(cache5.selected_by_default);

        let auto = scan
            .items
            .iter()
            .find(|i| i.id == "fedora_dnf:autoremove")
            .expect("autoremove");
        assert_eq!(auto.size_bytes, 1_572_864);
        assert_eq!(auto.risk_level, RiskLevel::Caution);
        assert!(!auto.selected_by_default);

        // Default clean skips autoremove and runs only `dnf clean all`
        let default_clean = CleanContext::new(ctx.clone());
        let dry = module.clean(&default_clean, true).expect("dry");
        assert_eq!(dry.bytes_reclaimed, 4096);
        assert!(runner.recorded_privileged_batches().is_empty());

        let live = module.clean(&default_clean, false).expect("live");
        assert!(live.errors.is_empty());
        assert_eq!(live.bytes_reclaimed, 4096);
        let batches = runner.recorded_privileged_batches();
        assert_eq!(batches.len(), 1);
        assert_eq!(batches[0].len(), 1);
        assert_eq!(batches[0][0].args, vec!["clean", "all"]);

        // Opt-in autoremove batches `dnf autoremove -y`
        let mut optin_clean = CleanContext::new(ctx);
        optin_clean.include_autoremove = true;
        let live_opt = module.clean(&optin_clean, false).expect("optin live");
        assert!(live_opt.errors.is_empty());
        let batches2 = runner.recorded_privileged_batches();
        assert_eq!(batches2.len(), 2);
        assert!(
            batches2[1]
                .iter()
                .any(|c| c.program == "dnf" && c.args == ["autoremove", "-y"])
        );
    }

    #[test]
    fn scans_fedora_dnf4_standalone() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("home");
        let dnf4_dir = home.join("var_cache_dnf");
        fs::create_dir_all(&dnf4_dir).unwrap();
        fs::write(dnf4_dir.join("updates.rpm"), vec![0u8; 8192]).unwrap();

        let runner = Arc::new(
            MockCommandRunner::new()
                .on_command("dnf", &["--version"], Ok(CommandOutput::ok("4.21.0\n")))
                .on_command(
                    "dnf",
                    &[
                        "--cacheonly",
                        "repoquery",
                        "--unneeded",
                        "--queryformat",
                        "%{name}\\t%{installsize}\\n",
                    ],
                    Ok(CommandOutput::ok("")),
                ),
        );
        let ctx = ScanContext::for_home(runner.clone(), home);
        let scan = FedoraDnfModule::new().scan(&ctx).expect("scan");
        assert!(scan.items.iter().any(|i| i.id == "fedora_dnf:cache_dnf4"));
        assert!(!scan.items.iter().any(|i| i.id == "fedora_dnf:cache_dnf5"));
    }

    #[test]
    fn silverblue_protects_booted_pinned_staged_deployments_and_allows_unpinned_rollback() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("home");
        let ostree_cache = home.join("var_cache_rpm_ostree");
        fs::create_dir_all(&ostree_cache).unwrap();
        fs::write(ostree_cache.join("repomd.solv"), vec![0u8; 16_384]).unwrap();

        let status_protected_only = r#"{
            "deployments": [
                {"booted": true, "pinned": false, "staged": false, "version": "41.20261209.0"},
                {"booted": false, "pinned": true, "staged": false, "version": "41.20261101.0"},
                {"booted": false, "pinned": false, "staged": true, "version": "41.20261210.0"}
            ]
        }"#;
        let runner_protected = Arc::new(MockCommandRunner::new().on_command(
            "rpm-ostree",
            &["status", "--json"],
            Ok(CommandOutput::ok(status_protected_only)),
        ));
        let ctx_prot = ScanContext::for_home(runner_protected, home.clone());
        let scan_prot = FedoraDnfModule::new().scan(&ctx_prot).expect("scan");
        assert!(
            scan_prot
                .items
                .iter()
                .any(|i| i.id == "fedora_dnf:ostree_metadata")
        );
        assert!(
            !scan_prot
                .items
                .iter()
                .any(|i| i.id == "fedora_dnf:ostree_rollback")
        );

        let status_with_rollback = r#"{
            "deployments": [
                {"booted": true, "pinned": false, "staged": false, "version": "41.20261209.0"},
                {"booted": false, "pinned": false, "staged": false, "version": "41.20261201.0"}
            ]
        }"#;
        let runner_rb = Arc::new(MockCommandRunner::new().on_command(
            "rpm-ostree",
            &["status", "--json"],
            Ok(CommandOutput::ok(status_with_rollback)),
        ));
        let ctx_rb = ScanContext::for_home(runner_rb.clone(), home);
        let module = FedoraDnfModule::new();
        let scan_rb = module.scan(&ctx_rb).expect("scan");
        let rb_item = scan_rb
            .items
            .iter()
            .find(|i| i.id == "fedora_dnf:ostree_rollback")
            .expect("rollback item");
        assert_eq!(rb_item.risk_level, RiskLevel::Caution);
        assert!(!rb_item.selected_by_default);

        let mut clean_ctx = CleanContext::new(ctx_rb);
        clean_ctx.include_ostree_rollback = true;
        let live = module.clean(&clean_ctx, false).expect("clean");
        assert!(live.errors.is_empty());
        let batches = runner_rb.recorded_privileged_batches();
        assert_eq!(batches.len(), 1);
        assert!(
            batches[0]
                .iter()
                .any(|c| c.program == "rpm-ostree" && c.args == ["cleanup", "--base", "--repomd"])
        );
        assert!(
            batches[0]
                .iter()
                .any(|c| c.program == "rpm-ostree" && c.args == ["cleanup", "--rollback"])
        );
    }

    #[test]
    fn reports_unavailable_when_no_fedora_tools_or_macos() {
        let ctx = ScanContext::for_home(Arc::new(MockCommandRunner::new()), PathBuf::from("/tmp"));
        assert!(!FedoraDnfModule::new().scan(&ctx).unwrap().available);

        let mac_ctx = ScanContext::for_macos_home(
            Arc::new(MockCommandRunner::new().with_available("dnf5")),
            PathBuf::from("/tmp"),
        );
        assert!(!FedoraDnfModule::new().scan(&mac_ctx).unwrap().available);
    }
}
