use crate::core::command::{CommandSpec, HostPlatform};
use crate::core::error::{CleanerError, Result};
use crate::core::platform::{HostCapabilities, LinuxDistro};
use crate::core::safety::measure_cache_dir_cancellable;
use crate::core::session::{ModuleCleanSession, PendingAction};
use crate::core::types::{
    CleanContext, CleanReport, CleanerModule, ModuleCategory, OptInKind, RiskLevel, ScanContext,
    ScanItem, ScanReport,
};
use serde::Deserialize;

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

    fn detect_dnf_bins(ctx: &ScanContext) -> Result<DnfBins> {
        let mut bins = DnfBins::default();

        if ctx.runner.command_exists("dnf5") {
            bins.dnf5 = Some("dnf5".to_string());
        }
        if ctx.runner.command_exists("dnf4") {
            bins.dnf4 = Some("dnf4".to_string());
        }

        if (bins.dnf5.is_none() || bins.dnf4.is_none()) && ctx.runner.command_exists("dnf") {
            let is_dnf5 = match ctx.runner.run_allow_nonzero("dnf", &["--version"]) {
                Ok(out) => out.stdout.to_ascii_lowercase().contains("dnf5"),
                Err(CleanerError::Cancelled) => return Err(CleanerError::Cancelled),
                Err(_) => false,
            };
            if is_dnf5 {
                if bins.dnf5.is_none() {
                    bins.dnf5 = Some("dnf".to_string());
                }
            } else if bins.dnf4.is_none() {
                bins.dnf4 = Some("dnf".to_string());
            }
        }

        Ok(bins)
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
            let parts: Vec<&str> = line.split_whitespace().collect();
            let (name, size) = match parts.as_slice() {
                [name] => (*name, 0u64),
                [name, raw_size] => {
                    let Ok(sz) = raw_size.parse::<u64>() else {
                        continue;
                    };
                    (*name, sz)
                }
                _ => continue,
            };
            if name.is_empty()
                || name.starts_with('-')
                || name.ends_with(':')
                || !name.bytes().all(|b| {
                    b.is_ascii_alphanumeric()
                        || matches!(b, b'-' | b'_' | b'.' | b'+' | b'~' | b'^')
                })
            {
                continue;
            }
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

    fn is_relevant(&self, caps: &HostCapabilities) -> bool {
        caps.platform == HostPlatform::Linux
            && (caps.distro == Some(LinuxDistro::Fedora) || caps.has_dnf || caps.has_rpm_ostree)
    }

    fn scan(&self, ctx: &ScanContext) -> Result<ScanReport> {
        if ctx.platform != HostPlatform::Linux {
            return Ok(ScanReport::unavailable(
                self,
                "Fedora DNF / rpm-ostree is only supported on Linux",
                Vec::new(),
            ));
        }

        let dnf_bins = Self::detect_dnf_bins(ctx)?;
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
                    if ctx.capabilities.is_ostree || ctx.paths.ostree_booted_path.exists() {
                        ostree_active = true;
                        let msg = out.stderr.trim();
                        if !msg.is_empty() {
                            warnings.push(format!("Could not query rpm-ostree status: {msg}"));
                        }
                    }
                }
                Err(CleanerError::Cancelled) => return Err(CleanerError::Cancelled),
                Err(err) => {
                    if ctx.capabilities.is_ostree || ctx.paths.ostree_booted_path.exists() {
                        ostree_active = true;
                        warnings.push(format!("Could not run rpm-ostree status: {err}"));
                    }
                }
            }
        } else if ctx.capabilities.is_ostree || ctx.paths.ostree_booted_path.exists() {
            ostree_active = true;
            warnings.push(
                "Detected OSTree-booted host, but `rpm-ostree` binary was not found in PATH"
                    .to_string(),
            );
        }

        if !dnf_bins.any() && !ostree_active {
            return Ok(ScanReport::unavailable(
                self,
                "Neither DNF (dnf/dnf4/dnf5) nor rpm-ostree is installed",
                warnings,
            ));
        }

        let mut items = Vec::new();

        if dnf_bins.dnf5.is_some() {
            let bytes = measure_cache_dir_cancellable(
                &ctx.paths.dnf5_cache_dir,
                &mut warnings,
                &ctx.cancel,
            )?;
            if bytes > 0 {
                items.push(ScanItem {
                    id: "fedora_dnf:cache_dnf5".to_string(),
                    title: "DNF5 package & metadata cache".to_string(),
                    description: format!(
                        "Cached metadata and RPMs in {} (cleaned via clean all)",
                        ctx.paths.dnf5_cache_dir.display()
                    ),
                    path: Some(ctx.paths.dnf5_cache_dir.clone()),
                    size_bytes: bytes,
                    size_estimated: false,
                    risk_level: RiskLevel::Safe,
                    selected_by_default: true,
                    opt_in: None,
                    requires_root: true,
                });
            }
        }

        let dnf4_bytes =
            measure_cache_dir_cancellable(&ctx.paths.dnf4_cache_dir, &mut warnings, &ctx.cancel)?;
        if dnf4_bytes > 0 {
            if dnf_bins.dnf4.is_some() {
                items.push(ScanItem {
                    id: "fedora_dnf:cache_dnf4".to_string(),
                    title: "DNF4 package & metadata cache".to_string(),
                    description: format!(
                        "Cached metadata and RPMs in {} (cleaned via clean all)",
                        ctx.paths.dnf4_cache_dir.display()
                    ),
                    path: Some(ctx.paths.dnf4_cache_dir.clone()),
                    size_bytes: dnf4_bytes,
                    size_estimated: false,
                    risk_level: RiskLevel::Safe,
                    selected_by_default: true,
                    opt_in: None,
                    requires_root: true,
                });
            } else if dnf_bins.dnf5.is_some() {
                warnings.push(format!(
                    "Legacy DNF4 cache at {} occupies {} bytes, but `dnf4` is not installed to clean it safely",
                    ctx.paths.dnf4_cache_dir.display(),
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
                            opt_in: Some(OptInKind::DnfAutoremove),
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
                Err(CleanerError::Cancelled) => return Err(CleanerError::Cancelled),
                Err(err) => {
                    warnings.push(format!("Failed to query unneeded DNF packages: {err}"));
                }
            }
        }

        if ostree_active && has_rpm_ostree_bin {
            let meta_bytes = measure_cache_dir_cancellable(
                &ctx.paths.rpm_ostree_cache_dir,
                &mut warnings,
                &ctx.cancel,
            )?;
            if meta_bytes > 0 {
                items.push(ScanItem {
                    id: "fedora_dnf:ostree_metadata".to_string(),
                    title: "rpm-ostree base & repomd cache".to_string(),
                    description: format!(
                        "Clears OSTree repo metadata and base cache in {} (`rpm-ostree cleanup --base --repomd`)",
                        ctx.paths.rpm_ostree_cache_dir.display()
                    ),
                    path: Some(ctx.paths.rpm_ostree_cache_dir.clone()),
                    size_bytes: meta_bytes,
                    size_estimated: true,
                    risk_level: RiskLevel::Safe,
                    selected_by_default: true,
                    opt_in: None,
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
                    opt_in: Some(OptInKind::OstreeRollback),
                    requires_root: true,
                });
            }
        }

        Ok(ScanReport::for_module(self, true, None, items, warnings))
    }

    fn clean(&self, ctx: &CleanContext, dry_run: bool) -> Result<CleanReport> {
        let scan_report = self.scan(&ctx.scan)?;
        let mut session = ModuleCleanSession::new(self, ctx, dry_run);

        if !scan_report.available {
            return Ok(session.finish());
        }

        let dnf_bins = Self::detect_dnf_bins(&ctx.scan)?;
        let backend = session.privilege_backend();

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
            session.submit_privileged(
                item.id.clone(),
                item.title.clone(),
                vec![spec],
                vec![PendingAction {
                    item_id: item.id.clone(),
                    description: item.title.clone(),
                    bytes_reclaimed: item.size_bytes,
                    bytes_estimated: item.size_estimated,
                }],
                Some(format!(
                    "Queued privileged Fedora task ({cmd_display}) for single {backend} batch"
                )),
            );
        }

        Ok(session.finish())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::command::{CommandOutput, MockCommandRunner};
    use std::fs;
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
        let optin_clean = CleanContext::new(ctx).with_opt_in(OptInKind::DnfAutoremove);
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

        let clean_ctx = CleanContext::new(ctx_rb).with_opt_in(OptInKind::OstreeRollback);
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

    #[test]
    fn parse_dnf_unneeded_ignores_banner_and_status_lines() {
        let output = "\
Loaded plugins: builddep, copr, versionlock
Cache was expired
Metadata expired
Complete!
-not-a-package\t123
Warning:\t999
valid-pkg\t4096
plain-pkg
libstdc++\t8192
";
        assert_eq!(
            FedoraDnfModule::parse_dnf_unneeded_output(output),
            vec![
                ("valid-pkg".to_string(), 4096),
                ("plain-pkg".to_string(), 0),
                ("libstdc++".to_string(), 8192),
            ]
        );
    }
}
