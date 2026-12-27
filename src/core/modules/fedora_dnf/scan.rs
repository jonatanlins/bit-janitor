use super::FedoraDnfModule;
use super::parse::{
    OstreeDeployment, format_pkg_sample, parse_dnf_unneeded_output, parse_rpm_ostree_deployments,
    removable_ostree_versions,
};
use crate::core::command::HostPlatform;
use crate::core::error::{CleanerError, Result};
use crate::core::safety::measure_cache_dir_cancellable;
use crate::core::types::{OptInKind, RiskLevel, ScanContext, ScanItem, ScanReport};

#[derive(Debug, Clone, Default)]
pub(super) struct DnfBins {
    pub(super) dnf5: Option<String>,
    pub(super) dnf4: Option<String>,
}

impl DnfBins {
    pub(super) fn primary(&self) -> Option<&str> {
        self.dnf5.as_deref().or(self.dnf4.as_deref())
    }

    fn any(&self) -> bool {
        self.dnf5.is_some() || self.dnf4.is_some()
    }
}

struct OstreeProbe {
    has_bin: bool,
    active: bool,
    deployments: Vec<OstreeDeployment>,
}

pub(super) fn detect_dnf_bins(ctx: &ScanContext) -> Result<DnfBins> {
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
            bins.dnf5.get_or_insert_with(|| "dnf".to_string());
        } else {
            bins.dnf4.get_or_insert_with(|| "dnf".to_string());
        }
    }

    Ok(bins)
}

pub(super) fn scan_fedora(module: &FedoraDnfModule, ctx: &ScanContext) -> Result<ScanReport> {
    if ctx.platform != HostPlatform::Linux {
        return Ok(ScanReport::unavailable(
            module,
            "Fedora DNF / rpm-ostree is only supported on Linux",
            Vec::new(),
        ));
    }

    let dnf_bins = detect_dnf_bins(ctx)?;
    let mut warnings = Vec::new();
    let ostree = probe_rpm_ostree(ctx, &mut warnings)?;

    if !dnf_bins.any() && !ostree.active {
        return Ok(ScanReport::unavailable(
            module,
            "Neither DNF (dnf/dnf4/dnf5) nor rpm-ostree is installed",
            warnings,
        ));
    }

    let mut items = Vec::new();
    scan_dnf_caches(ctx, &dnf_bins, &mut items, &mut warnings)?;
    if let Some(primary_dnf) = dnf_bins.primary() {
        scan_dnf_unneeded(ctx, primary_dnf, &mut items, &mut warnings)?;
    }
    if ostree.active && ostree.has_bin {
        scan_ostree_items(ctx, &ostree.deployments, &mut items, &mut warnings)?;
    }

    Ok(ScanReport::for_module(module, true, None, items, warnings))
}

fn probe_rpm_ostree(ctx: &ScanContext, warnings: &mut Vec<String>) -> Result<OstreeProbe> {
    let has_bin = ctx.runner.command_exists("rpm-ostree");
    let is_ostree_host = ctx.capabilities.is_ostree || ctx.paths.ostree_booted_path.exists();
    let mut probe = OstreeProbe {
        has_bin,
        active: false,
        deployments: Vec::new(),
    };

    if !has_bin {
        if is_ostree_host {
            probe.active = true;
            warnings.push(
                "Detected OSTree-booted host, but `rpm-ostree` binary was not found in PATH"
                    .to_string(),
            );
        }
        return Ok(probe);
    }

    match ctx
        .runner
        .run_allow_nonzero("rpm-ostree", &["status", "--json"])
    {
        Ok(out) if out.success() => {
            probe.active = true;
            match parse_rpm_ostree_deployments(&out.stdout) {
                Ok(deps) => probe.deployments = deps,
                Err(err) => warnings.push(err.to_string()),
            }
        }
        Ok(out) if is_ostree_host => {
            probe.active = true;
            let msg = out.stderr.trim();
            if !msg.is_empty() {
                warnings.push(format!("Could not query rpm-ostree status: {msg}"));
            }
        }
        Ok(_) => {}
        Err(CleanerError::Cancelled) => return Err(CleanerError::Cancelled),
        Err(err) if is_ostree_host => {
            probe.active = true;
            warnings.push(format!("Could not run rpm-ostree status: {err}"));
        }
        Err(_) => {}
    }

    Ok(probe)
}

fn scan_dnf_caches(
    ctx: &ScanContext,
    dnf_bins: &DnfBins,
    items: &mut Vec<ScanItem>,
    warnings: &mut Vec<String>,
) -> Result<()> {
    if dnf_bins.dnf5.is_some() {
        let bytes =
            measure_cache_dir_cancellable(&ctx.paths.dnf5_cache_dir, warnings, &ctx.cancel)?;
        if bytes > 0 {
            items.push(make_dnf_cache_item(
                "fedora_dnf:cache_dnf5",
                "DNF5 package & metadata cache",
                &ctx.paths.dnf5_cache_dir,
                bytes,
            ));
        }
    }

    let dnf4_bytes =
        measure_cache_dir_cancellable(&ctx.paths.dnf4_cache_dir, warnings, &ctx.cancel)?;
    if dnf4_bytes == 0 {
        return Ok(());
    }
    if dnf_bins.dnf4.is_some() {
        items.push(make_dnf_cache_item(
            "fedora_dnf:cache_dnf4",
            "DNF4 package & metadata cache",
            &ctx.paths.dnf4_cache_dir,
            dnf4_bytes,
        ));
    } else if dnf_bins.dnf5.is_some() {
        warnings.push(format!(
            "Legacy DNF4 cache at {} occupies {} bytes, but `dnf4` is not installed to clean it safely",
            ctx.paths.dnf4_cache_dir.display(),
            dnf4_bytes
        ));
    }
    Ok(())
}

fn make_dnf_cache_item(id: &str, title: &str, dir: &std::path::Path, bytes: u64) -> ScanItem {
    ScanItem {
        id: id.to_string(),
        title: title.to_string(),
        description: format!(
            "Cached metadata and RPMs in {} (cleaned via clean all)",
            dir.display()
        ),
        path: Some(dir.to_path_buf()),
        size_bytes: bytes,
        size_estimated: false,
        risk_level: RiskLevel::Safe,
        selected_by_default: true,
        opt_in: None,
        requires_root: true,
    }
}

fn scan_dnf_unneeded(
    ctx: &ScanContext,
    primary_dnf: &str,
    items: &mut Vec<ScanItem>,
    warnings: &mut Vec<String>,
) -> Result<()> {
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
            let unneeded = parse_dnf_unneeded_output(&out.stdout);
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
                        format_pkg_sample(&unneeded)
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
        Err(err) => warnings.push(format!("Failed to query unneeded DNF packages: {err}")),
    }
    Ok(())
}

fn scan_ostree_items(
    ctx: &ScanContext,
    deployments: &[OstreeDeployment],
    items: &mut Vec<ScanItem>,
    warnings: &mut Vec<String>,
) -> Result<()> {
    let meta_bytes =
        measure_cache_dir_cancellable(&ctx.paths.rpm_ostree_cache_dir, warnings, &ctx.cancel)?;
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

    let versions = removable_ostree_versions(deployments);
    if !versions.is_empty() {
        items.push(ScanItem {
            id: "fedora_dnf:ostree_rollback".to_string(),
            title: format!("rpm-ostree rollback deployment(s) ({})", versions.len()),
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
    Ok(())
}
