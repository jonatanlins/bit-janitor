mod parse;
mod scan;
#[cfg(test)]
mod tests;

pub use parse::OstreeDeployment;

use crate::core::command::{CommandSpec, HostPlatform};
use crate::core::error::Result;
use crate::core::platform::{HostCapabilities, LinuxDistro};
use crate::core::session::ModuleCleanSession;
use crate::core::types::{
    CleanContext, CleanReport, CleanerModule, ModuleCategory, RiskLevel, ScanContext, ScanReport,
};
use parse::DnfBins;
use scan::detect_dnf_bins;

/// Cleaner module for Fedora Linux (`dnf`, `dnf5`, and `rpm-ostree` on Silverblue/Kinoite).
#[derive(Debug, Default)]
pub struct FedoraDnfModule;

impl FedoraDnfModule {
    pub fn new() -> Self {
        Self
    }

    /// Parses `<name>\t<installsize>` (or plain `<name>`) lines from `dnf repoquery --unneeded`.
    pub fn parse_dnf_unneeded_output(output: &str) -> Vec<(String, u64)> {
        parse::parse_dnf_unneeded_output(output)
    }

    /// Parses `deployments` from `rpm-ostree status --json`.
    pub fn parse_rpm_ostree_deployments(raw_json: &str) -> Result<Vec<OstreeDeployment>> {
        parse::parse_rpm_ostree_deployments(raw_json)
    }

    fn resolve_clean_spec(item_id: &str, dnf_bins: &DnfBins) -> Option<CommandSpec> {
        match item_id {
            "fedora_dnf:cache_dnf5" => Some(CommandSpec::new(
                dnf_bins.dnf5.as_deref()?,
                ["clean", "all"],
                true,
            )),
            "fedora_dnf:cache_dnf4" => Some(CommandSpec::new(
                dnf_bins.dnf4.as_deref()?,
                ["clean", "all"],
                true,
            )),
            "fedora_dnf:autoremove" => Some(CommandSpec::new(
                dnf_bins.primary()?,
                ["autoremove", "-y"],
                true,
            )),
            "fedora_dnf:ostree_metadata" => Some(CommandSpec::new(
                "rpm-ostree",
                ["cleanup", "--base", "--repomd"],
                true,
            )),
            "fedora_dnf:ostree_rollback" => Some(CommandSpec::new(
                "rpm-ostree",
                ["cleanup", "--rollback"],
                true,
            )),
            _ => None,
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
        scan::scan_fedora(self, ctx)
    }

    fn clean(&self, ctx: &CleanContext, dry_run: bool) -> Result<CleanReport> {
        let scan_report = self.scan(&ctx.scan)?;
        let mut session = ModuleCleanSession::new(self, ctx, dry_run);

        if !scan_report.available {
            return Ok(session.finish());
        }

        let dnf_bins = detect_dnf_bins(&ctx.scan)?;
        let backend = session.privilege_backend();

        for item in &scan_report.items {
            if !ctx.is_selected(item) {
                continue;
            }
            let Some(spec) = Self::resolve_clean_spec(&item.id, &dnf_bins) else {
                continue;
            };
            let cmd_display = spec.display_command();
            session.submit_privileged_item(
                item,
                spec,
                Some(format!(
                    "Queued privileged Fedora task ({cmd_display}) for single {backend} batch"
                )),
            );
        }

        Ok(session.finish())
    }
}
