mod parse;
#[cfg(test)]
mod tests;

use crate::core::command::{CommandSpec, HostPlatform};
use crate::core::error::{CleanerError, Result};
use crate::core::platform::{HostCapabilities, LinuxDistro};
use crate::core::safety::measure_cache_dir_cancellable;
use crate::core::session::ModuleCleanSession;
use crate::core::types::{
    CleanContext, CleanReport, CleanerModule, ModuleCategory, RiskLevel, ScanContext, ScanItem,
    ScanReport,
};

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
        parse::parse_zypper_purge_kernels_dry_run(output)
    }

    /// Estimates surplus multiversion kernels (> 2 per kernel flavor) from `rpm -qa --qf '%{NAME}\t%{VERSION}-%{RELEASE}\t%{SIZE}\n'`.
    pub fn parse_rpm_kernel_surplus(output: &str) -> (usize, u64) {
        parse::parse_rpm_kernel_surplus(output)
    }

    fn scan_cache_dir(
        ctx: &ScanContext,
        items: &mut Vec<ScanItem>,
        warnings: &mut Vec<String>,
    ) -> Result<()> {
        let cache_bytes =
            measure_cache_dir_cancellable(&ctx.paths.zypper_cache_dir, warnings, &ctx.cancel)?;
        if cache_bytes > 0 {
            items.push(ScanItem {
                id: "opensuse_zypper:cache".to_string(),
                title: "Zypper package & repository cache".to_string(),
                description: format!(
                    "Cached metadata and RPMs in {} (`zypper clean --all`)",
                    ctx.paths.zypper_cache_dir.display()
                ),
                path: Some(ctx.paths.zypper_cache_dir.clone()),
                size_bytes: cache_bytes,
                size_estimated: false,
                risk_level: RiskLevel::Safe,
                selected_by_default: true,
                opt_in: None,
                requires_root: true,
            });
        }
        Ok(())
    }

    fn scan_purge_kernels(
        ctx: &ScanContext,
        items: &mut Vec<ScanItem>,
        warnings: &mut Vec<String>,
    ) -> Result<()> {
        let out = match ctx.runner.run_allow_nonzero(
            "zypper",
            &[
                "--non-interactive",
                "--no-refresh",
                "purge-kernels",
                "--dry-run",
            ],
        ) {
            Ok(out) => out,
            Err(CleanerError::Cancelled) => return Err(CleanerError::Cancelled),
            Err(err) => {
                warnings.push(format!("Failed to inspect `zypper purge-kernels`: {err}"));
                return Ok(());
            }
        };

        let combined = format!("{}\n{}", out.stdout, out.stderr);
        if let Some((count, freed_bytes)) = Self::parse_zypper_purge_kernels_dry_run(&combined) {
            if count > 0 {
                items.push(parse::make_purge_kernels_item(
                    format!("Old kernel packages (purge-kernels, {count} pkg(s))"),
                    freed_bytes,
                ));
            }
            return Ok(());
        }

        if parse::needs_rpm_fallback(&combined) && ctx.runner.command_exists("rpm") {
            Self::scan_rpm_kernel_fallback(ctx, items, warnings)?;
        } else if !combined.trim().is_empty() {
            warnings.push(format!(
                "Could not check `zypper purge-kernels --dry-run`: {}",
                combined.lines().next().unwrap_or("").trim()
            ));
        }
        Ok(())
    }

    fn scan_rpm_kernel_fallback(
        ctx: &ScanContext,
        items: &mut Vec<ScanItem>,
        warnings: &mut Vec<String>,
    ) -> Result<()> {
        match ctx.runner.run_allow_nonzero(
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
        ) {
            Ok(rpm_out) if rpm_out.success() => {
                let (count, est_bytes) = Self::parse_rpm_kernel_surplus(&rpm_out.stdout);
                if count > 0 {
                    items.push(parse::make_purge_kernels_item(
                        format!("Old kernel packages (estimated {count} surplus pkg(s))"),
                        est_bytes,
                    ));
                }
            }
            Ok(rpm_out) => {
                let err_txt = rpm_out.stderr.trim();
                if !err_txt.is_empty() {
                    warnings.push(format!(
                        "Could not query installed kernels via rpm: {err_txt}"
                    ));
                }
            }
            Err(CleanerError::Cancelled) => return Err(CleanerError::Cancelled),
            Err(err) => warnings.push(format!("Failed to query installed kernels via rpm: {err}")),
        }
        Ok(())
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

    fn is_relevant(&self, caps: &HostCapabilities) -> bool {
        caps.platform == HostPlatform::Linux
            && (caps.distro == Some(LinuxDistro::OpenSuse) || caps.has_zypper)
    }

    fn scan(&self, ctx: &ScanContext) -> Result<ScanReport> {
        if ctx.platform != HostPlatform::Linux {
            return Ok(ScanReport::unavailable(
                self,
                "openSUSE Zypper is only supported on Linux",
                Vec::new(),
            ));
        }

        if !ctx.runner.command_exists("zypper") {
            return Ok(ScanReport::unavailable(
                self,
                "Zypper (`zypper`) is not installed",
                Vec::new(),
            ));
        }

        let mut items = Vec::new();
        let mut warnings = Vec::new();
        Self::scan_cache_dir(ctx, &mut items, &mut warnings)?;
        Self::scan_purge_kernels(ctx, &mut items, &mut warnings)?;

        Ok(ScanReport::for_module(self, true, None, items, warnings))
    }

    fn clean(&self, ctx: &CleanContext, dry_run: bool) -> Result<CleanReport> {
        let scan_report = self.scan(&ctx.scan)?;
        let mut session = ModuleCleanSession::new(self, ctx, dry_run);

        if !scan_report.available {
            return Ok(session.finish());
        }

        let backend = session.privilege_backend();
        for item in &scan_report.items {
            if !ctx.is_selected(item) {
                continue;
            }
            let spec = match item.id.as_str() {
                "opensuse_zypper:cache" => {
                    CommandSpec::new("zypper", ["--non-interactive", "clean", "--all"], true)
                }
                "opensuse_zypper:purge_kernels" => CommandSpec::new(
                    "zypper",
                    ["--non-interactive", "--no-refresh", "purge-kernels"],
                    true,
                ),
                _ => continue,
            };

            let cmd_display = spec.display_command();
            session.submit_privileged_item(
                item,
                spec,
                Some(format!(
                    "Queued privileged Zypper task ({cmd_display}) for single {backend} batch"
                )),
            );
        }

        Ok(session.finish())
    }
}
