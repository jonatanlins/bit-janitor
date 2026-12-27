mod clean;
mod discovery;
#[cfg(test)]
mod tests;

pub use discovery::Generation;

use crate::core::error::Result;
use crate::core::modules::nix_common::resolve_nix_bin;
use crate::core::platform::{HostCapabilities, LinuxDistro};
use crate::core::types::{
    CleanContext, CleanReport, CleanerModule, ModuleCategory, RetentionMode, RetentionPolicy,
    RetentionUnit, RiskLevel, ScanContext, ScanItem, ScanReport,
};
use chrono::{DateTime, Utc};
use std::path::Path;

struct GenerationProfileSpec {
    id_prefix: &'static str,
    title_prefix: &'static str,
    requires_root: bool,
}

const SYSTEM_PROFILE_SPEC: GenerationProfileSpec = GenerationProfileSpec {
    id_prefix: "generations:system",
    title_prefix: "System generation",
    requires_root: true,
};

const HM_PROFILE_SPEC: GenerationProfileSpec = GenerationProfileSpec {
    id_prefix: "generations:hm",
    title_prefix: "Home Manager generation",
    requires_root: false,
};

/// Cleaner module for NixOS system and Home Manager generations (`generations`).
#[derive(Debug, Default)]
pub struct GenerationsModule;

impl GenerationsModule {
    pub fn new() -> Self {
        Self
    }

    /// Lists `<prefix>-<N>-link` generations in `dir`, marking whichever matches the `<prefix>` active symlink.
    pub fn list_generations(dir: &Path, prefix: &str) -> Result<Vec<Generation>> {
        discovery::list_generations(dir, prefix)
    }

    /// Lists `<prefix>-<N>-link` generations in `dir`, marking generations matching either the
    /// `<prefix>` active symlink or an optional booted system symlink (e.g. `/run/booted-system`).
    pub fn list_generations_with_booted(
        dir: &Path,
        prefix: &str,
        booted_system: Option<&Path>,
    ) -> Result<Vec<Generation>> {
        discovery::list_generations_with_booted(dir, prefix, booted_system)
    }

    /// Returns the subset of `gens` eligible for deletion under `policy`.
    ///
    /// The active/booted generation (`gen.is_current`) is ALWAYS preserved.
    /// If no generation is marked active (e.g. broken profile symlink), at least the newest
    /// generation is preserved even when `keep_generations` is `Some(0)`.
    /// When both `keep_generations` and `older_than_days` are set, a generation is deleted
    /// only if it satisfies neither protection (conservative intersection).
    pub fn select_removable_generations(
        gens: &[Generation],
        policy: &RetentionPolicy,
        now: DateTime<Utc>,
    ) -> Vec<Generation> {
        discovery::select_removable_generations(gens, policy, now)
    }

    fn load_profiles(
        ctx: &ScanContext,
        warnings: &mut Vec<String>,
    ) -> (Vec<Generation>, Vec<Generation>) {
        let booted_path = (!ctx.paths.booted_system_path.as_os_str().is_empty())
            .then_some(ctx.paths.booted_system_path.as_path());
        let sys_gens = match Self::list_generations_with_booted(
            &ctx.paths.system_profiles_dir,
            "system",
            booted_path,
        ) {
            Ok(gens) => gens,
            Err(err) => {
                warnings.push(format!("Could not read system profiles: {err}"));
                Vec::new()
            }
        };

        let hm_gens = match discovery::resolve_hm_dir(ctx) {
            Some(dir) => match Self::list_generations(&dir, "home-manager") {
                Ok(gens) => gens,
                Err(err) => {
                    warnings.push(format!("Could not read Home Manager profiles: {err}"));
                    Vec::new()
                }
            },
            None => Vec::new(),
        };

        (sys_gens, hm_gens)
    }

    fn has_any_nix_installation(ctx: &ScanContext) -> bool {
        ctx.paths.nix_store_dir.is_dir()
            || ["nix", "nix-env", "nix-collect-garbage"].iter().any(|bin| {
                resolve_nix_bin(
                    ctx.runner.as_ref(),
                    &ctx.paths.home_dir,
                    &ctx.paths.xdg_state_home,
                    bin,
                )
                .is_some()
            })
    }

    fn append_profile_items(
        ctx: &ScanContext,
        gens: &[Generation],
        spec: &GenerationProfileSpec,
        out: &mut (Vec<ScanItem>, Vec<String>),
    ) -> Result<()> {
        if gens.is_empty() {
            return Ok(());
        }
        let removable = Self::select_removable_generations(gens, &ctx.policy.retention, ctx.now);
        let sizes = discovery::estimate_exclusive_bytes(ctx, gens, &removable, &mut out.1)?;

        for g in removable {
            let size = sizes.get(&g.number).copied().unwrap_or(0);
            let date_str = g.created_at.format("%Y-%m-%d %H:%M UTC");
            out.0.push(ScanItem {
                id: format!("{}:{}", spec.id_prefix, g.number),
                title: format!("{} #{}", spec.title_prefix, g.number),
                description: format!("Created {date_str} ({})", g.path.display()),
                path: Some(g.path),
                size_bytes: size,
                size_estimated: true,
                risk_level: RiskLevel::Moderate,
                selected_by_default: true,
                opt_in: None,
                requires_root: spec.requires_root,
            });
        }
        Ok(())
    }
}

impl CleanerModule for GenerationsModule {
    fn id(&self) -> &'static str {
        "generations"
    }

    fn name(&self) -> &'static str {
        "NixOS / nix-darwin & Home Manager Generations"
    }

    fn short_name(&self) -> &'static str {
        "Generations"
    }

    fn description(&self) -> &'static str {
        "Removes old NixOS / nix-darwin system and Home Manager profile generations (refreshes boot menu on NixOS)"
    }

    fn category(&self) -> ModuleCategory {
        ModuleCategory::Nix
    }

    fn retention_mode(&self) -> RetentionMode {
        RetentionMode::GenerationsAndAge {
            unit: RetentionUnit::Generations,
        }
    }

    fn risk_level(&self) -> RiskLevel {
        RiskLevel::Moderate
    }

    fn requires_root(&self) -> bool {
        true
    }

    fn is_relevant(&self, caps: &HostCapabilities) -> bool {
        caps.distro == Some(LinuxDistro::NixOs) || caps.has_nix
    }

    fn scan(&self, ctx: &ScanContext) -> Result<ScanReport> {
        let mut out = (Vec::new(), Vec::new());
        let (sys_gens, hm_gens) = Self::load_profiles(ctx, &mut out.1);

        if sys_gens.is_empty() && hm_gens.is_empty() {
            let reason = if Self::has_any_nix_installation(ctx) {
                "No NixOS / nix-darwin system or Home Manager profiles found on this host"
            } else {
                "Nix is not installed (no NixOS / nix-darwin system or Home Manager profiles found)"
            };
            return Ok(ScanReport::unavailable(self, reason, out.1));
        }

        if resolve_nix_bin(
            ctx.runner.as_ref(),
            &ctx.paths.home_dir,
            &ctx.paths.xdg_state_home,
            "nix-env",
        )
        .is_none()
        {
            out.1.push(
                "nix-env was not found in PATH or standard Nix profile directories; generation deletion requires nix-env"
                    .to_string(),
            );
        }

        Self::append_profile_items(ctx, &sys_gens, &SYSTEM_PROFILE_SPEC, &mut out)?;
        Self::append_profile_items(ctx, &hm_gens, &HM_PROFILE_SPEC, &mut out)?;

        Ok(ScanReport::for_module(self, true, None, out.0, out.1))
    }

    fn clean(&self, ctx: &CleanContext, dry_run: bool) -> Result<CleanReport> {
        clean::clean_generations(self, ctx, dry_run)
    }
}
