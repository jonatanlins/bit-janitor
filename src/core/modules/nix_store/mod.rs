mod clean;
mod gc_roots;
#[cfg(test)]
mod tests;

pub use gc_roots::ResultSymlinkEntry;

use crate::core::cancel::CancelToken;
use crate::core::command::HostPlatform;
use crate::core::error::Result;
use crate::core::modules::nix_common::resolve_nix_bin;
use crate::core::platform::{HostCapabilities, LinuxDistro};
use crate::core::sys::current_uid;
use crate::core::types::{
    CleanContext, CleanReport, CleanerModule, ModuleCategory, OptInKind, RiskLevel, ScanContext,
    ScanItem, ScanReport,
};
use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// Cleaner module for orphan `result*` Nix GC root symlinks, `nix-collect-garbage`, and `nix store optimise`.
#[derive(Debug, Default)]
pub struct NixStoreModule;

impl NixStoreModule {
    pub fn new() -> Self {
        Self
    }

    /// Walks `root` up to `max_depth` looking for symlinks named `result*` pointing to `/nix/store/*`
    /// using platform-aware directory pruning, aborting promptly when `cancel` is triggered.
    pub fn find_result_symlinks_cancellable(
        root: &Path,
        max_depth: usize,
        platform: HostPlatform,
        cancel: &CancelToken,
    ) -> Result<(Vec<ResultSymlinkEntry>, usize)> {
        gc_roots::find_result_symlinks_cancellable(root, max_depth, platform, cancel)
    }

    /// Walks `root` up to `max_depth` looking for symlinks named `result*` pointing to `/nix/store/*`
    /// using platform-aware directory pruning (e.g., avoiding macOS TCC prompts under `$HOME`).
    ///
    /// Returns `(discovered_symlinks, permission_denied_count)`.
    pub fn find_result_symlinks_for_platform(
        root: &Path,
        max_depth: usize,
        platform: HostPlatform,
    ) -> (Vec<ResultSymlinkEntry>, usize) {
        gc_roots::find_result_symlinks_for_platform(root, max_depth, platform)
    }

    /// Walks `root` up to `max_depth` looking for symlinks named `result*` pointing to `/nix/store/*`.
    pub fn find_result_symlinks(root: &Path, max_depth: usize) -> Vec<(PathBuf, PathBuf, bool)> {
        gc_roots::find_result_symlinks(root, max_depth)
    }

    /// Attempts to extract freed bytes from `nix-collect-garbage` or `nix store optimise` output.
    pub fn parse_nix_freed_bytes(output: &str) -> u64 {
        gc_roots::parse_nix_freed_bytes(output)
    }

    fn is_multi_user_daemon_missing(ctx: &ScanContext) -> bool {
        let daemon_dir_exists = ctx
            .paths
            .nix_daemon_socket
            .parent()
            .is_some_and(Path::is_dir);
        let root_owned_store = fs::metadata(&ctx.paths.nix_store_dir)
            .map(|m| m.uid() == 0 && current_uid() != 0)
            .unwrap_or(false);
        (daemon_dir_exists || root_owned_store)
            && fs::symlink_metadata(&ctx.paths.nix_daemon_socket).is_err()
    }

    fn daemon_missing_warning(ctx: &ScanContext) -> String {
        let start_hint = match ctx.platform {
            HostPlatform::Linux => "sudo systemctl start nix-daemon.socket",
            HostPlatform::MacOs => {
                "sudo launchctl kickstart -k system/org.nixos.nix-daemon (or systems.determinate.nix-daemon)"
            }
        };
        format!(
            "Multi-user Nix store detected, but nix-daemon socket ({}) is missing; ensure nix-daemon is running (e.g. {start_hint}).",
            ctx.paths.nix_daemon_socket.display()
        )
    }

    fn unavailable_reason(has_nix_cli: bool, has_nix_store: bool) -> Option<&'static str> {
        match (has_nix_cli, has_nix_store) {
            (false, false) => {
                Some("Nix is not installed (no /nix/store directory or Nix CLI found)")
            }
            (false, true) => Some(
                "Found /nix/store, but Nix CLI tools (nix / nix-collect-garbage) were not found in PATH",
            ),
            (true, false) => Some("Nix CLI found, but /nix/store does not exist"),
            (true, true) => None,
        }
    }

    fn build_gc_root_items(
        symlinks: Vec<ResultSymlinkEntry>,
        closure_sizes: &HashMap<String, u64>,
    ) -> Vec<ScanItem> {
        symlinks
            .into_iter()
            .map(|(path, target, exists)| {
                let key = target.to_string_lossy().into_owned();
                let size_bytes = if exists {
                    closure_sizes.get(&key).copied().unwrap_or(0)
                } else {
                    0
                };
                let state_note = if exists {
                    format!("-> {}", target.display())
                } else {
                    format!("-> {} (dangling symlink)", target.display())
                };
                ScanItem {
                    id: format!("nix_store:gc_root:{}", path.display()),
                    title: format!("Orphan GC root {}", path.display()),
                    description: state_note,
                    path: Some(path),
                    size_bytes,
                    size_estimated: exists,
                    risk_level: RiskLevel::Moderate,
                    selected_by_default: true,
                    opt_in: None,
                    requires_root: false,
                }
            })
            .collect()
    }

    fn append_maintenance_items(has_gc: bool, has_nix: bool, items: &mut Vec<ScanItem>) {
        if has_gc {
            items.push(ScanItem {
                id: "nix_store:gc".to_string(),
                title: "Run Nix garbage collector (nix-collect-garbage)".to_string(),
                description: "Reclaims unreferenced store paths without touching live GC roots"
                    .to_string(),
                path: None,
                size_bytes: 0,
                size_estimated: true,
                risk_level: RiskLevel::Safe,
                selected_by_default: true,
                opt_in: None,
                requires_root: false,
            });
        }
        if has_nix {
            items.push(ScanItem {
                id: "nix_store:optimise".to_string(),
                title: "Optimise Nix store (nix store optimise)".to_string(),
                description: "Deduplicates identical files in /nix/store using hard links"
                    .to_string(),
                path: None,
                size_bytes: 0,
                size_estimated: true,
                risk_level: RiskLevel::Safe,
                selected_by_default: false,
                opt_in: Some(OptInKind::NixStoreOptimise),
                requires_root: false,
            });
        }
    }
}

impl CleanerModule for NixStoreModule {
    fn id(&self) -> &'static str {
        "nix_store"
    }

    fn name(&self) -> &'static str {
        "Nix Store & Orphan GC Roots"
    }

    fn short_name(&self) -> &'static str {
        "Nix Store & Roots"
    }

    fn description(&self) -> &'static str {
        "Finds forgotten result* GC root symlinks in your home directory and runs Nix garbage collection / store optimisation"
    }

    fn category(&self) -> ModuleCategory {
        ModuleCategory::Nix
    }

    fn risk_level(&self) -> RiskLevel {
        RiskLevel::Moderate
    }

    fn requires_root(&self) -> bool {
        false
    }

    fn is_relevant(&self, caps: &HostCapabilities) -> bool {
        caps.distro == Some(LinuxDistro::NixOs) || caps.has_nix
    }

    fn scan(&self, ctx: &ScanContext) -> Result<ScanReport> {
        let nix_gc_bin = resolve_nix_bin(
            ctx.runner.as_ref(),
            &ctx.paths.home_dir,
            &ctx.paths.xdg_state_home,
            "nix-collect-garbage",
        );
        let nix_bin = resolve_nix_bin(
            ctx.runner.as_ref(),
            &ctx.paths.home_dir,
            &ctx.paths.xdg_state_home,
            "nix",
        );
        let has_nix_cli = nix_gc_bin.is_some() || nix_bin.is_some();
        let has_nix_store = ctx.paths.nix_store_dir.is_dir();

        if let Some(reason) = Self::unavailable_reason(has_nix_cli, has_nix_store) {
            return Ok(ScanReport::unavailable(self, reason, Vec::new()));
        }

        let mut warnings = Vec::new();
        if Self::is_multi_user_daemon_missing(ctx) {
            warnings.push(Self::daemon_missing_warning(ctx));
        }

        let (symlinks, permission_denied_count) = Self::find_result_symlinks_cancellable(
            &ctx.paths.home_dir,
            ctx.policy.gc_root_max_depth,
            ctx.platform,
            &ctx.cancel,
        )?;
        if permission_denied_count > 0 {
            warnings.push(format!(
                "Skipped {permission_denied_count} unreadable directory(ies) while scanning for GC roots (permission denied)"
            ));
        }

        let live_targets: Vec<PathBuf> = symlinks
            .iter()
            .filter(|(_, _, exists)| *exists)
            .map(|(_, target, _)| target.clone())
            .collect();
        let closure_sizes = gc_roots::query_closure_sizes(ctx, &live_targets, &mut warnings)?;

        let mut items = Self::build_gc_root_items(symlinks, &closure_sizes);
        Self::append_maintenance_items(nix_gc_bin.is_some(), nix_bin.is_some(), &mut items);

        Ok(ScanReport::for_module(self, true, None, items, warnings))
    }

    fn clean(&self, ctx: &CleanContext, dry_run: bool) -> Result<CleanReport> {
        clean::clean_nix_store(self, ctx, dry_run)
    }
}
