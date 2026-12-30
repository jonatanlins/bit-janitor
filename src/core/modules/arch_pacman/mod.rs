mod parse;
mod scan;
#[cfg(test)]
mod tests;

use crate::core::command::{CommandSpec, HostPlatform};
use crate::core::error::Result;
use crate::core::platform::{HostCapabilities, LinuxDistro};
use crate::core::safety::safe_remove_dir_contents_filtered;
use crate::core::session::ModuleCleanSession;
use crate::core::types::{
    CleanContext, CleanReport, CleanerModule, ModuleCategory, RetentionMode, RiskLevel,
    ScanContext, ScanItem, ScanReport, UnattendedSupport,
};
use scan::{AUR_TARGETS, OrphanQueryOutcome};
use std::path::Path;
use std::sync::Arc;

/// Cleaner module for Arch Linux Pacman (`paccache`, opt-in orphans) and AUR helper caches (`yay`, `paru`).
#[derive(Debug, Default)]
pub struct ArchPacmanModule;

impl ArchPacmanModule {
    pub fn new() -> Self {
        Self
    }

    /// Parses `paccache -d` output into `Some((candidate_count, bytes_saved))`.
    pub fn parse_paccache_dry_run(output: &str) -> Option<(usize, u64)> {
        parse::parse_paccache_dry_run(output)
    }

    /// Validates an Arch package name token before passing it to `pacman -Rns`.
    pub fn is_valid_arch_pkg_name(name: &str) -> bool {
        parse::is_valid_arch_pkg_name(name)
    }

    /// Sums `Installed Size : <value>` fields from `pacman -Qi` output.
    pub fn parse_pacman_installed_sizes(output: &str) -> u64 {
        parse::parse_pacman_installed_sizes(output)
    }

    fn clean_aur_cache(dir: &Path, preserved_file: &str, home_dir: &Path) -> Result<u64> {
        safe_remove_dir_contents_filtered(dir, Some(home_dir), |n| n == preserved_file)
    }

    fn clean_aur_item(ctx: &CleanContext, item: &ScanItem, session: &mut ModuleCleanSession) {
        let Some(&(_, _, subdir, preserved)) =
            AUR_TARGETS.iter().find(|(id, _, _, _)| *id == item.id)
        else {
            return;
        };
        let dir = ctx.scan.paths.xdg_cache_home.join(subdir);
        let cmd_note = format!("clear {} (preserving {preserved})", dir.display());
        if session.dry_run() {
            session.record_dry_run(
                item.id.clone(),
                item.title.clone(),
                item.size_bytes,
                false,
                Some(cmd_note.clone()),
                format!("[dry-run] Would {cmd_note}"),
            );
            return;
        }

        match Self::clean_aur_cache(&dir, preserved, &ctx.scan.paths.home_dir) {
            Ok(freed) => session.record_cleaned(
                item.id.clone(),
                item.title.clone(),
                freed,
                false,
                Some(cmd_note),
                format!("Cleared: {}", dir.display()),
            ),
            Err(err) => session.record_failed(
                item.id.clone(),
                item.title.clone(),
                false,
                Some(cmd_note),
                err.to_string(),
            ),
        }
    }

    fn build_orphans_spec(
        ctx: &ScanContext,
        item: &ScanItem,
        scanned_orphans: Option<&[String]>,
        session: &mut ModuleCleanSession,
    ) -> Result<Option<CommandSpec>> {
        let queried;
        let orphans = if let Some(list) = scanned_orphans {
            list
        } else {
            let mut orphan_warnings = Vec::new();
            match scan::query_orphans(ctx, &mut orphan_warnings)? {
                OrphanQueryOutcome::Ok(list) => {
                    for w in orphan_warnings {
                        session.log(w);
                    }
                    queried = list;
                    &queried
                }
                OrphanQueryOutcome::Failed(err) => {
                    session.record_failed(
                        item.id.clone(),
                        item.title.clone(),
                        true,
                        Some("pacman -Qtdq".to_string()),
                        err,
                    );
                    return Ok(None);
                }
            }
        };

        let mut args = vec!["-Rns".to_string(), "--noconfirm".to_string()];
        for pkg in orphans {
            if Self::is_valid_arch_pkg_name(pkg) {
                args.push(pkg.clone());
            }
        }
        if args.len() == 2 {
            session.log("Skipped orphan removal: no valid orphan packages remain");
            session.record_skipped(item.id.clone(), item.title.clone(), true, None);
            return Ok(None);
        }
        Ok(Some(CommandSpec::new("pacman", args, true)))
    }

    fn resolve_privileged_spec(
        ctx: &ScanContext,
        item: &ScanItem,
        keep_str: &str,
        scanned_orphans: Option<&[String]>,
        session: &mut ModuleCleanSession,
    ) -> Result<Option<CommandSpec>> {
        match item.id.as_str() {
            "arch_pacman:paccache" => Ok(Some(CommandSpec::new(
                "paccache",
                ["-r", "-k", keep_str],
                true,
            ))),
            "arch_pacman:paccache_uninstalled" => Ok(Some(CommandSpec::new(
                "paccache",
                ["-r", "-u", "-k", "0"],
                true,
            ))),
            "arch_pacman:orphans" => Self::build_orphans_spec(ctx, item, scanned_orphans, session),
            _ => Ok(None),
        }
    }
}

impl CleanerModule for ArchPacmanModule {
    fn id(&self) -> &'static str {
        "arch_pacman"
    }

    fn name(&self) -> &'static str {
        "Arch Linux Packages (Pacman & AUR)"
    }

    fn short_name(&self) -> &'static str {
        "Pacman & AUR"
    }

    fn description(&self) -> &'static str {
        "Safely prunes Pacman cache via paccache retention, removes optional orphans, and clears yay/paru caches"
    }

    fn category(&self) -> ModuleCategory {
        ModuleCategory::PackageManager
    }

    fn retention_mode(&self) -> RetentionMode {
        RetentionMode::PackageVersions
    }

    fn risk_level(&self) -> RiskLevel {
        RiskLevel::Safe
    }

    fn requires_root(&self) -> bool {
        true
    }

    fn unattended_support(&self, _platform: HostPlatform) -> UnattendedSupport {
        UnattendedSupport {
            safe_items: true,
            moderate_items: false,
            has_root_only_items: true,
        }
    }

    fn is_relevant(&self, caps: &HostCapabilities) -> bool {
        caps.platform == HostPlatform::Linux
            && (caps.distro == Some(LinuxDistro::Arch) || caps.has_pacman)
    }

    fn scan(&self, ctx: &ScanContext) -> Result<ScanReport> {
        Ok(scan::scan_arch_pacman(self, ctx)?.report)
    }

    fn clean(&self, ctx: &CleanContext, dry_run: bool) -> Result<CleanReport> {
        let (scan_report, scanned_orphans) =
            if let Some(cached) = ctx.cached_scans.as_ref().and_then(|m| m.get(self.id())) {
                (Arc::clone(cached), None)
            } else {
                let out = scan::scan_arch_pacman(self, &ctx.scan)?;
                (Arc::new(out.report), out.orphans)
            };
        let mut session = ModuleCleanSession::new(self, ctx, dry_run);

        if !scan_report.available {
            return Ok(session.finish());
        }

        let keep_str = parse::effective_keep(&ctx.scan, &mut None).to_string();
        let backend = session.privilege_backend();

        for item in &scan_report.items {
            ctx.scan.cancel.check()?;
            if !ctx.is_selected(item) {
                continue;
            }
            match item.id.as_str() {
                "arch_pacman:aur_yay" | "arch_pacman:aur_paru" => {
                    Self::clean_aur_item(ctx, item, &mut session);
                }
                _ => {
                    if let Some(spec) = Self::resolve_privileged_spec(
                        &ctx.scan,
                        item,
                        &keep_str,
                        scanned_orphans.as_deref(),
                        &mut session,
                    )? {
                        let cmd_display = spec.display_command();
                        session.submit_privileged_item(
                            item,
                            spec,
                            Some(format!(
                                "Queued privileged Arch task ({cmd_display}) for single {backend} batch"
                            )),
                        );
                    }
                }
            }
        }

        Ok(session.finish())
    }
}
