use crate::core::cancel::CancelToken;
use crate::core::command::{CommandSpec, HostPlatform};
use crate::core::error::{CleanerError, Result};
use crate::core::format::parse_human_size;
use crate::core::platform::{HostCapabilities, LinuxDistro};
use crate::core::safety::{
    DirInspectOutcome, inspect_user_clean_dir_cancellable, safe_remove_dir_contents_filtered,
};
use crate::core::session::{ModuleCleanSession, PendingAction};
use crate::core::types::{
    CleanContext, CleanReport, CleanerModule, ModuleCategory, OptInKind, RetentionMode, RiskLevel,
    ScanContext, ScanItem, ScanReport,
};
use std::fs;
use std::path::Path;

/// Cleaner module for Arch Linux Pacman (`paccache`, opt-in orphans) and AUR helper caches (`yay`, `paru`).
#[derive(Debug, Default)]
pub struct ArchPacmanModule;

impl ArchPacmanModule {
    pub fn new() -> Self {
        Self
    }

    /// Parses `paccache -d` output into `Some((candidate_count, bytes_saved))`.
    pub fn parse_paccache_dry_run(output: &str) -> Option<(usize, u64)> {
        let lower = output.to_ascii_lowercase();
        if lower.contains("no candidate packages found") {
            return Some((0, 0));
        }

        for line in output.lines() {
            let line_lower = line.to_ascii_lowercase();
            let Some(after_colon) = line_lower
                .find("finished dry run:")
                .map(|idx| &line[idx + "finished dry run:".len()..])
            else {
                continue;
            };

            let trimmed = after_colon.trim();
            let count_str = trimmed.split_whitespace().next()?;
            let count = count_str.parse::<usize>().ok()?;

            let saved_bytes = if let Some(saved_idx) = trimmed.to_ascii_lowercase().find("saved:") {
                let rest = &trimmed[saved_idx + "saved:".len()..];
                let size_part = rest.split(')').next().unwrap_or(rest).trim();
                parse_human_size(size_part).unwrap_or(0)
            } else {
                0
            };

            return Some((count, saved_bytes));
        }

        None
    }

    /// Validates an Arch package name token before passing it to `pacman -Rns`.
    pub fn is_valid_arch_pkg_name(name: &str) -> bool {
        !name.is_empty()
            && !name.starts_with('-')
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+' | b'@'))
    }

    /// Sums `Installed Size : <value>` fields from `pacman -Qi` output.
    pub fn parse_pacman_installed_sizes(output: &str) -> u64 {
        let mut total = 0u64;
        for line in output.lines() {
            let Some((key, val)) = line.split_once(':') else {
                continue;
            };
            if key.trim().eq_ignore_ascii_case("Installed Size")
                && let Some(bytes) = parse_human_size(val.trim())
            {
                total = total.saturating_add(bytes);
            }
        }
        total
    }

    fn effective_keep(ctx: &ScanContext, warnings: &mut Option<&mut Vec<String>>) -> usize {
        let raw = ctx.policy.retention.keep_generations.unwrap_or(3);
        if raw == 0 {
            if let Some(w) = warnings.as_deref_mut() {
                w.push(
                    "Clamped Pacman cache retention from 0 to 1 (refusing to wipe all cached package versions)"
                        .to_string(),
                );
            }
            1
        } else {
            raw
        }
    }

    fn query_orphans(ctx: &ScanContext, warnings: &mut Vec<String>) -> Result<Vec<String>> {
        ctx.check_cancelled()?;
        let out = match ctx.runner.run_allow_nonzero("pacman", &["-Qtdq"]) {
            Ok(out) => out,
            Err(CleanerError::Cancelled) => return Err(CleanerError::Cancelled),
            Err(err) => {
                warnings.push(format!("Failed to query Pacman orphan packages: {err}"));
                return Ok(Vec::new());
            }
        };

        // `pacman -Qtdq` exits 1 with empty output when there are zero orphan packages.
        // Never parse stdout as package names on any non-zero exit status.
        if !out.success() {
            let err_msg = out.stderr.trim();
            let out_msg = out.stdout.trim();
            if !err_msg.is_empty() {
                warnings.push(format!("Pacman orphan query reported: {err_msg}"));
            } else if !out_msg.is_empty() {
                warnings.push(format!(
                    "Pacman orphan query exited with status {}: {}",
                    out.status_code,
                    out_msg.lines().next().unwrap_or(out_msg)
                ));
            }
            return Ok(Vec::new());
        }

        let mut orphans = Vec::new();
        let mut rejected = 0usize;
        for line in out.stdout.lines() {
            let pkg = line.trim();
            if pkg.is_empty() {
                continue;
            }
            if Self::is_valid_arch_pkg_name(pkg) {
                orphans.push(pkg.to_string());
            } else {
                rejected += 1;
            }
        }
        if rejected > 0 {
            warnings.push(format!(
                "Ignored {rejected} invalid package token(s) from `pacman -Qtdq` output"
            ));
        }

        Ok(orphans)
    }

    fn query_orphans_size(ctx: &ScanContext, orphans: &[String]) -> Result<u64> {
        if orphans.is_empty() {
            return Ok(0);
        }
        let mut args = Vec::with_capacity(orphans.len() + 1);
        args.push("-Qi");
        for pkg in orphans {
            args.push(pkg.as_str());
        }
        match ctx.runner.run_allow_nonzero("pacman", &args) {
            Ok(out) if out.success() => Ok(Self::parse_pacman_installed_sizes(&out.stdout)),
            Err(CleanerError::Cancelled) => Err(CleanerError::Cancelled),
            _ => Ok(0),
        }
    }

    fn inspect_aur_cache(
        dir: &Path,
        preserved_file: &str,
        home_dir: &Path,
        cancel: &CancelToken,
        warnings: &mut Vec<String>,
    ) -> Result<Option<u64>> {
        match inspect_user_clean_dir_cancellable(
            dir,
            home_dir,
            "AUR cache",
            |n| n == preserved_file,
            cancel,
        )? {
            DirInspectOutcome::Safe(info) => Ok((info.bytes > 0).then_some(info.bytes)),
            DirInspectOutcome::Warning(w) => {
                warnings.push(w);
                Ok(None)
            }
            DirInspectOutcome::Missing => Ok(None),
        }
    }

    fn clean_aur_cache(dir: &Path, preserved_file: &str, home_dir: &Path) -> Result<u64> {
        safe_remove_dir_contents_filtered(dir, Some(home_dir), |n| n == preserved_file)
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

    fn is_relevant(&self, caps: &HostCapabilities) -> bool {
        caps.platform == HostPlatform::Linux
            && (caps.distro == Some(LinuxDistro::Arch) || caps.has_pacman)
    }

    fn scan(&self, ctx: &ScanContext) -> Result<ScanReport> {
        if ctx.platform != HostPlatform::Linux {
            return Ok(ScanReport::unavailable(
                self,
                "Arch Linux Pacman / AUR is only supported on Linux",
                Vec::new(),
            ));
        }

        let has_pacman = ctx.runner.command_exists("pacman");
        let has_paccache = ctx.runner.command_exists("paccache");
        let yay_dir = ctx.paths.xdg_cache_home.join("yay");
        let paru_dir = ctx.paths.xdg_cache_home.join("paru");
        let has_yay_dir = fs::symlink_metadata(&yay_dir).is_ok();
        let has_paru_dir = fs::symlink_metadata(&paru_dir).is_ok();

        if !has_pacman && !has_paccache && !has_yay_dir && !has_paru_dir {
            return Ok(ScanReport::unavailable(
                self,
                "Neither Pacman nor yay/paru caches were found on this host",
                Vec::new(),
            ));
        }

        let mut items = Vec::new();
        let mut warnings = Vec::new();
        let keep = Self::effective_keep(ctx, &mut Some(&mut warnings));
        let keep_str = keep.to_string();

        if has_paccache {
            match ctx
                .runner
                .run_allow_nonzero("paccache", &["-d", "-k", &keep_str])
            {
                Ok(out) => {
                    let combined = format!("{}\n{}", out.stdout, out.stderr);
                    if let Some((count, bytes)) = Self::parse_paccache_dry_run(&combined) {
                        if count > 0 {
                            items.push(ScanItem {
                                id: "arch_pacman:paccache".to_string(),
                                title: format!(
                                    "Prune Pacman cache (keep {keep} version(s), {count} pkg(s))"
                                ),
                                description: format!(
                                    "Runs `paccache -r -k {keep}` on {}",
                                    ctx.paths.pacman_cache_dir.display()
                                ),
                                path: Some(ctx.paths.pacman_cache_dir.clone()),
                                size_bytes: bytes,
                                size_estimated: true,
                                risk_level: RiskLevel::Safe,
                                selected_by_default: true,
                                opt_in: None,
                                requires_root: true,
                            });
                        }
                    } else if !out.success() && !combined.trim().is_empty() {
                        warnings.push(format!("paccache dry-run failed: {}", combined.trim()));
                    }
                }
                Err(CleanerError::Cancelled) => return Err(CleanerError::Cancelled),
                Err(err) => warnings.push(format!("Failed to run paccache dry-run: {err}")),
            }

            match ctx
                .runner
                .run_allow_nonzero("paccache", &["-d", "-u", "-k", "0"])
            {
                Ok(out) => {
                    let combined = format!("{}\n{}", out.stdout, out.stderr);
                    if let Some((count, bytes)) = Self::parse_paccache_dry_run(&combined) {
                        if count > 0 {
                            items.push(ScanItem {
                                id: "arch_pacman:paccache_uninstalled".to_string(),
                                title: format!(
                                    "Prune uninstalled Pacman packages ({count} pkg(s))"
                                ),
                                description:
                                    "Runs `paccache -r -u -k 0` for packages no longer installed"
                                        .to_string(),
                                path: Some(ctx.paths.pacman_cache_dir.clone()),
                                size_bytes: bytes,
                                size_estimated: true,
                                risk_level: RiskLevel::Safe,
                                selected_by_default: true,
                                opt_in: None,
                                requires_root: true,
                            });
                        }
                    } else if !out.success() && !combined.trim().is_empty() {
                        warnings.push(format!(
                            "paccache uninstalled dry-run failed: {}",
                            combined.trim()
                        ));
                    }
                }
                Err(CleanerError::Cancelled) => return Err(CleanerError::Cancelled),
                Err(err) => {
                    warnings.push(format!("Failed to run paccache uninstalled dry-run: {err}"))
                }
            }
        } else if has_pacman {
            warnings.push(
                "paccache (from pacman-contrib) is not installed; install it with 'sudo pacman -S pacman-contrib' to safely prune /var/cache/pacman/pkg with version retention."
                    .to_string(),
            );
        }

        if has_pacman {
            let orphans = Self::query_orphans(ctx, &mut warnings)?;
            if !orphans.is_empty() {
                let bytes = Self::query_orphans_size(ctx, &orphans)?;
                const MAX_SHOWN: usize = 5;
                let sample: Vec<&str> =
                    orphans.iter().take(MAX_SHOWN).map(String::as_str).collect();
                let suffix = if orphans.len() > MAX_SHOWN {
                    format!(" (+{} more)", orphans.len() - MAX_SHOWN)
                } else {
                    String::new()
                };
                items.push(ScanItem {
                    id: "arch_pacman:orphans".to_string(),
                    title: format!("Orphan Pacman packages ({} pkg(s))", orphans.len()),
                    description: format!(
                        "Opt-in removal via `pacman -Rns --noconfirm`: {}{}",
                        sample.join(", "),
                        suffix
                    ),
                    path: None,
                    size_bytes: bytes,
                    size_estimated: true,
                    risk_level: RiskLevel::Caution,
                    selected_by_default: false,
                    opt_in: Some(OptInKind::PacmanOrphans),
                    requires_root: true,
                });
            }
        }

        for (id, label, dir, preserved) in [
            (
                "arch_pacman:aur_yay",
                "yay AUR build cache",
                &yay_dir,
                "vcs.json",
            ),
            (
                "arch_pacman:aur_paru",
                "paru AUR build cache",
                &paru_dir,
                "devel.toml",
            ),
        ] {
            if let Some(bytes) = Self::inspect_aur_cache(
                dir,
                preserved,
                &ctx.paths.home_dir,
                &ctx.cancel,
                &mut warnings,
            )? {
                items.push(ScanItem {
                    id: id.to_string(),
                    title: label.to_string(),
                    description: format!(
                        "AUR source/build cache in {} (preserves {preserved})",
                        dir.display()
                    ),
                    path: Some(dir.clone()),
                    size_bytes: bytes,
                    size_estimated: false,
                    risk_level: RiskLevel::Safe,
                    selected_by_default: true,
                    opt_in: None,
                    requires_root: false,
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

        let keep = Self::effective_keep(&ctx.scan, &mut None);
        let keep_str = keep.to_string();
        let backend = session.privilege_backend();

        for item in &scan_report.items {
            ctx.scan.check_cancelled()?;
            if !ctx.is_selected(item) {
                continue;
            }

            match item.id.as_str() {
                "arch_pacman:aur_yay" | "arch_pacman:aur_paru" => {
                    let (dir, preserved) = if item.id == "arch_pacman:aur_yay" {
                        (ctx.scan.paths.xdg_cache_home.join("yay"), "vcs.json")
                    } else {
                        (ctx.scan.paths.xdg_cache_home.join("paru"), "devel.toml")
                    };
                    let cmd_note = format!("clear {} (preserving {preserved})", dir.display());
                    if dry_run {
                        session.record_dry_run(
                            item.id.clone(),
                            item.title.clone(),
                            item.size_bytes,
                            false,
                            Some(cmd_note.clone()),
                            format!("[dry-run] Would {cmd_note}"),
                        );
                    } else {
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
                }
                "arch_pacman:paccache"
                | "arch_pacman:paccache_uninstalled"
                | "arch_pacman:orphans" => {
                    let spec = if item.id == "arch_pacman:paccache" {
                        CommandSpec::new("paccache", ["-r", "-k", &keep_str], true)
                    } else if item.id == "arch_pacman:paccache_uninstalled" {
                        CommandSpec::new("paccache", ["-r", "-u", "-k", "0"], true)
                    } else {
                        let mut orphan_warnings = Vec::new();
                        let orphans = Self::query_orphans(&ctx.scan, &mut orphan_warnings)?;
                        for w in orphan_warnings {
                            session.log(w);
                        }
                        if orphans.is_empty() {
                            continue;
                        }
                        let mut args = vec!["-Rns".to_string(), "--noconfirm".to_string()];
                        for pkg in orphans {
                            if Self::is_valid_arch_pkg_name(&pkg) {
                                args.push(pkg);
                            }
                        }
                        if args.len() == 2 {
                            continue;
                        }
                        CommandSpec::new("pacman", args, true)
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
                            bytes_estimated: true,
                        }],
                        Some(format!(
                            "Queued privileged Arch task ({cmd_display}) for single {backend} batch"
                        )),
                    );
                }
                _ => {}
            }
        }

        Ok(session.finish())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::command::{CommandOutput, MockCommandRunner};
    use crate::core::types::RetentionPolicy;
    use std::os::unix::fs::symlink;
    use std::sync::Arc;

    #[test]
    fn parses_paccache_dry_run_and_pacman_installed_sizes() {
        assert_eq!(
            ArchPacmanModule::parse_paccache_dry_run(
                "==> no candidate packages found for pruning\n"
            ),
            Some((0, 0))
        );
        assert_eq!(
            ArchPacmanModule::parse_paccache_dry_run(
                "==> finished dry run: 14 candidates (disk space saved: 412.35 MiB)\n"
            ),
            Some((14, (412.35 * 1024.0 * 1024.0_f64).round() as u64))
        );

        let qi = "\
Name            : foo
Installed Size  : 10.00 MiB

Name            : bar
Installed Size  : 512.00 KiB
";
        assert_eq!(
            ArchPacmanModule::parse_pacman_installed_sizes(qi),
            10 * 1024 * 1024 + 512 * 1024
        );
    }

    #[test]
    fn validates_arch_package_names_strictly() {
        assert!(ArchPacmanModule::is_valid_arch_pkg_name("linux-zen"));
        assert!(ArchPacmanModule::is_valid_arch_pkg_name("libstdc++5"));
        assert!(ArchPacmanModule::is_valid_arch_pkg_name("python-gobject"));
        assert!(ArchPacmanModule::is_valid_arch_pkg_name("pkg@1.0"));
        assert!(!ArchPacmanModule::is_valid_arch_pkg_name(""));
        assert!(!ArchPacmanModule::is_valid_arch_pkg_name("-malicious-flag"));
        assert!(!ArchPacmanModule::is_valid_arch_pkg_name("foo/bar"));
        assert!(!ArchPacmanModule::is_valid_arch_pkg_name("foo;rm"));
    }

    #[test]
    fn clamps_keep_zero_warns_when_paccache_missing_and_never_wipes_pacman_cache_dir() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("home");
        let pkg_dir = home.join("var_cache_pacman_pkg");
        fs::create_dir_all(&pkg_dir).unwrap();
        let pkg_tar = pkg_dir.join("linux-6.12.tar.zst");
        fs::write(&pkg_tar, vec![0u8; 8192]).unwrap();

        let runner = Arc::new(
            MockCommandRunner::new()
                .with_available("pacman")
                .on_command_status(
                    "pacman",
                    &["-Qtdq"],
                    CommandOutput {
                        status_code: 1,
                        stdout: String::new(),
                        stderr: String::new(),
                    },
                ),
        );

        let mut ctx = ScanContext::for_home(runner.clone(), home);
        ctx.policy.retention = RetentionPolicy {
            keep_generations: Some(0),
            older_than_days: None,
        };
        let module = ArchPacmanModule::new();
        let scan = module.scan(&ctx).expect("scan");
        assert!(scan.available);
        assert!(scan.items.is_empty());
        assert!(scan.warnings.iter().any(|w| w.contains("Clamped Pacman")));
        assert!(scan.warnings.iter().any(|w| w.contains("pacman-contrib")));

        let clean = module.clean(&CleanContext::new(ctx), false).expect("clean");
        assert!(clean.errors.is_empty());
        assert!(
            pkg_tar.exists(),
            "must never touch /var/cache/pacman/pkg without paccache"
        );
        assert!(runner.recorded_privileged_batches().is_empty());
    }

    #[test]
    fn cleans_paccache_aur_caches_preserving_vcs_and_devel_and_keeps_orphans_opt_in() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("home");
        let yay_dir = home.join(".cache/yay");
        let paru_dir = home.join(".cache/paru");
        fs::create_dir_all(yay_dir.join("pkg-git/src")).unwrap();
        fs::create_dir_all(paru_dir.join("clone/foo")).unwrap();
        let yay_vcs = yay_dir.join("vcs.json");
        let yay_pkg = yay_dir.join("pkg-git/src/archive.tar.zst");
        let paru_devel = paru_dir.join("devel.toml");
        let paru_pkg = paru_dir.join("clone/foo/pkg.zst");
        fs::write(&yay_vcs, b"{}").unwrap();
        fs::write(&yay_pkg, vec![0u8; 4096]).unwrap();
        fs::write(&paru_devel, b"[devel]").unwrap();
        fs::write(&paru_pkg, vec![0u8; 2048]).unwrap();

        let runner = Arc::new(
            MockCommandRunner::new()
                .on_command(
                    "paccache",
                    &["-d", "-k", "2"],
                    Ok(CommandOutput::ok(
                        "==> finished dry run: 5 candidates (disk space saved: 100.0 MiB)\n",
                    )),
                )
                .on_command(
                    "paccache",
                    &["-d", "-u", "-k", "0"],
                    Ok(CommandOutput::ok(
                        "==> no candidate packages found for pruning\n",
                    )),
                )
                .on_command(
                    "pacman",
                    &["-Qtdq"],
                    Ok(CommandOutput::ok("orphan-one\n-badflag\norphan-two\n")),
                )
                .on_command(
                    "pacman",
                    &["-Qi", "orphan-one", "orphan-two"],
                    Ok(CommandOutput::ok("Installed Size : 4.00 MiB\n")),
                ),
        );

        let mut ctx = ScanContext::for_home(runner.clone(), home);
        ctx.policy.retention = RetentionPolicy {
            keep_generations: Some(2),
            older_than_days: None,
        };
        let module = ArchPacmanModule::new();
        let scan = module.scan(&ctx).expect("scan");
        assert!(
            scan.warnings
                .iter()
                .any(|w| w.contains("invalid package token"))
        );

        let orphan = scan
            .items
            .iter()
            .find(|i| i.id == "arch_pacman:orphans")
            .expect("orphan item");
        assert_eq!(orphan.risk_level, RiskLevel::Caution);
        assert!(!orphan.selected_by_default);
        assert_eq!(orphan.size_bytes, 4 * 1024 * 1024);

        // Default clean: runs paccache -r -k 2 + clears yay/paru (preserving vcs.json/devel.toml), skips orphans
        let clean_default = module
            .clean(&CleanContext::new(ctx.clone()), false)
            .expect("clean");
        assert!(clean_default.errors.is_empty());
        assert!(yay_vcs.exists());
        assert!(!yay_pkg.exists());
        assert!(paru_devel.exists());
        assert!(!paru_pkg.exists());
        let batches = runner.recorded_privileged_batches();
        assert_eq!(batches.len(), 1);
        assert_eq!(batches[0].len(), 1);
        assert_eq!(batches[0][0].args, vec!["-r", "-k", "2"]);

        // Opt-in orphans clean
        let optin_ctx = CleanContext::new(ctx).with_opt_in(OptInKind::PacmanOrphans);
        let clean_optin = module.clean(&optin_ctx, false).expect("optin clean");
        assert!(clean_optin.errors.is_empty());
        let batches2 = runner.recorded_privileged_batches();
        assert_eq!(batches2.len(), 2);
        assert!(batches2[1].iter().any(|c| c.program == "pacman"
            && c.args == ["-Rns", "--noconfirm", "orphan-one", "orphan-two"]));
    }

    #[test]
    fn refuses_symlinked_aur_cache_dir() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("home");
        let real = dir.path().join("outside");
        fs::create_dir_all(home.join(".cache")).unwrap();
        fs::create_dir_all(&real).unwrap();
        fs::write(real.join("keep.txt"), b"safe").unwrap();
        symlink(&real, home.join(".cache/yay")).unwrap();

        let ctx = ScanContext::for_home(Arc::new(MockCommandRunner::new()), home);
        let scan = ArchPacmanModule::new().scan(&ctx).expect("scan");
        assert!(!scan.items.iter().any(|i| i.id == "arch_pacman:aur_yay"));
        assert!(!scan.warnings.is_empty());
        assert!(real.join("keep.txt").exists());
    }

    #[test]
    fn ignores_stdout_when_pacman_orphan_query_exits_nonzero() {
        let dir = tempfile::tempdir().expect("tempdir");
        let runner = Arc::new(
            MockCommandRunner::new()
                .with_available("pacman")
                .on_command_status(
                    "pacman",
                    &["-Qtdq"],
                    CommandOutput {
                        status_code: 2,
                        stdout: "glibc\nbase\n".to_string(),
                        stderr: String::new(),
                    },
                ),
        );
        let ctx = ScanContext::for_home(runner, dir.path().join("home"));
        let scan = ArchPacmanModule::new().scan(&ctx).expect("scan");
        assert!(!scan.items.iter().any(|i| i.id == "arch_pacman:orphans"));
        assert!(
            scan.warnings
                .iter()
                .any(|w| w.contains("exited with status 2"))
        );
    }
}
