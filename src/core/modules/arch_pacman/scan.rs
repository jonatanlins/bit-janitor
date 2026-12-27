use super::ArchPacmanModule;
use super::parse::{
    effective_keep, parse_orphan_lines, parse_paccache_dry_run, parse_pacman_installed_sizes,
};
use crate::core::command::HostPlatform;
use crate::core::error::{CleanerError, Result};
use crate::core::format::format_sample_list;
use crate::core::safety::{DirInspectOutcome, inspect_user_clean_dir_cancellable};
use crate::core::types::{OptInKind, RiskLevel, ScanContext, ScanItem, ScanReport};
use std::fs;
use std::path::Path;

pub(super) fn scan_arch_pacman(module: &ArchPacmanModule, ctx: &ScanContext) -> Result<ScanReport> {
    if ctx.platform != HostPlatform::Linux {
        return Ok(ScanReport::unavailable(
            module,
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
            module,
            "Neither Pacman nor yay/paru caches were found on this host",
            Vec::new(),
        ));
    }

    let mut items = Vec::new();
    let mut warnings = Vec::new();
    let keep = effective_keep(ctx, &mut Some(&mut warnings));

    if has_paccache {
        scan_paccache_items(ctx, keep, &mut items, &mut warnings)?;
    } else if has_pacman {
        warnings.push(
            "paccache (from pacman-contrib) is not installed; install it with 'sudo pacman -S pacman-contrib' to safely prune /var/cache/pacman/pkg with version retention."
                .to_string(),
        );
    }

    if has_pacman {
        scan_orphans_item(ctx, &mut items, &mut warnings)?;
    }
    scan_aur_caches(ctx, (&yay_dir, &paru_dir), &mut items, &mut warnings)?;

    Ok(ScanReport::for_module(module, true, None, items, warnings))
}

fn scan_paccache_items(
    ctx: &ScanContext,
    keep: usize,
    items: &mut Vec<ScanItem>,
    warnings: &mut Vec<String>,
) -> Result<()> {
    let keep_str = keep.to_string();
    if let Some((count, bytes)) =
        run_paccache_dry_run(ctx, &["-d", "-k", &keep_str], "paccache dry-run", warnings)?
        && count > 0
    {
        items.push(ScanItem {
            id: "arch_pacman:paccache".to_string(),
            title: format!("Prune Pacman cache (keep {keep} version(s), {count} pkg(s))"),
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

    if let Some((count, bytes)) = run_paccache_dry_run(
        ctx,
        &["-d", "-u", "-k", "0"],
        "paccache uninstalled dry-run",
        warnings,
    )? && count > 0
    {
        items.push(ScanItem {
            id: "arch_pacman:paccache_uninstalled".to_string(),
            title: format!("Prune uninstalled Pacman packages ({count} pkg(s))"),
            description: "Runs `paccache -r -u -k 0` for packages no longer installed".to_string(),
            path: Some(ctx.paths.pacman_cache_dir.clone()),
            size_bytes: bytes,
            size_estimated: true,
            risk_level: RiskLevel::Safe,
            selected_by_default: true,
            opt_in: None,
            requires_root: true,
        });
    }
    Ok(())
}

fn run_paccache_dry_run(
    ctx: &ScanContext,
    args: &[&str],
    label: &str,
    warnings: &mut Vec<String>,
) -> Result<Option<(usize, u64)>> {
    match ctx.runner.run_allow_nonzero("paccache", args) {
        Ok(out) => {
            let combined = format!("{}\n{}", out.stdout, out.stderr);
            if let Some(parsed) = parse_paccache_dry_run(&combined) {
                return Ok(Some(parsed));
            }
            if !out.success() && !combined.trim().is_empty() {
                warnings.push(format!("{label} failed: {}", combined.trim()));
            }
            Ok(None)
        }
        Err(CleanerError::Cancelled) => Err(CleanerError::Cancelled),
        Err(err) => {
            warnings.push(format!("Failed to run {label}: {err}"));
            Ok(None)
        }
    }
}

pub(super) fn query_orphans(ctx: &ScanContext, warnings: &mut Vec<String>) -> Result<Vec<String>> {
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

    let (orphans, rejected) = parse_orphan_lines(&out.stdout);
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
    args.extend(orphans.iter().map(String::as_str));
    match ctx.runner.run_allow_nonzero("pacman", &args) {
        Ok(out) if out.success() => Ok(parse_pacman_installed_sizes(&out.stdout)),
        Err(CleanerError::Cancelled) => Err(CleanerError::Cancelled),
        _ => Ok(0),
    }
}

fn scan_orphans_item(
    ctx: &ScanContext,
    items: &mut Vec<ScanItem>,
    warnings: &mut Vec<String>,
) -> Result<()> {
    let orphans = query_orphans(ctx, warnings)?;
    if orphans.is_empty() {
        return Ok(());
    }
    let bytes = query_orphans_size(ctx, &orphans)?;
    let names: Vec<&str> = orphans.iter().map(String::as_str).collect();
    items.push(ScanItem {
        id: "arch_pacman:orphans".to_string(),
        title: format!("Orphan Pacman packages ({} pkg(s))", orphans.len()),
        description: format!(
            "Opt-in removal via `pacman -Rns --noconfirm`: {}",
            format_sample_list(&names, 5)
        ),
        path: None,
        size_bytes: bytes,
        size_estimated: true,
        risk_level: RiskLevel::Caution,
        selected_by_default: false,
        opt_in: Some(OptInKind::PacmanOrphans),
        requires_root: true,
    });
    Ok(())
}

fn scan_aur_caches(
    ctx: &ScanContext,
    aur_dirs: (&Path, &Path),
    items: &mut Vec<ScanItem>,
    warnings: &mut Vec<String>,
) -> Result<()> {
    let (yay_dir, paru_dir) = aur_dirs;
    for (id, label, dir, preserved) in [
        (
            "arch_pacman:aur_yay",
            "yay AUR build cache",
            yay_dir,
            "vcs.json",
        ),
        (
            "arch_pacman:aur_paru",
            "paru AUR build cache",
            paru_dir,
            "devel.toml",
        ),
    ] {
        if let Some(bytes) = inspect_aur_cache(ctx, dir, preserved, warnings)? {
            items.push(ScanItem {
                id: id.to_string(),
                title: label.to_string(),
                description: format!(
                    "AUR source/build cache in {} (preserves {preserved})",
                    dir.display()
                ),
                path: Some(dir.to_path_buf()),
                size_bytes: bytes,
                size_estimated: false,
                risk_level: RiskLevel::Safe,
                selected_by_default: true,
                opt_in: None,
                requires_root: false,
            });
        }
    }
    Ok(())
}

fn inspect_aur_cache(
    ctx: &ScanContext,
    dir: &Path,
    preserved_file: &str,
    warnings: &mut Vec<String>,
) -> Result<Option<u64>> {
    match inspect_user_clean_dir_cancellable(
        dir,
        &ctx.paths.home_dir,
        "AUR cache",
        |n| n == preserved_file,
        &ctx.cancel,
    )? {
        DirInspectOutcome::Safe(info) => Ok((info.bytes > 0).then_some(info.bytes)),
        DirInspectOutcome::Warning(w) => {
            warnings.push(w);
            Ok(None)
        }
        DirInspectOutcome::Missing => Ok(None),
    }
}
