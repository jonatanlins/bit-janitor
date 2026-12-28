use super::ArchPacmanModule;
use super::parse::{
    effective_keep, parse_orphan_lines, parse_paccache_dry_run, parse_pacman_installed_sizes,
};
use crate::core::command::{CommandOutput, HostPlatform};
use crate::core::error::{CleanerError, Result};
use crate::core::format::format_sample_list;
use crate::core::safety::inspect_user_clean_dir_opt;
use crate::core::types::{OptInKind, RiskLevel, ScanContext, ScanItem, ScanReport};
use std::fs;
use std::path::Path;

pub(super) const AUR_TARGETS: &[(&str, &str, &str, &str)] = &[
    (
        "arch_pacman:aur_yay",
        "yay AUR build cache",
        "yay",
        "vcs.json",
    ),
    (
        "arch_pacman:aur_paru",
        "paru AUR build cache",
        "paru",
        "devel.toml",
    ),
];

pub(super) enum OrphanQueryOutcome {
    Ok(Vec<String>),
    Failed(String),
}

pub(super) struct ArchScanOutput {
    pub(super) report: ScanReport,
    pub(super) orphans: Option<Vec<String>>,
}

pub(super) fn scan_arch_pacman(
    module: &ArchPacmanModule,
    ctx: &ScanContext,
) -> Result<ArchScanOutput> {
    if ctx.platform != HostPlatform::Linux {
        return Ok(ArchScanOutput {
            report: ScanReport::unavailable(
                module,
                "Arch Linux Pacman / AUR is only supported on Linux",
                Vec::new(),
            ),
            orphans: None,
        });
    }

    let has_pacman = ctx.runner.command_exists("pacman");
    let has_paccache = ctx.runner.command_exists("paccache");
    let has_any_aur_dir = AUR_TARGETS.iter().any(|(_, _, subdir, _)| {
        fs::symlink_metadata(ctx.paths.xdg_cache_home.join(subdir)).is_ok()
    });

    if !has_pacman && !has_paccache && !has_any_aur_dir {
        return Ok(ArchScanOutput {
            report: ScanReport::unavailable(
                module,
                "Neither Pacman nor yay/paru caches were found on this host",
                Vec::new(),
            ),
            orphans: None,
        });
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

    let orphans = if has_pacman {
        scan_orphans_item(ctx, &mut items, &mut warnings)?
    } else {
        None
    };
    scan_aur_caches(ctx, &mut items, &mut warnings)?;

    Ok(ArchScanOutput {
        report: ScanReport::for_module(module, true, None, items, warnings),
        orphans,
    })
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
        items.push(
            ScanItem::new(
                "arch_pacman:paccache",
                format!("Prune Pacman cache (keep {keep} version(s), {count} pkg(s))"),
                format!(
                    "Runs `paccache -r -k {keep}` on {}",
                    ctx.paths.pacman_cache_dir.display()
                ),
                bytes,
            )
            .with_path(ctx.paths.pacman_cache_dir.clone())
            .with_estimated(true)
            .with_requires_root(true),
        );
    }

    if let Some((count, bytes)) = run_paccache_dry_run(
        ctx,
        &["-d", "-u", "-k", "0"],
        "paccache uninstalled dry-run",
        warnings,
    )? && count > 0
    {
        items.push(
            ScanItem::new(
                "arch_pacman:paccache_uninstalled",
                format!("Prune uninstalled Pacman packages ({count} pkg(s))"),
                "Runs `paccache -r -u -k 0` for packages no longer installed",
                bytes,
            )
            .with_path(ctx.paths.pacman_cache_dir.clone())
            .with_estimated(true)
            .with_requires_root(true),
        );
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
            let combined = out.combined();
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

pub(super) fn query_orphans(
    ctx: &ScanContext,
    warnings: &mut Vec<String>,
) -> Result<OrphanQueryOutcome> {
    ctx.cancel.check()?;
    let out = match ctx.runner.run_allow_nonzero("pacman", &["-Qtdq"]) {
        Ok(out) => out,
        Err(CleanerError::Cancelled) => return Err(CleanerError::Cancelled),
        Err(err) => {
            let msg = format!("Failed to query Pacman orphan packages: {err}");
            warnings.push(msg.clone());
            return Ok(OrphanQueryOutcome::Failed(msg));
        }
    };

    // `pacman -Qtdq` exits 1 with empty output when there are zero orphan packages.
    // Never parse stdout as package names on any non-zero exit status.
    if !out.success() {
        let err_msg = out.stderr.trim();
        let out_msg = out.stdout.trim();
        if !err_msg.is_empty() {
            let msg = format!("Pacman orphan query reported: {err_msg}");
            warnings.push(msg.clone());
            return Ok(OrphanQueryOutcome::Failed(msg));
        }
        if !out_msg.is_empty() {
            let msg = format!(
                "Pacman orphan query exited with status {}: {}",
                out.status_code,
                CommandOutput::first_line(out_msg)
            );
            warnings.push(msg.clone());
            return Ok(OrphanQueryOutcome::Failed(msg));
        }
        return Ok(OrphanQueryOutcome::Ok(Vec::new()));
    }

    let (orphans, rejected) = parse_orphan_lines(&out.stdout);
    if rejected > 0 {
        warnings.push(format!(
            "Ignored {rejected} invalid package token(s) from `pacman -Qtdq` output"
        ));
    }
    Ok(OrphanQueryOutcome::Ok(orphans))
}

fn query_orphans_size(
    ctx: &ScanContext,
    orphans: &[String],
    warnings: &mut Vec<String>,
) -> Result<u64> {
    if orphans.is_empty() {
        return Ok(0);
    }
    let mut args = Vec::with_capacity(orphans.len() + 1);
    args.push("-Qi");
    args.extend(orphans.iter().map(String::as_str));
    match ctx.runner.run_allow_nonzero("pacman", &args) {
        Ok(out) if out.success() => Ok(parse_pacman_installed_sizes(&out.stdout)),
        Ok(out) => {
            let combined = out.combined();
            warnings.push(format!(
                "Could not estimate Pacman orphan package sizes (`pacman -Qi` exited {}): {}",
                out.status_code,
                CommandOutput::first_line(&combined)
            ));
            Ok(0)
        }
        Err(CleanerError::Cancelled) => Err(CleanerError::Cancelled),
        Err(err) => {
            warnings.push(format!(
                "Could not estimate Pacman orphan package sizes: {err}"
            ));
            Ok(0)
        }
    }
}

fn scan_orphans_item(
    ctx: &ScanContext,
    items: &mut Vec<ScanItem>,
    warnings: &mut Vec<String>,
) -> Result<Option<Vec<String>>> {
    let orphans = match query_orphans(ctx, warnings)? {
        OrphanQueryOutcome::Ok(list) => list,
        OrphanQueryOutcome::Failed(_) => return Ok(None),
    };
    if orphans.is_empty() {
        return Ok(Some(orphans));
    }
    let bytes = query_orphans_size(ctx, &orphans, warnings)?;
    let names: Vec<&str> = orphans.iter().map(String::as_str).collect();
    items.push(
        ScanItem::new(
            "arch_pacman:orphans",
            format!("Orphan Pacman packages ({} pkg(s))", orphans.len()),
            format!(
                "Opt-in removal via `pacman -Rns --noconfirm`: {}",
                format_sample_list(&names, 5)
            ),
            bytes,
        )
        .with_estimated(true)
        .with_risk(RiskLevel::Caution)
        .with_opt_in(OptInKind::PacmanOrphans)
        .with_requires_root(true),
    );
    Ok(Some(orphans))
}

fn scan_aur_caches(
    ctx: &ScanContext,
    items: &mut Vec<ScanItem>,
    warnings: &mut Vec<String>,
) -> Result<()> {
    for &(id, label, subdir, preserved) in AUR_TARGETS {
        let dir = ctx.paths.xdg_cache_home.join(subdir);
        if let Some(bytes) = inspect_aur_cache(ctx, &dir, preserved, warnings)? {
            items.push(
                ScanItem::new(
                    id,
                    label,
                    format!(
                        "AUR source/build cache in {} (preserves {preserved})",
                        dir.display()
                    ),
                    bytes,
                )
                .with_path(dir),
            );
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
    Ok(inspect_user_clean_dir_opt(
        dir,
        &ctx.paths.home_dir,
        "AUR cache",
        |n| n == preserved_file,
        &ctx.cancel,
        warnings,
    )?
    .and_then(|info| (info.bytes > 0).then_some(info.bytes)))
}
