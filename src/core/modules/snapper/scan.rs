use super::SnapperModule;
use super::parse::{
    SnapperSnapshot, is_permission_denied_msg, parse_btrfs_default_snapshot_id,
    parse_snapper_configs_csv, parse_snapper_csv,
};
use super::retention::{select_removable_snapshot_units, unit_to_scan_item};
use crate::core::command::HostPlatform;
use crate::core::error::{CleanerError, Result};
use crate::core::types::{ScanContext, ScanItem, ScanReport};

const PERMISSION_DENIED_REASON: &str = "Snapper requires root or ALLOW_USERS permission to list snapshots; run CLI with sudo or configure ALLOW_USERS in /etc/snapper/configs/<name>.";

struct SnapperScanState {
    btrfs_default_root_id: Option<u64>,
    items: Vec<ScanItem>,
    warnings: Vec<String>,
    warned_clamp: bool,
    permission_blocked_configs: usize,
}

pub(super) fn scan_snapper(module: &SnapperModule, ctx: &ScanContext) -> Result<ScanReport> {
    if let Some(unavailable) = check_snapper_prerequisites(module, ctx) {
        return Ok(unavailable);
    }

    let configs = match list_configs(module, ctx)? {
        Ok(cfgs) => cfgs,
        Err(unavailable_report) => return Ok(unavailable_report),
    };
    if configs.is_empty() {
        return Ok(ScanReport::for_module(
            module,
            true,
            None,
            Vec::new(),
            Vec::new(),
        ));
    }

    let mut state = SnapperScanState {
        btrfs_default_root_id: query_btrfs_default_root_id(ctx)?,
        items: Vec::new(),
        warnings: Vec::new(),
        warned_clamp: false,
        permission_blocked_configs: 0,
    };

    for (config, subvolume) in &configs {
        scan_config(ctx, config, subvolume, &mut state)?;
    }

    if state.permission_blocked_configs == configs.len() && state.items.is_empty() {
        return Ok(ScanReport::unavailable(
            module,
            PERMISSION_DENIED_REASON,
            state.warnings,
        ));
    }

    Ok(ScanReport::for_module(
        module,
        true,
        None,
        state.items,
        state.warnings,
    ))
}

fn check_snapper_prerequisites(module: &SnapperModule, ctx: &ScanContext) -> Option<ScanReport> {
    if ctx.platform != HostPlatform::Linux {
        return Some(ScanReport::unavailable(
            module,
            "Btrfs Snapper is only supported on Linux",
            Vec::new(),
        ));
    }
    if !ctx.runner.command_exists("snapper") {
        return Some(ScanReport::unavailable(
            module,
            "Snapper (`snapper`) is not installed",
            Vec::new(),
        ));
    }
    None
}

fn list_configs(
    module: &SnapperModule,
    ctx: &ScanContext,
) -> Result<std::result::Result<Vec<(String, String)>, ScanReport>> {
    let cfg_out = match ctx
        .runner
        .run_allow_nonzero("snapper", &["--csvout", "list-configs"])
    {
        Ok(out) => out,
        Err(CleanerError::Cancelled) => return Err(CleanerError::Cancelled),
        Err(err) => {
            return Ok(Err(ScanReport::unavailable(
                module,
                format!("Failed to list Snapper configs: {err}"),
                Vec::new(),
            )));
        }
    };

    let cfg_combined = format!("{}\n{}", cfg_out.stdout, cfg_out.stderr);
    if !cfg_out.success() && is_permission_denied_msg(&cfg_combined) {
        return Ok(Err(ScanReport::unavailable(
            module,
            PERMISSION_DENIED_REASON,
            Vec::new(),
        )));
    }
    if !cfg_out.success() {
        return Ok(Err(ScanReport::unavailable(
            module,
            format!("Snapper list-configs failed: {}", cfg_combined.trim()),
            Vec::new(),
        )));
    }

    Ok(Ok(parse_snapper_configs_csv(&cfg_out.stdout)))
}

fn query_btrfs_default_root_id(ctx: &ScanContext) -> Result<Option<u64>> {
    if !ctx.runner.command_exists("btrfs") {
        return Ok(None);
    }
    match ctx
        .runner
        .run_allow_nonzero("btrfs", &["subvolume", "get-default", "/"])
    {
        Ok(o) if o.success() => Ok(parse_btrfs_default_snapshot_id(&o.stdout)),
        Err(CleanerError::Cancelled) => Err(CleanerError::Cancelled),
        _ => Ok(None),
    }
}

fn query_config_snapshots(
    ctx: &ScanContext,
    config: &str,
    state: &mut SnapperScanState,
) -> Result<Option<Vec<SnapperSnapshot>>> {
    let list_out = match ctx
        .runner
        .run_allow_nonzero("snapper", &["--utc", "--csvout", "-c", config, "list"])
    {
        Ok(out) => out,
        Err(CleanerError::Cancelled) => return Err(CleanerError::Cancelled),
        Err(err) => {
            state
                .warnings
                .push(format!("Failed to list Snapper config `{config}`: {err}"));
            return Ok(None);
        }
    };

    let combined = format!("{}\n{}", list_out.stdout, list_out.stderr);
    if !list_out.success() {
        if is_permission_denied_msg(&combined) {
            state.permission_blocked_configs += 1;
            state.warnings.push(format!(
                "Permission denied listing Snapper config `{config}` (configure ALLOW_USERS or run CLI with sudo)"
            ));
        } else {
            state.warnings.push(format!(
                "Snapper list for `{config}` failed: {}",
                combined.trim()
            ));
        }
        return Ok(None);
    }

    match parse_snapper_csv(&list_out.stdout) {
        Ok(snaps) => Ok(Some(snaps)),
        Err(err) => {
            state
                .warnings
                .push(format!("Failed to parse Snapper CSV for `{config}`: {err}"));
            Ok(None)
        }
    }
}

fn scan_config(
    ctx: &ScanContext,
    config: &str,
    subvolume: &str,
    state: &mut SnapperScanState,
) -> Result<()> {
    ctx.check_cancelled()?;
    let Some(mut snapshots) = query_config_snapshots(ctx, config, state)? else {
        return Ok(());
    };

    if subvolume == "/"
        && let Some(default_id) = state.btrfs_default_root_id
    {
        for s in &mut snapshots {
            if s.number == default_id {
                s.is_default = true;
            }
        }
    }

    let (removable_units, clamped) =
        select_removable_snapshot_units(&snapshots, &ctx.policy.retention, ctx.now);
    if clamped && !state.warned_clamp {
        state.warned_clamp = true;
        state.warnings.push(
            "Clamped Snapper snapshot retention from 0 to 1 (active/default snapshots are always preserved)"
                .to_string(),
        );
    }

    for unit in &removable_units {
        state.items.push(unit_to_scan_item(config, unit));
    }
    Ok(())
}
