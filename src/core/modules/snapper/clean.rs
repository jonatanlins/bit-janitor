use super::SnapperModule;
use super::parse::is_valid_snapper_config;
use crate::core::command::CommandSpec;
use crate::core::error::Result;
use crate::core::session::{ModuleCleanSession, PendingAction};
use crate::core::types::{CleanContext, CleanReport, CleanerModule, ScanItem};
use std::collections::BTreeMap;

#[derive(Default)]
struct ConfigDeletionBatch {
    nums: Vec<u64>,
    items: Vec<ScanItem>,
}

pub(super) fn clean_snapper(
    module: &SnapperModule,
    ctx: &CleanContext,
    dry_run: bool,
) -> Result<CleanReport> {
    let scan_report = module.scan(&ctx.scan)?;
    let mut session = ModuleCleanSession::new(module, ctx, dry_run);

    if !scan_report.available {
        return Ok(session.finish());
    }

    let per_config = collect_config_deletions(ctx, &scan_report.items, &mut session)?;
    for (config, batch) in per_config {
        submit_config_batch(config, batch, &mut session);
    }

    Ok(session.finish())
}

fn collect_config_deletions(
    ctx: &CleanContext,
    items: &[ScanItem],
    session: &mut ModuleCleanSession,
) -> Result<BTreeMap<String, ConfigDeletionBatch>> {
    let mut per_config: BTreeMap<String, ConfigDeletionBatch> = BTreeMap::new();
    for item in items {
        ctx.scan.check_cancelled()?;
        if !ctx.is_selected(item) {
            continue;
        }
        let Some((config, parsed_nums)) = parse_item_snapshot_target(&item.id) else {
            continue;
        };
        let Some(nums) = parsed_nums else {
            session.record_failed(
                item.id.clone(),
                item.title.clone(),
                true,
                None,
                format!("Refusing invalid or protected snapshot ID `{}`", item.id),
            );
            continue;
        };

        let entry = per_config.entry(config).or_default();
        entry.nums.extend(nums);
        entry.items.push(item.clone());
    }
    Ok(per_config)
}

fn submit_config_batch(
    config: String,
    mut batch: ConfigDeletionBatch,
    session: &mut ModuleCleanSession,
) {
    batch.nums.sort_unstable();
    batch.nums.dedup();
    if batch.nums.is_empty() || batch.nums.contains(&0) {
        return;
    }

    let mut args = vec![
        "-c".to_string(),
        config.clone(),
        "delete".to_string(),
        "--sync".to_string(),
    ];
    args.extend(batch.nums.iter().map(u64::to_string));

    let spec = CommandSpec::new("snapper", args, true);
    let cmd_display = spec.display_command();
    let backend = session.privilege_backend();
    let pending: Vec<PendingAction> = batch
        .items
        .into_iter()
        .map(|item| PendingAction {
            item_id: item.id,
            description: item.title,
            bytes_reclaimed: item.size_bytes,
            bytes_estimated: true,
        })
        .collect();

    session.submit_privileged(
        format!("snapper:{config}:batch"),
        format!(
            "Delete {} snapshot(s) from Snapper config `{config}`",
            batch.nums.len()
        ),
        vec![spec],
        pending,
        Some(format!(
            "Queued privileged Snapper cleanup ({cmd_display}) for single {backend} batch"
        )),
    );
}

/// Parses a `snapper:<config>:(pair:<a>:<b>|single:<n>)` item ID.
///
/// Returns `None` if the prefix/config is not a valid Snapper item, or `Some((config, None))`
/// when the config is valid but the snapshot number payload is invalid or protected (`#0`).
fn parse_item_snapshot_target(item_id: &str) -> Option<(String, Option<Vec<u64>>)> {
    let rest = item_id.strip_prefix("snapper:")?;
    let parts: Vec<&str> = rest.split(':').collect();
    let config = parts.first().copied()?;
    if !is_valid_snapper_config(config) {
        return None;
    }

    let parsed_nums = match parts.get(1).copied() {
        Some("pair") if parts.len() == 4 => parts[2]
            .parse::<u64>()
            .ok()
            .zip(parts[3].parse::<u64>().ok())
            .filter(|(a, b)| *a > 0 && *b > 0)
            .map(|(a, b)| vec![a, b]),
        Some("single") if parts.len() == 3 => parts[2]
            .parse::<u64>()
            .ok()
            .filter(|n| *n > 0)
            .map(|n| vec![n]),
        _ => None,
    };

    Some((config.to_string(), parsed_nums))
}
