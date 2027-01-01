//! Read-only estimate of what occupies the disk: personal files, apps, junk, and the system.
//!
//! Personal files, apps, and junk are measured. System is whatever used space remains, so the
//! parts always add up to the disk total, and shared libraries or unreadable paths count as system.

mod apps;
#[cfg(test)]
mod tests;

use crate::core::analyzer::{AnalyzerConfig, analyze_path_quiet};
use crate::core::cancel::CancelToken;
use crate::core::command::{CommandRunner, HostPlatform};
use crate::core::error::Result;
use crate::core::platform::{HostCapabilities, HostPaths};
use crate::core::sys::{DiskUsage, disk_usage, primary_disk_path};
use crate::core::types::ScanReport;
use std::path::Path;

/// Free-space drift tolerated between two reads of the same storage pool.
const SAME_POOL_TOLERANCE_BYTES: u64 = 64 * 1024 * 1024;

/// Arena size for size-only walks: totals stay exact and memory stays small.
const SIZE_ONLY_MAX_NODES: usize = 1_024;

/// Estimated disk occupation by kind. All fields add up to [`Self::total_bytes`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiskBreakdown {
    pub personal_bytes: u64,
    pub app_bytes: u64,
    pub system_bytes: u64,
    pub junk_bytes: u64,
    pub free_bytes: u64,
}

impl DiskBreakdown {
    /// Combines measured parts with `disk`, assigning the remaining used space to the system.
    ///
    /// Parts that exceed the used space (e.g. compressed filesystems) are trimmed in order.
    fn from_parts(disk: DiskUsage, junk: u64, personal: u64, apps: u64) -> Self {
        let mut remaining = disk.total_bytes.saturating_sub(disk.available_bytes);
        let mut take = |bytes: u64| {
            let taken = bytes.min(remaining);
            remaining -= taken;
            taken
        };
        let junk_bytes = take(junk);
        let personal_bytes = take(personal);
        let app_bytes = take(apps);
        Self {
            personal_bytes,
            app_bytes,
            system_bytes: remaining,
            junk_bytes,
            free_bytes: disk.available_bytes,
        }
    }

    /// Total capacity covered by this breakdown.
    pub const fn total_bytes(&self) -> u64 {
        self.personal_bytes + self.app_bytes + self.system_bytes + self.junk_bytes + self.free_bytes
    }
}

/// Junk totals taken from scan reports, split by where the space is counted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct JunkTotals {
    total: u64,
    in_home: u64,
    in_apps: u64,
}

impl JunkTotals {
    /// Sums the items of `reports`, noting which bytes sit under `home` or inside app storage.
    pub fn from_reports(reports: &[ScanReport], home: &Path) -> Self {
        let mut out = Self::default();
        for report in reports {
            for item in &report.items {
                out.total = out.total.saturating_add(item.size_bytes);
                if report.module_id == "flatpak" {
                    out.in_apps = out.in_apps.saturating_add(item.size_bytes);
                } else if item.path.as_ref().is_some_and(|p| p.starts_with(home)) {
                    out.in_home = out.in_home.saturating_add(item.size_bytes);
                }
            }
        }
        out
    }
}

fn directory_bytes(path: &Path, cancel: &CancelToken) -> Result<u64> {
    if !path.is_dir() {
        return Ok(0);
    }
    let config = AnalyzerConfig::new(path).with_max_nodes(SIZE_ONLY_MAX_NODES);
    Ok(analyze_path_quiet(&config, cancel)?.summary.allocated_bytes)
}

/// Adds up distinct volumes. Volumes with the same free space share one pool (Btrfs subvolumes,
/// ZFS datasets, APFS volumes), so their free space counts once. Filesystem IDs cannot tell this,
/// because volumes in one pool have different IDs.
fn combine_volumes(volumes: &[DiskUsage]) -> DiskUsage {
    let mut distinct: Vec<DiskUsage> = Vec::new();
    for volume in volumes {
        let same_pool = distinct.iter_mut().find(|known| {
            known.available_bytes.abs_diff(volume.available_bytes) <= SAME_POOL_TOLERANCE_BYTES
        });
        match same_pool {
            Some(known) if known.total_bytes == volume.total_bytes => {}
            Some(known) => {
                known.used_bytes = known.used_bytes.saturating_add(volume.used_bytes);
                known.total_bytes = known.total_bytes.saturating_add(volume.used_bytes);
            }
            None => distinct.push(*volume),
        }
    }
    distinct.into_iter().fold(
        DiskUsage {
            total_bytes: 0,
            available_bytes: 0,
            used_bytes: 0,
        },
        |acc, v| DiskUsage {
            total_bytes: acc.total_bytes.saturating_add(v.total_bytes),
            available_bytes: acc.available_bytes.saturating_add(v.available_bytes),
            used_bytes: acc.used_bytes.saturating_add(v.used_bytes),
        },
    )
}

/// Measures the disk without changing anything. Walks the home directory, so it can take a while.
pub fn measure(
    runner: &dyn CommandRunner,
    capabilities: &HostCapabilities,
    paths: &HostPaths,
    junk: JunkTotals,
    cancel: &CancelToken,
) -> Result<DiskBreakdown> {
    let mut volumes = vec![
        disk_usage(primary_disk_path())?,
        disk_usage(&paths.home_dir)?,
    ];
    if capabilities.platform == HostPlatform::Linux && paths.nix_store_dir.is_dir() {
        volumes.push(disk_usage(&paths.nix_store_dir)?);
    }

    let apps = apps::measure(runner, capabilities, paths, cancel)?;
    let home = directory_bytes(&paths.home_dir, cancel)?;
    Ok(DiskBreakdown::from_parts(
        combine_volumes(&volumes),
        junk.total,
        home.saturating_sub(apps.in_home)
            .saturating_sub(junk.in_home),
        apps.total.saturating_sub(junk.in_apps),
    ))
}
