mod clean;
mod parse;
mod retention;
mod scan;
#[cfg(test)]
mod tests;

pub use parse::{SnapperSnapshot, SnapshotType};
pub use retention::SnapshotUnit;

use crate::core::command::HostPlatform;
use crate::core::error::Result;
use crate::core::platform::{HostCapabilities, LinuxDistro};
use crate::core::types::{
    CleanContext, CleanReport, CleanerModule, ModuleCategory, RetentionMode, RetentionPolicy,
    RetentionUnit, RiskLevel, ScanContext, ScanReport,
};
use chrono::{DateTime, Utc};

/// Cleaner module for openSUSE Btrfs Snapper snapshots (`snapper`).
#[derive(Debug, Default)]
pub struct SnapperModule;

impl SnapperModule {
    pub fn new() -> Self {
        Self
    }

    /// Parses one RFC-4180 CSV line (supporting quoted fields with embedded commas and `""` escapes).
    pub fn parse_csv_line(line: &str) -> Vec<String> {
        parse::parse_csv_line(line)
    }

    pub fn is_valid_snapper_config(name: &str) -> bool {
        parse::is_valid_snapper_config(name)
    }

    /// Parses `snapper --csvout list-configs` into `(config_name, subvolume)` pairs.
    pub fn parse_snapper_configs_csv(csv: &str) -> Vec<(String, String)> {
        parse::parse_snapper_configs_csv(csv)
    }

    /// Extracts snapshot ID from `btrfs subvolume get-default /` output
    /// (e.g., `... path @/.snapshots/42/snapshot` or `... path .snapshots/42/snapshot`).
    pub fn parse_btrfs_default_snapshot_id(output: &str) -> Option<u64> {
        parse::parse_btrfs_default_snapshot_id(output)
    }

    /// Parses header-driven CSV output from `snapper --utc --csvout -c <config> list`.
    pub fn parse_snapper_csv(csv: &str) -> Result<Vec<SnapperSnapshot>> {
        parse::parse_snapper_csv(csv)
    }

    /// Pairs matching `Pre`/`Post` snapshots into atomic [`SnapshotUnit`]s and filters
    /// removable units under `policy`.
    ///
    /// - Snapshot `#0`, active, default, and `important=yes` snapshots (and their pair mates)
    ///   are ALWAYS protected.
    /// - `keep_generations` is clamped to `>= 1`.
    /// - When `older_than_days` is set, units missing a valid date are conservatively skipped.
    pub fn select_removable_snapshot_units(
        snapshots: &[SnapperSnapshot],
        policy: &RetentionPolicy,
        now: DateTime<Utc>,
    ) -> (Vec<SnapshotUnit>, bool) {
        retention::select_removable_snapshot_units(snapshots, policy, now)
    }
}

impl CleanerModule for SnapperModule {
    fn id(&self) -> &'static str {
        "snapper"
    }

    fn name(&self) -> &'static str {
        "Btrfs Snapper Snapshots"
    }

    fn short_name(&self) -> &'static str {
        "Snapper"
    }

    fn description(&self) -> &'static str {
        "Safely prunes old Btrfs Snapper snapshots while protecting #0, active/default subvolumes, and pre/post pairs"
    }

    fn category(&self) -> ModuleCategory {
        ModuleCategory::System
    }

    fn retention_mode(&self) -> RetentionMode {
        RetentionMode::GenerationsAndAge {
            unit: RetentionUnit::Snapshots,
        }
    }

    fn risk_level(&self) -> RiskLevel {
        RiskLevel::Moderate
    }

    fn requires_root(&self) -> bool {
        true
    }

    fn is_relevant(&self, caps: &HostCapabilities) -> bool {
        caps.platform == HostPlatform::Linux
            && (caps.distro == Some(LinuxDistro::OpenSuse) || caps.has_snapper)
    }

    fn scan(&self, ctx: &ScanContext) -> Result<ScanReport> {
        scan::scan_snapper(self, ctx)
    }

    fn clean(&self, ctx: &CleanContext, dry_run: bool) -> Result<CleanReport> {
        clean::clean_snapper(self, ctx, dry_run)
    }
}
