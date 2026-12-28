use super::parse::{SnapperSnapshot, SnapshotType};
use crate::core::format::{checked_cutoff_days, format_bytes};
use crate::core::types::{RetentionPolicy, RiskLevel, ScanItem};
use chrono::{DateTime, Utc};
use std::collections::{BTreeMap, HashSet};

/// Logical retention unit: either an atomic `Pre`+`Post` pair or an unpaired `Single` snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnapshotUnit {
    Pair {
        pre: SnapperSnapshot,
        post: SnapperSnapshot,
    },
    Single(SnapperSnapshot),
}

impl SnapshotUnit {
    /// Highest snapshot number in this unit (used for newest-first ordering).
    pub fn newest_number(&self) -> u64 {
        match self {
            Self::Pair { pre, post } => pre.number.max(post.number),
            Self::Single(s) => s.number,
        }
    }

    /// Most recent known timestamp for the unit; returns `None` if either snapshot in a pair lacks a valid date.
    pub fn newest_date(&self) -> Option<DateTime<Utc>> {
        match self {
            Self::Pair { pre, post } => Some(pre.date?.max(post.date?)),
            Self::Single(s) => s.date,
        }
    }

    /// Returns `true` if any member snapshot is `#0`, active, default, or marked `important=yes`.
    pub fn is_protected(&self) -> bool {
        match self {
            Self::Pair { pre, post } => pre.is_protected() || post.is_protected(),
            Self::Single(s) => s.is_protected(),
        }
    }

    pub fn used_bytes(&self) -> u64 {
        match self {
            Self::Pair { pre, post } => pre.used_bytes.saturating_add(post.used_bytes),
            Self::Single(s) => s.used_bytes,
        }
    }

    pub fn numbers(&self) -> Vec<u64> {
        match self {
            Self::Pair { pre, post } => vec![pre.number, post.number],
            Self::Single(s) => vec![s.number],
        }
    }
}

/// Pairs matching `Pre`/`Post` snapshots into atomic [`SnapshotUnit`]s and filters
/// removable units under `policy`.
pub(super) fn select_removable_snapshot_units(
    snapshots: &[SnapperSnapshot],
    policy: &RetentionPolicy,
    now: DateTime<Utc>,
) -> (Vec<SnapshotUnit>, bool) {
    let mut units = group_snapshot_units(snapshots);
    units.sort_by_key(|u| std::cmp::Reverse(u.newest_number()));

    let raw_keep = policy.keep_generations.unwrap_or(5);
    let clamped_keep_zero = raw_keep == 0;
    let keep = raw_keep.max(1);
    let cutoff = match policy.older_than_days {
        Some(days) => match checked_cutoff_days(now, days) {
            Some(dt) => Some(dt),
            None => return (Vec::new(), clamped_keep_zero),
        },
        None => None,
    };

    let removable = units
        .into_iter()
        .enumerate()
        .filter(|(idx, unit)| is_unit_removable(*idx, unit, keep, cutoff))
        .map(|(_, unit)| unit)
        .collect();

    (removable, clamped_keep_zero)
}

fn group_snapshot_units(snapshots: &[SnapperSnapshot]) -> Vec<SnapshotUnit> {
    let mut by_num: BTreeMap<u64, SnapperSnapshot> = BTreeMap::new();
    for snap in snapshots {
        if snap.number > 0 {
            by_num.insert(snap.number, snap.clone());
        }
    }

    // Map pre_number -> lowest matching post snapshot number
    let mut pre_to_post: BTreeMap<u64, u64> = BTreeMap::new();
    for snap in by_num.values() {
        if snap.snap_type == SnapshotType::Post
            && let Some(pre_num) = snap.pre_number
            && by_num
                .get(&pre_num)
                .is_some_and(|p| p.snap_type == SnapshotType::Pre)
        {
            pre_to_post.entry(pre_num).or_insert(snap.number);
        }
    }

    let mut paired_nums: HashSet<u64> = HashSet::new();
    let mut pairs: Vec<(u64, u64)> = Vec::new();
    for (pre_num, post_num) in pre_to_post {
        if !paired_nums.contains(&pre_num) && !paired_nums.contains(&post_num) {
            paired_nums.insert(pre_num);
            paired_nums.insert(post_num);
            pairs.push((pre_num, post_num));
        }
    }

    let mut units = Vec::with_capacity(by_num.len().saturating_sub(pairs.len()));
    for (pre_num, post_num) in pairs {
        if let (Some(pre), Some(post)) = (by_num.remove(&pre_num), by_num.remove(&post_num)) {
            units.push(SnapshotUnit::Pair { pre, post });
        }
    }
    for (_, snap) in by_num {
        units.push(SnapshotUnit::Single(snap));
    }
    units
}

fn is_unit_removable(
    idx: usize,
    unit: &SnapshotUnit,
    keep: usize,
    cutoff: Option<DateTime<Utc>>,
) -> bool {
    if unit.is_protected() || idx < keep {
        return false;
    }
    if let Some(cutoff_dt) = cutoff {
        return unit.newest_date().is_some_and(|dt| dt <= cutoff_dt);
    }
    true
}

fn build_snapshot_item(
    id: String,
    title: String,
    date: Option<DateTime<Utc>>,
    raw_desc: &str,
    fallback_desc: &str,
    bytes: u64,
) -> ScanItem {
    let date_str = date
        .map(|d| d.format("%Y-%m-%d %H:%M UTC").to_string())
        .unwrap_or_else(|| "unknown date".to_string());
    let label = if raw_desc.is_empty() {
        fallback_desc
    } else {
        raw_desc
    };
    ScanItem::new(
        id,
        title,
        format!("{date_str} — {label} (used {})", format_bytes(bytes)),
        bytes,
    )
    .with_estimated(true)
    .with_risk(RiskLevel::Moderate)
    .with_requires_root(true)
}

pub(super) fn unit_to_scan_item(config: &str, unit: &SnapshotUnit) -> ScanItem {
    match unit {
        SnapshotUnit::Pair { pre, post } => {
            let date = pre
                .date
                .zip(post.date)
                .map(|(a, b)| a.max(b))
                .or(post.date)
                .or(pre.date);
            let desc = if !pre.description.is_empty() {
                pre.description.as_str()
            } else {
                post.description.as_str()
            };
            build_snapshot_item(
                format!("snapper:{config}:pair:{}:{}", pre.number, post.number),
                format!("Snapper [{config}] pair #{} + #{}", pre.number, post.number),
                date,
                desc,
                "pre/post",
                unit.used_bytes(),
            )
        }
        SnapshotUnit::Single(snap) => build_snapshot_item(
            format!("snapper:{config}:single:{}", snap.number),
            format!("Snapper [{config}] snapshot #{}", snap.number),
            snap.date,
            &snap.description,
            "single",
            snap.used_bytes,
        ),
    }
}
