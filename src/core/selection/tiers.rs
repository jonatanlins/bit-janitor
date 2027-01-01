use super::CleanupSelection;
use crate::core::types::{ItemSelection, RiskLevel, ScanItem, ScanReport};
use std::collections::HashSet;

/// Module whose items stay in [`CleanTier::Basic`] although they are rated [`RiskLevel::Moderate`]:
/// emptying the trash finishes a deletion the user already asked for.
const TRASH_MODULE_ID: &str = "trash";

/// Groups cleanable items by how much care they need before removal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CleanTier {
    /// Low-risk junk: caches, logs, temporary files, and the trash.
    Basic,
    /// Medium- and high-risk items that the user must review one by one.
    Advanced,
}

impl CleanTier {
    fn of(module_id: &str, risk: RiskLevel) -> Self {
        if risk == RiskLevel::Safe || module_id == TRASH_MODULE_ID {
            Self::Basic
        } else {
            Self::Advanced
        }
    }

    /// Returns the tier that `item` of `module_id` belongs to.
    pub fn of_item(module_id: &str, item: &ScanItem) -> Self {
        Self::of(module_id, item.risk_level)
    }
}

/// Independent selections for each [`CleanTier`], so cleaning one tier never touches the other.
#[derive(Debug, Clone, Default)]
pub struct TieredSelection {
    basic: CleanupSelection,
    advanced: CleanupSelection,
    cleaned: HashSet<CleanTier>,
}

impl TieredSelection {
    /// Creates a [`TieredSelection`] with no scan reports.
    pub fn empty() -> Self {
        Self::default()
    }

    /// Splits `reports` by tier. Basic items follow their own defaults; advanced items all start
    /// unselected.
    ///
    /// A module with items in both tiers appears in both. A module without items appears only in
    /// the tier of its overall risk level.
    pub fn from_reports(reports: Vec<ScanReport>) -> Self {
        let mut basic = Vec::new();
        let mut advanced = Vec::new();
        for report in reports {
            if report.items.is_empty() {
                match CleanTier::of(&report.module_id, report.risk_level) {
                    CleanTier::Basic => basic.push(report),
                    CleanTier::Advanced => advanced.push(report),
                }
                continue;
            }
            for (tier, out) in [
                (CleanTier::Basic, &mut basic),
                (CleanTier::Advanced, &mut advanced),
            ] {
                let items: Vec<ScanItem> = report
                    .items
                    .iter()
                    .filter(|item| CleanTier::of_item(&report.module_id, item) == tier)
                    .cloned()
                    .collect();
                if let Some(risk_level) = items.iter().map(|item| item.risk_level).max() {
                    out.push(ScanReport {
                        risk_level,
                        requires_root: items.iter().any(|item| item.requires_root),
                        items,
                        ..report.clone()
                    });
                }
            }
        }
        Self {
            basic: CleanupSelection::from_reports_with_selection(basic, &ItemSelection::default()),
            advanced: CleanupSelection::from_reports_with_selection(
                advanced,
                &ItemSelection::Explicit(HashSet::new()),
            ),
            cleaned: HashSet::new(),
        }
    }

    /// Records that `tier` was cleaned, so the next [`Self::refresh`] resets its choices.
    /// The record lasts until then, even when a scan fails in between.
    pub fn mark_cleaned(&mut self, tier: CleanTier) {
        self.cleaned.insert(tier);
    }

    /// Loads new `reports`. Choices for items that still exist are kept, except in a tier that was
    /// just cleaned.
    pub fn refresh(&mut self, reports: Vec<ScanReport>) {
        let mut next = Self::from_reports(reports);
        for tier in [CleanTier::Basic, CleanTier::Advanced] {
            if !self.cleaned.contains(&tier) {
                next.get_mut(tier).keep_choices_from(self.get(tier));
            }
        }
        *self = next;
    }

    /// Returns `true` when no scan reports have been loaded yet.
    pub fn is_empty(&self) -> bool {
        self.basic.is_empty() && self.advanced.is_empty()
    }

    /// Returns the selection for `tier`.
    pub const fn get(&self, tier: CleanTier) -> &CleanupSelection {
        match tier {
            CleanTier::Basic => &self.basic,
            CleanTier::Advanced => &self.advanced,
        }
    }

    /// Returns the mutable selection for `tier`.
    pub const fn get_mut(&mut self, tier: CleanTier) -> &mut CleanupSelection {
        match tier {
            CleanTier::Basic => &mut self.basic,
            CleanTier::Advanced => &mut self.advanced,
        }
    }
}
