#[cfg(test)]
mod tests;
mod tiers;

pub use tiers::{CleanTier, TieredSelection};

use crate::core::types::{ItemSelection, RiskLevel, ScanItem, ScanReport};
use std::collections::{HashMap, HashSet};

/// Aggregated summary across all scanned modules and currently selected items.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SelectionSummary {
    pub total_reclaimable_bytes: u64,
    pub selected_bytes: u64,
    pub selected_item_count: usize,
    pub requires_root: bool,
    pub has_caution: bool,
    pub caution_titles: Vec<String>,
}

/// Per-module summary of scanned vs. selected items.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleSelectionSummary {
    pub module_id: String,
    pub module_name: String,
    pub selected_count: usize,
    pub total_count: usize,
    pub selected_bytes: u64,
    pub requires_root: bool,
    pub has_estimated: bool,
}

/// Shared stateful selection model over a set of [`ScanReport`]s.
///
/// Ensures item IDs stay consistent with the scanned reports and encapsulates
/// category/item toggles and selection summary computations for both GUI and CLI.
#[derive(Debug, Clone, Default)]
pub struct CleanupSelection {
    reports: Vec<ScanReport>,
    selected: HashMap<String, HashSet<String>>,
}

impl CleanupSelection {
    /// Creates an empty [`CleanupSelection`] with no scan reports.
    pub fn empty() -> Self {
        Self::default()
    }

    /// Initializes selection from `reports` according to a declarative [`ItemSelection`].
    pub fn from_reports_with_selection(
        reports: Vec<ScanReport>,
        selection: &ItemSelection,
    ) -> Self {
        let mut selected = HashMap::with_capacity(reports.len());
        for report in &reports {
            let ids = report
                .items
                .iter()
                .filter(|item| selection.is_selected(item))
                .map(|item| item.id.clone())
                .collect();
            selected.insert(report.module_id.clone(), ids);
        }
        Self { reports, selected }
    }

    /// Applies the choices made in `previous` to the items that still exist. New items keep their
    /// current state.
    fn keep_choices_from(&mut self, previous: &Self) {
        for report in &self.reports {
            let Some(old_report) = previous.report(&report.module_id) else {
                continue;
            };
            let known: HashSet<&str> = old_report.items.iter().map(|i| i.id.as_str()).collect();
            let ids = self.selected.entry(report.module_id.clone()).or_default();
            for item in report.items.iter().filter(|i| known.contains(&*i.id)) {
                if previous.is_item_selected(&report.module_id, &item.id) {
                    ids.insert(item.id.clone());
                } else {
                    ids.remove(&item.id);
                }
            }
        }
    }

    /// Returns `true` when no scan reports have been loaded yet.
    pub fn is_empty(&self) -> bool {
        self.reports.is_empty()
    }

    /// Returns all tracked scan reports in order.
    pub fn reports(&self) -> &[ScanReport] {
        &self.reports
    }

    /// Looks up a scan report by module ID.
    pub fn report(&self, module_id: &str) -> Option<&ScanReport> {
        self.reports.iter().find(|r| r.module_id == module_id)
    }

    /// Returns `true` if `item_id` in `module_id` is currently selected.
    pub fn is_item_selected(&self, module_id: &str, item_id: &str) -> bool {
        self.selected
            .get(module_id)
            .is_some_and(|ids| ids.contains(item_id))
    }

    /// Computes selection counts, reclaimable bytes, and privilege flags for `module_id`.
    pub fn module_summary(&self, module_id: &str) -> Option<ModuleSelectionSummary> {
        let report = self.report(module_id)?;
        Some(Self::summarize_report(report, self.selected.get(module_id)))
    }

    /// Returns summaries in report order for modules that have at least one selected item.
    pub fn selected_module_summaries(&self) -> Vec<ModuleSelectionSummary> {
        self.reports
            .iter()
            .filter_map(|report| {
                let summary = Self::summarize_report(report, self.selected.get(&report.module_id));
                (summary.selected_count > 0).then_some(summary)
            })
            .collect()
    }

    fn summarize_report(
        report: &ScanReport,
        selected_ids: Option<&HashSet<String>>,
    ) -> ModuleSelectionSummary {
        let (selected_count, selected_bytes, requires_root) =
            selected_ids.map_or((0, 0, false), |ids| {
                (
                    report.items.iter().filter(|i| ids.contains(&i.id)).count(),
                    report.selected_bytes(ids),
                    report.requires_root_for(ids),
                )
            });
        ModuleSelectionSummary {
            module_id: report.module_id.clone(),
            module_name: report.module_name.clone(),
            selected_count,
            total_count: report.items.len(),
            selected_bytes,
            requires_root,
            has_estimated: report.has_estimated(),
        }
    }

    fn accumulate_summary(
        reports: &[ScanReport],
        mut is_selected: impl FnMut(&str, &ScanItem) -> bool,
    ) -> SelectionSummary {
        let mut out = SelectionSummary::default();
        for report in reports {
            out.total_reclaimable_bytes = out
                .total_reclaimable_bytes
                .saturating_add(report.total_bytes());

            for item in &report.items {
                if is_selected(&report.module_id, item) {
                    out.selected_item_count += 1;
                    out.selected_bytes = out.selected_bytes.saturating_add(item.size_bytes);
                    if item.requires_root {
                        out.requires_root = true;
                    }
                    if item.risk_level == RiskLevel::Caution {
                        out.has_caution = true;
                        out.caution_titles.push(item.title.clone());
                    }
                }
            }
        }
        out
    }

    /// Computes the overall [`SelectionSummary`] directly from borrowed `reports` and a declarative
    /// [`ItemSelection`] without cloning the reports into a [`CleanupSelection`].
    pub fn summarize_reports(
        reports: &[ScanReport],
        selection: &ItemSelection,
    ) -> SelectionSummary {
        Self::accumulate_summary(reports, |_, item| selection.is_selected(item))
    }

    /// Computes the overall [`SelectionSummary`] across all scanned modules.
    pub fn summary(&self) -> SelectionSummary {
        Self::accumulate_summary(&self.reports, |module_id, item| {
            self.is_item_selected(module_id, &item.id)
        })
    }

    /// Converts the selected items into an explicit [`ItemSelection`] for `CleanContext`.
    pub fn to_item_selection(&self) -> ItemSelection {
        let flat: HashSet<String> = self
            .reports
            .iter()
            .flat_map(|report| {
                self.selected
                    .get(&report.module_id)
                    .into_iter()
                    .flat_map(|ids| {
                        report
                            .items
                            .iter()
                            .filter(|item| ids.contains(&item.id))
                            .map(|item| item.id.clone())
                    })
            })
            .collect();
        ItemSelection::Explicit(flat)
    }

    /// Toggles a whole category. When `checked` is `true`, selects all items except [`RiskLevel::Caution`].
    pub fn toggle_category(&mut self, module_id: &str, checked: bool) {
        let Some(report) = self.reports.iter().find(|r| r.module_id == module_id) else {
            return;
        };
        let ids: HashSet<String> = if checked {
            report
                .items
                .iter()
                .filter(|item| item.risk_level != RiskLevel::Caution)
                .map(|item| item.id.clone())
                .collect()
        } else {
            HashSet::new()
        };
        self.selected.insert(module_id.to_string(), ids);
    }

    /// Toggles a single item within `module_id` (ignoring unknown module or item IDs when `checked`).
    pub fn toggle_item(&mut self, module_id: &str, item_id: &str, checked: bool) {
        let Some(report) = self.reports.iter().find(|r| r.module_id == module_id) else {
            return;
        };
        let set = self.selected.entry(module_id.to_string()).or_default();
        if checked {
            if report.items.iter().any(|item| item.id == item_id) {
                set.insert(item_id.to_string());
            }
        } else {
            set.remove(item_id);
        }
    }

    /// Selects every item in `module_id`, including [`RiskLevel::Caution`] items.
    pub fn select_all_category(&mut self, module_id: &str) {
        let Some(report) = self.reports.iter().find(|r| r.module_id == module_id) else {
            return;
        };
        let ids = report.items.iter().map(|item| item.id.clone()).collect();
        self.selected.insert(module_id.to_string(), ids);
    }

    /// Clears all selected items for `module_id`.
    pub fn clear_category(&mut self, module_id: &str) {
        if let Some(set) = self.selected.get_mut(module_id) {
            set.clear();
        }
    }
}
