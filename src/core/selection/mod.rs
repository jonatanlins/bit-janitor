#[cfg(test)]
mod tests;

use crate::core::types::{ItemSelection, RiskLevel, ScanReport};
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

    /// Initializes selection from `reports` using each item's `selected_by_default`.
    pub fn from_reports(reports: Vec<ScanReport>) -> Self {
        let mut selected = HashMap::with_capacity(reports.len());
        for report in &reports {
            selected.insert(report.module_id.clone(), report.default_selected_ids());
        }
        Self { reports, selected }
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

    fn selected_set_for(&self, module_id: &str) -> Option<&HashSet<String>> {
        self.selected.get(module_id)
    }

    /// Computes selection counts, reclaimable bytes, and privilege flags for `module_id`.
    pub fn module_summary(&self, module_id: &str) -> Option<ModuleSelectionSummary> {
        let report = self.report(module_id)?;
        let selected_ids = self.selected_set_for(module_id);
        Some(Self::summarize_report(report, selected_ids))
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
        match selected_ids {
            Some(ids) => ModuleSelectionSummary {
                module_id: report.module_id.clone(),
                module_name: report.module_name.clone(),
                selected_count: report.items.iter().filter(|i| ids.contains(&i.id)).count(),
                total_count: report.items.len(),
                selected_bytes: report.selected_bytes(ids),
                requires_root: report.requires_root_for(ids),
                has_estimated: report.has_estimated(),
            },
            None => ModuleSelectionSummary {
                module_id: report.module_id.clone(),
                module_name: report.module_name.clone(),
                selected_count: 0,
                total_count: report.items.len(),
                selected_bytes: 0,
                requires_root: false,
                has_estimated: report.has_estimated(),
            },
        }
    }

    /// Computes the overall [`SelectionSummary`] across all scanned modules.
    pub fn summary(&self) -> SelectionSummary {
        let mut out = SelectionSummary::default();
        for report in &self.reports {
            out.total_reclaimable_bytes = out
                .total_reclaimable_bytes
                .saturating_add(report.total_bytes());

            let Some(ids) = self.selected.get(&report.module_id) else {
                continue;
            };

            for item in &report.items {
                if ids.contains(&item.id) {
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
