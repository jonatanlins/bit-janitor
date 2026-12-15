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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::types::{ModuleCategory, OptInKind, RetentionMode, ScanItem};

    fn make_item(
        id: &str,
        title: &str,
        size_bytes: u64,
        risk_level: RiskLevel,
        selected_by_default: bool,
        opt_in: Option<OptInKind>,
        requires_root: bool,
    ) -> ScanItem {
        ScanItem {
            id: id.to_string(),
            title: title.to_string(),
            description: String::new(),
            path: None,
            size_bytes,
            size_estimated: false,
            risk_level,
            selected_by_default,
            opt_in,
            requires_root,
        }
    }

    fn make_report(module_id: &str, module_name: &str, items: Vec<ScanItem>) -> ScanReport {
        ScanReport {
            module_id: module_id.to_string(),
            module_name: module_name.to_string(),
            module_description: String::new(),
            category: ModuleCategory::System,
            retention_mode: RetentionMode::None,
            risk_level: RiskLevel::Safe,
            requires_root: items.iter().any(|i| i.requires_root),
            available: true,
            unavailable_reason: None,
            items,
            warnings: Vec::new(),
        }
    }

    #[test]
    fn from_reports_selects_defaults_and_skips_opt_ins_and_caution() {
        let rep = make_report(
            "containers",
            "Containers",
            vec![
                make_item(
                    "containers:cache",
                    "Build cache",
                    100,
                    RiskLevel::Safe,
                    true,
                    None,
                    false,
                ),
                make_item(
                    "containers:volumes",
                    "Unused volumes",
                    500,
                    RiskLevel::Caution,
                    false,
                    Some(OptInKind::ContainerVolumes),
                    true,
                ),
            ],
        );

        let sel = CleanupSelection::from_reports(vec![rep]);
        assert!(sel.is_item_selected("containers", "containers:cache"));
        assert!(!sel.is_item_selected("containers", "containers:volumes"));

        let summary = sel.summary();
        assert_eq!(summary.total_reclaimable_bytes, 600);
        assert_eq!(summary.selected_bytes, 100);
        assert_eq!(summary.selected_item_count, 1);
        assert!(!summary.requires_root);
        assert!(!summary.has_caution);
        assert!(summary.caution_titles.is_empty());
    }

    #[test]
    fn from_reports_with_selection_respects_opt_ins_and_explicit_ids() {
        let rep = make_report(
            "nix_store",
            "Nix Store",
            vec![
                make_item(
                    "nix_store:gc",
                    "Run GC",
                    1000,
                    RiskLevel::Moderate,
                    true,
                    None,
                    false,
                ),
                make_item(
                    "nix_store:optimise",
                    "Optimise Store",
                    200,
                    RiskLevel::Safe,
                    false,
                    Some(OptInKind::NixStoreOptimise),
                    false,
                ),
            ],
        );

        let opt_in_sel = ItemSelection::Default {
            opt_ins: HashSet::from([OptInKind::NixStoreOptimise]),
        };
        let from_opt =
            CleanupSelection::from_reports_with_selection(vec![rep.clone()], &opt_in_sel);
        assert!(from_opt.is_item_selected("nix_store", "nix_store:gc"));
        assert!(from_opt.is_item_selected("nix_store", "nix_store:optimise"));
        assert_eq!(from_opt.summary().selected_bytes, 1200);

        let explicit = ItemSelection::Explicit(HashSet::from(["nix_store:optimise".to_string()]));
        let from_explicit = CleanupSelection::from_reports_with_selection(vec![rep], &explicit);
        assert!(!from_explicit.is_item_selected("nix_store", "nix_store:gc"));
        assert!(from_explicit.is_item_selected("nix_store", "nix_store:optimise"));
        assert_eq!(from_explicit.summary().selected_bytes, 200);
    }

    #[test]
    fn category_toggles_exclude_caution_until_select_all_and_clear_empties() {
        let rep = make_report(
            "fedora_dnf",
            "Fedora DNF",
            vec![
                make_item(
                    "fedora_dnf:cache",
                    "DNF cache",
                    300,
                    RiskLevel::Safe,
                    false,
                    None,
                    true,
                ),
                make_item(
                    "fedora_dnf:autoremove",
                    "Autoremove packages",
                    900,
                    RiskLevel::Caution,
                    false,
                    Some(OptInKind::DnfAutoremove),
                    true,
                ),
            ],
        );

        let mut sel = CleanupSelection::from_reports(vec![rep]);
        sel.toggle_category("fedora_dnf", true);
        assert!(sel.is_item_selected("fedora_dnf", "fedora_dnf:cache"));
        assert!(!sel.is_item_selected("fedora_dnf", "fedora_dnf:autoremove"));
        assert!(!sel.summary().has_caution);
        assert!(sel.summary().requires_root);

        sel.select_all_category("fedora_dnf");
        assert!(sel.is_item_selected("fedora_dnf", "fedora_dnf:autoremove"));
        let summary = sel.summary();
        assert_eq!(summary.selected_bytes, 1200);
        assert!(summary.has_caution);
        assert_eq!(summary.caution_titles, vec!["Autoremove packages"]);

        sel.clear_category("fedora_dnf");
        let after_clear = sel.summary();
        assert_eq!(after_clear.selected_item_count, 0);
        assert_eq!(after_clear.selected_bytes, 0);
        assert!(!after_clear.requires_root);
        assert!(!after_clear.has_caution);
    }

    #[test]
    fn item_toggles_summaries_and_item_selection_round_trip() {
        let r1 = make_report(
            "dev_caches",
            "Dev Caches",
            vec![make_item(
                "dev_caches:cargo",
                "Cargo",
                400,
                RiskLevel::Safe,
                true,
                None,
                false,
            )],
        );
        let r2 = make_report(
            "coredumps",
            "Coredumps",
            vec![make_item(
                "coredumps:systemd",
                "Dumps",
                750,
                RiskLevel::Safe,
                false,
                None,
                true,
            )],
        );

        let mut sel = CleanupSelection::from_reports(vec![r1, r2]);
        assert_eq!(sel.selected_module_summaries().len(), 1);
        assert_eq!(sel.selected_module_summaries()[0].module_id, "dev_caches");

        sel.toggle_item("coredumps", "coredumps:systemd", true);
        // Unknown item IDs must be ignored cleanly
        sel.toggle_item("coredumps", "coredumps:nonexistent", true);

        let summaries = sel.selected_module_summaries();
        assert_eq!(summaries.len(), 2);
        assert_eq!(summaries[0].selected_bytes, 400);
        assert_eq!(summaries[1].selected_bytes, 750);
        assert!(summaries[1].requires_root);

        let mod_sum = sel.module_summary("coredumps").expect("summary");
        assert_eq!(mod_sum.selected_count, 1);
        assert_eq!(mod_sum.total_count, 1);

        let item_sel = sel.to_item_selection();
        match item_sel {
            ItemSelection::Explicit(ids) => {
                assert_eq!(
                    ids,
                    HashSet::from([
                        "dev_caches:cargo".to_string(),
                        "coredumps:systemd".to_string()
                    ])
                );
            }
            ItemSelection::Default { .. } => panic!("expected Explicit selection"),
        }
    }
}
