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

    let sel = CleanupSelection::from_reports_with_selection(vec![rep], &ItemSelection::default());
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
    let from_opt = CleanupSelection::from_reports_with_selection(vec![rep.clone()], &opt_in_sel);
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

    let mut sel =
        CleanupSelection::from_reports_with_selection(vec![rep], &ItemSelection::default());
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

    let mut sel =
        CleanupSelection::from_reports_with_selection(vec![r1, r2], &ItemSelection::default());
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

#[test]
fn summarize_reports_matches_cleanup_selection_summary() {
    let reports = vec![
        make_report(
            "containers",
            "Containers",
            vec![
                make_item(
                    "containers:cache",
                    "Build cache",
                    200,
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
        ),
        make_report(
            "coredumps",
            "Coredumps",
            vec![make_item(
                "coredumps:systemd",
                "Dumps",
                300,
                RiskLevel::Moderate,
                true,
                None,
                true,
            )],
        ),
    ];

    let mut with_opt_in = ItemSelection::default();
    with_opt_in
        .enable_opt_in(OptInKind::ContainerVolumes)
        .expect("enable opt-in");
    let explicit = ItemSelection::Explicit(HashSet::from(["containers:volumes".to_string()]));

    for sel in [ItemSelection::default(), with_opt_in, explicit] {
        assert_eq!(
            CleanupSelection::summarize_reports(&reports, &sel),
            CleanupSelection::from_reports_with_selection(reports.clone(), &sel).summary()
        );
    }
}

fn tier_report(module_id: &str, module_risk: RiskLevel, risks: &[RiskLevel]) -> ScanReport {
    ScanReport {
        module_id: module_id.into(),
        module_name: module_id.into(),
        module_description: String::new(),
        category: Default::default(),
        retention_mode: Default::default(),
        risk_level: module_risk,
        requires_root: false,
        available: true,
        unavailable_reason: None,
        items: risks
            .iter()
            .enumerate()
            .map(|(i, &risk)| {
                ScanItem::new(format!("{module_id}:{i}"), "item", "", 10).with_risk(risk)
            })
            .collect(),
        warnings: Vec::new(),
    }
}

#[test]
fn tiers_split_items_by_risk_and_keep_selections_apart() {
    use RiskLevel::{Caution, Moderate, Safe};
    let mut tiers = TieredSelection::from_reports(vec![
        tier_report("fedora_dnf", Safe, &[Safe, Caution]),
        tier_report("trash", Moderate, &[Moderate]),
        tier_report("generations", Moderate, &[Moderate]),
        tier_report("snapper", Moderate, &[]),
    ]);
    let ids = |tiers: &TieredSelection, tier| -> Vec<String> {
        tiers
            .get(tier)
            .reports()
            .iter()
            .map(|r| r.module_id.clone())
            .collect()
    };
    assert_eq!(ids(&tiers, CleanTier::Basic), ["fedora_dnf", "trash"]);
    assert_eq!(
        ids(&tiers, CleanTier::Advanced),
        ["fedora_dnf", "generations", "snapper"]
    );

    assert_eq!(tiers.get(CleanTier::Basic).summary().selected_item_count, 2);
    let advanced = tiers.get(CleanTier::Advanced);
    assert_eq!(advanced.summary().selected_item_count, 0);
    assert_eq!(advanced.report("fedora_dnf").unwrap().risk_level, Caution);

    tiers
        .get_mut(CleanTier::Advanced)
        .select_all_category("generations");
    assert_eq!(
        tiers.get(CleanTier::Basic).to_item_selection(),
        ItemSelection::Explicit(HashSet::from(["fedora_dnf:0".into(), "trash:0".into()]))
    );
}

#[test]
fn refresh_keeps_choices_except_in_the_cleaned_tier() {
    use RiskLevel::{Moderate, Safe};
    let reports = || {
        vec![
            tier_report("dev_caches", Safe, &[Safe, Safe]),
            tier_report("generations", Moderate, &[Moderate]),
        ]
    };
    let mut tiers = TieredSelection::from_reports(reports());
    tiers
        .get_mut(CleanTier::Basic)
        .toggle_item("dev_caches", "dev_caches:0", false);
    tiers
        .get_mut(CleanTier::Advanced)
        .select_all_category("generations");

    tiers.refresh(reports());
    let selected = |tiers: &TieredSelection, tier| tiers.get(tier).summary().selected_item_count;
    assert_eq!(selected(&tiers, CleanTier::Basic), 1);
    assert_eq!(selected(&tiers, CleanTier::Advanced), 1);

    tiers.mark_cleaned(CleanTier::Advanced);
    tiers.mark_cleaned(CleanTier::Basic);
    tiers.refresh(reports());
    assert_eq!(selected(&tiers, CleanTier::Basic), 2);
    assert_eq!(selected(&tiers, CleanTier::Advanced), 0);
}
