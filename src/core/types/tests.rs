use super::*;
use std::collections::HashSet;

#[test]
fn item_selection_handles_defaults_opt_ins_and_explicit_ids() {
    let default_item = ScanItem {
        id: "dev_caches:pip".to_string(),
        title: "pip cache".to_string(),
        description: String::new(),
        path: None,
        size_bytes: 10,
        size_estimated: false,
        risk_level: RiskLevel::Safe,
        selected_by_default: true,
        opt_in: None,
        requires_root: false,
    };
    let opt_in_item = ScanItem {
        id: "containers:docker:volumes".to_string(),
        title: "Docker volumes".to_string(),
        description: String::new(),
        path: None,
        size_bytes: 20,
        size_estimated: true,
        risk_level: RiskLevel::Caution,
        selected_by_default: false,
        opt_in: Some(OptInKind::ContainerVolumes),
        requires_root: false,
    };

    let mut default_sel = ItemSelection::default();
    assert!(default_sel.is_selected(&default_item));
    assert!(!default_sel.is_selected(&opt_in_item));

    default_sel.enable_opt_in(OptInKind::ContainerVolumes);
    assert!(default_sel.is_selected(&opt_in_item));

    let explicit = ItemSelection::Explicit(HashSet::from([opt_in_item.id.clone()]));
    assert!(!explicit.is_selected(&default_item));
    assert!(explicit.is_selected(&opt_in_item));
}
