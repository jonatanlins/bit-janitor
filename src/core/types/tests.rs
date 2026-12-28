use super::*;
use crate::core::command::MockCommandRunner;
use crate::core::error::CleanerError;
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Arc;

#[test]
fn item_selection_handles_defaults_opt_ins_and_explicit_ids() {
    let default_item = ScanItem::new("dev_caches:pip", "pip cache", "", 10);
    let opt_in_item = ScanItem::new("containers:docker:volumes", "Docker volumes", "", 20)
        .with_estimated(true)
        .with_risk(RiskLevel::Caution)
        .with_opt_in(OptInKind::ContainerVolumes);

    let mut default_sel = ItemSelection::default();
    assert!(default_sel.is_selected(&default_item));
    assert!(!default_sel.is_selected(&opt_in_item));

    default_sel
        .enable_opt_in(OptInKind::ContainerVolumes)
        .expect("enabling opt-in on Default selection should succeed");
    assert!(default_sel.is_selected(&opt_in_item));

    let mut explicit = ItemSelection::Explicit(HashSet::from([opt_in_item.id.clone()]));
    assert!(!explicit.is_selected(&default_item));
    assert!(explicit.is_selected(&opt_in_item));
    assert!(matches!(
        explicit.enable_opt_in(OptInKind::ContainerVolumes),
        Err(CleanerError::InvalidConfig(_))
    ));

    let runner = Arc::new(MockCommandRunner::new());
    let scan_ctx = ScanContext::for_home(runner, PathBuf::from("/tmp/fake-home"));
    let res = CleanContext::new(scan_ctx)
        .with_explicit_ids(HashSet::new())
        .try_with_opt_in(OptInKind::ContainerVolumes);
    assert!(matches!(res, Err(CleanerError::InvalidConfig(_))));
}
