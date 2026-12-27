use super::*;
use crate::core::command::{CommandOutput, MockCommandRunner};
use crate::core::types::ActionStatus;
use std::path::PathBuf;
use std::sync::Arc;

#[test]
fn parses_tmutil_snapshots_and_rejects_os_updates_or_malformed_tokens() {
    let sample = "\
Snapshots for disk /:
com.apple.os.update-9A8B7C6D5E4F
com.apple.TimeMachine.2026-12-02-141522.local
com.apple.TimeMachine.2026-12-01-093000
com.apple.TimeMachine.2026-13-99-000000.local
com.apple.TimeMachine.2026-12-01-093000;rm
com.apple.TimeMachine.2026-12-02-141522.local
";
    let tokens = ApfsSnapshotsModule::parse_tmutil_local_snapshots(sample);
    assert_eq!(
        tokens,
        vec![
            "2026-12-01-093000".to_string(),
            "2026-12-02-141522".to_string()
        ]
    );
    assert!(ApfsSnapshotsModule::is_valid_tm_snapshot_date(
        "2026-12-01-093000"
    ));
    assert!(!ApfsSnapshotsModule::is_valid_tm_snapshot_date(
        "2026-02-31-093000"
    ));
    assert!(!ApfsSnapshotsModule::is_valid_tm_snapshot_date(
        "2026-12-01-093000;id"
    ));
}

#[test]
fn keeps_apfs_snapshots_opt_in_and_queues_tmutil_when_enabled() {
    let tm_out = "\
Snapshots for disk /:
com.apple.TimeMachine.2026-12-01-093000.local
com.apple.os.update-DEADBEAF
";
    let runner = Arc::new(
        MockCommandRunner::new()
            .with_available("tmutil")
            .on_command(
                "tmutil",
                &["listlocalsnapshots", "/"],
                Ok(CommandOutput::ok(tm_out)),
            ),
    );
    let ctx = ScanContext::for_macos_home(runner.clone(), PathBuf::from("/Users/alice"));
    let module = ApfsSnapshotsModule::new();

    let scan = module.scan(&ctx).expect("scan");
    assert!(scan.available);
    assert!(scan.requires_root);
    assert_eq!(scan.items.len(), 1);
    assert_eq!(scan.items[0].id, "apfs_snapshots:tm:2026-12-01-093000");
    assert!(!scan.items[0].selected_by_default);

    // Default clean does nothing
    let default_clean = module
        .clean(&CleanContext::new(ctx.clone()), false)
        .expect("default clean");
    assert!(default_clean.actions.is_empty());
    assert!(runner.recorded_privileged_batches().is_empty());

    // Opt-in dry-run & live clean
    let opt_ctx = CleanContext::new(ctx).with_opt_in(OptInKind::ApfsSnapshots);
    let dry = module.clean(&opt_ctx, true).expect("dry");
    assert_eq!(dry.actions.len(), 1);
    assert_eq!(dry.actions[0].status, ActionStatus::DryRun);
    assert!(runner.recorded_privileged_batches().is_empty());

    let live = module.clean(&opt_ctx, false).expect("live");
    assert!(live.errors.is_empty());
    assert_eq!(live.actions[0].status, ActionStatus::Cleaned);
    let batches = runner.recorded_privileged_batches();
    assert_eq!(batches.len(), 1);
    assert_eq!(batches[0][0].program, "tmutil");
    assert_eq!(
        batches[0][0].args,
        vec!["deletelocalsnapshots", "2026-12-01-093000"]
    );
}

#[test]
fn reports_unavailable_on_linux_and_when_tmutil_missing() {
    let linux_ctx = ScanContext::for_home(
        Arc::new(MockCommandRunner::new().with_available("tmutil")),
        PathBuf::from("/tmp"),
    );
    assert!(
        !ApfsSnapshotsModule::new()
            .scan(&linux_ctx)
            .unwrap()
            .available
    );

    let mac_no_tm = ScanContext::for_macos_home(
        Arc::new(MockCommandRunner::new()),
        PathBuf::from("/Users/alice"),
    );
    assert!(
        !ApfsSnapshotsModule::new()
            .scan(&mac_no_tm)
            .unwrap()
            .available
    );
}
