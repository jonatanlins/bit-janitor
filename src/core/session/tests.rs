use super::*;
use crate::core::command::MockCommandRunner;
use crate::core::error::CleanerError;
use crate::core::privilege::PrivilegedTaskOutcome;
use crate::core::types::{RiskLevel, ScanContext, ScanReport};

struct DummyModule(&'static str);

impl CleanerModule for DummyModule {
    fn id(&self) -> &'static str {
        self.0
    }
    fn name(&self) -> &'static str {
        self.0
    }
    fn description(&self) -> &'static str {
        "dummy"
    }
    fn risk_level(&self) -> RiskLevel {
        RiskLevel::Safe
    }
    fn requires_root(&self) -> bool {
        true
    }
    fn scan(&self, _ctx: &ScanContext) -> crate::core::error::Result<ScanReport> {
        Ok(ScanReport::for_module(
            self,
            true,
            None,
            Vec::new(),
            Vec::new(),
        ))
    }
    fn clean(
        &self,
        _ctx: &CleanContext,
        _dry_run: bool,
    ) -> crate::core::error::Result<CleanReport> {
        unreachable!()
    }
}

#[test]
fn standalone_session_reconciles_partial_failures_without_rewriting_genuine_skips() {
    let dir = tempfile::tempdir().unwrap();
    let runner = Arc::new(MockCommandRunner::new().on_privileged_tasks(|tasks| {
        assert_eq!(tasks.len(), 2);
        Ok(vec![
            PrivilegedTaskOutcome {
                task_index: 0,
                exit_code: 0,
                output: "task 0 ok".to_string(),
            },
            PrivilegedTaskOutcome {
                task_index: 1,
                exit_code: 7,
                output: "lock held".to_string(),
            },
        ])
    }));
    let scan_ctx = ScanContext::for_home(runner.clone(), dir.path().to_path_buf());
    let clean_ctx = CleanContext::new(scan_ctx);

    let mut session = ModuleCleanSession::new(&DummyModule("dummy"), &clean_ctx, false);
    session.record_skipped("dummy:skipped", "genuinely skipped", false, None);
    session.submit_privileged(
        "dummy:t0",
        "task 0",
        vec![CommandSpec::new("cmd0", ["--ok"], true)],
        vec![PendingAction {
            item_id: "dummy:a0".to_string(),
            description: "a0".to_string(),
            bytes_reclaimed: 400,
            bytes_estimated: true,
        }],
        None,
    );
    session.submit_privileged(
        "dummy:t1",
        "task 1",
        vec![CommandSpec::new("cmd1", ["--fail"], true)],
        vec![PendingAction {
            item_id: "dummy:a1".to_string(),
            description: "a1".to_string(),
            bytes_reclaimed: 900,
            bytes_estimated: true,
        }],
        None,
    );

    let report = session.finish();
    assert_eq!(report.bytes_reclaimed, 400);
    assert_eq!(report.errors.len(), 1);
    assert!(report.errors[0].contains("exit 7"));
    assert!(report.logs.iter().any(|l| l == "task 0 ok"));
    assert_eq!(report.actions[0].status, ActionStatus::Skipped);
    assert_eq!(report.actions[1].status, ActionStatus::Cleaned);
    assert!(matches!(report.actions[2].status, ActionStatus::Failed(_)));
    assert_eq!(report.actions[2].bytes_reclaimed, 0);
}

#[test]
fn shared_batch_deduplicates_nix_gc_and_preserves_skipped_on_escalation_error() {
    let dir = tempfile::tempdir().unwrap();
    let runner = Arc::new(MockCommandRunner::new().on_privileged_tasks(|tasks| {
        assert_eq!(tasks.len(), 2);
        assert_eq!(tasks[0].commands.len(), 1);
        // Second task's identical nix-collect-garbage command was deduplicated
        assert!(tasks[1].commands.is_empty());
        Err(CleanerError::PrivilegeEscalationFailed {
            backend: "pkexec".to_string(),
            reason: "cancelled".to_string(),
            hint: None,
        })
    }));

    let scan_ctx = ScanContext::for_home(runner.clone(), dir.path().to_path_buf());
    let batch = SharedPrivilegedBatch::new();
    let clean_ctx = CleanContext::new(scan_ctx).with_shared_batch(batch.clone());

    let mut s1 = ModuleCleanSession::new(&DummyModule("mod1"), &clean_ctx, false);
    s1.record_skipped("mod1:keep_skipped", "skipped", false, None);
    s1.submit_privileged(
        "mod1:gc",
        "gc1",
        vec![CommandSpec::new("nix-collect-garbage", ["-d"], true)],
        vec![PendingAction {
            item_id: "mod1:gc".to_string(),
            description: "gc1".to_string(),
            bytes_reclaimed: 100,
            bytes_estimated: true,
        }],
        None,
    );
    let mut s2 = ModuleCleanSession::new(&DummyModule("mod2"), &clean_ctx, false);
    s2.submit_privileged(
        "mod2:gc",
        "gc2",
        vec![CommandSpec::new("nix-collect-garbage", ["-d"], true)],
        vec![PendingAction {
            item_id: "mod2:gc".to_string(),
            description: "gc2".to_string(),
            bytes_reclaimed: 200,
            bytes_estimated: true,
        }],
        None,
    );

    let mut reports = vec![s1.finish(), s2.finish()];
    execute_shared_privileged_batch(runner.as_ref(), &batch, &mut reports);

    assert_eq!(reports[0].actions[0].status, ActionStatus::Skipped);
    assert!(matches!(
        reports[0].actions[1].status,
        ActionStatus::Failed(_)
    ));
    assert!(matches!(
        reports[1].actions[0].status,
        ActionStatus::Failed(_)
    ));
    assert_eq!(reports[0].errors.len(), 1);
    assert_eq!(reports[1].errors.len(), 1);
}

#[test]
fn deduplicated_nix_gc_propagates_failure_instead_of_falsely_reporting_cleaned() {
    let dir = tempfile::tempdir().unwrap();
    let runner = Arc::new(MockCommandRunner::new().on_privileged_tasks(|tasks| {
        assert_eq!(tasks.len(), 2);
        assert_eq!(tasks[0].commands.len(), 1);
        assert!(tasks[1].commands.is_empty());
        Ok(vec![
            PrivilegedTaskOutcome {
                task_index: 0,
                exit_code: 1,
                output: "nix-daemon unavailable".to_string(),
            },
            PrivilegedTaskOutcome {
                task_index: 1,
                exit_code: 0,
                output: String::new(),
            },
        ])
    }));

    let scan_ctx = ScanContext::for_home(runner.clone(), dir.path().to_path_buf());
    let batch = SharedPrivilegedBatch::new();
    let clean_ctx = CleanContext::new(scan_ctx).with_shared_batch(batch.clone());

    let mut s1 = ModuleCleanSession::new(&DummyModule("mod1"), &clean_ctx, false);
    s1.submit_privileged(
        "mod1:gc",
        "gc1",
        vec![CommandSpec::new("nix-collect-garbage", ["-d"], true)],
        vec![PendingAction {
            item_id: "mod1:gc".to_string(),
            description: "gc1".to_string(),
            bytes_reclaimed: 100,
            bytes_estimated: true,
        }],
        None,
    );
    let mut s2 = ModuleCleanSession::new(&DummyModule("mod2"), &clean_ctx, false);
    s2.submit_privileged(
        "mod2:gc",
        "gc2",
        vec![CommandSpec::new("nix-collect-garbage", ["-d"], true)],
        vec![PendingAction {
            item_id: "mod2:gc".to_string(),
            description: "gc2".to_string(),
            bytes_reclaimed: 200,
            bytes_estimated: true,
        }],
        None,
    );

    let mut reports = vec![s1.finish(), s2.finish()];
    execute_shared_privileged_batch(runner.as_ref(), &batch, &mut reports);

    assert_eq!(reports[0].bytes_reclaimed, 0);
    assert!(matches!(
        reports[0].actions[0].status,
        ActionStatus::Failed(_)
    ));
    assert_eq!(reports[1].bytes_reclaimed, 0);
    assert!(
        matches!(reports[1].actions[0].status, ActionStatus::Failed(ref m) if m.contains("nix-daemon unavailable"))
    );
    assert_eq!(reports[1].errors.len(), 1);
}

#[test]
fn record_failed_with_bytes_credits_partial_bytes_and_deduplicates_errors() {
    let dir = tempfile::tempdir().unwrap();
    let scan_ctx =
        ScanContext::for_home(Arc::new(MockCommandRunner::new()), dir.path().to_path_buf());
    let clean_ctx = CleanContext::new(scan_ctx);
    let mut session = ModuleCleanSession::new(&DummyModule("dummy"), &clean_ctx, false);
    session.record_failed_with_bytes("a", "first", 512, false, None, "permission denied");
    session.record_failed("b", "second", false, None, "permission denied");

    let report = session.finish();
    assert_eq!(report.bytes_reclaimed, 512);
    assert_eq!(report.errors, vec!["permission denied"]);
}
