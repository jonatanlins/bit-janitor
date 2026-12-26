use crate::core::command::{CommandRunner, CommandSpec};
use crate::core::privilege::PrivilegedTaskOutcome;
use crate::core::types::{
    ActionStatus, CleanActionResult, CleanContext, CleanReport, CleanerModule, PrivilegedTask,
};
use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

/// Action item submitted to [`ModuleCleanSession::submit_privileged`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingAction {
    pub item_id: String,
    pub description: String,
    pub bytes_reclaimed: u64,
    pub bytes_estimated: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct QueuedPrivilegedEntry {
    pub module_id: String,
    pub action_indices: Vec<usize>,
    pub task: PrivilegedTask,
}

/// Thread-safe batch collector shared across modules during `Engine::clean_all`.
#[derive(Clone, Default)]
pub(crate) struct SharedPrivilegedBatch {
    entries: Arc<Mutex<Vec<QueuedPrivilegedEntry>>>,
}

impl SharedPrivilegedBatch {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    fn push(&self, entry: QueuedPrivilegedEntry) {
        self.entries
            .lock()
            .expect("lock shared privileged batch")
            .push(entry);
    }

    fn take_all(&self) -> Vec<QueuedPrivilegedEntry> {
        std::mem::take(&mut *self.entries.lock().expect("lock shared privileged batch"))
    }
}

struct LocalPrivilegedEntry {
    action_indices: Vec<usize>,
    task: PrivilegedTask,
}

/// Deep coordinator managing dry-run, unprivileged, and privileged task recording and reconciliation
/// for a single [`CleanerModule::clean`] invocation.
pub struct ModuleCleanSession {
    runner: Arc<dyn CommandRunner>,
    shared_batch: Option<SharedPrivilegedBatch>,
    local_tasks: Vec<LocalPrivilegedEntry>,
    report: CleanReport,
}

impl ModuleCleanSession {
    /// Starts a clean session for `module` under `ctx`.
    pub fn new(module: &dyn CleanerModule, ctx: &CleanContext, dry_run: bool) -> Self {
        Self {
            runner: Arc::clone(&ctx.scan.runner),
            shared_batch: ctx.shared_batch.clone(),
            local_tasks: Vec::new(),
            report: CleanReport {
                module_id: module.id().to_string(),
                module_name: module.name().to_string(),
                dry_run,
                actions: Vec::new(),
                bytes_reclaimed: 0,
                logs: Vec::new(),
                errors: Vec::new(),
            },
        }
    }

    /// Returns whether this session is running in dry-run mode.
    pub fn dry_run(&self) -> bool {
        self.report.dry_run
    }

    /// Returns the human-readable privilege escalation backend label.
    pub fn privilege_backend(&self) -> &'static str {
        self.runner.privilege_backend_label()
    }

    /// Appends an informational log line.
    pub fn log(&mut self, msg: impl Into<String>) {
        self.report.logs.push(msg.into());
    }

    /// Appends an error line without creating an action record.
    pub fn error(&mut self, msg: impl Into<String>) {
        self.report.errors.push(msg.into());
    }

    /// Records a dry-run action and credits `bytes_reclaimed`.
    pub fn record_dry_run(
        &mut self,
        item_id: impl Into<String>,
        description: impl Into<String>,
        bytes_reclaimed: u64,
        bytes_estimated: bool,
        command: Option<String>,
        log_line: impl Into<String>,
    ) {
        self.report.logs.push(log_line.into());
        self.report.bytes_reclaimed = self.report.bytes_reclaimed.saturating_add(bytes_reclaimed);
        self.report.actions.push(CleanActionResult {
            item_id: item_id.into(),
            description: description.into(),
            bytes_reclaimed,
            bytes_estimated,
            command,
            status: ActionStatus::DryRun,
        });
    }

    /// Records an immediately completed unprivileged clean action.
    pub fn record_cleaned(
        &mut self,
        item_id: impl Into<String>,
        description: impl Into<String>,
        bytes_reclaimed: u64,
        bytes_estimated: bool,
        command: Option<String>,
        log_line: impl Into<String>,
    ) {
        self.report.logs.push(log_line.into());
        self.report.bytes_reclaimed = self.report.bytes_reclaimed.saturating_add(bytes_reclaimed);
        self.report.actions.push(CleanActionResult {
            item_id: item_id.into(),
            description: description.into(),
            bytes_reclaimed,
            bytes_estimated,
            command,
            status: ActionStatus::Cleaned,
        });
    }

    /// Records a failed action with `bytes_reclaimed = 0` and pushes `error_msg` to `report.errors`
    /// (deduplicating identical error messages).
    pub fn record_failed(
        &mut self,
        item_id: impl Into<String>,
        description: impl Into<String>,
        bytes_estimated: bool,
        command: Option<String>,
        error_msg: impl Into<String>,
    ) {
        let msg = error_msg.into();
        if !self.report.errors.iter().any(|e| e == &msg) {
            self.report.errors.push(msg.clone());
        }
        self.report.actions.push(CleanActionResult {
            item_id: item_id.into(),
            description: description.into(),
            bytes_reclaimed: 0,
            bytes_estimated,
            command,
            status: ActionStatus::Failed(msg),
        });
    }

    /// Records a failed action while preserving partial `bytes_reclaimed` from an incomplete loop
    /// and reflecting those freed bytes on `CleanReport::bytes_reclaimed`.
    pub fn record_failed_with_bytes(
        &mut self,
        item_id: impl Into<String>,
        description: impl Into<String>,
        bytes_reclaimed: u64,
        bytes_estimated: bool,
        command: Option<String>,
        error_msg: impl Into<String>,
    ) {
        let msg = error_msg.into();
        if !self.report.errors.iter().any(|e| e == &msg) {
            self.report.errors.push(msg.clone());
        }
        self.report.bytes_reclaimed = self.report.bytes_reclaimed.saturating_add(bytes_reclaimed);
        self.report.actions.push(CleanActionResult {
            item_id: item_id.into(),
            description: description.into(),
            bytes_reclaimed,
            bytes_estimated,
            command,
            status: ActionStatus::Failed(msg),
        });
    }

    /// Records a genuinely skipped action (never rewritten by privileged reconciliation).
    pub fn record_skipped(
        &mut self,
        item_id: impl Into<String>,
        description: impl Into<String>,
        bytes_estimated: bool,
        command: Option<String>,
    ) {
        self.report.actions.push(CleanActionResult {
            item_id: item_id.into(),
            description: description.into(),
            bytes_reclaimed: 0,
            bytes_estimated,
            command,
            status: ActionStatus::Skipped,
        });
    }

    /// Submits a privileged task covering one or more `items`.
    ///
    /// - In `dry_run`, records [`ActionStatus::DryRun`] and credits estimated bytes immediately.
    /// - Inside `Engine::clean_all`, appends placeholder actions (tracked by exact index) and
    ///   enqueues the task into the shared batch.
    /// - When called standalone, buffers the task and executes it in [`ModuleCleanSession::finish`].
    pub fn submit_privileged(
        &mut self,
        task_item_id: impl Into<String>,
        task_description: impl Into<String>,
        commands: Vec<CommandSpec>,
        items: Vec<PendingAction>,
        queue_log: Option<String>,
    ) {
        if items.is_empty() || commands.is_empty() {
            return;
        }

        let cmd_summary = summarize_commands(&commands);
        let backend = self.privilege_backend();

        if self.report.dry_run {
            self.report.logs.push(format!(
                "[dry-run] Would execute ({backend}): {cmd_summary}"
            ));
            for item in items {
                self.report.bytes_reclaimed = self
                    .report
                    .bytes_reclaimed
                    .saturating_add(item.bytes_reclaimed);
                self.report.actions.push(CleanActionResult {
                    item_id: item.item_id,
                    description: item.description,
                    bytes_reclaimed: item.bytes_reclaimed,
                    bytes_estimated: item.bytes_estimated,
                    command: Some(cmd_summary.clone()),
                    status: ActionStatus::DryRun,
                });
            }
            return;
        }

        let total_est = items
            .iter()
            .fold(0u64, |acc, item| acc.saturating_add(item.bytes_reclaimed));
        let item_ids: Vec<String> = items.iter().map(|i| i.item_id.clone()).collect();
        let mut action_indices = Vec::with_capacity(items.len());
        for item in items {
            let idx = self.report.actions.len();
            action_indices.push(idx);
            self.report.actions.push(CleanActionResult {
                item_id: item.item_id,
                description: item.description,
                bytes_reclaimed: item.bytes_reclaimed,
                bytes_estimated: item.bytes_estimated,
                command: Some(cmd_summary.clone()),
                status: ActionStatus::Skipped,
            });
        }

        let task = PrivilegedTask {
            module_id: self.report.module_id.clone(),
            item_id: task_item_id.into(),
            item_ids,
            description: task_description.into(),
            estimated_bytes: total_est,
            commands,
        };

        if let Some(shared) = &self.shared_batch {
            let log_msg = queue_log.unwrap_or_else(|| {
                format!("Queued privileged task ({cmd_summary}) for single {backend} batch")
            });
            self.report.logs.push(log_msg);
            shared.push(QueuedPrivilegedEntry {
                module_id: self.report.module_id.clone(),
                action_indices,
                task,
            });
        } else {
            self.local_tasks.push(LocalPrivilegedEntry {
                action_indices,
                task,
            });
        }
    }

    /// Finalizes the session, executing any standalone privileged tasks once via
    /// [`CommandRunner::run_privileged_tasks`] and reconciling their outcomes.
    pub fn finish(mut self) -> CleanReport {
        if !self.report.dry_run && !self.local_tasks.is_empty() {
            let tasks: Vec<PrivilegedTask> =
                self.local_tasks.iter().map(|e| e.task.clone()).collect();
            let backend = self.runner.privilege_backend_label();
            let batch_result = self.runner.run_privileged_tasks(&tasks);

            let entries: Vec<(&PrivilegedTask, &[usize])> = self
                .local_tasks
                .iter()
                .map(|e| (&e.task, e.action_indices.as_slice()))
                .collect();

            match batch_result {
                Ok(outcomes) => {
                    for (idx, (task, action_indices)) in entries.into_iter().enumerate() {
                        reconcile_task_outcome(
                            &mut self.report,
                            task,
                            action_indices,
                            outcomes.get(idx),
                            backend,
                            "Executed",
                        );
                    }
                }
                Err(err) => {
                    let msg = err.to_string();
                    for (_, action_indices) in entries {
                        mark_actions_failed(&mut self.report, action_indices, &msg);
                    }
                }
            }
        }

        self.report
    }
}

/// Executes all queued entries in `batch` with a single [`CommandRunner::run_privileged_tasks`]
/// invocation and reconciles outcomes into the matching [`CleanReport`]s by exact action index.
pub(crate) fn execute_shared_privileged_batch(
    runner: &dyn CommandRunner,
    batch: &SharedPrivilegedBatch,
    reports: &mut [CleanReport],
) {
    let mut entries = batch.take_all();
    if entries.is_empty() {
        return;
    }

    // Avoid running redundant identical `nix-collect-garbage` invocations inside one batch,
    // but only deduplicate against an earlier single-command GC task (so its outcome reflects
    // GC itself and it is guaranteed to run), propagating any failure to dependent tasks.
    let mut gc_sources = HashMap::<String, usize>::new();
    let mut dedup_deps: Vec<Vec<usize>> = vec![Vec::new(); entries.len()];
    for (entry_idx, entry) in entries.iter_mut().enumerate() {
        let is_single_cmd = entry.task.commands.len() == 1;
        let mut retained = Vec::with_capacity(entry.task.commands.len());
        for (cmd_idx, cmd) in entry.task.commands.drain(..).enumerate() {
            let is_gc = Path::new(&cmd.program).file_name().and_then(|n| n.to_str())
                == Some("nix-collect-garbage");
            if is_gc {
                let disp = cmd.display_command();
                if let Some(&source_idx) = gc_sources.get(&disp) {
                    if !dedup_deps[entry_idx].contains(&source_idx) {
                        dedup_deps[entry_idx].push(source_idx);
                    }
                    continue;
                }
                if is_single_cmd && cmd_idx == 0 {
                    gc_sources.insert(disp, entry_idx);
                }
            }
            retained.push(cmd);
        }
        entry.task.commands = retained;
    }

    let tasks: Vec<PrivilegedTask> = entries.iter().map(|e| e.task.clone()).collect();
    let backend = runner.privilege_backend_label();

    match runner.run_privileged_tasks(&tasks) {
        Ok(outcomes) => {
            for (idx, entry) in entries.iter().enumerate() {
                let Some(report) = reports.iter_mut().find(|r| r.module_id == entry.module_id)
                else {
                    continue;
                };
                let failed_dep =
                    dedup_deps[idx]
                        .iter()
                        .find_map(|&dep_idx| match outcomes.get(dep_idx) {
                            Some(dep_out) if dep_out.success() => None,
                            Some(dep_out) => Some(dep_out.clone()),
                            None => Some(PrivilegedTaskOutcome {
                                task_index: dep_idx,
                                exit_code: -1,
                                output:
                                    "shared nix-collect-garbage task produced no outcome record"
                                        .to_string(),
                            }),
                        });
                let own_outcome = outcomes.get(idx);
                let effective_outcome = match (own_outcome, failed_dep) {
                    (Some(out), Some(dep_err)) if out.success() => Some(dep_err),
                    (Some(out), _) => Some(out.clone()),
                    (None, Some(dep_err)) => Some(dep_err),
                    (None, None) => None,
                };
                reconcile_task_outcome(
                    report,
                    &entry.task,
                    &entry.action_indices,
                    effective_outcome.as_ref(),
                    backend,
                    "Executed single privileged batch",
                );
            }
        }
        Err(err) => {
            let msg = err.to_string();
            for entry in &entries {
                let Some(report) = reports.iter_mut().find(|r| r.module_id == entry.module_id)
                else {
                    continue;
                };
                mark_actions_failed(report, &entry.action_indices, &msg);
            }
        }
    }
}

fn summarize_commands(commands: &[CommandSpec]) -> String {
    if commands.is_empty() {
        "(deduplicated nix-collect-garbage)".to_string()
    } else {
        commands
            .iter()
            .map(CommandSpec::display_command)
            .collect::<Vec<_>>()
            .join("; ")
    }
}

fn reconcile_task_outcome(
    report: &mut CleanReport,
    task: &PrivilegedTask,
    action_indices: &[usize],
    outcome: Option<&PrivilegedTaskOutcome>,
    backend: &str,
    success_verb: &str,
) {
    let task_summary = summarize_commands(&task.commands);
    match outcome {
        Some(out) if out.success() => {
            report
                .logs
                .push(format!("{success_verb} ({backend}): {task_summary}"));
            if !out.output.trim().is_empty() {
                report.logs.push(out.output.trim().to_string());
            }
            for &idx in action_indices {
                if let Some(action) = report.actions.get_mut(idx) {
                    action.status = ActionStatus::Cleaned;
                    report.bytes_reclaimed = report
                        .bytes_reclaimed
                        .saturating_add(action.bytes_reclaimed);
                }
            }
        }
        Some(out) => {
            let msg = if out.output.trim().is_empty() {
                format!(
                    "privileged command `{task_summary}` failed (exit {})",
                    out.exit_code
                )
            } else {
                format!(
                    "privileged command `{task_summary}` failed (exit {}): {}",
                    out.exit_code,
                    out.output.trim()
                )
            };
            mark_actions_failed(report, action_indices, &msg);
        }
        None => {
            let msg = format!("privileged task `{task_summary}` produced no outcome record");
            mark_actions_failed(report, action_indices, &msg);
        }
    }
}

fn mark_actions_failed(report: &mut CleanReport, action_indices: &[usize], msg: &str) {
    if !report.errors.iter().any(|e| e == msg) {
        report.errors.push(msg.to_string());
    }
    for &idx in action_indices {
        if let Some(action) = report.actions.get_mut(idx) {
            action.status = ActionStatus::Failed(msg.to_string());
            action.bytes_reclaimed = 0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::command::MockCommandRunner;
    use crate::core::error::CleanerError;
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
}
