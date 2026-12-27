mod batch;
#[cfg(test)]
mod tests;

pub(crate) use batch::{SharedPrivilegedBatch, execute_shared_privileged_batch};

use crate::core::command::{CommandRunner, CommandSpec};
use crate::core::types::{
    ActionStatus, CleanActionResult, CleanContext, CleanReport, CleanerModule, PrivilegedTask,
    ScanItem,
};
use batch::{
    QueuedPrivilegedEntry, ReconcileOptions, TaskBinding, mark_actions_failed,
    reconcile_task_outcome, summarize_commands,
};
use std::sync::Arc;

/// Action item submitted to [`ModuleCleanSession::submit_privileged`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingAction {
    pub item_id: String,
    pub description: String,
    pub bytes_reclaimed: u64,
    pub bytes_estimated: bool,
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
        self.record_failed_with_bytes(item_id, description, 0, bytes_estimated, command, error_msg);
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

    /// Submits a single-command privileged task for one [`ScanItem`].
    pub fn submit_privileged_item(
        &mut self,
        item: &ScanItem,
        spec: CommandSpec,
        queue_log: Option<String>,
    ) {
        self.submit_privileged(
            item.id.clone(),
            item.title.clone(),
            vec![spec],
            vec![PendingAction {
                item_id: item.id.clone(),
                description: item.title.clone(),
                bytes_reclaimed: item.size_bytes,
                bytes_estimated: item.size_estimated,
            }],
            queue_log,
        );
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
            self.record_privileged_dry_run(backend, &cmd_summary, items);
            return;
        }

        let (action_indices, item_ids, total_est) =
            self.append_pending_placeholders(&cmd_summary, items);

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

    fn record_privileged_dry_run(
        &mut self,
        backend: &str,
        cmd_summary: &str,
        items: Vec<PendingAction>,
    ) {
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
                command: Some(cmd_summary.to_string()),
                status: ActionStatus::DryRun,
            });
        }
    }

    fn append_pending_placeholders(
        &mut self,
        cmd_summary: &str,
        items: Vec<PendingAction>,
    ) -> (Vec<usize>, Vec<String>, u64) {
        let mut total_est = 0u64;
        let mut item_ids = Vec::with_capacity(items.len());
        let mut action_indices = Vec::with_capacity(items.len());

        for item in items {
            total_est = total_est.saturating_add(item.bytes_reclaimed);
            item_ids.push(item.item_id.clone());
            action_indices.push(self.report.actions.len());
            self.report.actions.push(CleanActionResult {
                item_id: item.item_id,
                description: item.description,
                bytes_reclaimed: item.bytes_reclaimed,
                bytes_estimated: item.bytes_estimated,
                command: Some(cmd_summary.to_string()),
                status: ActionStatus::Skipped,
            });
        }

        (action_indices, item_ids, total_est)
    }

    /// Finalizes the session, executing any standalone privileged tasks once via
    /// [`CommandRunner::run_privileged_tasks`] and reconciling their outcomes.
    pub fn finish(mut self) -> CleanReport {
        if !self.report.dry_run && !self.local_tasks.is_empty() {
            let tasks: Vec<PrivilegedTask> =
                self.local_tasks.iter().map(|e| e.task.clone()).collect();
            let opts = ReconcileOptions {
                backend: self.runner.privilege_backend_label(),
                success_verb: "Executed",
            };
            match self.runner.run_privileged_tasks(&tasks) {
                Ok(outcomes) => {
                    for (idx, entry) in self.local_tasks.iter().enumerate() {
                        let binding = TaskBinding {
                            task: &entry.task,
                            action_indices: &entry.action_indices,
                        };
                        reconcile_task_outcome(&mut self.report, binding, outcomes.get(idx), opts);
                    }
                }
                Err(err) => {
                    let msg = err.to_string();
                    for entry in &self.local_tasks {
                        mark_actions_failed(&mut self.report, &entry.action_indices, &msg);
                    }
                }
            }
        }

        self.report
    }
}
