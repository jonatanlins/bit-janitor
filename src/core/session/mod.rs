mod batch;
mod reconcile;
#[cfg(test)]
mod tests;

pub(crate) use batch::{SharedPrivilegedBatch, execute_shared_privileged_batch};

use crate::core::command::{CommandRunner, CommandSpec};
use crate::core::error::Result;
use crate::core::safety::RemovalOutcome;
use crate::core::types::{
    ActionStatus, CleanActionResult, CleanContext, CleanReport, CleanerModule, PrivilegedTask,
    ScanItem, ScanReport,
};
use batch::QueuedPrivilegedEntry;
use reconcile::{
    LocalPrivilegedEntry, append_pending_placeholders, execute_local_privileged_tasks,
    record_privileged_dry_run, summarize_commands,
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
                module_name: module.name_for(ctx.scan.platform).to_string(),
                dry_run,
                actions: Vec::new(),
                bytes_reclaimed: 0,
                logs: Vec::new(),
                errors: Vec::new(),
            },
        }
    }

    /// Obtains the module's scan report (reusing `ctx`'s cached report if available) and starts
    /// a [`ModuleCleanSession`].
    pub fn start(
        module: &dyn CleanerModule,
        ctx: &CleanContext,
        dry_run: bool,
    ) -> Result<(Arc<ScanReport>, Self)> {
        let report = ctx.scan_or_reuse(module)?;
        let session = Self::new(module, ctx, dry_run);
        Ok((report, session))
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

    fn push_action(&mut self, action: CleanActionResult, log_line: Option<String>) {
        if let Some(msg) = log_line {
            self.report.logs.push(msg);
        }
        if let ActionStatus::Failed(ref msg) = action.status
            && !self.report.errors.iter().any(|e| e == msg)
        {
            self.report.errors.push(msg.clone());
        }
        self.report.bytes_reclaimed = self
            .report
            .bytes_reclaimed
            .saturating_add(action.bytes_reclaimed);
        self.report.actions.push(action);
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
        self.push_action(
            CleanActionResult {
                item_id: item_id.into(),
                description: description.into(),
                bytes_reclaimed,
                bytes_estimated,
                command,
                status: ActionStatus::DryRun,
            },
            Some(log_line.into()),
        );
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
        self.push_action(
            CleanActionResult {
                item_id: item_id.into(),
                description: description.into(),
                bytes_reclaimed,
                bytes_estimated,
                command,
                status: ActionStatus::Cleaned,
            },
            Some(log_line.into()),
        );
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
        self.push_action(
            CleanActionResult {
                item_id: item_id.into(),
                description: description.into(),
                bytes_reclaimed,
                bytes_estimated,
                command,
                status: ActionStatus::Failed(error_msg.into()),
            },
            None,
        );
    }

    /// Records the outcome of clearing directory contents for `item`: cleaned with `log_line` when
    /// every entry was removed, otherwise failed while still crediting the bytes that were freed.
    pub fn record_removal(
        &mut self,
        item: &ScanItem,
        command: String,
        removal: Result<RemovalOutcome>,
        log_line: impl Into<String>,
    ) {
        let mut outcome = RemovalOutcome::default();
        outcome.absorb(removal);
        match outcome.failure_summary() {
            None => self.record_cleaned(
                item.id.clone(),
                item.title.clone(),
                outcome.freed_bytes,
                false,
                Some(command),
                log_line,
            ),
            Some(summary) => self.record_failed_with_bytes(
                item.id.clone(),
                item.title.clone(),
                outcome.freed_bytes,
                false,
                Some(command),
                summary,
            ),
        }
    }

    /// Records a genuinely skipped action (never rewritten by privileged reconciliation).
    pub fn record_skipped(
        &mut self,
        item_id: impl Into<String>,
        description: impl Into<String>,
        bytes_estimated: bool,
        command: Option<String>,
    ) {
        self.push_action(
            CleanActionResult {
                item_id: item_id.into(),
                description: description.into(),
                bytes_reclaimed: 0,
                bytes_estimated,
                command,
                status: ActionStatus::Skipped,
            },
            None,
        );
    }

    /// Submits a single-command privileged task for one [`ScanItem`].
    pub fn submit_privileged_item(
        &mut self,
        item: &ScanItem,
        spec: CommandSpec,
        queue_log: Option<String>,
    ) {
        self.submit_privileged(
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
            record_privileged_dry_run(&mut self.report, backend, &cmd_summary, items);
            return;
        }

        let (action_indices, item_ids, total_est) =
            append_pending_placeholders(&mut self.report, &cmd_summary, items);

        let task = PrivilegedTask {
            module_id: self.report.module_id.clone(),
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
            execute_local_privileged_tasks(
                self.runner.as_ref(),
                &mut self.report,
                self.local_tasks,
            );
        }

        self.report
    }
}
