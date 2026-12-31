use super::reconcile::{
    ReconcileOptions, TaskBinding, mark_actions_failed, reconcile_task_outcome,
};
use crate::core::command::CommandRunner;
use crate::core::privilege::PrivilegedTaskOutcome;
use crate::core::types::{CleanReport, PrivilegedTask};
use std::sync::{Arc, Mutex};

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

    pub(super) fn push(&self, entry: QueuedPrivilegedEntry) {
        self.entries
            .lock()
            .expect("lock shared privileged batch")
            .push(entry);
    }

    fn take_all(&self) -> Vec<QueuedPrivilegedEntry> {
        std::mem::take(&mut *self.entries.lock().expect("lock shared privileged batch"))
    }
}

struct PreparedMeta {
    module_id: String,
    action_indices: Vec<usize>,
}

/// Executes all queued entries in `batch` with a single [`CommandRunner::run_privileged_tasks`]
/// invocation and reconciles outcomes into the matching [`CleanReport`]s by exact action index.
pub(crate) fn execute_shared_privileged_batch(
    runner: &dyn CommandRunner,
    batch: &SharedPrivilegedBatch,
    reports: &mut [CleanReport],
) {
    let entries = batch.take_all();
    if entries.is_empty() {
        return;
    }

    let (tasks, metas): (Vec<PrivilegedTask>, Vec<PreparedMeta>) = entries
        .into_iter()
        .map(|entry| {
            let meta = PreparedMeta {
                module_id: entry.module_id,
                action_indices: entry.action_indices,
            };
            (entry.task, meta)
        })
        .unzip();
    let opts = ReconcileOptions {
        backend: runner.privilege_backend_label(),
        success_verb: "Executed single privileged batch",
    };

    match runner.run_privileged_tasks(&tasks) {
        Ok(outcomes) => {
            reconcile_shared_outcomes(&tasks, &metas, &outcomes, reports, opts);
        }
        Err(err) => {
            fail_batch_reports(&metas, reports, &err.to_string());
        }
    }
}

fn reconcile_shared_outcomes(
    tasks: &[PrivilegedTask],
    metas: &[PreparedMeta],
    outcomes: &[PrivilegedTaskOutcome],
    reports: &mut [CleanReport],
    opts: ReconcileOptions<'_>,
) {
    for (idx, (task, meta)) in tasks.iter().zip(metas.iter()).enumerate() {
        let Some(report) = reports.iter_mut().find(|r| r.module_id == meta.module_id) else {
            continue;
        };
        let binding = TaskBinding {
            task,
            action_indices: &meta.action_indices,
        };
        reconcile_task_outcome(report, binding, outcomes.get(idx), opts);
    }
}

fn fail_batch_reports(metas: &[PreparedMeta], reports: &mut [CleanReport], error_msg: &str) {
    for meta in metas {
        let Some(report) = reports.iter_mut().find(|r| r.module_id == meta.module_id) else {
            continue;
        };
        mark_actions_failed(report, &meta.action_indices, error_msg);
    }
}
