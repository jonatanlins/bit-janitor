use super::reconcile::{
    ReconcileOptions, TaskBinding, mark_actions_failed, reconcile_task_outcome,
};
use crate::core::command::{CommandRunner, CommandSpec};
use crate::core::privilege::PrivilegedTaskOutcome;
use crate::core::types::{CleanReport, PrivilegedTask};
use std::borrow::Cow;
use std::collections::HashMap;
use std::path::Path;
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
    dedup_deps: Vec<usize>,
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

    let (tasks, metas) = deduplicate_nix_gc_entries(entries);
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
        let effective_outcome = resolve_effective_outcome(outcomes, idx, &meta.dedup_deps);
        let binding = TaskBinding {
            task,
            action_indices: &meta.action_indices,
        };
        reconcile_task_outcome(report, binding, effective_outcome.as_deref(), opts);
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

// Avoid running redundant identical `nix-collect-garbage` invocations inside one batch,
// but only deduplicate against an earlier single-command GC task (so its outcome reflects
// GC itself and it is guaranteed to run), propagating any failure to dependent tasks.
fn deduplicate_nix_gc_entries(
    entries: Vec<QueuedPrivilegedEntry>,
) -> (Vec<PrivilegedTask>, Vec<PreparedMeta>) {
    let mut gc_sources = HashMap::<String, usize>::new();
    let mut tasks = Vec::with_capacity(entries.len());
    let mut metas = Vec::with_capacity(entries.len());

    for (entry_idx, mut entry) in entries.into_iter().enumerate() {
        let dedup_deps = deduplicate_task_commands(entry_idx, &mut entry.task, &mut gc_sources);
        tasks.push(entry.task);
        metas.push(PreparedMeta {
            module_id: entry.module_id,
            action_indices: entry.action_indices,
            dedup_deps,
        });
    }

    (tasks, metas)
}

fn deduplicate_task_commands(
    entry_idx: usize,
    task: &mut PrivilegedTask,
    gc_sources: &mut HashMap<String, usize>,
) -> Vec<usize> {
    let is_single_cmd = task.commands.len() == 1;
    let mut retained = Vec::with_capacity(task.commands.len());
    let mut deps = Vec::new();

    for (cmd_idx, cmd) in task.commands.drain(..).enumerate() {
        if is_nix_collect_garbage(&cmd) {
            let disp = cmd.display_command();
            if let Some(&source_idx) = gc_sources.get(&disp) {
                if !deps.contains(&source_idx) {
                    deps.push(source_idx);
                }
                continue;
            }
            if is_single_cmd && cmd_idx == 0 {
                gc_sources.insert(disp, entry_idx);
            }
        }
        retained.push(cmd);
    }

    task.commands = retained;
    deps
}

fn is_nix_collect_garbage(cmd: &CommandSpec) -> bool {
    Path::new(&cmd.program).file_name().and_then(|n| n.to_str()) == Some("nix-collect-garbage")
}

fn resolve_effective_outcome<'a>(
    outcomes: &'a [PrivilegedTaskOutcome],
    idx: usize,
    deps: &[usize],
) -> Option<Cow<'a, PrivilegedTaskOutcome>> {
    let failed_dep = deps
        .iter()
        .find_map(|&dep_idx| match outcomes.get(dep_idx) {
            Some(dep_out) if dep_out.success() => None,
            Some(dep_out) => Some(Cow::Borrowed(dep_out)),
            None => Some(Cow::Owned(PrivilegedTaskOutcome {
                task_index: dep_idx,
                exit_code: -1,
                output: "shared nix-collect-garbage task produced no outcome record".to_string(),
            })),
        });

    match (outcomes.get(idx), failed_dep) {
        (Some(out), Some(dep_err)) if out.success() => Some(dep_err),
        (Some(out), _) => Some(Cow::Borrowed(out)),
        (None, Some(dep_err)) => Some(dep_err),
        (None, None) => None,
    }
}
