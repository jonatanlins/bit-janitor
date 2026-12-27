use crate::core::command::{CommandRunner, CommandSpec};
use crate::core::privilege::PrivilegedTaskOutcome;
use crate::core::types::{ActionStatus, CleanReport, PrivilegedTask};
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

#[derive(Debug, Clone, Copy)]
pub(super) struct ReconcileOptions<'a> {
    pub(super) backend: &'a str,
    pub(super) success_verb: &'a str,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct TaskBinding<'a> {
    pub(super) task: &'a PrivilegedTask,
    pub(super) action_indices: &'a [usize],
}

struct PreparedEntry {
    entry: QueuedPrivilegedEntry,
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

    let prepared = deduplicate_nix_gc_entries(entries);
    let tasks: Vec<PrivilegedTask> = prepared.iter().map(|p| p.entry.task.clone()).collect();
    let opts = ReconcileOptions {
        backend: runner.privilege_backend_label(),
        success_verb: "Executed single privileged batch",
    };

    match runner.run_privileged_tasks(&tasks) {
        Ok(outcomes) => {
            reconcile_shared_outcomes(&prepared, &outcomes, reports, opts);
        }
        Err(err) => {
            fail_batch_reports(&prepared, reports, &err.to_string());
        }
    }
}

fn reconcile_shared_outcomes(
    prepared: &[PreparedEntry],
    outcomes: &[PrivilegedTaskOutcome],
    reports: &mut [CleanReport],
    opts: ReconcileOptions<'_>,
) {
    for (idx, item) in prepared.iter().enumerate() {
        let Some(report) = reports
            .iter_mut()
            .find(|r| r.module_id == item.entry.module_id)
        else {
            continue;
        };
        let effective_outcome = resolve_effective_outcome(outcomes, idx, &item.dedup_deps);
        let binding = TaskBinding {
            task: &item.entry.task,
            action_indices: &item.entry.action_indices,
        };
        reconcile_task_outcome(report, binding, effective_outcome.as_ref(), opts);
    }
}

fn fail_batch_reports(prepared: &[PreparedEntry], reports: &mut [CleanReport], error_msg: &str) {
    for item in prepared {
        let Some(report) = reports
            .iter_mut()
            .find(|r| r.module_id == item.entry.module_id)
        else {
            continue;
        };
        mark_actions_failed(report, &item.entry.action_indices, error_msg);
    }
}

// Avoid running redundant identical `nix-collect-garbage` invocations inside one batch,
// but only deduplicate against an earlier single-command GC task (so its outcome reflects
// GC itself and it is guaranteed to run), propagating any failure to dependent tasks.
fn deduplicate_nix_gc_entries(entries: Vec<QueuedPrivilegedEntry>) -> Vec<PreparedEntry> {
    let mut gc_sources = HashMap::<String, usize>::new();
    entries
        .into_iter()
        .enumerate()
        .map(|(entry_idx, mut entry)| {
            let dedup_deps = deduplicate_entry_commands(entry_idx, &mut entry, &mut gc_sources);
            PreparedEntry { entry, dedup_deps }
        })
        .collect()
}

fn deduplicate_entry_commands(
    entry_idx: usize,
    entry: &mut QueuedPrivilegedEntry,
    gc_sources: &mut HashMap<String, usize>,
) -> Vec<usize> {
    let is_single_cmd = entry.task.commands.len() == 1;
    let mut retained = Vec::with_capacity(entry.task.commands.len());
    let mut deps = Vec::new();

    for (cmd_idx, cmd) in entry.task.commands.drain(..).enumerate() {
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

    entry.task.commands = retained;
    deps
}

fn is_nix_collect_garbage(cmd: &CommandSpec) -> bool {
    Path::new(&cmd.program).file_name().and_then(|n| n.to_str()) == Some("nix-collect-garbage")
}

fn resolve_effective_outcome(
    outcomes: &[PrivilegedTaskOutcome],
    idx: usize,
    deps: &[usize],
) -> Option<PrivilegedTaskOutcome> {
    let failed_dep = deps
        .iter()
        .find_map(|&dep_idx| match outcomes.get(dep_idx) {
            Some(dep_out) if dep_out.success() => None,
            Some(dep_out) => Some(dep_out.clone()),
            None => Some(PrivilegedTaskOutcome {
                task_index: dep_idx,
                exit_code: -1,
                output: "shared nix-collect-garbage task produced no outcome record".to_string(),
            }),
        });

    match (outcomes.get(idx), failed_dep) {
        (Some(out), Some(dep_err)) if out.success() => Some(dep_err),
        (Some(out), _) => Some(out.clone()),
        (None, Some(dep_err)) => Some(dep_err),
        (None, None) => None,
    }
}

pub(super) fn summarize_commands(commands: &[CommandSpec]) -> String {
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

pub(super) fn reconcile_task_outcome(
    report: &mut CleanReport,
    binding: TaskBinding<'_>,
    outcome: Option<&PrivilegedTaskOutcome>,
    opts: ReconcileOptions<'_>,
) {
    let task_summary = summarize_commands(&binding.task.commands);
    match outcome {
        Some(out) if out.success() => {
            report.logs.push(format!(
                "{} ({}): {task_summary}",
                opts.success_verb, opts.backend
            ));
            if !out.output.trim().is_empty() {
                report.logs.push(out.output.trim().to_string());
            }
            for &idx in binding.action_indices {
                if let Some(action) = report.actions.get_mut(idx) {
                    action.status = ActionStatus::Cleaned;
                    report.bytes_reclaimed = report
                        .bytes_reclaimed
                        .saturating_add(action.bytes_reclaimed);
                }
            }
        }
        Some(out) => {
            let msg = format_failed_outcome(&task_summary, out);
            mark_actions_failed(report, binding.action_indices, &msg);
        }
        None => {
            let msg = format!("privileged task `{task_summary}` produced no outcome record");
            mark_actions_failed(report, binding.action_indices, &msg);
        }
    }
}

fn format_failed_outcome(task_summary: &str, out: &PrivilegedTaskOutcome) -> String {
    if out.output.trim().is_empty() {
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
    }
}

pub(super) fn mark_actions_failed(report: &mut CleanReport, action_indices: &[usize], msg: &str) {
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
