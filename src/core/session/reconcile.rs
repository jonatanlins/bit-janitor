use super::PendingAction;
use crate::core::command::{CommandRunner, CommandSpec};
use crate::core::privilege::PrivilegedTaskOutcome;
use crate::core::types::{ActionStatus, CleanActionResult, CleanReport, PrivilegedTask};

pub(super) struct LocalPrivilegedEntry {
    pub(super) action_indices: Vec<usize>,
    pub(super) task: PrivilegedTask,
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

fn push_privileged_actions(
    report: &mut CleanReport,
    cmd_summary: &str,
    items: Vec<PendingAction>,
    status: ActionStatus,
    credit_bytes: bool,
) -> (Vec<usize>, Vec<String>, u64) {
    let mut total_est = 0u64;
    let mut item_ids = Vec::with_capacity(items.len());
    let mut action_indices = Vec::with_capacity(items.len());

    for item in items {
        total_est = total_est.saturating_add(item.bytes_reclaimed);
        if credit_bytes {
            report.bytes_reclaimed = report.bytes_reclaimed.saturating_add(item.bytes_reclaimed);
        }
        item_ids.push(item.item_id.clone());
        action_indices.push(report.actions.len());
        report.actions.push(CleanActionResult {
            item_id: item.item_id,
            description: item.description,
            bytes_reclaimed: item.bytes_reclaimed,
            bytes_estimated: item.bytes_estimated,
            command: Some(cmd_summary.to_string()),
            status: status.clone(),
        });
    }

    (action_indices, item_ids, total_est)
}

pub(super) fn record_privileged_dry_run(
    report: &mut CleanReport,
    backend: &str,
    cmd_summary: &str,
    items: Vec<PendingAction>,
) {
    report.logs.push(format!(
        "[dry-run] Would execute ({backend}): {cmd_summary}"
    ));
    push_privileged_actions(report, cmd_summary, items, ActionStatus::DryRun, true);
}

pub(super) fn append_pending_placeholders(
    report: &mut CleanReport,
    cmd_summary: &str,
    items: Vec<PendingAction>,
) -> (Vec<usize>, Vec<String>, u64) {
    push_privileged_actions(report, cmd_summary, items, ActionStatus::Skipped, false)
}

pub(super) fn execute_local_privileged_tasks(
    runner: &dyn CommandRunner,
    report: &mut CleanReport,
    local_tasks: Vec<LocalPrivilegedEntry>,
) {
    let (tasks, action_indices): (Vec<PrivilegedTask>, Vec<Vec<usize>>) = local_tasks
        .into_iter()
        .map(|e| (e.task, e.action_indices))
        .unzip();
    let opts = ReconcileOptions {
        backend: runner.privilege_backend_label(),
        success_verb: "Executed",
    };
    match runner.run_privileged_tasks(&tasks) {
        Ok(outcomes) => {
            for (idx, (task, indices)) in tasks.iter().zip(action_indices.iter()).enumerate() {
                let binding = TaskBinding {
                    task,
                    action_indices: indices,
                };
                reconcile_task_outcome(report, binding, outcomes.get(idx), opts);
            }
        }
        Err(err) => {
            let msg = err.to_string();
            for indices in &action_indices {
                mark_actions_failed(report, indices, &msg);
            }
        }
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
