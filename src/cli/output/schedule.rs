use crate::core::format::{
    format_bytes, format_duration_ms, format_relative_ago, format_relative_until,
    format_timestamp_local,
};
use crate::core::schedule::{
    BackendStatus, ModuleRunSummary, RunOutcome, ScheduleConfig, ScheduleHistoryEntry,
    ScheduleProfile, ScheduleStatus, ScheduledRunResult, SchedulerBackendKind,
};
use crate::core::types::{OptInKind, RetentionPolicy};
use chrono::{DateTime, Local, Utc};
use serde::Serialize;
use std::collections::HashSet;
use std::io::Write;

const RULE_WIDTH: usize = 72;

#[derive(Serialize)]
struct JsonScheduleHistoryOutput<'a> {
    total_entries: usize,
    entries: &'a [ScheduleHistoryEntry],
}

#[derive(Serialize)]
struct JsonScheduleHistoryCleared {
    cleared: bool,
}

fn profile_display(profile: ScheduleProfile) -> &'static str {
    match profile {
        ScheduleProfile::Safe => "Safe Clean",
        ScheduleProfile::Complete => "Complete Clean",
    }
}

fn outcome_badge(outcome: RunOutcome) -> &'static str {
    match outcome {
        RunOutcome::Success => "[Success]",
        RunOutcome::Partial => "[Partial]",
        RunOutcome::Failed => "[Failed]",
    }
}

fn format_retention(policy: RetentionPolicy) -> String {
    match (policy.keep_generations, policy.older_than_days) {
        (Some(keep), Some(days)) => format!("keep newest {keep}, older than {days} days"),
        (Some(keep), None) => format!("keep newest {keep}"),
        (None, Some(days)) => format!("older than {days} days"),
        (None, None) => "none (prune all removable)".to_string(),
    }
}

fn format_backend_line(backend: &BackendStatus) -> String {
    if backend.backend == SchedulerBackendKind::Unavailable {
        return format!("{} — {}", backend.backend.label(), backend.detail);
    }
    let state = match (backend.installed, backend.active) {
        (true, true) => "installed, active",
        (true, false) => "installed, inactive",
        (false, _) => "not installed",
    };
    if backend.detail.is_empty() {
        format!("{} ({state})", backend.backend.label())
    } else {
        format!("{} ({state}) — {}", backend.backend.label(), backend.detail)
    }
}

fn count_active_eligible(status: &ScheduleStatus) -> usize {
    let excluded: HashSet<&str> = status
        .config
        .excluded_modules
        .iter()
        .map(String::as_str)
        .collect();
    status
        .eligible_modules
        .iter()
        .filter(|m| {
            !excluded.contains(m.id.as_str())
                && match status.config.profile {
                    ScheduleProfile::Safe => m.safe_profile_eligible,
                    ScheduleProfile::Complete => m.complete_profile_eligible,
                }
        })
        .count()
}

fn format_opt_in_status(kind: OptInKind, profile: ScheduleProfile) -> String {
    if profile == ScheduleProfile::Safe && !matches!(kind, OptInKind::NixStoreOptimise) {
        format!("{} (Complete Clean only)", kind.cli_name())
    } else {
        kind.cli_name().to_string()
    }
}

fn write_optional_config_lists(
    out: &mut impl Write,
    config: &ScheduleConfig,
) -> std::io::Result<()> {
    if !config.excluded_modules.is_empty() {
        writeln!(
            out,
            "Excluded modules: {}",
            config.excluded_modules.join(", ")
        )?;
    }
    if !config.opt_ins.is_empty() {
        let names: Vec<String> = config
            .opt_ins
            .iter()
            .map(|&o| format_opt_in_status(o, config.profile))
            .collect();
        writeln!(out, "Opt-ins:          {}", names.join(", "))?;
    }
    Ok(())
}

fn write_last_run_line(
    out: &mut impl Write,
    entry: &ScheduleHistoryEntry,
    now_utc: DateTime<Utc>,
) -> std::io::Result<()> {
    let ts = format_timestamp_local(entry.started_at);
    let ago = format_relative_ago(entry.started_at, now_utc);
    writeln!(
        out,
        "Last Run:         {} {ts} ({ago}) — {}, {}, {} reclaimed ({}) — {}",
        outcome_badge(entry.outcome),
        entry.trigger.label(),
        profile_display(entry.profile),
        format_bytes(entry.total_bytes_reclaimed),
        format_duration_ms(entry.duration_ms),
        entry.summary,
    )
}

/// Renders [`ScheduleStatus`] in human-readable form.
pub fn write_schedule_status_human(
    out: &mut impl Write,
    status: &ScheduleStatus,
    now: DateTime<Local>,
) -> std::io::Result<()> {
    let now_utc = now.with_timezone(&Utc);
    let state = if status.config.enabled {
        "Enabled"
    } else {
        "Paused"
    };

    writeln!(out, "BitJanitor — Scheduled Clean Status")?;
    writeln!(out, "{}", "=".repeat(RULE_WIDTH))?;
    writeln!(out, "State:            {state}")?;
    writeln!(
        out,
        "OS Backend:       {}",
        format_backend_line(&status.backend)
    )?;
    writeln!(out, "Cadence:          {}", status.config.cadence_summary())?;
    writeln!(
        out,
        "Profile:          {}",
        profile_display(status.config.profile)
    )?;
    writeln!(
        out,
        "Retention:        {}",
        format_retention(status.config.retention)
    )?;
    write_optional_config_lists(out, &status.config)?;

    let next_text = match status.next_run_at {
        Some(next_utc) => format!(
            "{} ({})",
            format_timestamp_local(next_utc),
            format_relative_until(next_utc, now_utc)
        ),
        None => "Not scheduled (paused)".to_string(),
    };
    writeln!(out, "Next Run:         {next_text}")?;
    writeln!(
        out,
        "Eligible modules: {} unattended ({} active for {})",
        status.eligible_modules.len(),
        count_active_eligible(status),
        profile_display(status.config.profile),
    )?;
    if let Some(last) = status.history.first() {
        write_last_run_line(out, last, now_utc)?;
    }
    Ok(())
}

/// Renders scheduled clean run history entries in human-readable form.
pub fn write_schedule_history_human(
    out: &mut impl Write,
    entries: &[ScheduleHistoryEntry],
    total_entries: usize,
    now: DateTime<Local>,
) -> std::io::Result<()> {
    let now_utc = now.with_timezone(&Utc);

    writeln!(out, "BitJanitor — Scheduled Clean History")?;
    if !entries.is_empty() {
        writeln!(
            out,
            "Showing {} of {total_entries} runs (newest first)",
            entries.len()
        )?;
    }
    writeln!(out, "{}", "=".repeat(RULE_WIDTH))?;

    if entries.is_empty() {
        writeln!(out, "No scheduled clean runs recorded yet.")?;
        return Ok(());
    }

    for entry in entries {
        write_history_entry_human(out, entry, now_utc)?;
    }
    Ok(())
}

fn write_history_entry_human(
    out: &mut impl Write,
    entry: &ScheduleHistoryEntry,
    now_utc: DateTime<Utc>,
) -> std::io::Result<()> {
    let ts = format_timestamp_local(entry.started_at);
    let ago = format_relative_ago(entry.started_at, now_utc);
    writeln!(out, "\n{} {ts} ({ago})", outcome_badge(entry.outcome))?;
    writeln!(
        out,
        "  Trigger: {} | Profile: {} | Reclaimed: {} | Duration: {}",
        entry.trigger.label(),
        profile_display(entry.profile),
        format_bytes(entry.total_bytes_reclaimed),
        format_duration_ms(entry.duration_ms),
    )?;
    writeln!(out, "  Summary: {}", entry.summary)?;
    write_module_summaries_and_errors(out, &entry.modules, &entry.errors)
}

fn write_module_summaries_and_errors(
    out: &mut impl Write,
    modules: &[ModuleRunSummary],
    errors: &[String],
) -> std::io::Result<()> {
    for module in modules {
        let failed_note = if module.items_failed > 0 {
            format!(", {} failed", module.items_failed)
        } else {
            String::new()
        };
        writeln!(
            out,
            "  - {} ({}): {} ({} cleaned{failed_note})",
            module.module_name,
            module.module_id,
            format_bytes(module.bytes_reclaimed),
            module.items_cleaned,
        )?;
    }
    for err in errors {
        writeln!(out, "  ! Error: {err}")?;
    }
    Ok(())
}

/// Renders a [`ScheduledRunResult`] in human-readable form.
pub fn write_schedule_run_human(
    out: &mut impl Write,
    result: &ScheduledRunResult,
    now: DateTime<Local>,
) -> std::io::Result<()> {
    let now_utc = now.with_timezone(&Utc);
    match result {
        ScheduledRunResult::SkippedNotEnabled => {
            writeln!(out, "Scheduled clean skipped: schedule is disabled.")
        }
        ScheduledRunResult::SkippedNotDue {
            next_run_at: Some(next_utc),
        } => writeln!(
            out,
            "Scheduled clean skipped: not due yet (next run: {}, {}).",
            format_timestamp_local(*next_utc),
            format_relative_until(*next_utc, now_utc),
        ),
        ScheduledRunResult::SkippedNotDue { next_run_at: None } => {
            writeln!(out, "Scheduled clean skipped: not due yet.")
        }
        ScheduledRunResult::Executed { entry, dry_run, .. } => {
            write_executed_run_human(out, entry, *dry_run)
        }
    }
}

fn write_executed_run_human(
    out: &mut impl Write,
    entry: &ScheduleHistoryEntry,
    dry_run: bool,
) -> std::io::Result<()> {
    let header = if dry_run {
        "BitJanitor — Scheduled Clean Dry-Run (no changes made)"
    } else {
        "BitJanitor — Scheduled Clean Run"
    };
    let bytes_label = if dry_run { "Estimated:" } else { "Reclaimed:" };

    writeln!(out, "{header}")?;
    writeln!(out, "{}", "=".repeat(RULE_WIDTH))?;
    writeln!(out, "Outcome:   {}", entry.outcome.label())?;
    writeln!(out, "Trigger:   {}", entry.trigger.label())?;
    writeln!(out, "Profile:   {}", profile_display(entry.profile))?;
    writeln!(
        out,
        "{bytes_label:<10} {}",
        format_bytes(entry.total_bytes_reclaimed)
    )?;
    writeln!(out, "Duration:  {}", format_duration_ms(entry.duration_ms))?;
    writeln!(out, "Summary:   {}", entry.summary)?;
    write_module_summaries_and_errors(out, &entry.modules, &entry.errors)
}

/// Serializes [`ScheduleStatus`] as pretty-printed JSON.
pub fn render_schedule_status_json(status: &ScheduleStatus) -> serde_json::Result<String> {
    serde_json::to_string_pretty(status)
}

/// Serializes scheduled clean history entries as pretty-printed JSON.
pub fn render_schedule_history_json(
    total_entries: usize,
    entries: &[ScheduleHistoryEntry],
) -> serde_json::Result<String> {
    let payload = JsonScheduleHistoryOutput {
        total_entries,
        entries,
    };
    serde_json::to_string_pretty(&payload)
}

/// Serializes the history-cleared confirmation payload (`{"cleared": true}`).
pub fn render_schedule_history_cleared_json() -> serde_json::Result<String> {
    serde_json::to_string_pretty(&JsonScheduleHistoryCleared { cleared: true })
}

/// Serializes [`ScheduledRunResult`] as pretty-printed JSON.
pub fn render_schedule_run_json(result: &ScheduledRunResult) -> serde_json::Result<String> {
    serde_json::to_string_pretty(result)
}
