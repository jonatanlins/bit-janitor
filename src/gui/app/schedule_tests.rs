use super::workers::apply_schedule_edits;
use super::*;
use crate::core::cancel::CancelToken;
use crate::core::command::{CommandOutput, HostPlatform, MockCommandRunner};
use crate::core::platform::{HostCapabilities, HostPaths, LinuxDistro};
use crate::core::schedule::backend::systemd;
use crate::core::schedule::{
    BackendStatus, EligibleModuleInfo, ModuleRunSummary, RunOutcome, ScheduleConfig,
    ScheduleFrequency, ScheduleHistoryEntry, ScheduleProfile, ScheduleRuntime, ScheduleStatus,
    ScheduleTrigger, ScheduledRunResult, SchedulerBackendKind, TimeOfDay, Weekday,
    compute_next_run, disable, load_config, save_config,
};
use crate::core::selection::CleanTier;
use crate::core::types::{OptInKind, RiskLevel};
use crate::gui::schedule_state::ScheduleEdit;
use crate::gui::state::AnalyzerState;
use chrono::{Local, Utc};
use std::path::PathBuf;

fn make_test_app() -> App {
    let caps = HostCapabilities::nixos();
    let engine = Arc::new(Engine::for_capabilities(&caps));
    App {
        engine,
        capabilities: caps,
        home_dir: None,
        active_page: NavPage::ScheduledClean,
        phase: AppPhase::Idle,
        disk_usage: None,
        volume_info: Default::default(),
        selection: TieredSelection::empty(),
        disk_measurement: DiskMeasurement::default(),
        keep_generations: 5,
        older_than_days: None,
        confirm_clean: None,
        show_close_during_clean_modal: false,
        active_scan_cancel: None,
        scan_id: 0,
        execution_logs: Vec::new(),
        log_filter: LogFilter::All,
        last_clean_summary: None,
        last_error: None,
        banner_dismissed: false,
        status_message: String::new(),
        anim_phase: 0.0,
        last_frame: None,
        schedule: ScheduleUiState::for_test(),
        analyzer: AnalyzerState::default(),
    }
}

fn sample_module(id: &str, name: &str, safe: bool) -> EligibleModuleInfo {
    EligibleModuleInfo {
        id: id.into(),
        name: name.into(),
        short_name: name.into(),
        description: "desc".into(),
        risk_level: if safe {
            RiskLevel::Safe
        } else {
            RiskLevel::Moderate
        },
        safe_profile_eligible: safe,
        complete_profile_eligible: true,
        has_partial_root_items: false,
    }
}

fn sample_entry(
    id: &str,
    outcome: RunOutcome,
    bytes: u64,
    errors: Vec<String>,
) -> ScheduleHistoryEntry {
    let now = Utc::now();
    ScheduleHistoryEntry {
        id: id.into(),
        started_at: now,
        finished_at: now,
        duration_ms: 1450,
        trigger: ScheduleTrigger::Manual,
        profile: ScheduleProfile::Safe,
        outcome,
        total_bytes_reclaimed: bytes,
        modules_cleaned: usize::from(outcome != RunOutcome::Failed),
        modules_failed: usize::from(outcome != RunOutcome::Success),
        summary: match outcome {
            RunOutcome::Success => "Cleaned 1 module".into(),
            RunOutcome::Partial => "1 cleaned, 1 failed".into(),
            RunOutcome::Failed => "Failed (1 error)".into(),
        },
        modules: vec![ModuleRunSummary {
            module_id: "dev_caches".into(),
            module_name: "Dev Caches".into(),
            bytes_reclaimed: bytes,
            items_cleaned: 1,
            items_failed: 0,
            errors: Vec::new(),
        }],
        errors,
    }
}

fn sample_status(config: ScheduleConfig, history: Vec<ScheduleHistoryEntry>) -> ScheduleStatus {
    let next_run_at = compute_next_run(&config, Local::now());
    ScheduleStatus {
        config,
        backend: BackendStatus {
            backend: SchedulerBackendKind::SystemdUser,
            installed: true,
            active: next_run_at.is_some(),
            detail: "systemd user timer active".into(),
        },
        next_run_at,
        history,
        eligible_modules: vec![
            sample_module("dev_caches", "Dev Caches", true),
            sample_module("trash", "Trash", false),
        ],
    }
}

#[test]
fn loaded_status_populates_state_and_errors_surface_loudly() {
    let mut app = make_test_app();
    app.schedule.is_loading = true;

    let cfg = ScheduleConfig {
        enabled: true,
        frequency: ScheduleFrequency::Every2Days,
        time: TimeOfDay::new(4, 30).unwrap(),
        ..ScheduleConfig::default()
    };

    app.schedule.save_status = ScheduleSaveStatus::Saved;
    let status = sample_status(
        cfg.clone(),
        vec![sample_entry("run-1", RunOutcome::Success, 4096, vec![])],
    );
    let _ = app.update(Message::Schedule(ScheduleMessage::Loaded(Ok(status))));

    assert!(!app.schedule.is_loading);
    assert!(app.schedule.config.enabled);
    assert!(app.schedule.last_persisted_config.enabled);
    assert_eq!(app.schedule.save_status, ScheduleSaveStatus::Idle);
    assert_eq!(app.schedule.config.frequency, ScheduleFrequency::Every2Days);
    assert!(app.schedule.next_run_at.is_some());
    assert_eq!(
        app.schedule.backend.as_ref().map(|b| b.backend),
        Some(SchedulerBackendKind::SystemdUser)
    );
    assert_eq!(app.schedule.history.len(), 1);
    assert_eq!(app.schedule.eligible_modules.len(), 2);
    assert_eq!(app.schedule.active_module_count(), 1);
    assert!(app.schedule.last_error.is_none());

    // Load failure surfaces error and appends log entry
    app.schedule.is_loading = true;
    let _ = app.update(Message::Schedule(ScheduleMessage::Loaded(Err(
        "corrupt json".into(),
    ))));
    assert!(!app.schedule.is_loading);
    assert!(
        app.schedule
            .last_error
            .as_deref()
            .is_some_and(|m| m.contains("corrupt json"))
    );
    assert!(
        app.execution_logs
            .iter()
            .any(|l| l.category == LogCategory::Error && l.message.contains("corrupt json"))
    );
}

#[test]
fn edits_immediately_mutate_config_and_coalesce_rapid_saves() {
    let mut app = make_test_app();
    app.schedule.eligible_modules = vec![
        sample_module("dev_caches", "Dev Caches", true),
        sample_module("trash", "Trash", false),
    ];

    // First edit starts save_in_flight with revision 1
    let _ = app.update(Message::Schedule(ScheduleMessage::ToggleEnabled(true)));
    assert!(app.schedule.config.enabled);
    assert!(app.schedule.next_run_at.is_some());
    assert_eq!(app.schedule.save_revision, 1);
    assert!(app.schedule.save_in_flight);
    assert!(!app.schedule.pending_save);
    assert_eq!(app.schedule.save_status, ScheduleSaveStatus::Saving);

    // Rapid edits while save_in_flight == true coalesce into pending_save
    let _ = app.update(Message::Schedule(ScheduleMessage::SetFrequency(
        ScheduleFrequency::Weekly,
    )));
    let _ = app.update(Message::Schedule(ScheduleMessage::SetWeekday(Weekday::Wed)));
    let _ = app.update(Message::Schedule(ScheduleMessage::SetFrequency(
        ScheduleFrequency::Monthly,
    )));
    let _ = app.update(Message::Schedule(ScheduleMessage::AdjustDayOfMonth(50)));
    assert_eq!(app.schedule.config.day_of_month, 28);
    let _ = app.update(Message::Schedule(ScheduleMessage::AdjustDayOfMonth(-100)));
    assert_eq!(app.schedule.config.day_of_month, 1);

    let _ = app.update(Message::Schedule(ScheduleMessage::SetTime(
        TimeOfDay::new(0, 0).unwrap(),
    )));
    let _ = app.update(Message::Schedule(ScheduleMessage::AdjustHour(-1)));
    assert_eq!(app.schedule.config.time.hour, 23);
    let _ = app.update(Message::Schedule(ScheduleMessage::AdjustMinute(-15)));
    assert_eq!(app.schedule.config.time.minute, 45);

    let _ = app.update(Message::Schedule(ScheduleMessage::SetProfile(
        ScheduleProfile::Complete,
    )));
    assert_eq!(app.schedule.active_module_count(), 2);

    let _ = app.update(Message::Schedule(ScheduleMessage::AdjustKeepGenerations(5)));
    assert_eq!(app.schedule.config.retention.keep_generations, Some(10));
    let _ = app.update(Message::Schedule(ScheduleMessage::SetOlderThanDays(Some(
        30,
    ))));
    assert_eq!(app.schedule.config.retention.older_than_days, Some(30));

    let _ = app.update(Message::Schedule(ScheduleMessage::ToggleModule {
        module_id: "trash".into(),
        included: false,
    }));
    assert!(app.schedule.is_module_excluded("trash"));
    assert_eq!(app.schedule.active_module_count(), 1);

    let _ = app.update(Message::Schedule(ScheduleMessage::ToggleOptIn {
        kind: OptInKind::NixStoreOptimise,
        enabled: true,
    }));
    assert!(app.schedule.has_opt_in(OptInKind::NixStoreOptimise));

    // Privileged opt-in must be rejected
    let rev_before_priv = app.schedule.save_revision;
    let _ = app.update(Message::Schedule(ScheduleMessage::ToggleOptIn {
        kind: OptInKind::DnfAutoremove,
        enabled: true,
    }));
    assert!(!app.schedule.has_opt_in(OptInKind::DnfAutoremove));
    assert_eq!(app.schedule.save_revision, rev_before_priv);

    assert!(app.schedule.save_in_flight);
    assert!(app.schedule.pending_save);
    let latest_rev = app.schedule.save_revision;
    assert!(latest_rev > 1);

    // First worker finishes -> coalesced second save is dispatched, still Saving
    let _ = app.update(Message::Schedule(ScheduleMessage::Saved {
        revision: 1,
        result: Ok(sample_status(app.schedule.config.clone(), vec![])),
    }));
    assert!(app.schedule.save_in_flight);
    assert!(!app.schedule.pending_save);
    assert_eq!(app.schedule.save_status, ScheduleSaveStatus::Saving);

    // Stale revision while waiting for latest_rev is ignored
    let _ = app.update(Message::Schedule(ScheduleMessage::Saved {
        revision: latest_rev - 1,
        result: Err("stale error".into()),
    }));
    assert!(app.schedule.save_in_flight);
    assert_eq!(app.schedule.save_status, ScheduleSaveStatus::Saving);
    assert!(app.schedule.last_error.is_none());

    // Final revision settles cleanly to Saved
    let expected_cfg = app.schedule.config.clone();
    let _ = app.update(Message::Schedule(ScheduleMessage::Saved {
        revision: latest_rev,
        result: Ok(sample_status(expected_cfg, vec![])),
    }));
    assert!(!app.schedule.save_in_flight);
    assert_eq!(app.schedule.save_status, ScheduleSaveStatus::Saved);
    assert!(app.schedule.last_persisted_config.enabled);
}

#[test]
fn save_error_reverts_unsaved_enable_and_retry_restores_intent() {
    let mut app = make_test_app();
    assert!(!app.schedule.config.enabled);
    assert!(!app.schedule.last_persisted_config.enabled);

    let _ = app.update(Message::Schedule(ScheduleMessage::ToggleEnabled(true)));
    let rev = app.schedule.save_revision;
    assert!(app.schedule.config.enabled);

    // Save fails (e.g. scheduler unavailable)
    let _ = app.update(Message::Schedule(ScheduleMessage::Saved {
        revision: rev,
        result: Err("systemd --user unavailable".into()),
    }));
    assert!(!app.schedule.save_in_flight);
    assert!(!app.schedule.config.enabled);
    assert!(app.schedule.next_run_at.is_none());
    assert_eq!(
        app.schedule.save_status,
        ScheduleSaveStatus::Error("systemd --user unavailable".into())
    );
    assert_eq!(
        app.schedule.last_error.as_deref(),
        Some("systemd --user unavailable")
    );
    assert_eq!(
        app.schedule.pending_retry_edits,
        Some(vec![ScheduleEdit::ToggleEnabled(true)])
    );

    // Retry restores desired enabled=true and dispatches save
    let _ = app.update(Message::Schedule(ScheduleMessage::RetrySave));
    assert!(app.schedule.config.enabled);
    assert!(app.schedule.pending_retry_edits.is_none());
    assert!(app.schedule.save_in_flight);
    assert_eq!(app.schedule.save_status, ScheduleSaveStatus::Saving);
    let retry_rev = app.schedule.save_revision;
    assert!(retry_rev > rev);

    let _ = app.update(Message::Schedule(ScheduleMessage::Saved {
        revision: retry_rev,
        result: Ok(sample_status(app.schedule.config.clone(), vec![])),
    }));
    assert!(!app.schedule.save_in_flight);
    assert!(app.schedule.config.enabled);
    assert!(app.schedule.last_persisted_config.enabled);
    assert_eq!(app.schedule.save_status, ScheduleSaveStatus::Saved);
}

#[test]
fn coalesced_save_failure_rolls_back_to_last_persisted_truth_not_stale_default() {
    let mut app = make_test_app();
    assert!(!app.schedule.config.enabled);
    assert_eq!(app.schedule.config.frequency, ScheduleFrequency::Weekly);

    // Save #1 enables the schedule while frequency is Weekly
    let _ = app.update(Message::Schedule(ScheduleMessage::ToggleEnabled(true)));
    let rev1 = app.schedule.save_revision;
    let persisted_after_save1 = app.schedule.config.clone();
    assert!(persisted_after_save1.enabled);
    assert_eq!(persisted_after_save1.frequency, ScheduleFrequency::Weekly);

    // Save #2 coalesces a frequency edit while save #1 is still in flight
    let _ = app.update(Message::Schedule(ScheduleMessage::SetFrequency(
        ScheduleFrequency::Daily,
    )));
    let rev2 = app.schedule.save_revision;
    assert!(app.schedule.pending_save);
    assert!(rev2 > rev1);

    // Save #1 succeeds -> must update last_persisted_config before launching save #2
    let _ = app.update(Message::Schedule(ScheduleMessage::Saved {
        revision: rev1,
        result: Ok(sample_status(persisted_after_save1.clone(), vec![])),
    }));
    assert!(app.schedule.save_in_flight);
    assert!(!app.schedule.pending_save);
    assert!(app.schedule.last_persisted_config.enabled);
    assert_eq!(
        app.schedule.last_persisted_config.frequency,
        ScheduleFrequency::Weekly
    );

    // Coalesced save #2 fails -> config must roll back to save #1 (enabled=true, Weekly)
    let _ = app.update(Message::Schedule(ScheduleMessage::Saved {
        revision: rev2,
        result: Err("disk full".into()),
    }));
    assert!(!app.schedule.save_in_flight);
    assert!(app.schedule.last_persisted_config.enabled);
    assert!(app.schedule.config.enabled);
    assert_eq!(app.schedule.config.frequency, ScheduleFrequency::Weekly);
    assert!(app.schedule.next_run_at.is_some());
    assert_eq!(
        app.schedule.pending_retry_edits,
        Some(vec![ScheduleEdit::SetFrequency(ScheduleFrequency::Daily)])
    );
    assert_eq!(
        app.schedule.save_status,
        ScheduleSaveStatus::Error("disk full".into())
    );

    // RetrySave re-applies the failed Daily edit and persists cleanly
    let _ = app.update(Message::Schedule(ScheduleMessage::RetrySave));
    assert!(app.schedule.config.enabled);
    assert_eq!(app.schedule.config.frequency, ScheduleFrequency::Daily);
    assert!(app.schedule.pending_retry_edits.is_none());
    let rev3 = app.schedule.save_revision;
    let _ = app.update(Message::Schedule(ScheduleMessage::Saved {
        revision: rev3,
        result: Ok(sample_status(app.schedule.config.clone(), vec![])),
    }));
    assert_eq!(
        app.schedule.last_persisted_config.frequency,
        ScheduleFrequency::Daily
    );
    assert_eq!(app.schedule.save_status, ScheduleSaveStatus::Saved);
}

#[test]
fn edits_are_ignored_while_loading_or_running_now() {
    let mut app = make_test_app();
    app.schedule.is_loading = true;

    let _ = app.update(Message::Schedule(ScheduleMessage::ToggleEnabled(true)));
    let _ = app.update(Message::Schedule(ScheduleMessage::SetFrequency(
        ScheduleFrequency::Daily,
    )));
    let _ = app.update(Message::Schedule(ScheduleMessage::SetProfile(
        ScheduleProfile::Complete,
    )));
    assert!(!app.schedule.config.enabled);
    assert_eq!(app.schedule.config.frequency, ScheduleFrequency::Weekly);
    assert_eq!(app.schedule.config.profile, ScheduleProfile::Safe);
    assert_eq!(app.schedule.save_revision, 0);
    assert!(!app.schedule.save_in_flight);

    app.schedule.is_loading = false;
    app.schedule.is_running_now = true;
    let _ = app.update(Message::Schedule(ScheduleMessage::ToggleEnabled(true)));
    assert!(!app.schedule.config.enabled);
    assert_eq!(app.schedule.save_revision, 0);

    app.schedule.is_running_now = false;
    let _ = app.update(Message::Schedule(ScheduleMessage::ToggleEnabled(true)));
    assert!(app.schedule.config.enabled);
    assert_eq!(app.schedule.save_revision, 1);
}

#[test]
fn run_now_is_ignored_while_loading() {
    let mut app = make_test_app();
    app.schedule.is_loading = true;

    let _ = app.update(Message::Schedule(ScheduleMessage::RunNow));
    assert!(!app.schedule.is_running_now);
    assert!(app.execution_logs.is_empty());
}

#[test]
fn run_now_requires_successful_initial_load() {
    let mut app = make_test_app();
    app.schedule.has_loaded = false;
    app.schedule.is_loading = true;

    let _ = app.update(Message::Schedule(ScheduleMessage::Loaded(Err(
        "corrupt history".into(),
    ))));
    assert!(!app.schedule.is_loading);
    assert!(!app.schedule.has_loaded);
    assert!(app.schedule.last_error.is_some());

    let err_before_run = app.schedule.last_error.clone();
    let _ = app.update(Message::Schedule(ScheduleMessage::RunNow));
    assert!(!app.schedule.is_running_now);
    assert_eq!(app.schedule.last_error, err_before_run);

    let _ = app.update(Message::Schedule(ScheduleMessage::Refresh));
    assert!(app.schedule.is_loading);

    let status = sample_status(ScheduleConfig::default(), vec![]);
    let _ = app.update(Message::Schedule(ScheduleMessage::Loaded(Ok(status))));
    assert!(app.schedule.has_loaded);
    assert!(!app.schedule.is_loading);

    let _ = app.update(Message::Schedule(ScheduleMessage::RunNow));
    assert!(app.schedule.is_running_now);
}

#[test]
fn non_enabled_save_failure_rolls_back_and_recovers_on_retry_or_dismiss() {
    let mut app = make_test_app();
    let original_last_run = Utc::now() - chrono::TimeDelta::hours(6);
    let initial_cfg = ScheduleConfig {
        enabled: true,
        frequency: ScheduleFrequency::Every2Days,
        profile: ScheduleProfile::Safe,
        last_scheduled_run_at: Some(original_last_run),
        ..ScheduleConfig::default()
    };
    let original_anchor = initial_cfg.anchor_date;
    let _ = app.update(Message::Schedule(ScheduleMessage::Loaded(Ok(
        sample_status(initial_cfg.clone(), vec![]),
    ))));

    // Non-cadence edit preserves anchor_date and last_scheduled_run_at
    let _ = app.update(Message::Schedule(ScheduleMessage::SetProfile(
        ScheduleProfile::Complete,
    )));
    assert_eq!(app.schedule.config.anchor_date, original_anchor);
    assert_eq!(
        app.schedule.config.last_scheduled_run_at,
        Some(original_last_run)
    );
    let rev_profile = app.schedule.save_revision;

    // Cadence edit clears last_scheduled_run_at and updates frequency
    let _ = app.update(Message::Schedule(ScheduleMessage::SetFrequency(
        ScheduleFrequency::Monthly,
    )));
    assert!(app.schedule.config.last_scheduled_run_at.is_none());
    let rev_freq = app.schedule.save_revision;

    // First worker fails while coalesced save is pending -> launches coalesced save
    let _ = app.update(Message::Schedule(ScheduleMessage::Saved {
        revision: rev_profile,
        result: Err("transient error".into()),
    }));
    assert!(app.schedule.save_in_flight);

    // Coalesced save fails -> rolls back BOTH frequency and profile to last persisted config
    let _ = app.update(Message::Schedule(ScheduleMessage::Saved {
        revision: rev_freq,
        result: Err("backend error".into()),
    }));
    assert_eq!(app.schedule.config.frequency, ScheduleFrequency::Every2Days);
    assert_eq!(app.schedule.config.profile, ScheduleProfile::Safe);
    assert_eq!(
        app.schedule.config.last_scheduled_run_at,
        Some(original_last_run)
    );
    assert_eq!(
        app.schedule.pending_retry_edits,
        Some(vec![
            ScheduleEdit::SetProfile(ScheduleProfile::Complete),
            ScheduleEdit::SetFrequency(ScheduleFrequency::Monthly),
        ])
    );

    // Retry restores both frequency and profile
    let _ = app.update(Message::Schedule(ScheduleMessage::RetrySave));
    assert_eq!(app.schedule.config.frequency, ScheduleFrequency::Monthly);
    assert_eq!(app.schedule.config.profile, ScheduleProfile::Complete);
    let rev_retry = app.schedule.save_revision;

    // Failing again and dismissing clears error + retry state without leaving phantom edits
    let _ = app.update(Message::Schedule(ScheduleMessage::Saved {
        revision: rev_retry,
        result: Err("still failing".into()),
    }));
    let _ = app.update(Message::Schedule(ScheduleMessage::DismissError));
    assert!(app.schedule.last_error.is_none());
    assert!(app.schedule.pending_retry_edits.is_none());
    assert_eq!(app.schedule.save_status, ScheduleSaveStatus::Idle);
    assert_eq!(app.schedule.config.frequency, ScheduleFrequency::Every2Days);
    assert_eq!(app.schedule.config.profile, ScheduleProfile::Safe);
}

#[test]
fn run_now_updates_history_banners_and_guards_window_close() {
    let mut app = make_test_app();

    let _ = app.update(Message::Schedule(ScheduleMessage::RunNow));
    assert!(app.schedule.is_running_now);

    // Window close during scheduled run prompts modal instead of exiting
    let _ = app.update(Message::CloseRequested(window::Id::unique()));
    assert!(app.show_close_during_clean_modal);

    // Success run updates history and banner
    let ok_entry = sample_entry("run-ok", RunOutcome::Success, 10_240, vec![]);
    let _ = app.update(Message::Schedule(ScheduleMessage::RunNowFinished(Ok(
        ScheduledRunResult::Executed {
            entry: ok_entry,
            dry_run: false,
            reports: vec![],
        },
    ))));
    assert!(!app.schedule.is_running_now);
    assert!(!app.show_close_during_clean_modal);
    assert_eq!(app.schedule.history.len(), 1);
    assert_eq!(
        app.schedule.last_run_banner.as_ref().map(|b| b.outcome),
        Some(RunOutcome::Success)
    );
    assert_eq!(
        app.schedule
            .last_run_banner
            .as_ref()
            .map(|b| b.bytes_reclaimed),
        Some(10_240)
    );

    // Partial run prepends newest first and logs error details
    let partial_entry = sample_entry(
        "run-partial",
        RunOutcome::Partial,
        512,
        vec!["containers: daemon unreachable".into()],
    );
    let _ = app.update(Message::Schedule(ScheduleMessage::RunNowFinished(Ok(
        ScheduledRunResult::Executed {
            entry: partial_entry,
            dry_run: false,
            reports: vec![],
        },
    ))));
    assert_eq!(app.schedule.history.len(), 2);
    assert_eq!(app.schedule.history[0].id, "run-partial");
    assert_eq!(
        app.schedule.last_run_banner.as_ref().map(|b| b.outcome),
        Some(RunOutcome::Partial)
    );
    assert!(
        app.execution_logs
            .iter()
            .any(|l| l.category == LogCategory::Error && l.message.contains("daemon unreachable"))
    );

    let _ = app.update(Message::Schedule(ScheduleMessage::DismissRunBanner));
    assert!(app.schedule.last_run_banner.is_none());

    // Fatal run error sets last_error
    let _ = app.update(Message::Schedule(ScheduleMessage::RunNowFinished(Err(
        "lock held".into(),
    ))));
    assert!(
        app.schedule
            .last_error
            .as_deref()
            .is_some_and(|e| e.contains("lock held"))
    );
    let _ = app.update(Message::Schedule(ScheduleMessage::DismissError));
    assert!(app.schedule.last_error.is_none());
}

#[test]
fn clear_history_clears_entries_and_handles_errors() {
    let mut app = make_test_app();
    app.schedule
        .history
        .push(sample_entry("run-1", RunOutcome::Success, 2048, vec![]));

    let _ = app.update(Message::Schedule(ScheduleMessage::HistoryCleared(Err(
        "permission denied".into(),
    ))));
    assert_eq!(app.schedule.history.len(), 1);
    assert!(
        app.schedule
            .last_error
            .as_deref()
            .is_some_and(|e| e.contains("permission denied"))
    );

    let _ = app.update(Message::Schedule(ScheduleMessage::HistoryCleared(Ok(()))));
    assert!(app.schedule.history.is_empty());
    assert!(app.schedule.last_error.is_none());
}

#[test]
fn clear_history_tracks_in_flight_state_and_blocks_concurrent_actions() {
    let mut app = make_test_app();
    app.schedule
        .history
        .push(sample_entry("run-1", RunOutcome::Success, 2048, vec![]));

    let _ = app.update(Message::Schedule(ScheduleMessage::ClearHistory));
    assert!(app.schedule.is_clearing_history);

    // Concurrent RunNow, Refresh, and duplicate ClearHistory are ignored while clearing.
    let _ = app.update(Message::Schedule(ScheduleMessage::RunNow));
    assert!(!app.schedule.is_running_now);
    assert!(app.execution_logs.is_empty());

    let _ = app.update(Message::Schedule(ScheduleMessage::Refresh));
    assert!(!app.schedule.is_loading);

    let _ = app.update(Message::Schedule(ScheduleMessage::ClearHistory));
    assert!(app.schedule.is_clearing_history);
    assert_eq!(app.schedule.history.len(), 1);
    assert!(app.execution_logs.is_empty());

    // Error completion clears in-flight flag, preserves history, and records last_error.
    let _ = app.update(Message::Schedule(ScheduleMessage::HistoryCleared(Err(
        "io error".into(),
    ))));
    assert!(!app.schedule.is_clearing_history);
    assert_eq!(app.schedule.history.len(), 1);
    assert!(
        app.schedule
            .last_error
            .as_deref()
            .is_some_and(|e| e.contains("io error"))
    );

    // Retry ClearHistory then succeed: clears in-flight flag, empties history, clears error.
    let _ = app.update(Message::Schedule(ScheduleMessage::ClearHistory));
    assert!(app.schedule.is_clearing_history);

    let _ = app.update(Message::Schedule(ScheduleMessage::HistoryCleared(Ok(()))));
    assert!(!app.schedule.is_clearing_history);
    assert!(app.schedule.history.is_empty());
    assert!(app.schedule.last_error.is_none());

    // Empty history does not enter clearing state.
    let _ = app.update(Message::Schedule(ScheduleMessage::ClearHistory));
    assert!(!app.schedule.is_clearing_history);
}

#[test]
fn scheduled_view_builds_cleanly_across_states() {
    let mut app = make_test_app();
    // Paused empty state
    let _ = app.view();

    // Active weekly + history + run banner
    let cfg = ScheduleConfig {
        enabled: true,
        frequency: ScheduleFrequency::Weekly,
        weekday: Weekday::Fri,
        profile: ScheduleProfile::Complete,
        opt_ins: vec![OptInKind::NixStoreOptimise, OptInKind::ContainerVolumes],
        ..ScheduleConfig::default()
    };
    let status = sample_status(
        cfg,
        vec![
            sample_entry("ok", RunOutcome::Success, 4096, vec![]),
            sample_entry(
                "partial",
                RunOutcome::Partial,
                1024,
                vec!["containers: socket error".into()],
            ),
            sample_entry("fail", RunOutcome::Failed, 0, vec!["disk error".into()]),
        ],
    );
    let _ = app.update(Message::Schedule(ScheduleMessage::Loaded(Ok(status))));
    app.schedule.last_run_banner = Some(ScheduleRunBanner {
        outcome: RunOutcome::Partial,
        bytes_reclaimed: 1024,
        summary: "1 cleaned, 1 failed".into(),
    });
    let _ = app.view();

    // Monthly + unavailable backend + save error state
    app.schedule.config.frequency = ScheduleFrequency::Monthly;
    app.schedule.config.day_of_month = 21;
    app.schedule.backend = Some(BackendStatus {
        backend: SchedulerBackendKind::Unavailable,
        installed: false,
        active: false,
        detail: "no scheduler".into(),
    });
    app.schedule.save_status = ScheduleSaveStatus::Error("backend unavailable".into());
    app.schedule.last_error = Some("backend unavailable".into());
    let _ = app.view();
}

#[test]
fn adjust_keep_generations_preserves_high_values_and_avoids_overflow() {
    let cases = [
        (Some(100), -1, Some(99), true),
        (Some(100), 1, Some(100), false),
        (Some(1), -1, Some(1), false),
        (Some(50), 1, Some(50), false),
        (Some(usize::MAX), -1, Some(usize::MAX - 1), true),
        (Some(0), 0, Some(1), true),
    ];

    for (initial, delta, expected, should_save) in cases {
        let mut app = make_test_app();
        app.schedule.config.retention.keep_generations = initial;
        let _ = app.update(Message::Schedule(ScheduleMessage::AdjustKeepGenerations(
            delta,
        )));
        assert_eq!(
            app.schedule.config.retention.keep_generations, expected,
            "initial={initial:?}, delta={delta}"
        );
        assert_eq!(
            app.schedule.save_revision,
            u64::from(should_save),
            "save_revision mismatch for initial={initial:?}, delta={delta}"
        );
        assert_eq!(
            app.schedule.save_in_flight, should_save,
            "save_in_flight mismatch for initial={initial:?}, delta={delta}"
        );
    }
}

fn mock_systemd_runner() -> MockCommandRunner {
    MockCommandRunner::new()
        .on_command(
            "systemctl",
            &["--user", "show-environment"],
            Ok(CommandOutput::ok("PATH=/usr/bin")),
        )
        .on_command(
            "systemctl",
            &["--user", "daemon-reload"],
            Ok(CommandOutput::ok("")),
        )
        .on_command(
            "systemctl",
            &["--user", "enable", "--now", systemd::SYSTEMD_TIMER_NAME],
            Ok(CommandOutput::ok("")),
        )
        .on_command(
            "systemctl",
            &["--user", "disable", "--now", systemd::SYSTEMD_TIMER_NAME],
            Ok(CommandOutput::ok("")),
        )
        .on_command(
            "systemctl",
            &["--user", "is-enabled", systemd::SYSTEMD_TIMER_NAME],
            Ok(CommandOutput::ok("disabled\n")),
        )
        .on_command(
            "systemctl",
            &["--user", "is-active", systemd::SYSTEMD_TIMER_NAME],
            Ok(CommandOutput::ok("inactive\n")),
        )
}

#[test]
fn apply_schedule_edits_preserves_cli_disable_and_does_not_reenable_backend() {
    let tmp = tempfile::tempdir().unwrap();
    let host_paths = HostPaths::for_home(HostPlatform::Linux, tmp.path().to_path_buf());
    let caps = HostCapabilities::linux(LinuxDistro::Other);
    let rt = ScheduleRuntime::for_test(caps, host_paths, PathBuf::from("/usr/bin/bit-janitor"))
        .unwrap()
        .with_systemd_runtime(true);

    // Seed an enabled Safe schedule on disk and load it into the open GUI.
    let initial = ScheduleConfig {
        enabled: true,
        profile: ScheduleProfile::Safe,
        ..ScheduleConfig::default()
    };
    save_config(&rt.paths.config_file, &initial).unwrap();

    let mut app = make_test_app();
    let _ = app.update(Message::Schedule(ScheduleMessage::Loaded(Ok(
        sample_status(initial, vec![]),
    ))));
    assert!(app.schedule.config.enabled);
    assert_eq!(app.schedule.config.profile, ScheduleProfile::Safe);

    // User runs `bit-janitor schedule disable` via CLI while the GUI stays open.
    let cli_runner = mock_systemd_runner();
    let disabled = disable(&rt, &cli_runner).unwrap();
    assert!(!disabled.config.enabled);

    // Editing only the profile in the open GUI sends a patch edit, not the stale snapshot.
    let _ = app.update(Message::Schedule(ScheduleMessage::SetProfile(
        ScheduleProfile::Complete,
    )));
    assert_eq!(
        app.schedule.in_flight_edits,
        vec![ScheduleEdit::SetProfile(ScheduleProfile::Complete)]
    );
    let rev = app.schedule.save_revision;

    let gui_runner = mock_systemd_runner();
    let saved_status =
        apply_schedule_edits(&rt, &gui_runner, &app.schedule.in_flight_edits).unwrap();

    assert!(!saved_status.config.enabled);
    assert_eq!(saved_status.config.profile, ScheduleProfile::Complete);

    let persisted = load_config(&rt.paths.config_file).unwrap().unwrap();
    assert!(!persisted.enabled);
    assert_eq!(persisted.profile, ScheduleProfile::Complete);

    let cmds = gui_runner.recorded_commands();
    assert!(
        !cmds.iter().any(|(prog, args)| {
            prog == "systemctl"
                && args == &["--user", "enable", "--now", systemd::SYSTEMD_TIMER_NAME]
        }),
        "patch save must NOT re-enable the OS timer after CLI disable"
    );
    assert!(cmds.iter().any(|(prog, args)| {
        prog == "systemctl" && args == &["--user", "disable", "--now", systemd::SYSTEMD_TIMER_NAME]
    }));

    // Applying the returned status reconciles the open GUI with enabled = false.
    let _ = app.update(Message::Schedule(ScheduleMessage::Saved {
        revision: rev,
        result: Ok(saved_status),
    }));
    assert!(!app.schedule.config.enabled);
    assert_eq!(app.schedule.config.profile, ScheduleProfile::Complete);
    assert!(!app.schedule.last_persisted_config.enabled);
    assert_eq!(
        app.schedule.last_persisted_config.profile,
        ScheduleProfile::Complete
    );
}

#[test]
fn coalesced_failed_save_retains_in_flight_and_queued_edits_for_retry() {
    let mut app = make_test_app();
    let initial = ScheduleConfig {
        enabled: true,
        frequency: ScheduleFrequency::Weekly,
        profile: ScheduleProfile::Safe,
        ..ScheduleConfig::default()
    };
    let _ = app.update(Message::Schedule(ScheduleMessage::Loaded(Ok(
        sample_status(initial, vec![]),
    ))));

    // Edit #1 starts save #1 in flight.
    let _ = app.update(Message::Schedule(ScheduleMessage::SetProfile(
        ScheduleProfile::Complete,
    )));
    let rev1 = app.schedule.save_revision;
    assert_eq!(
        app.schedule.in_flight_edits,
        vec![ScheduleEdit::SetProfile(ScheduleProfile::Complete)]
    );
    assert!(app.schedule.queued_edits.is_empty());

    // Edit #2 arrives while save #1 is in flight and queues behind it.
    let _ = app.update(Message::Schedule(ScheduleMessage::SetFrequency(
        ScheduleFrequency::Daily,
    )));
    let rev2 = app.schedule.save_revision;
    assert!(app.schedule.pending_save);
    assert_eq!(
        app.schedule.in_flight_edits,
        vec![ScheduleEdit::SetProfile(ScheduleProfile::Complete)]
    );
    assert_eq!(
        app.schedule.queued_edits,
        vec![ScheduleEdit::SetFrequency(ScheduleFrequency::Daily)]
    );

    // Save #1 fails -> failed in-flight edit MUST be preserved before queued edit #2.
    let _ = app.update(Message::Schedule(ScheduleMessage::Saved {
        revision: rev1,
        result: Err("transient failure".into()),
    }));
    assert!(!app.schedule.pending_save);
    assert!(app.schedule.save_in_flight);
    assert!(app.schedule.queued_edits.is_empty());
    assert_eq!(
        app.schedule.in_flight_edits,
        vec![
            ScheduleEdit::SetProfile(ScheduleProfile::Complete),
            ScheduleEdit::SetFrequency(ScheduleFrequency::Daily),
        ]
    );

    // Combined save #2 also fails -> BOTH edits are retained in pending_retry_edits.
    let _ = app.update(Message::Schedule(ScheduleMessage::Saved {
        revision: rev2,
        result: Err("disk full".into()),
    }));
    assert!(!app.schedule.save_in_flight);
    assert!(app.schedule.in_flight_edits.is_empty());
    assert_eq!(
        app.schedule.pending_retry_edits,
        Some(vec![
            ScheduleEdit::SetProfile(ScheduleProfile::Complete),
            ScheduleEdit::SetFrequency(ScheduleFrequency::Daily),
        ])
    );

    // Retry replays BOTH edits in order.
    let _ = app.update(Message::Schedule(ScheduleMessage::RetrySave));
    let retry_rev = app.schedule.save_revision;
    assert!(app.schedule.pending_retry_edits.is_none());
    assert!(app.schedule.save_in_flight);
    assert_eq!(
        app.schedule.in_flight_edits,
        vec![
            ScheduleEdit::SetProfile(ScheduleProfile::Complete),
            ScheduleEdit::SetFrequency(ScheduleFrequency::Daily),
        ]
    );

    let expected_cfg = app.schedule.config.clone();
    let _ = app.update(Message::Schedule(ScheduleMessage::Saved {
        revision: retry_rev,
        result: Ok(sample_status(expected_cfg, vec![])),
    }));
    assert!(!app.schedule.save_in_flight);
    assert!(app.schedule.in_flight_edits.is_empty());
    assert!(app.schedule.pending_retry_edits.is_none());
    assert_eq!(app.schedule.save_status, ScheduleSaveStatus::Saved);
}

#[test]
fn close_request_waits_for_queued_schedule_saves_before_clearing() {
    let mut app = make_test_app();
    let initial = ScheduleConfig {
        enabled: true,
        frequency: ScheduleFrequency::Weekly,
        profile: ScheduleProfile::Safe,
        ..ScheduleConfig::default()
    };
    let _ = app.update(Message::Schedule(ScheduleMessage::Loaded(Ok(
        sample_status(initial, vec![]),
    ))));

    // Start save #1 and queue save #2 behind it.
    let _ = app.update(Message::Schedule(ScheduleMessage::SetProfile(
        ScheduleProfile::Complete,
    )));
    let rev1 = app.schedule.save_revision;
    let _ = app.update(Message::Schedule(ScheduleMessage::ToggleEnabled(false)));
    let rev2 = app.schedule.save_revision;
    assert!(app.schedule.save_in_flight);
    assert!(app.schedule.pending_save);

    // Close request while saving defers exit and opens the modal.
    let _ = app.update(Message::CloseRequested(window::Id::unique()));
    assert!(app.schedule.close_after_save);
    assert!(app.show_close_during_clean_modal);
    // Rendering the schedule-saving modal variant must succeed cleanly.
    let _ = app.view();

    // First save finishing dispatches the queued disable; must NOT clear close flags yet.
    let mut after_first = app.schedule.last_persisted_config.clone();
    after_first.profile = ScheduleProfile::Complete;
    let _ = app.update(Message::Schedule(ScheduleMessage::Saved {
        revision: rev1,
        result: Ok(sample_status(after_first, vec![])),
    }));
    assert!(app.schedule.save_in_flight);
    assert!(!app.schedule.pending_save);
    assert!(app.schedule.close_after_save);
    assert!(app.show_close_during_clean_modal);

    // Final queued save succeeds -> clears close flags and settles to Saved.
    let final_cfg = app.schedule.config.clone();
    let _ = app.update(Message::Schedule(ScheduleMessage::Saved {
        revision: rev2,
        result: Ok(sample_status(final_cfg, vec![])),
    }));
    assert!(!app.schedule.save_in_flight);
    assert!(!app.schedule.close_after_save);
    assert!(!app.show_close_during_clean_modal);
    assert_eq!(app.schedule.save_status, ScheduleSaveStatus::Saved);
    assert!(!app.schedule.last_persisted_config.enabled);
}

#[test]
fn close_after_save_failure_clears_close_flags_and_preserves_error() {
    let mut app = make_test_app();
    let _ = app.update(Message::Schedule(ScheduleMessage::ToggleEnabled(true)));
    let rev = app.schedule.save_revision;

    let _ = app.update(Message::CloseRequested(window::Id::unique()));
    assert!(app.schedule.close_after_save);
    assert!(app.show_close_during_clean_modal);

    // Save failure must cancel auto-close and dismiss the modal so the user sees the error banner.
    let _ = app.update(Message::Schedule(ScheduleMessage::Saved {
        revision: rev,
        result: Err("systemd --user unavailable".into()),
    }));
    assert!(!app.schedule.save_in_flight);
    assert!(!app.schedule.close_after_save);
    assert!(!app.show_close_during_clean_modal);
    assert_eq!(
        app.schedule.last_error.as_deref(),
        Some("systemd --user unavailable")
    );
    assert_eq!(
        app.schedule.save_status,
        ScheduleSaveStatus::Error("systemd --user unavailable".into())
    );
}

#[test]
fn dismiss_and_force_close_clear_close_after_save_during_in_flight_save() {
    let mut app = make_test_app();
    let _ = app.update(Message::Schedule(ScheduleMessage::ToggleEnabled(true)));
    let rev = app.schedule.save_revision;

    let _ = app.update(Message::CloseRequested(window::Id::unique()));
    assert!(app.schedule.close_after_save);
    assert!(app.show_close_during_clean_modal);

    // Dismissing the modal cancels deferred close; finishing the save leaves state clean.
    let _ = app.update(Message::DismissCloseModal);
    assert!(!app.schedule.close_after_save);
    assert!(!app.show_close_during_clean_modal);
    assert!(app.schedule.save_in_flight);

    let _ = app.update(Message::Schedule(ScheduleMessage::Saved {
        revision: rev,
        result: Ok(sample_status(app.schedule.config.clone(), vec![])),
    }));
    assert!(!app.schedule.save_in_flight);
    assert!(!app.schedule.close_after_save);
    assert_eq!(app.schedule.save_status, ScheduleSaveStatus::Saved);

    // Escape / dismiss_active_modal also clears close_after_save.
    let _ = app.update(Message::Schedule(ScheduleMessage::SetProfile(
        ScheduleProfile::Complete,
    )));
    let _ = app.update(Message::CloseRequested(window::Id::unique()));
    assert!(app.schedule.close_after_save);
    assert!(app.show_close_during_clean_modal);
    app.dismiss_active_modal();
    assert!(!app.schedule.close_after_save);
    assert!(!app.show_close_during_clean_modal);

    // ForceClose clears both close flags even while a save is still in flight.
    let _ = app.update(Message::CloseRequested(window::Id::unique()));
    assert!(app.schedule.save_in_flight);
    assert!(app.schedule.close_after_save);
    assert!(app.show_close_during_clean_modal);

    let _ = app.update(Message::ForceClose);
    assert!(!app.schedule.close_after_save);
    assert!(!app.show_close_during_clean_modal);
}

#[test]
fn run_now_finished_keeps_close_modal_open_when_close_after_save_is_pending() {
    let mut app = make_test_app();
    app.schedule.save_in_flight = true;
    app.schedule.close_after_save = true;
    app.show_close_during_clean_modal = true;
    app.schedule.is_running_now = true;

    let _ = app.update(Message::Schedule(ScheduleMessage::RunNowFinished(Ok(
        ScheduledRunResult::SkippedNotEnabled,
    ))));
    assert!(!app.schedule.is_running_now);
    assert!(app.schedule.close_after_save);
    assert!(app.show_close_during_clean_modal);
}

#[test]
fn clear_history_is_ignored_while_save_in_flight_or_pending() {
    let mut app = make_test_app();
    app.schedule
        .history
        .push(sample_entry("run-1", RunOutcome::Success, 2048, vec![]));

    app.schedule.save_in_flight = true;
    let _ = app.update(Message::Schedule(ScheduleMessage::ClearHistory));
    assert!(!app.schedule.is_clearing_history);
    assert_eq!(app.schedule.history.len(), 1);

    app.schedule.save_in_flight = false;
    app.schedule.pending_save = true;
    let _ = app.update(Message::Schedule(ScheduleMessage::ClearHistory));
    assert!(!app.schedule.is_clearing_history);
    assert_eq!(app.schedule.history.len(), 1);

    app.schedule.pending_save = false;
    let _ = app.update(Message::Schedule(ScheduleMessage::ClearHistory));
    assert!(app.schedule.is_clearing_history);
}

#[test]
fn stale_save_completion_does_not_restore_cleared_history() {
    let mut app = make_test_app();
    let stale_entry = sample_entry("run-1", RunOutcome::Success, 2048, vec![]);
    app.schedule.history.push(stale_entry.clone());
    assert_eq!(app.schedule.history_revision, 0);

    // Start save #1 and queue save #2 behind it.
    let _ = app.update(Message::Schedule(ScheduleMessage::ToggleEnabled(true)));
    let rev1 = app.schedule.save_revision;
    assert_eq!(app.schedule.save_started_history_rev, 0);
    let _ = app.update(Message::Schedule(ScheduleMessage::SetProfile(
        ScheduleProfile::Complete,
    )));
    let rev2 = app.schedule.save_revision;
    assert!(app.schedule.save_in_flight);
    assert!(app.schedule.pending_save);

    // Clear history completes while save #1 is in flight.
    let _ = app.update(Message::Schedule(ScheduleMessage::HistoryCleared(Ok(()))));
    assert!(app.schedule.history.is_empty());
    assert_eq!(app.schedule.history_revision, 1);

    // pending_save branch: stale save #1 must not restore cleared entries.
    let mut after_first = app.schedule.config.clone();
    after_first.profile = ScheduleProfile::Safe;
    let _ = app.update(Message::Schedule(ScheduleMessage::Saved {
        revision: rev1,
        result: Ok(sample_status(after_first, vec![stale_entry.clone()])),
    }));
    assert!(app.schedule.save_in_flight);
    assert!(!app.schedule.pending_save);
    assert!(app.schedule.history.is_empty());
    assert_eq!(app.schedule.save_started_history_rev, 1);

    // Clear history completes again before final save #2 finishes.
    let _ = app.update(Message::Schedule(ScheduleMessage::HistoryCleared(Ok(()))));
    assert!(app.schedule.history.is_empty());
    assert_eq!(app.schedule.history_revision, 2);

    // Final Ok branch: stale save #2 must not restore cleared entries.
    let final_cfg = app.schedule.config.clone();
    let _ = app.update(Message::Schedule(ScheduleMessage::Saved {
        revision: rev2,
        result: Ok(sample_status(final_cfg, vec![stale_entry])),
    }));
    assert!(!app.schedule.save_in_flight);
    assert_eq!(app.schedule.save_status, ScheduleSaveStatus::Saved);
    assert!(app.schedule.history.is_empty());
    assert_eq!(
        app.schedule.last_persisted_config.profile,
        ScheduleProfile::Complete
    );
}

#[test]
fn stale_load_completion_does_not_restore_cleared_history() {
    let mut app = make_test_app();
    let stale_entry = sample_entry("run-1", RunOutcome::Success, 2048, vec![]);
    app.schedule.history.push(stale_entry.clone());

    // Refresh captures history_revision == 0.
    let _ = app.update(Message::Schedule(ScheduleMessage::Refresh));
    assert!(app.schedule.is_loading);
    assert_eq!(app.schedule.load_started_history_rev, 0);

    // History is cleared while the load is in flight.
    let _ = app.update(Message::Schedule(ScheduleMessage::HistoryCleared(Ok(()))));
    assert!(app.schedule.history.is_empty());
    assert_eq!(app.schedule.history_revision, 1);

    // Normal Loaded(Ok) branch: stale snapshot must not restore cleared entries.
    let refreshed_cfg = ScheduleConfig {
        frequency: ScheduleFrequency::Daily,
        ..ScheduleConfig::default()
    };
    let _ = app.update(Message::Schedule(ScheduleMessage::Loaded(Ok(
        sample_status(refreshed_cfg.clone(), vec![stale_entry.clone()]),
    ))));
    assert!(!app.schedule.is_loading);
    assert!(app.schedule.history.is_empty());
    assert_eq!(app.schedule.config.frequency, ScheduleFrequency::Daily);

    // Same check for the save_in_flight/pending_save branch of Loaded(Ok).
    let _ = app.update(Message::Schedule(ScheduleMessage::Refresh));
    assert_eq!(app.schedule.load_started_history_rev, 1);
    let _ = app.update(Message::Schedule(ScheduleMessage::HistoryCleared(Ok(()))));
    assert_eq!(app.schedule.history_revision, 2);
    app.schedule.save_in_flight = true;

    let _ = app.update(Message::Schedule(ScheduleMessage::Loaded(Ok(
        sample_status(refreshed_cfg, vec![stale_entry]),
    ))));
    assert!(!app.schedule.is_loading);
    assert!(app.schedule.history.is_empty());
    assert!(app.schedule.backend.is_some());
}

#[test]
fn deferred_close_preserves_active_scan_until_actual_exit() {
    let mut app = make_test_app();
    let scan_cancel = CancelToken::new();
    app.phase = AppPhase::Scanning;
    app.scan_id = 7;
    app.active_scan_cancel = Some(scan_cancel.clone());
    app.schedule.save_in_flight = true;

    // Deferring close during an in-flight save must leave the active scan intact.
    let _ = app.update(Message::CloseRequested(window::Id::unique()));
    assert!(app.schedule.close_after_save);
    assert!(app.show_close_during_clean_modal);
    assert_eq!(app.phase, AppPhase::Scanning);
    assert_eq!(app.scan_id, 7);
    assert!(!scan_cancel.is_cancelled());
    assert!(app.active_scan_cancel.is_some());

    // Dismissing the close modal preserves the active scan so it can finish normally.
    let _ = app.update(Message::DismissCloseModal);
    assert!(!app.schedule.close_after_save);
    assert!(!app.show_close_during_clean_modal);
    assert_eq!(app.phase, AppPhase::Scanning);
    assert_eq!(app.scan_id, 7);
    assert!(!scan_cancel.is_cancelled());
    assert!(app.active_scan_cancel.is_some());

    let _ = app.update(Message::ScanFinished(7, ScanTaskResult::Cancelled));
    assert_eq!(app.phase, AppPhase::Idle);
    assert!(app.active_scan_cancel.is_none());

    // When a deferred close proceeds to exit after the final save succeeds, cancel the scan.
    let exit_scan_cancel = CancelToken::new();
    app.phase = AppPhase::Scanning;
    app.scan_id = 8;
    app.active_scan_cancel = Some(exit_scan_cancel.clone());
    app.schedule.save_in_flight = true;
    app.schedule.pending_save = false;
    let rev = app.schedule.save_revision;

    let _ = app.update(Message::CloseRequested(window::Id::unique()));
    assert!(app.schedule.close_after_save);
    assert!(app.show_close_during_clean_modal);
    assert_eq!(app.phase, AppPhase::Scanning);
    assert!(!exit_scan_cancel.is_cancelled());

    let _ = app.update(Message::Schedule(ScheduleMessage::Saved {
        revision: rev,
        result: Ok(sample_status(app.schedule.config.clone(), vec![])),
    }));
    assert!(!app.schedule.save_in_flight);
    assert!(!app.schedule.close_after_save);
    assert!(!app.show_close_during_clean_modal);
    assert!(exit_scan_cancel.is_cancelled());
    assert!(app.active_scan_cancel.is_none());
}

#[test]
fn navigation_reload_preserves_pending_save_error_and_retry_edits() {
    let mut app = make_test_app();
    let initial = ScheduleConfig {
        enabled: true,
        frequency: ScheduleFrequency::Weekly,
        ..ScheduleConfig::default()
    };
    let _ = app.update(Message::Schedule(ScheduleMessage::Loaded(Ok(
        sample_status(initial.clone(), vec![]),
    ))));

    // User switches away and disables the schedule; save fails.
    let _ = app.update(Message::Navigate(NavPage::BasicClean));
    let _ = app.update(Message::Schedule(ScheduleMessage::ToggleEnabled(false)));
    let rev = app.schedule.save_revision;
    let _ = app.update(Message::Schedule(ScheduleMessage::Saved {
        revision: rev,
        result: Err("backend locked".into()),
    }));
    assert!(app.schedule.config.enabled);
    assert!(matches!(
        app.schedule.save_status,
        ScheduleSaveStatus::Error(_)
    ));
    assert_eq!(
        app.schedule.pending_retry_edits,
        Some(vec![ScheduleEdit::ToggleEnabled(false)])
    );

    // Navigating back starts a load; completion must keep save error and retry edits.
    let _ = app.update(Message::Navigate(NavPage::ScheduledClean));
    assert!(app.schedule.is_loading);
    let cli_entry = sample_entry("cli-1", RunOutcome::Success, 1024, vec![]);
    let _ = app.update(Message::Schedule(ScheduleMessage::Loaded(Ok(
        sample_status(initial.clone(), vec![cli_entry]),
    ))));
    assert!(!app.schedule.is_loading);
    assert_eq!(app.schedule.history.len(), 1);
    assert!(app.schedule.config.enabled);
    assert_eq!(
        app.schedule.save_status,
        ScheduleSaveStatus::Error("backend locked".into())
    );
    assert_eq!(app.schedule.last_error.as_deref(), Some("backend locked"));
    assert_eq!(
        app.schedule.pending_retry_edits,
        Some(vec![ScheduleEdit::ToggleEnabled(false)])
    );

    // A failed reload while a save error is pending must not clobber the save error.
    let _ = app.update(Message::Schedule(ScheduleMessage::Refresh));
    let _ = app.update(Message::Schedule(ScheduleMessage::Loaded(Err(
        "transient read error".into(),
    ))));
    assert_eq!(app.schedule.last_error.as_deref(), Some("backend locked"));

    // Successful RetrySave clears save error and retry edits.
    let _ = app.update(Message::Schedule(ScheduleMessage::RetrySave));
    let retry_rev = app.schedule.save_revision;
    let _ = app.update(Message::Schedule(ScheduleMessage::Saved {
        revision: retry_rev,
        result: Ok(sample_status(app.schedule.config.clone(), vec![])),
    }));
    assert_eq!(app.schedule.save_status, ScheduleSaveStatus::Saved);
    assert!(app.schedule.last_error.is_none());
    assert!(app.schedule.pending_retry_edits.is_none());
    assert!(!app.schedule.config.enabled);
}

#[test]
fn run_now_executed_invalidates_smart_scan_and_cancels_in_flight_scan() {
    use crate::core::types::{ModuleCategory, RetentionMode, RiskLevel, ScanItem, ScanReport};

    let mut app = make_test_app();
    let report = ScanReport {
        module_id: "tmp".into(),
        module_name: "Temp".into(),
        module_description: "desc".into(),
        category: ModuleCategory::default(),
        retention_mode: RetentionMode::default(),
        risk_level: RiskLevel::Safe,
        requires_root: false,
        available: true,
        unavailable_reason: None,
        items: vec![ScanItem::new("item-1", "Stale file", "desc", 2048)],
        warnings: vec![],
    };
    app.selection = TieredSelection::from_reports(vec![report]);
    assert_eq!(
        app.selection
            .get(CleanTier::Basic)
            .summary()
            .selected_item_count,
        1
    );

    // Simulate an in-flight scan started before Run Now finishes.
    let old_cancel = CancelToken::new();
    app.phase = AppPhase::Scanning;
    app.scan_id = 3;
    app.active_scan_cancel = Some(old_cancel.clone());
    app.schedule.is_running_now = true;

    let entry = sample_entry("run-exec", RunOutcome::Success, 2048, vec![]);
    let _ = app.update(Message::Schedule(ScheduleMessage::RunNowFinished(Ok(
        ScheduledRunResult::Executed {
            entry,
            dry_run: false,
            reports: vec![],
        },
    ))));
    assert_eq!(
        app.selection
            .get(CleanTier::Basic)
            .summary()
            .selected_item_count,
        0
    );
    assert!(old_cancel.is_cancelled());
    assert!(app.scan_id > 3);
    assert_eq!(app.phase, AppPhase::Scanning);

    // Late completion of the pre-cleanup scan must be ignored.
    let _ = app.update(Message::ScanFinished(
        3,
        ScanTaskResult::Completed(ScanOutcome {
            disk_usage: None,
            volume_info: Default::default(),
            reports: vec![],
        }),
    ));
    assert_eq!(app.phase, AppPhase::Scanning);

    // When close_after_save is pending, invalidate selection and cancel scan without starting a new one.
    let closing_cancel = CancelToken::new();
    app.phase = AppPhase::Scanning;
    app.active_scan_cancel = Some(closing_cancel.clone());
    app.schedule.close_after_save = true;
    app.schedule.is_running_now = true;
    app.selection = TieredSelection::empty();
    let entry2 = sample_entry("run-exec-2", RunOutcome::Success, 512, vec![]);
    let _ = app.update(Message::Schedule(ScheduleMessage::RunNowFinished(Ok(
        ScheduledRunResult::Executed {
            entry: entry2,
            dry_run: false,
            reports: vec![],
        },
    ))));
    assert!(closing_cancel.is_cancelled());
    assert_eq!(app.phase, AppPhase::Idle);
    assert!(app.active_scan_cancel.is_none());
}

#[test]
fn navigation_load_captures_history_revision_after_run_now_and_clear_history() {
    let mut app = make_test_app();
    let entry = sample_entry("run-1", RunOutcome::Success, 4096, vec![]);
    let _ = app.update(Message::Schedule(ScheduleMessage::RunNowFinished(Ok(
        ScheduledRunResult::Executed {
            entry: entry.clone(),
            dry_run: false,
            reports: vec![],
        },
    ))));
    assert_eq!(app.schedule.history_revision, 1);

    let _ = app.update(Message::Navigate(NavPage::BasicClean));
    let _ = app.update(Message::Navigate(NavPage::ScheduledClean));
    assert_eq!(app.schedule.load_started_history_rev, 1);

    let cli_entry = sample_entry("cli-2", RunOutcome::Success, 8192, vec![]);
    let _ = app.update(Message::Schedule(ScheduleMessage::Loaded(Ok(
        sample_status(app.schedule.config.clone(), vec![cli_entry, entry]),
    ))));
    assert_eq!(app.schedule.history.len(), 2);
    assert_eq!(app.schedule.history[0].id, "cli-2");

    // Same after ClearHistory bumps history_revision.
    let _ = app.update(Message::Schedule(ScheduleMessage::HistoryCleared(Ok(()))));
    assert_eq!(app.schedule.history_revision, 2);
    let _ = app.update(Message::Navigate(NavPage::BasicClean));
    let _ = app.update(Message::Navigate(NavPage::ScheduledClean));
    assert_eq!(app.schedule.load_started_history_rev, 2);

    let after_clear_entry = sample_entry("cli-3", RunOutcome::Success, 1024, vec![]);
    let _ = app.update(Message::Schedule(ScheduleMessage::Loaded(Ok(
        sample_status(app.schedule.config.clone(), vec![after_clear_entry]),
    ))));
    assert_eq!(app.schedule.history.len(), 1);
    assert_eq!(app.schedule.history[0].id, "cli-3");
}

#[test]
fn idle_schedule_status_distinguishes_enabled_from_active_backend() {
    use crate::gui::views::scheduled::{IdleScheduleStatus, idle_schedule_status, view};

    let mut app = make_test_app();
    app.schedule.config.enabled = false;
    assert_eq!(
        idle_schedule_status(&app.schedule),
        IdleScheduleStatus::Paused
    );

    app.schedule.config.enabled = true;
    app.schedule.backend = None;
    assert_eq!(
        idle_schedule_status(&app.schedule),
        IdleScheduleStatus::Enabled
    );

    app.schedule.backend = Some(BackendStatus {
        backend: SchedulerBackendKind::SystemdUser,
        installed: true,
        active: false,
        detail: "enabled but timer is inactive".into(),
    });
    assert_eq!(
        idle_schedule_status(&app.schedule),
        IdleScheduleStatus::Inactive
    );
    let _ = view(&app);

    app.schedule.backend = Some(BackendStatus {
        backend: SchedulerBackendKind::SystemdUser,
        installed: true,
        active: true,
        detail: "active".into(),
    });
    assert_eq!(
        idle_schedule_status(&app.schedule),
        IdleScheduleStatus::Active
    );
}

#[test]
fn run_now_error_invalidates_smart_scan_and_preserves_error() {
    use crate::core::types::{ModuleCategory, RetentionMode, RiskLevel, ScanItem, ScanReport};

    let mut app = make_test_app();
    let report = ScanReport {
        module_id: "tmp".into(),
        module_name: "Temp".into(),
        module_description: "desc".into(),
        category: ModuleCategory::default(),
        retention_mode: RetentionMode::default(),
        risk_level: RiskLevel::Safe,
        requires_root: false,
        available: true,
        unavailable_reason: None,
        items: vec![ScanItem::new("item-1", "Stale file", "desc", 2048)],
        warnings: vec![],
    };
    app.selection = TieredSelection::from_reports(vec![report]);
    assert_eq!(
        app.selection
            .get(CleanTier::Basic)
            .summary()
            .selected_item_count,
        1
    );

    let old_cancel = CancelToken::new();
    app.phase = AppPhase::Scanning;
    app.scan_id = 7;
    app.active_scan_cancel = Some(old_cancel.clone());
    app.schedule.is_running_now = true;

    let _ = app.update(Message::Schedule(ScheduleMessage::RunNowFinished(Err(
        "history write failed".into(),
    ))));
    assert!(
        app.schedule
            .last_error
            .as_deref()
            .is_some_and(|e| e.contains("history write failed"))
    );
    assert_eq!(
        app.selection
            .get(CleanTier::Basic)
            .summary()
            .selected_item_count,
        0
    );
    assert!(old_cancel.is_cancelled());
    assert!(app.scan_id > 7);
    assert_eq!(app.phase, AppPhase::Scanning);

    // When close_after_save is pending, invalidate selection without starting a new scan.
    let closing_cancel = CancelToken::new();
    app.phase = AppPhase::Scanning;
    app.active_scan_cancel = Some(closing_cancel.clone());
    app.schedule.close_after_save = true;
    app.schedule.is_running_now = true;
    let _ = app.update(Message::Schedule(ScheduleMessage::RunNowFinished(Err(
        "history write failed again".into(),
    ))));
    assert!(closing_cancel.is_cancelled());
    assert_eq!(app.phase, AppPhase::Idle);
    assert!(app.active_scan_cancel.is_none());
    assert!(
        app.schedule
            .last_error
            .as_deref()
            .is_some_and(|e| e.contains("history write failed again"))
    );
}

#[test]
fn retry_save_replays_edits_onto_reloaded_config_so_profile_selection_is_not_dropped() {
    let mut app = make_test_app();
    let original_last_run = Utc::now();
    let initial = ScheduleConfig {
        enabled: true,
        profile: ScheduleProfile::Safe,
        time: TimeOfDay::new(3, 0).unwrap(),
        last_scheduled_run_at: Some(original_last_run),
        ..ScheduleConfig::default()
    };
    let _ = app.update(Message::Schedule(ScheduleMessage::Loaded(Ok(
        sample_status(initial.clone(), vec![]),
    ))));

    // 1. Hour adjustment fails while profile is Safe.
    let _ = app.update(Message::Schedule(ScheduleMessage::AdjustHour(1)));
    let rev1 = app.schedule.save_revision;
    let _ = app.update(Message::Schedule(ScheduleMessage::Saved {
        revision: rev1,
        result: Err("backend error".into()),
    }));
    assert_eq!(app.schedule.config.profile, ScheduleProfile::Safe);
    assert_eq!(app.schedule.config.time.hour, 3);
    assert_eq!(
        app.schedule.pending_retry_edits,
        Some(vec![ScheduleEdit::AdjustHour(1)])
    );

    // 2. CLI changes profile to Complete; reload brings in Complete while keeping retry edits.
    let cli_complete = ScheduleConfig {
        profile: ScheduleProfile::Complete,
        ..initial
    };
    let _ = app.update(Message::Navigate(NavPage::BasicClean));
    let _ = app.update(Message::Navigate(NavPage::ScheduledClean));
    let _ = app.update(Message::Schedule(ScheduleMessage::Loaded(Ok(
        sample_status(cli_complete.clone(), vec![]),
    ))));
    assert_eq!(app.schedule.config.profile, ScheduleProfile::Complete);
    assert_eq!(
        app.schedule.config.last_scheduled_run_at,
        Some(original_last_run)
    );

    // 3. RetrySave replays AdjustHour(1) onto Complete and reanchors last_scheduled_run_at.
    let _ = app.update(Message::Schedule(ScheduleMessage::RetrySave));
    let retry_rev = app.schedule.save_revision;
    assert_eq!(app.schedule.config.profile, ScheduleProfile::Complete);
    assert_eq!(app.schedule.config.time.hour, 4);
    assert!(app.schedule.config.last_scheduled_run_at.is_none());

    // 4. Before RetrySave finishes, user selects Safe -> MUST queue SetProfile(Safe).
    let _ = app.update(Message::Schedule(ScheduleMessage::SetProfile(
        ScheduleProfile::Safe,
    )));
    let safe_rev = app.schedule.save_revision;
    assert_eq!(app.schedule.config.profile, ScheduleProfile::Safe);
    assert!(app.schedule.pending_save);
    assert_eq!(
        app.schedule.queued_edits,
        vec![ScheduleEdit::SetProfile(ScheduleProfile::Safe)]
    );

    // Complete retry save (Complete @ 04:00), then coalesced save (Safe @ 04:00).
    let after_retry = ScheduleConfig {
        time: TimeOfDay::new(4, 0).unwrap(),
        last_scheduled_run_at: None,
        ..cli_complete
    };
    let _ = app.update(Message::Schedule(ScheduleMessage::Saved {
        revision: retry_rev,
        result: Ok(sample_status(after_retry.clone(), vec![])),
    }));
    assert!(app.schedule.save_in_flight);
    let after_safe = ScheduleConfig {
        profile: ScheduleProfile::Safe,
        ..after_retry
    };
    let _ = app.update(Message::Schedule(ScheduleMessage::Saved {
        revision: safe_rev,
        result: Ok(sample_status(after_safe, vec![])),
    }));
    assert_eq!(app.schedule.save_status, ScheduleSaveStatus::Saved);
    assert_eq!(app.schedule.config.profile, ScheduleProfile::Safe);
    assert_eq!(app.schedule.config.time.hour, 4);
}

#[test]
fn failed_save_recovery_persists_across_run_now_and_clear_history() {
    use crate::gui::views::scheduled::view;

    let mut app = make_test_app();
    let initial = ScheduleConfig {
        enabled: true,
        profile: ScheduleProfile::Safe,
        ..ScheduleConfig::default()
    };
    let _ = app.update(Message::Schedule(ScheduleMessage::Loaded(Ok(
        sample_status(
            initial.clone(),
            vec![sample_entry("run-1", RunOutcome::Success, 1024, vec![])],
        ),
    ))));

    // Induce a save failure so save_status = Error and pending_retry_edits is populated.
    let _ = app.update(Message::Schedule(ScheduleMessage::SetProfile(
        ScheduleProfile::Complete,
    )));
    let failed_rev = app.schedule.save_revision;
    let _ = app.update(Message::Schedule(ScheduleMessage::Saved {
        revision: failed_rev,
        result: Err("backend locked".into()),
    }));
    assert_eq!(
        app.schedule.save_status,
        ScheduleSaveStatus::Error("backend locked".into())
    );
    assert_eq!(
        app.schedule.pending_retry_edits,
        Some(vec![ScheduleEdit::SetProfile(ScheduleProfile::Complete)])
    );
    assert_eq!(app.schedule.last_error.as_deref(), Some("backend locked"));

    // Run Now starting and succeeding keeps save error recovery visible.
    let _ = app.update(Message::Schedule(ScheduleMessage::RunNow));
    assert!(app.schedule.is_running_now);
    assert_eq!(
        app.schedule.save_status,
        ScheduleSaveStatus::Error("backend locked".into())
    );
    assert_eq!(app.schedule.last_error.as_deref(), Some("backend locked"));
    assert!(app.schedule.pending_retry_edits.is_some());

    let run_entry = sample_entry("run-2", RunOutcome::Success, 2048, vec![]);
    let _ = app.update(Message::Schedule(ScheduleMessage::RunNowFinished(Ok(
        ScheduledRunResult::Executed {
            entry: run_entry,
            dry_run: false,
            reports: vec![],
        },
    ))));
    assert_eq!(
        app.schedule.save_status,
        ScheduleSaveStatus::Error("backend locked".into())
    );
    assert_eq!(app.schedule.last_error.as_deref(), Some("backend locked"));
    assert!(app.schedule.pending_retry_edits.is_some());
    let _ = view(&app);

    // Clear History succeeding keeps save error recovery visible.
    let _ = app.update(Message::Schedule(ScheduleMessage::ClearHistory));
    let _ = app.update(Message::Schedule(ScheduleMessage::HistoryCleared(Ok(()))));
    assert!(app.schedule.history.is_empty());
    assert_eq!(
        app.schedule.save_status,
        ScheduleSaveStatus::Error("backend locked".into())
    );
    assert_eq!(app.schedule.last_error.as_deref(), Some("backend locked"));
    assert!(app.schedule.pending_retry_edits.is_some());

    // An unrelated Run Now failure shows separately without erasing save_status or retry edits.
    let _ = app.update(Message::Schedule(ScheduleMessage::RunNowFinished(Err(
        "lock held".into(),
    ))));
    assert!(
        app.schedule
            .last_error
            .as_deref()
            .is_some_and(|e| e.contains("lock held"))
    );
    assert_eq!(
        app.schedule.save_status,
        ScheduleSaveStatus::Error("backend locked".into())
    );
    assert!(app.schedule.pending_retry_edits.is_some());
    let _ = view(&app);

    // Dismissing the operation error restores last_error to the pending save error without dropping retries.
    let _ = app.update(Message::Schedule(ScheduleMessage::DismissOperationError));
    assert_eq!(app.schedule.last_error.as_deref(), Some("backend locked"));
    assert_eq!(
        app.schedule.save_status,
        ScheduleSaveStatus::Error("backend locked".into())
    );
    assert!(app.schedule.pending_retry_edits.is_some());

    // RetrySave recovers cleanly and clears all save-error state.
    let _ = app.update(Message::Schedule(ScheduleMessage::RetrySave));
    let retry_rev = app.schedule.save_revision;
    let _ = app.update(Message::Schedule(ScheduleMessage::Saved {
        revision: retry_rev,
        result: Ok(sample_status(app.schedule.config.clone(), vec![])),
    }));
    assert_eq!(app.schedule.save_status, ScheduleSaveStatus::Saved);
    assert!(app.schedule.last_error.is_none());
    assert!(app.schedule.pending_retry_edits.is_none());
}
