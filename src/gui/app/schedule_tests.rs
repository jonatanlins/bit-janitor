use super::*;
use crate::core::platform::HostCapabilities;
use crate::core::schedule::{
    BackendStatus, EligibleModuleInfo, ModuleRunSummary, RunOutcome, ScheduleConfig,
    ScheduleFrequency, ScheduleHistoryEntry, ScheduleProfile, ScheduleStatus, ScheduleTrigger,
    ScheduledRunResult, SchedulerBackendKind, TimeOfDay, Weekday, compute_next_run,
};
use crate::core::types::{OptInKind, RiskLevel};
use chrono::{Local, Utc};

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
        selection: CleanupSelection::empty(),
        keep_generations: 5,
        older_than_days: None,
        show_confirm_modal: false,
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
    assert!(
        app.schedule
            .pending_retry_config
            .as_ref()
            .is_some_and(|c| c.enabled)
    );

    // Retry restores desired enabled=true and dispatches save
    let _ = app.update(Message::Schedule(ScheduleMessage::RetrySave));
    assert!(app.schedule.config.enabled);
    assert!(app.schedule.pending_retry_config.is_none());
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
        app.schedule
            .pending_retry_config
            .as_ref()
            .map(|c| (c.enabled, c.frequency)),
        Some((true, ScheduleFrequency::Daily))
    );
    assert_eq!(
        app.schedule.save_status,
        ScheduleSaveStatus::Error("disk full".into())
    );

    // RetrySave re-applies the failed Daily edit and persists cleanly
    let _ = app.update(Message::Schedule(ScheduleMessage::RetrySave));
    assert!(app.schedule.config.enabled);
    assert_eq!(app.schedule.config.frequency, ScheduleFrequency::Daily);
    assert!(app.schedule.pending_retry_config.is_none());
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
        app.schedule
            .pending_retry_config
            .as_ref()
            .map(|c| (c.frequency, c.profile)),
        Some((ScheduleFrequency::Monthly, ScheduleProfile::Complete))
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
    assert!(app.schedule.pending_retry_config.is_none());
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
