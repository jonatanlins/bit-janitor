use bit_janitor::core::Engine;
use bit_janitor::core::cancel::CancelToken;
use bit_janitor::core::command::HostPlatform;
use bit_janitor::core::platform::HostCapabilities;
use bit_janitor::core::schedule::ScheduleFrequency;
use bit_janitor::core::selection::CleanupSelection;
use bit_janitor::core::sys::VolumeInfo;
use bit_janitor::core::types::{ModuleCategory, RetentionMode, RiskLevel, ScanItem, ScanReport};
use bit_janitor::gui::app::{
    App, AppPhase, LogCategory, LogFilter, Message, NavPage, ScanOutcome, ScanTaskResult,
    ScheduleMessage, ScheduleSaveStatus, ScheduleUiState,
};
use bit_janitor::gui::copy;
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[test]
fn gui_app_state_transitions_and_copy_contract() {
    let mut app = App {
        engine: Arc::new(Engine::for_capabilities(&HostCapabilities::nixos())),
        capabilities: HostCapabilities::nixos(),
        home_dir: Some(PathBuf::from("/home/alice")),
        active_page: NavPage::SmartScan,
        phase: AppPhase::Scanning,
        disk_usage: None,
        volume_info: VolumeInfo::default(),
        selection: CleanupSelection::empty(),
        keep_generations: 5,
        older_than_days: None,
        show_confirm_modal: false,
        show_close_during_clean_modal: false,
        active_scan_cancel: Some(CancelToken::new()),
        scan_id: 1,
        execution_logs: Vec::new(),
        log_filter: LogFilter::All,
        last_clean_summary: None,
        last_error: None,
        banner_dismissed: false,
        status_message: "Scanning...".into(),
        anim_phase: 0.0,
        last_frame: None,
        schedule: ScheduleUiState::for_test(),
    };

    // Stale scan_id is ignored
    let _ = app.update(Message::ScanFinished(999, ScanTaskResult::Cancelled));
    assert_eq!(app.phase, AppPhase::Scanning);

    // Active scan completion transitions to Idle and populates selection
    let sample_report = ScanReport {
        module_id: "dev_caches".into(),
        module_name: "Developer & User Caches".into(),
        module_description: "desc".into(),
        category: ModuleCategory::Developer,
        retention_mode: RetentionMode::None,
        risk_level: RiskLevel::Safe,
        requires_root: false,
        available: true,
        unavailable_reason: None,
        items: vec![ScanItem {
            id: "dev_caches:nix".into(),
            title: "Nix cache".into(),
            description: String::new(),
            path: Some(PathBuf::from("/home/alice/.cache/nix")),
            size_bytes: 2048,
            size_estimated: false,
            risk_level: RiskLevel::Safe,
            selected_by_default: true,
            opt_in: None,
            requires_root: false,
        }],
        warnings: vec![],
    };
    let _ = app.update(Message::ScanFinished(
        1,
        ScanTaskResult::Completed(ScanOutcome {
            disk_usage: None,
            volume_info: VolumeInfo::default(),
            reports: vec![sample_report],
        }),
    ));
    assert_eq!(app.phase, AppPhase::Idle);
    assert_eq!(app.selection.summary().selected_bytes, 2048);

    // Retention clamps [1, 50] and restarts scan immediately
    let _ = app.update(Message::AdjustKeepGenerations(-100));
    assert_eq!(app.keep_generations, 1);
    assert_eq!(app.phase, AppPhase::Scanning);
    let _ = app.update(Message::AdjustKeepGenerations(100));
    assert_eq!(app.keep_generations, 50);
    let _ = app.update(Message::AdjustOlderThanDays(Some(30)));
    assert_eq!(app.older_than_days, Some(30));
    app.phase = AppPhase::Idle;
    app.active_scan_cancel = None;

    // Modals and Escape precedence
    let _ = app.update(Message::OpenCleanModal);
    assert!(app.show_confirm_modal);
    app.phase = AppPhase::Cleaning;
    let _ = app.update(Message::CloseRequested(iced::window::Id::unique()));
    assert!(app.show_close_during_clean_modal);

    let esc = iced::event::Event::Keyboard(iced::keyboard::Event::KeyPressed {
        key: iced::keyboard::Key::Named(iced::keyboard::key::Named::Escape),
        modified_key: iced::keyboard::Key::Named(iced::keyboard::key::Named::Escape),
        physical_key: iced::keyboard::key::Physical::Code(iced::keyboard::key::Code::Escape),
        location: iced::keyboard::Location::Standard,
        modifiers: iced::keyboard::Modifiers::empty(),
        text: None,
        repeat: false,
    });
    // First Escape closes close-during-clean modal, leaving confirm modal open
    let _ = app.update(Message::Event(esc.clone()));
    assert!(!app.show_close_during_clean_modal);
    assert!(app.show_confirm_modal);
    // Second Escape closes confirm modal
    let _ = app.update(Message::Event(esc));
    assert!(!app.show_confirm_modal);

    // CleanFinished(Err) returns to Idle and records error + log
    let _ = app.update(Message::CleanFinished(Err("boom".into())));
    assert_eq!(app.phase, AppPhase::Idle);
    assert_eq!(app.last_error.as_deref(), Some("Clean failed: boom"));
    let _ = app.update(Message::DismissBanner);
    assert!(app.banner_dismissed);

    // Log cap at 2000 entries
    for idx in 0..2010 {
        app.push_log(LogCategory::Scan, false, format!("entry {idx}"));
    }
    assert_eq!(app.execution_logs.len(), 2000);
    let _ = app.update(Message::SetLogFilter(LogFilter::Errors));
    assert_eq!(app.log_filter, LogFilter::Errors);
    let _ = app.update(Message::ClearLogs);
    assert!(app.execution_logs.is_empty());

    // Navigation & Copy helpers
    let _ = app.update(Message::Navigate(NavPage::ExecutionLogs));
    assert_eq!(app.active_page, NavPage::ExecutionLogs);
    let _ = app.update(Message::Navigate(NavPage::ScheduledClean));
    assert_eq!(app.active_page, NavPage::ScheduledClean);
    assert!(app.schedule.is_loading);
    // Edits are ignored until initial schedule load finishes
    let _ = app.update(Message::Schedule(ScheduleMessage::SetFrequency(
        ScheduleFrequency::Every2Days,
    )));
    assert_eq!(app.schedule.save_revision, 0);
    app.schedule.is_loading = false;
    let _ = app.update(Message::Schedule(ScheduleMessage::SetFrequency(
        ScheduleFrequency::Every2Days,
    )));
    assert_eq!(app.schedule.config.frequency, ScheduleFrequency::Every2Days);
    assert_eq!(app.schedule.save_revision, 1);
    assert_eq!(app.schedule.save_status, ScheduleSaveStatus::Saving);
    let _ = app.update(Message::Schedule(ScheduleMessage::ToggleEnabled(true)));
    assert!(app.schedule.config.enabled);
    assert_eq!(app.schedule.save_revision, 2);
    assert!(app.schedule.pending_save);
    assert_eq!(copy::privilege_badge(HostPlatform::Linux), "Polkit");
    assert_eq!(copy::privilege_badge(HostPlatform::MacOs), "Admin");
    assert_eq!(
        copy::shorten_home_path(
            Path::new("/home/alice/.cache/nix"),
            Some(Path::new("/home/alice"))
        ),
        "~/.cache/nix"
    );
}
