use bit_janitor::core::Engine;
use bit_janitor::core::cancel::CancelToken;
use bit_janitor::core::command::HostPlatform;
use bit_janitor::core::platform::HostCapabilities;
use bit_janitor::core::schedule::ScheduleFrequency;
use bit_janitor::core::selection::{CleanTier, TieredSelection};
use bit_janitor::core::sys::VolumeInfo;
use bit_janitor::core::types::{ModuleCategory, RetentionMode, RiskLevel, ScanItem, ScanReport};
use bit_janitor::gui::app::{
    AnalyzerState, App, AppPhase, DiskMeasurement, LogCategory, LogFilter, Message, NavPage,
    ScanOutcome, ScanTaskResult, ScheduleMessage, ScheduleSaveStatus, ScheduleUiState,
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
        active_page: NavPage::BasicClean,
        phase: AppPhase::Scanning,
        disk_usage: None,
        volume_info: VolumeInfo::default(),
        selection: TieredSelection::empty(),
        disk_measurement: DiskMeasurement::default(),
        keep_generations: 5,
        older_than_days: None,
        confirm_clean: None,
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
        analyzer: AnalyzerState::default(),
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
    assert_eq!(
        app.selection.get(CleanTier::Basic).summary().selected_bytes,
        2048
    );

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
    let _ = app.update(Message::OpenCleanModal(CleanTier::Basic));
    assert_eq!(app.confirm_clean, Some(CleanTier::Basic));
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
    assert_eq!(app.confirm_clean, Some(CleanTier::Basic));
    // Second Escape closes confirm modal
    let _ = app.update(Message::Event(esc));
    assert_eq!(app.confirm_clean, None);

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

#[test]
fn gui_disk_analyzer_state_navigation_metric_toggle_and_cancellation_contract() {
    use bit_janitor::core::analyzer::{
        AnalyzeProgress, AnalyzerConfig, NodeId, SizeMetric, analyze_path_quiet,
    };
    use bit_janitor::gui::app::{AnalyzeTaskResult, AnalyzerEntryFilter, AnalyzerPhase};

    let dir = tempfile::tempdir().expect("tempdir");
    let target_dir = dir.path().join("workspace/target");
    std::fs::create_dir_all(&target_dir).expect("mkdir workspace/target");
    std::fs::write(target_dir.join("artifact.bin"), vec![b'x'; 16_384]).expect("write artifact");
    let src_dir = dir.path().join("workspace/src");
    std::fs::create_dir_all(&src_dir).expect("mkdir workspace/src");
    std::fs::write(src_dir.join("main.rs"), vec![b'y'; 1_024]).expect("write main.rs");
    std::fs::write(dir.path().join("notes.txt"), vec![b'z'; 512]).expect("write notes.txt");

    let report = Arc::new(
        analyze_path_quiet(
            &AnalyzerConfig::new(dir.path()).with_metric(SizeMetric::Allocated),
            &CancelToken::new(),
        )
        .expect("analyze fixture"),
    );

    let mut app = App {
        engine: Arc::new(Engine::for_capabilities(&HostCapabilities::nixos())),
        capabilities: HostCapabilities::nixos(),
        home_dir: Some(PathBuf::from("/home/alice")),
        active_page: NavPage::BasicClean,
        phase: AppPhase::Idle,
        disk_usage: None,
        volume_info: VolumeInfo::default(),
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
        status_message: "Ready.".into(),
        anim_phase: 0.0,
        last_frame: None,
        analyzer: AnalyzerState::for_home(Some(Path::new("/home/alice"))),
        schedule: ScheduleUiState::for_test(),
    };

    // 1. Default AnalyzerState & navigation to NavPage::DiskAnalyzer
    assert!(app.analyzer.one_file_system);
    assert_eq!(app.analyzer.metric, SizeMetric::Allocated);
    assert_eq!(app.analyzer.phase, AnalyzerPhase::Idle);
    assert_eq!(app.analyzer.current_node, NodeId::ROOT);
    assert_eq!(app.analyzer.entry_filter, AnalyzerEntryFilter::All);
    assert_eq!(app.analyzer.target_input, "/home/alice");

    let _ = app.update(Message::Navigate(NavPage::DiskAnalyzer));
    assert_eq!(app.active_page, NavPage::DiskAnalyzer);

    // 2. Loading an Arc<AnalysisReport> with stale run_id protection
    let active_token = CancelToken::new();
    app.analyzer.phase = AnalyzerPhase::Running;
    app.analyzer.run_id = 3;
    app.analyzer.active_cancel = Some(active_token);

    let progress = AnalyzeProgress {
        scanned_files: 3,
        scanned_dirs: 3,
        scanned_allocated_bytes: report.summary.allocated_bytes,
        scanned_apparent_bytes: report.summary.apparent_bytes,
        unreadable_entries: 0,
        current_path: dir.path().to_path_buf(),
    };
    let _ = app.update(Message::AnalyzerProgress(2, progress.clone()));
    assert!(app.analyzer.progress.is_none());
    let _ = app.update(Message::AnalyzerFinished(
        2,
        AnalyzeTaskResult::Failed("stale run".into()),
    ));
    assert_eq!(app.analyzer.phase, AnalyzerPhase::Running);
    assert!(app.analyzer.last_error.is_none());

    let _ = app.update(Message::AnalyzerProgress(3, progress));
    assert_eq!(app.analyzer.progress.as_ref().unwrap().scanned_files, 3);

    let _ = app.update(Message::AnalyzerFinished(
        3,
        AnalyzeTaskResult::Completed(Arc::clone(&report)),
    ));
    assert_eq!(app.analyzer.phase, AnalyzerPhase::Idle);
    assert!(app.analyzer.active_cancel.is_none());
    assert!(app.analyzer.progress.is_none());
    assert_eq!(app.analyzer.current_node, NodeId::ROOT);
    assert!(!app.analyzer.can_navigate_up());
    assert!(app.analyzer.report.is_some());

    // 3. Multi-level drill-down, non-directory rejection, step-up, and breadcrumb jump
    let workspace_id = report
        .tree
        .children_sorted(NodeId::ROOT, SizeMetric::Apparent)
        .into_iter()
        .find(|n| n.name == "workspace")
        .expect("workspace node")
        .id;
    let target_id = report
        .tree
        .children_sorted(workspace_id, SizeMetric::Apparent)
        .into_iter()
        .find(|n| n.name == "target")
        .expect("target node")
        .id;
    let notes_file_id = report
        .tree
        .children_sorted(NodeId::ROOT, SizeMetric::Apparent)
        .into_iter()
        .find(|n| n.name == "notes.txt")
        .expect("notes.txt file node")
        .id;

    let _ = app.update(Message::AnalyzerSelectNode(workspace_id));
    assert_eq!(app.analyzer.current_node, workspace_id);
    assert!(app.analyzer.can_navigate_up());
    assert_eq!(
        app.analyzer.focused_node().unwrap().name.as_str(),
        "workspace"
    );
    assert_eq!(
        report.tree.breadcrumbs(app.analyzer.current_node),
        vec![NodeId::ROOT, workspace_id]
    );

    let _ = app.update(Message::AnalyzerSelectNode(target_id));
    assert_eq!(app.analyzer.current_node, target_id);
    assert_eq!(
        report.tree.breadcrumbs(app.analyzer.current_node),
        vec![NodeId::ROOT, workspace_id, target_id]
    );

    // Selecting a regular file or invalid NodeId leaves focus unchanged
    let _ = app.update(Message::AnalyzerSelectNode(notes_file_id));
    assert_eq!(app.analyzer.current_node, target_id);
    let _ = app.update(Message::AnalyzerSelectNode(NodeId(99_999)));
    assert_eq!(app.analyzer.current_node, target_id);

    // Step up moves target -> workspace; breadcrumb click jumps directly to root
    let _ = app.update(Message::AnalyzerNavigateUp);
    assert_eq!(app.analyzer.current_node, workspace_id);
    let _ = app.update(Message::AnalyzerSelectNode(NodeId::ROOT));
    assert_eq!(app.analyzer.current_node, NodeId::ROOT);
    assert!(!app.analyzer.can_navigate_up());

    // 4. Toggling Allocated <-> Apparent (and entry filter) without re-scanning
    let run_id_before = app.analyzer.run_id;
    let loaded_ptr = Arc::clone(app.analyzer.report.as_ref().unwrap());

    let _ = app.update(Message::AnalyzerSetMetric(SizeMetric::Apparent));
    assert_eq!(app.analyzer.metric, SizeMetric::Apparent);
    assert_eq!(app.analyzer.phase, AnalyzerPhase::Idle);
    assert!(app.analyzer.active_cancel.is_none());
    assert_eq!(app.analyzer.run_id, run_id_before);
    assert!(Arc::ptr_eq(
        app.analyzer.report.as_ref().unwrap(),
        &loaded_ptr
    ));

    let _ = app.update(Message::AnalyzerSetMetric(SizeMetric::Allocated));
    assert_eq!(app.analyzer.metric, SizeMetric::Allocated);
    assert_eq!(app.analyzer.phase, AnalyzerPhase::Idle);
    assert_eq!(app.analyzer.run_id, run_id_before);
    assert!(Arc::ptr_eq(
        app.analyzer.report.as_ref().unwrap(),
        &loaded_ptr
    ));

    let _ = app.update(Message::AnalyzerSetEntryFilter(
        AnalyzerEntryFilter::DirectoriesOnly,
    ));
    assert_eq!(
        app.analyzer.entry_filter,
        AnalyzerEntryFilter::DirectoriesOnly
    );
    assert_eq!(app.analyzer.run_id, run_id_before);

    // 5. Cancelling an active analyzer run on CancelAnalyze, CloseRequested (Idle & Scanning), ForceClose, and Drop
    let cancel_explicit = CancelToken::new();
    app.analyzer.phase = AnalyzerPhase::Running;
    app.analyzer.active_cancel = Some(cancel_explicit.clone());
    let _ = app.update(Message::CancelAnalyze);
    assert!(cancel_explicit.is_cancelled());
    assert_eq!(app.analyzer.phase, AnalyzerPhase::Idle);
    assert!(app.analyzer.active_cancel.is_none());

    let cancel_close_idle = CancelToken::new();
    app.phase = AppPhase::Idle;
    app.analyzer.phase = AnalyzerPhase::Running;
    app.analyzer.active_cancel = Some(cancel_close_idle.clone());
    let _ = app.update(Message::CloseRequested(iced::window::Id::unique()));
    assert!(cancel_close_idle.is_cancelled());
    assert_eq!(app.analyzer.phase, AnalyzerPhase::Idle);

    let cancel_scan = CancelToken::new();
    let cancel_close_scanning = CancelToken::new();
    app.phase = AppPhase::Scanning;
    app.active_scan_cancel = Some(cancel_scan.clone());
    app.analyzer.phase = AnalyzerPhase::Running;
    app.analyzer.active_cancel = Some(cancel_close_scanning.clone());
    let _ = app.update(Message::CloseRequested(iced::window::Id::unique()));
    assert!(cancel_scan.is_cancelled());
    assert!(cancel_close_scanning.is_cancelled());
    assert_eq!(app.analyzer.phase, AnalyzerPhase::Idle);

    let cancel_force = CancelToken::new();
    app.phase = AppPhase::Cleaning;
    app.analyzer.phase = AnalyzerPhase::Running;
    app.analyzer.active_cancel = Some(cancel_force.clone());
    let _ = app.update(Message::ForceClose);
    assert!(cancel_force.is_cancelled());

    let cancel_drop = CancelToken::new();
    app.analyzer.phase = AnalyzerPhase::Running;
    app.analyzer.active_cancel = Some(cancel_drop.clone());
    drop(app);
    assert!(cancel_drop.is_cancelled());
}
