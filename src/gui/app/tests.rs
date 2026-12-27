use super::*;
use crate::core::cancel::CancelToken;
use crate::gui::state::MAX_EXECUTION_LOGS;

#[test]
fn log_entry_matches_filters_accurately() {
    let scan = LogEntry {
        timestamp: "12:00:00".into(),
        category: LogCategory::Scan,
        is_notice: false,
        message: "[scan] ok".into(),
    };
    let clean = LogEntry {
        timestamp: "12:00:01".into(),
        category: LogCategory::Clean,
        is_notice: true,
        message: "[clean] running".into(),
    };
    let err = LogEntry {
        timestamp: "12:00:02".into(),
        category: LogCategory::Error,
        is_notice: false,
        message: "[error] failed".into(),
    };

    assert!(scan.matches(LogFilter::All));
    assert!(scan.matches(LogFilter::Scan));
    assert!(!scan.matches(LogFilter::Clean));
    assert!(!scan.matches(LogFilter::Errors));

    assert!(clean.matches(LogFilter::All));
    assert!(clean.matches(LogFilter::Clean));
    assert!(!clean.matches(LogFilter::Scan));

    assert!(err.matches(LogFilter::All));
    assert!(err.matches(LogFilter::Errors));
    assert!(!err.matches(LogFilter::Clean));
}

#[test]
fn close_requested_cancels_active_scan_and_confirms_during_clean() {
    let (mut app, _initial_task) = App::boot();

    // Simulate active scan
    let scan_cancel = CancelToken::new();
    app.phase = AppPhase::Scanning;
    app.active_scan_cancel = Some(scan_cancel.clone());
    let _ = app.update(Message::CloseRequested(window::Id::unique()));
    assert!(scan_cancel.is_cancelled());
    assert!(app.active_scan_cancel.is_none());
    assert!(!app.show_close_during_clean_modal);

    // Simulate active clean -> shows confirmation modal instead of closing immediately
    app.phase = AppPhase::Cleaning;
    let _ = app.update(Message::CloseRequested(window::Id::unique()));
    assert!(app.show_close_during_clean_modal);

    let _ = app.update(Message::DismissCloseModal);
    assert!(!app.show_close_during_clean_modal);

    // ForceClose clears modal and cancels any scan token
    let force_cancel = CancelToken::new();
    app.show_close_during_clean_modal = true;
    app.active_scan_cancel = Some(force_cancel.clone());
    let _ = app.update(Message::ForceClose);
    assert!(!app.show_close_during_clean_modal);
    assert!(force_cancel.is_cancelled());
}

#[test]
fn ignores_stale_scan_completions_and_caps_execution_logs() {
    let (mut app, _initial_task) = App::boot();
    app.phase = AppPhase::Scanning;
    app.scan_id = 5;

    // Stale scan result must not clobber phase or last_error
    let _ = app.update(Message::ScanFinished(
        4,
        ScanTaskResult::Failed("stale error".into()),
    ));
    assert_eq!(app.phase, AppPhase::Scanning);
    assert!(app.last_error.is_none());

    // Matching scan_id updates state cleanly
    let _ = app.update(Message::ScanFinished(5, ScanTaskResult::Cancelled));
    assert_eq!(app.phase, AppPhase::Idle);

    // Execution log buffer stays bounded at MAX_EXECUTION_LOGS
    app.execution_logs.clear();
    for idx in 0..(MAX_EXECUTION_LOGS + 25) {
        app.push_log(LogCategory::Scan, false, format!("entry-{idx}"));
    }
    assert_eq!(app.execution_logs.len(), MAX_EXECUTION_LOGS);
    assert_eq!(app.execution_logs.first().unwrap().message, "entry-25");
    assert_eq!(
        app.execution_logs.last().unwrap().message,
        format!("entry-{}", MAX_EXECUTION_LOGS + 24)
    );
}
