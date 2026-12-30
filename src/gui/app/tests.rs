use super::analyzer::{reveal_command_spec, run_reveal_command};
use super::*;
use crate::core::analyzer::{
    AnalyzeProgress, AnalyzerConfig, NodeId, SizeMetric, analyze_path_quiet,
};
use crate::core::cancel::CancelToken;
use crate::core::command::HostPlatform;
use crate::gui::state::{MAX_EXECUTION_LOGS, MAX_VISIBLE_ENTRIES};
use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;
use tempfile::TempDir;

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

#[test]
fn analyzer_navigation_defaults_and_target_validation() {
    let (mut app, _initial_task) = App::boot();
    app.home_dir = Some(PathBuf::from("/home/alice"));
    app.analyzer = AnalyzerState::for_home(app.home_dir.as_deref());

    assert!(app.analyzer.one_file_system);
    assert_eq!(app.analyzer.metric, SizeMetric::Allocated);
    assert_eq!(app.analyzer.target_input, "/home/alice");

    let _ = app.update(Message::Navigate(NavPage::DiskAnalyzer));
    assert_eq!(app.active_page, NavPage::DiskAnalyzer);

    // Tilde expansion works against home_dir and strips extra leading slashes safely
    let _ = app.update(Message::AnalyzerTargetChanged("~/Projects".into()));
    assert_eq!(
        app.analyzer.resolve_target_path(app.home_dir.as_deref()),
        Ok(PathBuf::from("/home/alice/Projects"))
    );
    let _ = app.update(Message::AnalyzerTargetChanged("~//etc".into()));
    assert_eq!(
        app.analyzer.resolve_target_path(app.home_dir.as_deref()),
        Ok(PathBuf::from("/home/alice/etc"))
    );
    let _ = app.update(Message::AnalyzerTargetChanged("~///".into()));
    assert_eq!(
        app.analyzer.resolve_target_path(app.home_dir.as_deref()),
        Ok(PathBuf::from("/home/alice"))
    );

    // Empty input fails loudly without spawning a scan
    let _ = app.update(Message::AnalyzerTargetChanged("   ".into()));
    let _ = app.update(Message::StartAnalyze);
    assert!(!app.analyzer.is_running());
    assert!(app.analyzer.last_error.is_some());

    // Tilde without home_dir fails loudly instead of falling back silently
    let _ = app.update(Message::AnalyzerTargetChanged("~".into()));
    assert!(app.analyzer.resolve_target_path(None).is_err());

    // Preset selection updates target_input and initiates analysis
    let tmp = TempDir::new().expect("tempdir");
    let _ = app.update(Message::AnalyzerSelectPreset(tmp.path().to_path_buf()));
    assert_eq!(
        app.analyzer.target_input,
        tmp.path().to_string_lossy().as_ref()
    );
    assert!(app.analyzer.is_running());
    assert!(app.analyzer.active_cancel.is_some());
    assert!(app.has_background_activity());
    app.cancel_active_analyze();
}

#[test]
fn analyzer_progress_completion_stale_run_id_and_instant_drilldown() {
    let tmp = TempDir::new().expect("tempdir");
    let build_dir = tmp.path().join("target");
    fs::create_dir(&build_dir).expect("mkdir target");
    fs::write(build_dir.join("artifact.bin"), vec![1u8; 4096]).expect("write artifact");
    fs::write(tmp.path().join("readme.txt"), b"hello").expect("write readme");

    let report = Arc::new(
        analyze_path_quiet(&AnalyzerConfig::new(tmp.path()), &CancelToken::new())
            .expect("analyze fixture"),
    );

    let (mut app, _initial_task) = App::boot();
    app.analyzer.phase = AnalyzerPhase::Running;
    app.analyzer.run_id = 7;

    let sample_progress = AnalyzeProgress {
        scanned_files: 12,
        scanned_dirs: 3,
        scanned_allocated_bytes: 8192,
        scanned_apparent_bytes: 4096,
        unreadable_entries: 0,
        current_path: tmp.path().to_path_buf(),
    };

    // Stale run_id progress and completions are ignored
    let _ = app.update(Message::AnalyzerProgress(6, sample_progress.clone()));
    assert!(app.analyzer.progress.is_none());
    let _ = app.update(Message::AnalyzerFinished(
        6,
        AnalyzeTaskResult::Failed("stale error".into()),
    ));
    assert!(app.analyzer.is_running());
    assert!(app.analyzer.last_error.is_none());

    // Matching progress updates live counters
    let _ = app.update(Message::AnalyzerProgress(7, sample_progress));
    assert_eq!(app.analyzer.progress.as_ref().unwrap().scanned_files, 12);

    // Matching completion stores report and resets to Idle at root
    let _ = app.update(Message::AnalyzerFinished(
        7,
        AnalyzeTaskResult::Completed(Arc::clone(&report)),
    ));
    assert!(!app.analyzer.is_running());
    assert!(app.analyzer.progress.is_none());
    assert_eq!(app.analyzer.current_node, NodeId::ROOT);

    // Drill down into directory child without triggering a re-scan
    let dir_child = report
        .tree
        .children_sorted(NodeId::ROOT, SizeMetric::Apparent)
        .into_iter()
        .find(|node| node.is_dir())
        .expect("target dir child");
    let file_child = report
        .tree
        .children_sorted(NodeId::ROOT, SizeMetric::Apparent)
        .into_iter()
        .find(|node| !node.is_dir())
        .expect("readme file child");

    let run_id_before = app.analyzer.run_id;
    let _ = app.update(Message::AnalyzerSelectNode(dir_child.id));
    assert_eq!(app.analyzer.current_node, dir_child.id);
    assert!(app.analyzer.can_navigate_up());

    // Selecting a regular file or out-of-bounds node leaves focus unchanged
    let _ = app.update(Message::AnalyzerSelectNode(file_child.id));
    assert_eq!(app.analyzer.current_node, dir_child.id);
    let _ = app.update(Message::AnalyzerSelectNode(NodeId(9999)));
    assert_eq!(app.analyzer.current_node, dir_child.id);

    // Navigate up returns to root
    let _ = app.update(Message::AnalyzerNavigateUp);
    assert_eq!(app.analyzer.current_node, NodeId::ROOT);
    assert!(!app.analyzer.can_navigate_up());

    // Metric, entry filter, and same-FS toggles never trigger a re-scan
    let _ = app.update(Message::AnalyzerSetMetric(SizeMetric::Apparent));
    assert_eq!(app.analyzer.metric, SizeMetric::Apparent);
    let _ = app.update(Message::AnalyzerSetEntryFilter(
        AnalyzerEntryFilter::DirectoriesOnly,
    ));
    assert_eq!(
        app.analyzer.entry_filter,
        AnalyzerEntryFilter::DirectoriesOnly
    );
    let _ = app.update(Message::AnalyzerToggleOneFs(false));
    assert!(!app.analyzer.one_file_system);
    assert_eq!(app.analyzer.run_id, run_id_before);
    assert!(!app.analyzer.is_running());
}

#[test]
fn analyzer_cancellation_on_cancel_close_force_close_and_drop() {
    let (mut app, _initial_task) = App::boot();

    // Explicit CancelAnalyze
    let token = CancelToken::new();
    app.analyzer.phase = AnalyzerPhase::Running;
    app.analyzer.active_cancel = Some(token.clone());
    let _ = app.update(Message::CancelAnalyze);
    assert!(token.is_cancelled());
    assert!(!app.analyzer.is_running());
    assert!(app.analyzer.feedback_notice.is_some());

    // CloseRequested while cleaner Idle still cancels active analyzer
    let idle_close_token = CancelToken::new();
    app.phase = AppPhase::Idle;
    app.analyzer.phase = AnalyzerPhase::Running;
    app.analyzer.active_cancel = Some(idle_close_token.clone());
    let _ = app.update(Message::CloseRequested(window::Id::unique()));
    assert!(idle_close_token.is_cancelled());

    // ForceClose cancels both active scan and active analyzer
    let force_token = CancelToken::new();
    app.analyzer.phase = AnalyzerPhase::Running;
    app.analyzer.active_cancel = Some(force_token.clone());
    let _ = app.update(Message::ForceClose);
    assert!(force_token.is_cancelled());

    // Dropping App cancels active analyzer token
    let drop_token = CancelToken::new();
    {
        let (mut drop_app, _t) = App::boot();
        drop_app.analyzer.phase = AnalyzerPhase::Running;
        drop_app.analyzer.active_cancel = Some(drop_token.clone());
    }
    assert!(drop_token.is_cancelled());
}

#[test]
fn analyzer_copy_path_invalid_reveal_and_command_spec_safety() {
    let tmp = TempDir::new().expect("tempdir");
    let nested_file = tmp.path().join("archive.tar.gz");
    let app_bundle = tmp.path().join("Demo.app");
    let sub_dir = tmp.path().join("folder");
    fs::write(&nested_file, b"archive").expect("write file");
    fs::create_dir(&app_bundle).expect("mkdir Demo.app");
    fs::create_dir(&sub_dir).expect("mkdir folder");

    let (mut app, _initial_task) = App::boot();
    app.home_dir = Some(tmp.path().to_path_buf());

    // CopyPath sets a user-visible feedback notice
    let _ = app.update(Message::AnalyzerCopyPath(nested_file.clone()));
    assert!(
        app.analyzer
            .feedback_notice
            .as_deref()
            .is_some_and(|msg| msg.contains("~/archive.tar.gz"))
    );
    let _ = app.update(Message::AnalyzerDismissNotice);
    assert!(app.analyzer.feedback_notice.is_none());

    // Reveal on nonexistent path reports a clear error (never silently swallowed)
    let missing = tmp.path().join("does-not-exist");
    let _ = app.update(Message::AnalyzerRevealPath(missing.clone()));
    assert!(app.analyzer.last_error.is_some());
    assert!(app.analyzer.feedback_notice.is_none());
    assert!(
        app.execution_logs
            .iter()
            .any(|entry| entry.category == LogCategory::Error
                && entry.message.contains("[analyzer]"))
    );

    // Dismiss clears both feedback_notice and last_error
    app.analyzer.feedback_notice = Some("Copied".into());
    let _ = app.update(Message::AnalyzerDismissNotice);
    assert!(app.analyzer.last_error.is_none());
    assert!(app.analyzer.feedback_notice.is_none());

    // macOS ALWAYS uses `open -R` for directories, `.app` bundles, and files so bundles never launch
    for target in [&sub_dir, &app_bundle, &nested_file] {
        let (program, args) =
            reveal_command_spec(target, HostPlatform::MacOs).expect("macOS reveal spec");
        assert_eq!(program, "open");
        assert_eq!(args.len(), 2);
        assert_eq!(args[0], "-R");
        assert_eq!(args[1], target.as_os_str());
    }

    // Linux opens directories directly and reveals files via their parent directory
    let (dir_prog, dir_args) =
        reveal_command_spec(&sub_dir, HostPlatform::Linux).expect("Linux dir spec");
    assert_eq!(dir_prog, "xdg-open");
    assert_eq!(dir_args, vec![sub_dir.as_os_str().to_os_string()]);

    let (file_prog, file_args) =
        reveal_command_spec(&nested_file, HostPlatform::Linux).expect("Linux file spec");
    assert_eq!(file_prog, "xdg-open");
    assert_eq!(file_args, vec![tmp.path().as_os_str().to_os_string()]);

    assert!(reveal_command_spec(&missing, HostPlatform::MacOs).is_err());
    assert!(reveal_command_spec(&missing, HostPlatform::Linux).is_err());
}

#[test]
fn analyzer_reveal_command_reports_nonzero_exit_and_updates_state() {
    use std::ffi::OsString;

    let ok_args = [OsString::from("-c"), OsString::from("exit 0")];
    assert!(run_reveal_command("/bin/sh", &ok_args).is_ok());

    let fail_args = [
        OsString::from("-c"),
        OsString::from("echo 'opener failed' >&2; exit 2"),
    ];
    let err = run_reveal_command("/bin/sh", &fail_args)
        .expect_err("non-zero opener exit status must fail");
    assert!(err.contains("exited unsuccessfully"));
    assert!(err.contains("opener failed"));

    let (mut app, _initial_task) = App::boot();
    let target = PathBuf::from("/tmp/example");
    app.analyzer.feedback_notice = Some("previous".into());

    // Failure clears feedback_notice, populates last_error, and logs the error.
    let gen1 = app.analyzer.bump_feedback_generation();
    let _ = app.update(Message::AnalyzerRevealFinished(
        gen1,
        target.clone(),
        Err(err.clone()),
    ));
    assert_eq!(app.analyzer.last_error.as_deref(), Some(err.as_str()));
    assert!(app.analyzer.feedback_notice.is_none());
    assert!(
        app.execution_logs
            .iter()
            .any(|entry| entry.category == LogCategory::Error && entry.message.contains(&err))
    );

    // Success clears last_error and reports the opened path.
    let gen2 = app.analyzer.bump_feedback_generation();
    let _ = app.update(Message::AnalyzerRevealFinished(gen2, target, Ok(())));
    assert!(app.analyzer.last_error.is_none());
    assert!(
        app.analyzer
            .feedback_notice
            .as_deref()
            .is_some_and(|msg| msg.contains("Opened in file manager: /tmp/example"))
    );
}

#[test]
fn analyzer_reveal_ignores_stale_completions_after_feedback_updates() {
    let tmp = TempDir::new().expect("tempdir");
    let canonical = fs::canonicalize(tmp.path()).expect("canonicalize tempdir");
    let existing = canonical.join("folder");
    fs::create_dir(&existing).expect("mkdir folder");

    let (mut app, _initial_task) = App::boot();
    app.home_dir = Some(canonical);

    // 1. Capture the generation token issued when a Reveal request is dispatched.
    let stale_gen = app.analyzer.bump_feedback_generation();

    // 2. Empty-target validation updates last_error and invalidates the pending Reveal token.
    let _ = app.update(Message::AnalyzerTargetChanged(String::new()));
    let _ = app.update(Message::StartAnalyze);
    let validation_err = app
        .analyzer
        .last_error
        .clone()
        .expect("empty target must set validation error");
    assert!(app.analyzer.feedback_notice.is_none());

    // 3. Stale Reveal completion must not clear the validation error.
    let _ = app.update(Message::AnalyzerRevealFinished(
        stale_gen,
        existing.clone(),
        Ok(()),
    ));
    assert_eq!(
        app.analyzer.last_error.as_deref(),
        Some(validation_err.as_str())
    );
    assert!(app.analyzer.feedback_notice.is_none());

    // 4. Current-request Reveal opener errors are still preserved while older ones stay ignored.
    let current_gen = app.analyzer.bump_feedback_generation();
    assert_ne!(current_gen, stale_gen);
    let _ = app.update(Message::AnalyzerRevealFinished(
        stale_gen,
        existing.clone(),
        Err("stale error".to_string()),
    ));
    assert_eq!(
        app.analyzer.last_error.as_deref(),
        Some(validation_err.as_str())
    );
    let _ = app.update(Message::AnalyzerRevealFinished(
        current_gen,
        existing,
        Err("opener failed".to_string()),
    ));
    assert_eq!(app.analyzer.last_error.as_deref(), Some("opener failed"));
    assert!(app.analyzer.feedback_notice.is_none());
}

#[test]
fn analyzer_view_cache_updates_on_load_drilldown_metric_switch_and_filters_zero_byte_files() {
    let tmp = TempDir::new().expect("tempdir");
    let big_dir = tmp.path().join("big_dir");
    let small_dir = tmp.path().join("small_dir");
    fs::create_dir(&big_dir).expect("mkdir big_dir");
    fs::create_dir(&small_dir).expect("mkdir small_dir");

    // 22 large files fill the global top-20 largest_files list completely
    for idx in 0..22 {
        fs::write(big_dir.join(format!("blob-{idx:02}.bin")), vec![1u8; 8192])
            .expect("write big blob");
    }
    // Smaller retained file + 0 B file inside small_dir (not in global top-20)
    let local_file = small_dir.join("local.dat");
    let zero_file = small_dir.join("empty.txt");
    fs::write(&local_file, vec![2u8; 1024]).expect("write local.dat");
    fs::write(&zero_file, []).expect("write empty.txt");

    let report = Arc::new(
        analyze_path_quiet(
            &AnalyzerConfig::new(tmp.path()).with_metric(SizeMetric::Apparent),
            &CancelToken::new(),
        )
        .expect("analyze fixture"),
    );

    let (mut app, _initial_task) = App::boot();
    app.analyzer.phase = AnalyzerPhase::Running;
    app.analyzer.run_id = 1;
    app.analyzer.metric = SizeMetric::Apparent;

    let _ = app.update(Message::AnalyzerFinished(
        1,
        AnalyzeTaskResult::Completed(Arc::clone(&report)),
    ));

    // Root cache populated: sorted children, insights, and deduplicated top-20 largest files
    assert_eq!(app.analyzer.cached_sorted_children.len(), 2);
    assert!(!app.analyzer.cached_insights.is_empty());
    assert_eq!(app.analyzer.cached_largest_files.len(), 20);
    assert!(
        app.analyzer
            .cached_largest_files
            .iter()
            .all(|f| f.size(SizeMetric::Apparent) > 0)
    );
    let unique_paths: HashSet<_> = app
        .analyzer
        .cached_largest_files
        .iter()
        .map(|f| f.path.as_path())
        .collect();
    assert_eq!(unique_paths.len(), app.analyzer.cached_largest_files.len());

    // Drill into small_dir: retained subtree file appears even though it was not in global top-20,
    // and the 0 B file is excluded from cached_largest_files
    let small_dir_id = report
        .tree
        .children_sorted(NodeId::ROOT, SizeMetric::Apparent)
        .into_iter()
        .find(|n| n.name == "small_dir")
        .expect("small_dir node")
        .id;
    let _ = app.update(Message::AnalyzerSelectNode(small_dir_id));
    assert_eq!(app.analyzer.cached_sorted_children.len(), 2);
    let canonical_local_file = fs::canonicalize(&local_file).expect("canonicalize local_file");
    let canonical_zero_file = fs::canonicalize(&zero_file).expect("canonicalize zero_file");
    assert_eq!(app.analyzer.cached_largest_files.len(), 1);
    assert_eq!(
        app.analyzer.cached_largest_files[0].path,
        canonical_local_file
    );
    assert!(
        app.analyzer
            .cached_largest_files
            .iter()
            .all(|f| f.path != canonical_zero_file)
    );

    // Metric switch recomputes caches cleanly without re-scanning
    let _ = app.update(Message::AnalyzerSetMetric(SizeMetric::Allocated));
    assert_eq!(app.analyzer.metric, SizeMetric::Allocated);
    assert_eq!(app.analyzer.cached_sorted_children.len(), 2);
    assert!(
        app.analyzer
            .cached_largest_files
            .iter()
            .all(|f| f.size(SizeMetric::Allocated) > 0)
    );

    // Navigate up returns root caches; clearing report clears all caches
    let _ = app.update(Message::AnalyzerNavigateUp);
    assert_eq!(app.analyzer.current_node, NodeId::ROOT);
    assert_eq!(app.analyzer.cached_largest_files.len(), 20);

    app.analyzer.report = None;
    app.analyzer.refresh_view_cache();
    assert!(app.analyzer.cached_insights.is_empty());
    assert!(app.analyzer.cached_sorted_children.is_empty());
    assert!(app.analyzer.cached_largest_files.is_empty());
}

#[test]
fn analyzer_pagination_increments_and_resets_on_navigation_filter_and_new_report() {
    let tmp = TempDir::new().expect("tempdir");
    let sub = tmp.path().join("child");
    fs::create_dir(&sub).expect("mkdir child");
    fs::write(sub.join("data.bin"), vec![1u8; 512]).expect("write data");

    let report = Arc::new(
        analyze_path_quiet(&AnalyzerConfig::new(tmp.path()), &CancelToken::new())
            .expect("analyze fixture"),
    );

    let (mut app, _initial_task) = App::boot();
    assert_eq!(app.analyzer.visible_entries_limit, MAX_VISIBLE_ENTRIES);

    // Load report
    app.analyzer.phase = AnalyzerPhase::Running;
    app.analyzer.run_id = 1;
    let _ = app.update(Message::AnalyzerFinished(
        1,
        AnalyzeTaskResult::Completed(Arc::clone(&report)),
    ));
    assert_eq!(app.analyzer.visible_entries_limit, MAX_VISIBLE_ENTRIES);

    // Show more increments by MAX_VISIBLE_ENTRIES
    let _ = app.update(Message::AnalyzerShowMoreEntries);
    assert_eq!(app.analyzer.visible_entries_limit, MAX_VISIBLE_ENTRIES * 2);
    let _ = app.update(Message::AnalyzerShowMoreEntries);
    assert_eq!(app.analyzer.visible_entries_limit, MAX_VISIBLE_ENTRIES * 3);

    // Changing entry filter resets pagination limit
    let _ = app.update(Message::AnalyzerSetEntryFilter(
        AnalyzerEntryFilter::DirectoriesOnly,
    ));
    assert_eq!(app.analyzer.visible_entries_limit, MAX_VISIBLE_ENTRIES);

    // Navigating into child resets pagination limit
    let child_id = app.analyzer.cached_sorted_children[0];
    let _ = app.update(Message::AnalyzerShowMoreEntries);
    assert_eq!(app.analyzer.visible_entries_limit, MAX_VISIBLE_ENTRIES * 2);
    let _ = app.update(Message::AnalyzerSelectNode(child_id));
    assert_eq!(app.analyzer.visible_entries_limit, MAX_VISIBLE_ENTRIES);

    // Navigating up resets pagination limit
    let _ = app.update(Message::AnalyzerShowMoreEntries);
    assert_eq!(app.analyzer.visible_entries_limit, MAX_VISIBLE_ENTRIES * 2);
    let _ = app.update(Message::AnalyzerNavigateUp);
    assert_eq!(app.analyzer.visible_entries_limit, MAX_VISIBLE_ENTRIES);

    // Completing a new report resets pagination limit
    let _ = app.update(Message::AnalyzerShowMoreEntries);
    assert_eq!(app.analyzer.visible_entries_limit, MAX_VISIBLE_ENTRIES * 2);
    app.analyzer.phase = AnalyzerPhase::Running;
    app.analyzer.run_id = 2;
    let _ = app.update(Message::AnalyzerFinished(
        2,
        AnalyzeTaskResult::Completed(report),
    ));
    assert_eq!(app.analyzer.visible_entries_limit, MAX_VISIBLE_ENTRIES);
}
