use super::controls::{READ_ONLY_NOTICE, collapse_breadcrumbs, primary_action_label};
use super::insights::INSIGHTS_SUBTITLE;
use super::summary::{
    EMPTY_STATE_SUBTITLE, EMPTY_STATE_TITLE, build_breakdown_slices, skipped_mounts_note,
};
use super::table::{LARGEST_FILES_SUBTITLE, omitted_footer_text};
use super::{READ_ONLY_EMPTY_CALLOUT, view};
use crate::core::analyzer::{
    AnalyzeProgress, AnalyzerConfig, AnalyzerNode, NodeId, NodeKind, SizeMetric, analyze_path_quiet,
};
use crate::core::cancel::CancelToken;
use crate::gui::app::{AnalyzerPhase, App, NavPage};
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use tempfile::TempDir;

const FORBIDDEN_DELETION_PHRASES: &[&str] = &[
    "delete",
    "remove",
    "clean up",
    "safe to",
    "consider clearing",
    "purge",
    "wipe",
    "trash",
    "free up space by",
];

#[test]
fn gui_analyzer_copy_and_insights_contain_zero_deletion_suggestions() {
    let static_copy = [
        READ_ONLY_NOTICE,
        READ_ONLY_EMPTY_CALLOUT,
        EMPTY_STATE_TITLE,
        EMPTY_STATE_SUBTITLE,
        INSIGHTS_SUBTITLE,
        LARGEST_FILES_SUBTITLE,
    ];

    for copy in static_copy {
        let lower = copy.to_ascii_lowercase();
        for forbidden in FORBIDDEN_DELETION_PHRASES {
            assert!(
                !lower.contains(forbidden),
                "GUI analyzer copy contains forbidden phrase {forbidden:?}: {copy:?}"
            );
        }
    }

    let tmp = TempDir::new().expect("tempdir");
    let deps = tmp.path().join("node_modules");
    fs::create_dir(&deps).expect("mkdir node_modules");
    fs::write(deps.join("bundle.js"), vec![0u8; 256 * 1024]).expect("write bundle");
    fs::write(tmp.path().join("notes.txt"), b"ok").expect("write notes");

    let report = analyze_path_quiet(
        &AnalyzerConfig::new(tmp.path()).with_metric(SizeMetric::Apparent),
        &CancelToken::new(),
    )
    .expect("analyze fixture");

    for insight in report.root_insights(SizeMetric::Apparent) {
        let combined = format!("{} {}", insight.title, insight.detail).to_ascii_lowercase();
        for forbidden in FORBIDDEN_DELETION_PHRASES {
            assert!(
                !combined.contains(forbidden),
                "insight contains forbidden phrase {forbidden:?}: {combined:?}"
            );
        }
    }
}

#[test]
fn collapse_breadcrumbs_preserves_short_and_collapses_deep_trails() {
    let short: Vec<NodeId> = (0..4).map(NodeId).collect();
    let (visible, collapsed) = collapse_breadcrumbs(&short);
    assert!(!collapsed);
    assert_eq!(visible, short);

    let deep: Vec<NodeId> = (0..7).map(NodeId).collect();
    let (visible_deep, collapsed_deep) = collapse_breadcrumbs(&deep);
    assert!(collapsed_deep);
    assert_eq!(
        visible_deep,
        vec![NodeId(0), NodeId(4), NodeId(5), NodeId(6)]
    );
}

#[test]
fn primary_action_label_and_conditional_notes_match_state() {
    let tmp = TempDir::new().expect("tempdir");
    fs::write(tmp.path().join("a.bin"), vec![1u8; 512]).expect("write");
    let report = Arc::new(
        analyze_path_quiet(&AnalyzerConfig::new(tmp.path()), &CancelToken::new()).expect("analyze"),
    );

    let (mut app, _initial_task) = App::boot();
    app.analyzer.target_input = tmp.path().to_string_lossy().into_owned();
    assert_eq!(primary_action_label(&app), "Analyze");

    app.analyzer.report = Some(Arc::clone(&report));
    app.analyzer.target_input = report.root_path.to_string_lossy().into_owned();
    assert_eq!(primary_action_label(&app), "Re-analyze");

    app.analyzer.target_input = "/var/log".to_string();
    assert_eq!(primary_action_label(&app), "Analyze");

    app.analyzer.phase = AnalyzerPhase::Running;
    assert_eq!(primary_action_label(&app), "Analyzing...");

    let same_fs = skipped_mounts_note(2, true);
    let cross_fs = skipped_mounts_note(2, false);
    assert!(same_fs.contains("other filesystems skipped"));
    assert!(cross_fs.contains("virtual/system mount point(s) skipped"));

    let mut node = AnalyzerNode {
        id: NodeId::ROOT,
        parent: None,
        name: "root".into(),
        path: PathBuf::from("/tmp/root"),
        kind: NodeKind::Directory,
        category: None,
        allocated_bytes: 1000,
        apparent_bytes: 1000,
        file_count: 10,
        dir_count: 2,
        direct_file_count: 10,
        omitted_file_count: 5,
        omitted_allocated_bytes: 500,
        omitted_apparent_bytes: 500,
        unreadable_count: 0,
        truncated: false,
        children: Vec::new(),
    };
    assert!(omitted_footer_text(&node, SizeMetric::Allocated).contains("smaller direct file(s)"));
    node.truncated = true;
    let truncated_footer = omitted_footer_text(&node, SizeMetric::Allocated);
    assert!(truncated_footer.contains("omitted files and overflowed subtrees"));

    for dynamic_copy in [same_fs, cross_fs, truncated_footer] {
        let lower = dynamic_copy.to_ascii_lowercase();
        for forbidden in FORBIDDEN_DELETION_PHRASES {
            assert!(
                !lower.contains(forbidden),
                "dynamic analyzer note contains forbidden phrase {forbidden:?}: {dynamic_copy:?}"
            );
        }
    }
}

#[test]
fn breakdown_data_groups_entries_beyond_top_five_into_other() {
    let tmp = TempDir::new().expect("tempdir");
    for idx in 1..=7 {
        let dir = tmp.path().join(format!("dir-{idx}"));
        fs::create_dir(&dir).expect("mkdir");
        fs::write(dir.join("data.bin"), vec![1u8; idx * 1024]).expect("write");
    }

    let report = analyze_path_quiet(
        &AnalyzerConfig::new(tmp.path()).with_metric(SizeMetric::Apparent),
        &CancelToken::new(),
    )
    .expect("analyze");

    let sorted_ids: Vec<NodeId> = report
        .tree
        .children_sorted(report.tree.root_id(), SizeMetric::Apparent)
        .into_iter()
        .map(|node| node.id)
        .collect();
    let (segments, legend) = build_breakdown_slices(
        &report,
        report.tree.root(),
        &sorted_ids,
        SizeMetric::Apparent,
    );
    assert_eq!(segments.len(), 6);
    assert_eq!(legend.len(), 6);
    assert_eq!(legend[0].label, "dir-7");
    assert_eq!(legend[5].label, "Other");

    let pct_sum: f64 = legend.iter().map(|entry| entry.share_pct).sum();
    assert!((pct_sum - 100.0).abs() < 0.01);
}

#[test]
fn analyzer_view_renders_cleanly_across_empty_scanning_and_report_states() {
    let (mut app, _initial_task) = App::boot();
    app.active_page = NavPage::DiskAnalyzer;

    // Empty state
    let _ = view(&app);

    // Scanning state with live progress
    app.analyzer.phase = AnalyzerPhase::Running;
    app.analyzer.progress = Some(AnalyzeProgress {
        scanned_files: 42,
        scanned_dirs: 5,
        scanned_allocated_bytes: 16_384,
        scanned_apparent_bytes: 12_000,
        unreadable_entries: 1,
        current_path: PathBuf::from("/tmp/example"),
    });
    let _ = view(&app);

    // Completed report state with >200 folders to exercise pagination + insights + banners
    let tmp = TempDir::new().expect("tempdir");
    let build = tmp.path().join("target");
    fs::create_dir(&build).expect("mkdir target");
    fs::write(build.join("big.bin"), vec![2u8; 64 * 1024]).expect("write big");
    for idx in 0..205 {
        fs::create_dir(tmp.path().join(format!("pkg-{idx:03}"))).expect("mkdir pkg");
    }
    fs::write(tmp.path().join("small.txt"), b"x").expect("write small");

    let report =
        analyze_path_quiet(&AnalyzerConfig::new(tmp.path()), &CancelToken::new()).expect("analyze");
    app.analyzer.phase = AnalyzerPhase::Idle;
    app.analyzer.progress = None;
    app.analyzer.feedback_notice = Some("Path copied to clipboard".into());
    app.analyzer.report = Some(Arc::new(report));
    app.analyzer.refresh_view_cache();
    let _ = view(&app);
}
