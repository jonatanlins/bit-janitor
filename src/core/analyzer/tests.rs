use super::*;
use crate::core::cancel::CancelToken;
use crate::core::command::HostPlatform;
use crate::core::error::CleanerError;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use tempfile::TempDir;

const FORBIDDEN_WORDING_FRAGMENTS: &[&str] = &[
    "delete",
    "remove",
    "purge",
    "erase",
    "wipe",
    "trash",
    "safe to",
    "you should",
    "clean up",
    "consider clearing",
    "free up space by",
    "reclaim",
    "recommend",
    "clear out",
    "get rid of",
];

fn write_bytes(path: &Path, len: usize) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    let data = vec![b'x'; len];
    let mut file = File::create(path).expect("create test file");
    file.write_all(&data).expect("write test bytes");
}

fn assert_neutral_text(context: &str, text: &str) {
    let lower = text.to_ascii_lowercase();
    for forbidden in FORBIDDEN_WORDING_FRAGMENTS {
        assert!(
            !lower.contains(forbidden),
            "forbidden deletion-suggesting phrase `{forbidden}` found in {context}: `{text}`"
        );
    }
}

fn find_child_by_name<'a>(tree: &'a AnalysisTree, parent: NodeId, name: &str) -> &'a AnalyzerNode {
    tree.children_sorted(parent, SizeMetric::Apparent)
        .into_iter()
        .find(|n| n.name == name)
        .unwrap_or_else(|| panic!("expected child `{name}` under node {parent:?}"))
}

#[test]
fn arena_tree_rollup_breadcrumbs_navigation_and_metric_sorting() {
    let tmp = TempDir::new().expect("tempdir");
    write_bytes(&tmp.path().join("alpha/nested/big.bin"), 8_000);
    write_bytes(&tmp.path().join("alpha/small.bin"), 1_000);
    write_bytes(&tmp.path().join("beta/mid.bin"), 3_000);
    fs::create_dir_all(tmp.path().join("empty_dir")).expect("create empty dir");

    let config = AnalyzerConfig::new(tmp.path()).with_metric(SizeMetric::Apparent);
    let report = analyze_path_quiet(&config, &CancelToken::new()).expect("analyze succeeds");

    assert_eq!(report.summary.apparent_bytes, 12_000);
    assert_eq!(report.summary.file_count, 3);
    assert_eq!(report.summary.dir_count, 4);
    assert_eq!(report.tree.root().apparent_bytes, 12_000);
    assert_eq!(report.tree.root().file_count, 3);
    assert_eq!(report.tree.root().dir_count, 4);
    assert!(!report.tree.is_empty());

    let top = report
        .tree
        .children_sorted(NodeId::ROOT, SizeMetric::Apparent);
    let top_names: Vec<&str> = top.iter().map(|n| n.name.as_str()).collect();
    assert_eq!(top_names, vec!["alpha", "beta", "empty_dir"]);

    let empty = find_child_by_name(&report.tree, NodeId::ROOT, "empty_dir");
    assert_eq!(empty.allocated_bytes, 0);
    assert_eq!(empty.apparent_bytes, 0);
    assert_eq!(empty.file_count, 0);
    assert_eq!(empty.dir_count, 0);

    let alpha = find_child_by_name(&report.tree, NodeId::ROOT, "alpha");
    let nested = find_child_by_name(&report.tree, alpha.id, "nested");
    assert_eq!(alpha.apparent_bytes, 9_000);
    assert_eq!(nested.apparent_bytes, 8_000);
    assert_eq!(
        report.tree.breadcrumbs(nested.id),
        vec![NodeId::ROOT, alpha.id, nested.id]
    );
    assert!(report.tree.breadcrumbs(NodeId(999)).is_empty());

    assert!(report.tree.is_descendant_of(nested.id, alpha.id));
    assert!(report.tree.is_descendant_of(nested.id, NodeId::ROOT));
    assert!(report.tree.is_descendant_of(alpha.id, alpha.id));
    assert!(!report.tree.is_descendant_of(alpha.id, nested.id));
    assert!(!report.tree.is_descendant_of(NodeId(999), NodeId::ROOT));

    assert_eq!(AnalysisTree::share_pct(0, 0), 0.0);
    assert!((AnalysisTree::share_pct(50, 200) - 25.0).abs() < 1e-6);
    assert_eq!(AnalysisTree::share_pct(300, 200), 100.0);
}

#[cfg(unix)]
#[test]
fn sparse_file_distinguishes_allocated_and_apparent_sorting() {
    use std::os::unix::fs::MetadataExt;

    let tmp = TempDir::new().expect("tempdir");
    let sparse_path = tmp.path().join("sparse.img");
    let sparse_file = File::create(&sparse_path).expect("create sparse file");
    sparse_file
        .set_len(10 * 1024 * 1024)
        .expect("set sparse length");
    drop(sparse_file);

    let dense_path = tmp.path().join("dense.bin");
    write_bytes(&dense_path, 128 * 1024);

    let sparse_blocks = fs::symlink_metadata(&sparse_path)
        .expect("sparse stat")
        .blocks();
    let dense_blocks = fs::symlink_metadata(&dense_path)
        .expect("dense stat")
        .blocks();
    if sparse_blocks >= dense_blocks {
        // Filesystem pre-allocates zero blocks on set_len; skip order inversion assertion.
        return;
    }

    let config = AnalyzerConfig::new(tmp.path());
    let report = analyze_path_quiet(&config, &CancelToken::new()).expect("analyze sparse fixture");

    let by_allocated = report
        .tree
        .children_sorted(NodeId::ROOT, SizeMetric::Allocated);
    assert_eq!(by_allocated[0].name, "dense.bin");
    assert_eq!(by_allocated[1].name, "sparse.img");
    assert!(by_allocated[1].allocated_bytes < by_allocated[1].apparent_bytes);

    let by_apparent = report
        .tree
        .children_sorted(NodeId::ROOT, SizeMetric::Apparent);
    assert_eq!(by_apparent[0].name, "sparse.img");
    assert_eq!(by_apparent[1].name, "dense.bin");
}

#[cfg(unix)]
#[test]
fn symlinks_are_never_followed_and_never_double_counted() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new().expect("tempdir");
    let real_file = tmp.path().join("real.bin");
    write_bytes(&real_file, 16_384);
    write_bytes(&tmp.path().join("sub/nested.bin"), 8_192);

    symlink(&real_file, tmp.path().join("link_to_file")).expect("symlink file");
    symlink(tmp.path().join("sub"), tmp.path().join("link_to_sub")).expect("symlink dir");
    symlink("..", tmp.path().join("sub/loop_parent")).expect("symlink loop");

    let config = AnalyzerConfig::new(tmp.path()).with_metric(SizeMetric::Apparent);
    let report = analyze_path_quiet(&config, &CancelToken::new()).expect("analyze with symlinks");

    assert_eq!(report.summary.dir_count, 1);
    assert!(
        report.summary.apparent_bytes < 16_384 + 8_192 + 512,
        "symlinks must not follow targets or double-count real data (got {})",
        report.summary.apparent_bytes
    );
    assert!(
        report
            .tree
            .largest_files()
            .iter()
            .all(|f| f.name == "real.bin" || f.name == "nested.bin"),
        "largest_files must only include regular files, not symlinks"
    );
}

#[cfg(unix)]
#[test]
fn hardlinks_are_deduplicated_once_on_unix() {
    let tmp = TempDir::new().expect("tempdir");
    let original = tmp.path().join("a/original.bin");
    write_bytes(&original, 16_384);
    fs::create_dir_all(tmp.path().join("b")).expect("create dir b");
    fs::hard_link(&original, tmp.path().join("b/link1.bin")).expect("hardlink 1");
    fs::hard_link(&original, tmp.path().join("b/link2.bin")).expect("hardlink 2");

    let config = AnalyzerConfig::new(tmp.path()).with_metric(SizeMetric::Apparent);
    let report = analyze_path_quiet(&config, &CancelToken::new()).expect("analyze hardlinks");

    assert_eq!(report.summary.file_count, 1);
    assert_eq!(report.summary.apparent_bytes, 16_384);
    assert_eq!(report.summary.hardlink_duplicates_skipped, 2);
}

#[test]
fn hidden_entries_included_by_default_and_excluded_when_disabled() {
    let tmp = TempDir::new().expect("tempdir");
    write_bytes(&tmp.path().join(".cache/blob.bin"), 4_096);
    write_bytes(&tmp.path().join(".secret"), 1_024);
    write_bytes(&tmp.path().join("visible/data.bin"), 2_048);

    let included = analyze_path_quiet(&AnalyzerConfig::new(tmp.path()), &CancelToken::new())
        .expect("default include_hidden scan");
    assert!(included.include_hidden);
    assert_eq!(included.summary.apparent_bytes, 7_168);
    assert_eq!(included.summary.file_count, 3);
    assert_eq!(included.summary.dir_count, 2);

    let excluded = analyze_path_quiet(
        &AnalyzerConfig::new(tmp.path()).with_include_hidden(false),
        &CancelToken::new(),
    )
    .expect("exclude_hidden scan");
    assert!(!excluded.include_hidden);
    assert_eq!(excluded.summary.apparent_bytes, 2_048);
    assert_eq!(excluded.summary.file_count, 1);
    assert_eq!(excluded.summary.dir_count, 1);
}

#[test]
fn max_files_per_dir_retains_largest_and_folds_omitted_accurately() {
    let tmp = TempDir::new().expect("tempdir");
    for idx in 1..=12usize {
        write_bytes(&tmp.path().join(format!("file_{idx:02}.bin")), idx * 100);
    }

    let config = AnalyzerConfig::new(tmp.path())
        .with_metric(SizeMetric::Apparent)
        .with_max_files_per_dir(4);
    let report = analyze_path_quiet(&config, &CancelToken::new()).expect("capped files scan");

    let root = report.tree.root();
    assert!(!report.summary.truncated);
    assert!(!root.truncated);
    assert_eq!(root.children.len(), 4);
    assert_eq!(root.direct_file_count, 12);
    assert_eq!(root.omitted_file_count, 8);
    assert_eq!(root.omitted_apparent_bytes, 3_600);
    assert_eq!(root.apparent_bytes, 7_800);
    assert_eq!(root.file_count, 12);

    let retained_names: Vec<&str> = report
        .tree
        .children_sorted(NodeId::ROOT, SizeMetric::Apparent)
        .into_iter()
        .map(|n| n.name.as_str())
        .collect();
    assert_eq!(
        retained_names,
        vec!["file_12.bin", "file_11.bin", "file_10.bin", "file_09.bin"]
    );

    let sum_child_apparent: u64 = root
        .children
        .iter()
        .filter_map(|&id| report.tree.node(id))
        .map(|n| n.apparent_bytes)
        .sum();
    let sum_child_allocated: u64 = root
        .children
        .iter()
        .filter_map(|&id| report.tree.node(id))
        .map(|n| n.allocated_bytes)
        .sum();
    assert_eq!(
        root.apparent_bytes,
        sum_child_apparent + root.omitted_apparent_bytes
    );
    assert_eq!(
        root.allocated_bytes,
        sum_child_allocated + root.omitted_allocated_bytes
    );
}

#[test]
fn max_nodes_overflow_truncation_preserves_exact_totals() {
    let tmp = TempDir::new().expect("tempdir");
    write_bytes(&tmp.path().join("a/sub1/f1.bin"), 1_000);
    write_bytes(&tmp.path().join("a/sub1/f2.bin"), 2_000);
    write_bytes(&tmp.path().join("a/sub2/deep/f3.bin"), 9_500);
    write_bytes(&tmp.path().join("b/f4.bin"), 3_000);
    write_bytes(&tmp.path().join("b/sub3/f5.bin"), 4_000);
    write_bytes(&tmp.path().join("root_file.bin"), 500);

    let full = analyze_path_quiet(
        &AnalyzerConfig::new(tmp.path()).with_metric(SizeMetric::Apparent),
        &CancelToken::new(),
    )
    .expect("unbounded scan");

    let bounded = analyze_path_quiet(
        &AnalyzerConfig::new(tmp.path())
            .with_metric(SizeMetric::Apparent)
            .with_max_nodes(3),
        &CancelToken::new(),
    )
    .expect("max_nodes bounded scan");

    assert!(bounded.tree.len() <= 3);
    assert!(bounded.summary.truncated);
    assert_eq!(
        bounded.summary.allocated_bytes,
        full.summary.allocated_bytes
    );
    assert_eq!(bounded.summary.apparent_bytes, full.summary.apparent_bytes);
    assert_eq!(bounded.summary.file_count, full.summary.file_count);
    assert_eq!(bounded.summary.dir_count, full.summary.dir_count);

    let biggest_full = &full.tree.largest_files()[0];
    let biggest_bounded = &bounded.tree.largest_files()[0];
    assert_eq!(biggest_bounded.path, biggest_full.path);
    assert_eq!(biggest_bounded.apparent_bytes, 9_500);
    assert!(bounded.tree.node(biggest_bounded.parent_id).is_some());
}

#[cfg(unix)]
struct RestorePermissionsGuard {
    path: PathBuf,
    mode: u32,
}

#[cfg(unix)]
impl Drop for RestorePermissionsGuard {
    fn drop(&mut self) {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&self.path, fs::Permissions::from_mode(self.mode));
    }
}

#[cfg(unix)]
#[test]
fn unreadable_directory_is_non_fatal_and_emits_unreadable_insight() {
    use std::os::unix::fs::PermissionsExt;

    if crate::core::sys::is_running_as_root() {
        return;
    }

    let tmp = TempDir::new().expect("tempdir");
    write_bytes(&tmp.path().join("readable/ok.bin"), 4_096);
    let locked_dir = tmp.path().join("locked");
    write_bytes(&locked_dir.join("hidden.bin"), 4_096);
    fs::set_permissions(&locked_dir, fs::Permissions::from_mode(0o000)).expect("chmod 000");
    let _guard = RestorePermissionsGuard {
        path: locked_dir,
        mode: 0o755,
    };

    let config = AnalyzerConfig::new(tmp.path()).with_metric(SizeMetric::Apparent);
    let report = analyze_path_quiet(&config, &CancelToken::new()).expect("non-fatal scan");

    assert_eq!(report.summary.apparent_bytes, 4_096);
    assert_eq!(report.summary.file_count, 1);
    assert!(report.summary.unreadable_entries >= 1);
    assert!(!report.summary.unreadable_samples.is_empty());
    assert_eq!(
        report.tree.root().unreadable_count,
        report.summary.unreadable_entries
    );

    let insights = report.root_insights(SizeMetric::Apparent);
    let unreadable = insights
        .iter()
        .find(|i| i.kind == InsightKind::UnreadablePaths)
        .expect("UnreadablePaths insight should be emitted");
    assert!(unreadable.title.contains("unreadable"));
    assert_neutral_text("unreadable title", &unreadable.title);
    assert_neutral_text("unreadable detail", &unreadable.detail);
}

#[test]
fn cooperative_cancellation_aborts_cleanly() {
    let tmp = TempDir::new().expect("tempdir");
    for idx in 0..300usize {
        write_bytes(&tmp.path().join(format!("d{}/f.bin", idx / 10)), 16);
    }

    let precancelled = CancelToken::new();
    precancelled.cancel();
    let err = analyze_path_quiet(&AnalyzerConfig::new(tmp.path()), &precancelled)
        .expect_err("pre-cancelled token must fail");
    assert!(matches!(err, CleanerError::Cancelled));

    // Also trigger cancellation mid-scan on the first progress callback.
    let mid_cancel = CancelToken::new();
    let token_clone = mid_cancel.clone();
    let mut called = 0usize;
    let err_mid = analyze_path(&AnalyzerConfig::new(tmp.path()), &mid_cancel, &mut |_| {
        called += 1;
        token_clone.cancel();
    });
    assert!(called >= 1);
    assert!(matches!(err_mid, Err(CleanerError::Cancelled)));
}

#[test]
fn progress_callback_invoked_with_accurate_totals() {
    let tmp = TempDir::new().expect("tempdir");
    write_bytes(&tmp.path().join("a/one.bin"), 1_024);
    write_bytes(&tmp.path().join("b/two.bin"), 2_048);

    let mut snapshots = Vec::new();
    let report = analyze_path(
        &AnalyzerConfig::new(tmp.path()).with_metric(SizeMetric::Apparent),
        &CancelToken::new(),
        &mut |progress| snapshots.push(progress.clone()),
    )
    .expect("scan with progress");

    assert!(!snapshots.is_empty());
    let last = snapshots.last().expect("final progress snapshot");
    assert_eq!(last.scanned_files, report.summary.file_count);
    assert_eq!(
        last.scanned_bytes(SizeMetric::Apparent),
        report.summary.apparent_bytes
    );
    assert_eq!(
        last.scanned_bytes(SizeMetric::Allocated),
        report.summary.allocated_bytes
    );
    assert!(last.scanned_dirs >= 3);
}

#[test]
fn invalid_root_paths_and_zero_max_nodes_fail_loudly() {
    let tmp = TempDir::new().expect("tempdir");
    let missing = tmp.path().join("does-not-exist");
    let err_missing = analyze_path_quiet(&AnalyzerConfig::new(&missing), &CancelToken::new())
        .expect_err("missing path must error");
    assert!(matches!(err_missing, CleanerError::Io { .. }));

    let file_path = tmp.path().join("plain.txt");
    write_bytes(&file_path, 32);
    let err_file = analyze_path_quiet(&AnalyzerConfig::new(&file_path), &CancelToken::new())
        .expect_err("file path must error");
    assert!(matches!(err_file, CleanerError::InvalidConfig(_)));

    let err_zero = analyze_path_quiet(
        &AnalyzerConfig::new(tmp.path()).with_max_nodes(0),
        &CancelToken::new(),
    )
    .expect_err("max_nodes == 0 must error");
    assert!(matches!(err_zero, CleanerError::InvalidConfig(_)));
}

#[test]
fn virtual_and_firmlink_path_guards_cover_linux_and_macos() {
    let root = Path::new("/");
    for path in ["/proc", "/sys", "/dev", "/run"] {
        assert!(is_virtual_or_firmlink_path(
            Path::new(path),
            root,
            HostPlatform::Linux
        ));
        assert!(!is_virtual_or_firmlink_path(
            Path::new(path),
            Path::new(path),
            HostPlatform::Linux
        ));
    }
    assert!(!is_virtual_or_firmlink_path(
        Path::new("/home/user"),
        root,
        HostPlatform::Linux
    ));

    for path in [
        "/dev",
        "/Volumes",
        "/System/Volumes/Data",
        "/System/Volumes/Data/Volumes",
        "/System/Volumes/VM",
        "/System/Volumes/Preboot",
        "/System/Volumes/Recovery",
        "/System/Volumes/Update",
    ] {
        assert!(is_virtual_or_firmlink_path(
            Path::new(path),
            root,
            HostPlatform::MacOs
        ));
    }
    assert!(is_virtual_or_firmlink_path(
        Path::new("/System/Volumes/Data/Volumes"),
        Path::new("/System/Volumes/Data"),
        HostPlatform::MacOs
    ));
    assert!(!is_virtual_or_firmlink_path(
        Path::new("/System/Volumes/Data/Volumes"),
        Path::new("/System/Volumes/Data/Volumes"),
        HostPlatform::MacOs
    ));
    assert!(!is_virtual_or_firmlink_path(
        Path::new("/System/Volumes/Data"),
        Path::new("/System/Volumes/Data"),
        HostPlatform::MacOs
    ));
    assert!(!is_virtual_or_firmlink_path(
        Path::new("/Users/dev"),
        root,
        HostPlatform::MacOs
    ));
}

#[test]
fn insights_cover_rules_prevent_category_double_counting_and_serialize_cleanly() {
    let tmp = TempDir::new().expect("tempdir");
    // Nested node_modules must be counted once (60_000 bytes, not 100_000).
    write_bytes(
        &tmp.path()
            .join("app/node_modules/pkg/node_modules/deep.bin"),
        40_000,
    );
    write_bytes(&tmp.path().join("app/node_modules/top.bin"), 20_000);
    // Build artifacts across 2 distinct folders (35_000 bytes, 2nd largest category).
    write_bytes(&tmp.path().join("api/target/out.bin"), 20_000);
    write_bytes(&tmp.path().join("web/dist/bundle.bin"), 15_000);
    // Large single file inside a sibling directory (25_000 bytes).
    write_bytes(&tmp.path().join("isos/ubuntu.iso"), 25_000);
    // Extra sibling so >= 4 children exist for TopConcentration.
    write_bytes(&tmp.path().join("notes/readme.txt"), 5_000);

    let config = AnalyzerConfig::new(tmp.path()).with_metric(SizeMetric::Apparent);
    let report = analyze_path_quiet(&config, &CancelToken::new()).expect("analyze insights tree");
    let thresholds = InsightThresholds {
        large_file_min_bytes: 20_000,
        max_insights: 10,
        ..InsightThresholds::default()
    };

    let insights = compute_insights_with_thresholds(
        &report.tree,
        NodeId::ROOT,
        SizeMetric::Apparent,
        thresholds,
    );

    let dominant = insights
        .iter()
        .find(|i| i.kind == InsightKind::DominantEntry)
        .expect("DominantEntry should fire for `app` (60_000 / 125_000 = 48%)");
    assert_eq!(dominant.bytes, 60_000);
    assert!(dominant.target_node.is_some());

    let top3 = insights
        .iter()
        .find(|i| i.kind == InsightKind::TopConcentration)
        .expect("TopConcentration should fire (top 3 = 105_000 / 125_000 = 84%)");
    assert_eq!(top3.bytes, 105_000);

    let deps = insights
        .iter()
        .find(|i| {
            i.kind == InsightKind::CategoryFootprint
                && i.category == Some(FootprintCategory::Dependencies)
        })
        .expect("Dependencies CategoryFootprint should fire");
    assert_eq!(
        deps.bytes, 60_000,
        "nested node_modules must never be double-counted"
    );
    assert!(deps.title.contains("1 folder"));
    assert!(deps.target_node.is_some());

    let builds = insights
        .iter()
        .find(|i| {
            i.kind == InsightKind::CategoryFootprint
                && i.category == Some(FootprintCategory::BuildArtifacts)
        })
        .expect("BuildArtifacts CategoryFootprint should fire");
    assert_eq!(builds.bytes, 35_000);
    assert!(builds.title.contains("2 folders"));

    let large = insights
        .iter()
        .find(|i| i.kind == InsightKind::LargeSingleFile)
        .expect("LargeSingleFile should fire for deep.bin (40_000 B)");
    assert_eq!(large.bytes, 40_000);
    assert!(large.target_node.is_some());

    // Verify serde contract omits target_node and uses snake_case kinds/categories.
    let json = serde_json::to_string(&insights).expect("serialize insights");
    assert!(!json.contains("target_node"));
    assert!(json.contains("\"dominant_entry\""));
    assert!(json.contains("\"category_footprint\""));
    assert!(json.contains("\"build_artifacts\""));
}

#[test]
fn insights_and_labels_enforce_strict_neutral_wording_policy() {
    for metric in [SizeMetric::Allocated, SizeMetric::Apparent] {
        assert_neutral_text("SizeMetric::label", metric.label());
        assert_neutral_text("SizeMetric::short_label", metric.short_label());
        assert_eq!(metric.other().other(), metric);
    }

    let all_categories = [
        FootprintCategory::BuildArtifacts,
        FootprintCategory::Dependencies,
        FootprintCategory::Caches,
        FootprintCategory::ContainersAndVms,
        FootprintCategory::VersionControl,
        FootprintCategory::LogsAndCrashData,
        FootprintCategory::MediaAndArchives,
        FootprintCategory::AppOrPackageStore,
    ];
    for category in all_categories {
        assert_neutral_text("FootprintCategory::label", category.label());
        assert_neutral_text("FootprintCategory::plural_noun", category.plural_noun());
    }

    // Build a synthetic tree covering all 5 insight kinds, including UnreadablePaths.
    let root_path = PathBuf::from("/sample");
    let nodes = vec![
        AnalyzerNode {
            id: NodeId(0),
            parent: None,
            name: "sample".into(),
            path: root_path.clone(),
            kind: NodeKind::Directory,
            category: None,
            allocated_bytes: 200_000_000,
            apparent_bytes: 200_000_000,
            file_count: 5,
            dir_count: 4,
            direct_file_count: 1,
            omitted_file_count: 0,
            omitted_allocated_bytes: 0,
            omitted_apparent_bytes: 0,
            unreadable_count: 3,
            truncated: false,
            children: vec![NodeId(1), NodeId(2), NodeId(3), NodeId(4)],
        },
        AnalyzerNode {
            id: NodeId(1),
            parent: Some(NodeId(0)),
            name: "node_modules".into(),
            path: root_path.join("node_modules"),
            kind: NodeKind::Directory,
            category: Some(FootprintCategory::Dependencies),
            allocated_bytes: 100_000_000,
            apparent_bytes: 100_000_000,
            file_count: 2,
            dir_count: 0,
            direct_file_count: 2,
            omitted_file_count: 0,
            omitted_allocated_bytes: 0,
            omitted_apparent_bytes: 0,
            unreadable_count: 0,
            truncated: false,
            children: Vec::new(),
        },
        AnalyzerNode {
            id: NodeId(2),
            parent: Some(NodeId(0)),
            name: "ubuntu.iso".into(),
            path: root_path.join("ubuntu.iso"),
            kind: NodeKind::File,
            category: Some(FootprintCategory::MediaAndArchives),
            allocated_bytes: 60_000_000,
            apparent_bytes: 60_000_000,
            file_count: 1,
            dir_count: 0,
            direct_file_count: 0,
            omitted_file_count: 0,
            omitted_allocated_bytes: 0,
            omitted_apparent_bytes: 0,
            unreadable_count: 0,
            truncated: false,
            children: Vec::new(),
        },
        AnalyzerNode {
            id: NodeId(3),
            parent: Some(NodeId(0)),
            name: "target".into(),
            path: root_path.join("target"),
            kind: NodeKind::Directory,
            category: Some(FootprintCategory::BuildArtifacts),
            allocated_bytes: 30_000_000,
            apparent_bytes: 30_000_000,
            file_count: 1,
            dir_count: 0,
            direct_file_count: 1,
            omitted_file_count: 0,
            omitted_allocated_bytes: 0,
            omitted_apparent_bytes: 0,
            unreadable_count: 0,
            truncated: false,
            children: Vec::new(),
        },
        AnalyzerNode {
            id: NodeId(4),
            parent: Some(NodeId(0)),
            name: "misc".into(),
            path: root_path.join("misc"),
            kind: NodeKind::Directory,
            category: None,
            allocated_bytes: 10_000_000,
            apparent_bytes: 10_000_000,
            file_count: 1,
            dir_count: 0,
            direct_file_count: 1,
            omitted_file_count: 0,
            omitted_allocated_bytes: 0,
            omitted_apparent_bytes: 0,
            unreadable_count: 3,
            truncated: false,
            children: Vec::new(),
        },
    ];
    let largest = vec![LargeFileEntry {
        name: "ubuntu.iso".into(),
        path: root_path.join("ubuntu.iso"),
        parent_id: NodeId(0),
        category: Some(FootprintCategory::MediaAndArchives),
        allocated_bytes: 60_000_000,
        apparent_bytes: 60_000_000,
    }];
    let tree = AnalysisTree::new(nodes, largest);

    let insights = compute_insights_with_thresholds(
        &tree,
        NodeId::ROOT,
        SizeMetric::Allocated,
        InsightThresholds {
            max_insights: 10,
            ..InsightThresholds::default()
        },
    );

    for kind in [
        InsightKind::DominantEntry,
        InsightKind::TopConcentration,
        InsightKind::CategoryFootprint,
        InsightKind::LargeSingleFile,
        InsightKind::UnreadablePaths,
    ] {
        assert!(
            insights.iter().any(|i| i.kind == kind),
            "expected wording policy test to exercise {kind:?}"
        );
    }

    for insight in &insights {
        assert_neutral_text("insight title", &insight.title);
        assert_neutral_text("insight detail", &insight.detail);
    }

    // Direct-child LargeSingleFile (ubuntu.iso under NodeId::ROOT) must omit target_node.
    let direct_large = insights
        .iter()
        .find(|i| i.kind == InsightKind::LargeSingleFile)
        .expect("LargeSingleFile insight");
    assert_eq!(direct_large.target_node, None);
}

#[cfg(unix)]
#[test]
fn symlink_root_directory_resolves_and_scans_safely() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new().expect("tempdir");
    let real_dir = tmp.path().join("real_target");
    write_bytes(&real_dir.join("nested/data.bin"), 4_096);
    write_bytes(&real_dir.join("sibling.bin"), 2_048);

    let dir_link = tmp.path().join("root_dir_link");
    symlink(&real_dir, &dir_link).expect("create symlink to dir");

    let config = AnalyzerConfig::new(&dir_link).with_metric(SizeMetric::Apparent);
    let report = analyze_path_quiet(&config, &CancelToken::new()).expect("analyze symlink root");

    assert_eq!(
        report.root_path,
        fs::canonicalize(&real_dir).expect("canonicalize real target")
    );
    assert_eq!(report.summary.apparent_bytes, 6_144);
    assert_eq!(report.summary.file_count, 2);
    assert_eq!(report.summary.dir_count, 1);

    let file_link = tmp.path().join("file_link");
    symlink(real_dir.join("sibling.bin"), &file_link).expect("create symlink to file");
    let file_err = analyze_path_quiet(&AnalyzerConfig::new(&file_link), &CancelToken::new())
        .expect_err("symlink to file must fail");
    assert!(matches!(file_err, CleanerError::InvalidConfig(_)));

    let broken_link = tmp.path().join("broken_link");
    symlink(tmp.path().join("missing_target"), &broken_link).expect("create broken symlink");
    let broken_err = analyze_path_quiet(&AnalyzerConfig::new(&broken_link), &CancelToken::new())
        .expect_err("broken symlink must fail");
    assert!(matches!(broken_err, CleanerError::Io { .. }));
}

#[test]
fn zero_byte_files_are_excluded_from_largest_files() {
    let tmp = TempDir::new().expect("tempdir");
    File::create(tmp.path().join("empty_a.txt")).expect("empty a");
    File::create(tmp.path().join("empty_b.txt")).expect("empty b");

    let only_empty = analyze_path_quiet(
        &AnalyzerConfig::new(tmp.path()).with_metric(SizeMetric::Allocated),
        &CancelToken::new(),
    )
    .expect("analyze only empty files");
    assert_eq!(only_empty.summary.file_count, 2);
    assert!(
        only_empty.tree.largest_files().is_empty(),
        "0 B files must not appear in largest_files"
    );

    write_bytes(&tmp.path().join("nonempty.bin"), 512);
    let mixed = analyze_path_quiet(
        &AnalyzerConfig::new(tmp.path()).with_metric(SizeMetric::Apparent),
        &CancelToken::new(),
    )
    .expect("analyze mixed files");
    let names: Vec<&str> = mixed
        .tree
        .largest_files()
        .iter()
        .map(|entry| entry.name.as_str())
        .collect();
    assert_eq!(names, vec!["nonempty.bin"]);
}

#[cfg(unix)]
#[test]
fn sparse_file_survives_dual_metric_retention_across_largest_files_and_direct_buffer() {
    use std::os::unix::fs::MetadataExt;

    let tmp = TempDir::new().expect("tempdir");
    for idx in 1..=10usize {
        write_bytes(
            &tmp.path().join(format!("dense_{idx:02}.bin")),
            (64 + idx) * 1024,
        );
    }
    File::create(tmp.path().join("zero_empty.txt")).expect("zero-byte file");

    let sparse_path = tmp.path().join("sparse_vm.qcow2");
    let sparse_file = File::create(&sparse_path).expect("create sparse file");
    sparse_file
        .set_len(20 * 1024 * 1024)
        .expect("set 20 MiB apparent size");
    drop(sparse_file);

    let mut config = AnalyzerConfig::new(tmp.path())
        .with_metric(SizeMetric::Allocated)
        .with_max_files_per_dir(4);
    config.max_largest_files = 2;

    let report = analyze_path_quiet(&config, &CancelToken::new()).expect("analyze sparse dir");
    let root = report.tree.root();

    assert!(
        report
            .tree
            .largest_files()
            .iter()
            .all(|f| f.name != "zero_empty.txt"),
        "0 B files must never enter largest_files"
    );
    assert_eq!(root.direct_file_count, 12);
    assert_eq!(root.children.len(), 4);
    assert_eq!(root.omitted_file_count, 8);

    let sum_child_alloc: u64 = root
        .children
        .iter()
        .filter_map(|&id| report.tree.node(id))
        .map(|n| n.allocated_bytes)
        .sum();
    let sum_child_apparent: u64 = root
        .children
        .iter()
        .filter_map(|&id| report.tree.node(id))
        .map(|n| n.apparent_bytes)
        .sum();
    assert_eq!(
        root.allocated_bytes,
        sum_child_alloc + root.omitted_allocated_bytes
    );
    assert_eq!(
        root.apparent_bytes,
        sum_child_apparent + root.omitted_apparent_bytes
    );

    let sparse_blocks = fs::symlink_metadata(&sparse_path)
        .expect("sparse stat")
        .blocks();
    let dense_blocks = fs::symlink_metadata(tmp.path().join("dense_01.bin"))
        .expect("dense stat")
        .blocks();
    if sparse_blocks >= dense_blocks {
        // Filesystem pre-allocated blocks for set_len; skip sparse divergence assertions.
        return;
    }

    // Dual-metric global largest_files retains both top Allocated dense files AND the sparse file.
    assert!(
        report
            .tree
            .largest_files()
            .iter()
            .any(|f| f.name == "sparse_vm.qcow2"),
        "sparse file must be retained for Apparent metric switch: {:?}",
        report.tree.largest_files()
    );
    assert_eq!(report.tree.largest_files()[0].name, "dense_10.bin");

    // Dual-metric DirectFileBuffer keeps the sparse file inside root's retained children.
    let by_apparent = report
        .tree
        .children_sorted(NodeId::ROOT, SizeMetric::Apparent);
    assert_eq!(by_apparent[0].name, "sparse_vm.qcow2");

    // Switching insights to Apparent discovers the sparse file as LargeSingleFile (with None target_node since direct child).
    let apparent_insights = compute_insights_with_thresholds(
        &report.tree,
        NodeId::ROOT,
        SizeMetric::Apparent,
        InsightThresholds {
            large_file_min_bytes: 10 * 1024 * 1024,
            max_insights: 10,
            ..InsightThresholds::default()
        },
    );
    let large = apparent_insights
        .iter()
        .find(|i| i.kind == InsightKind::LargeSingleFile)
        .expect("Apparent LargeSingleFile insight for sparse_vm.qcow2");
    assert!(large.title.contains("sparse_vm.qcow2"));
    assert_eq!(large.target_node, None);
}

#[test]
fn bounded_direct_file_buffer_folds_many_files_and_zero_cap_accurately() {
    let tmp = TempDir::new().expect("tempdir");
    let mut expected_apparent = 0u64;
    for idx in 1..=120usize {
        let len = idx * 64;
        write_bytes(&tmp.path().join(format!("item_{idx:03}.dat")), len);
        expected_apparent += len as u64;
    }

    let capped = analyze_path_quiet(
        &AnalyzerConfig::new(tmp.path())
            .with_metric(SizeMetric::Apparent)
            .with_max_files_per_dir(5),
        &CancelToken::new(),
    )
    .expect("analyze 120 files with cap 5");
    let root = capped.tree.root();
    assert_eq!(root.direct_file_count, 120);
    assert_eq!(root.children.len(), 5);
    assert_eq!(root.omitted_file_count, 115);
    assert_eq!(root.apparent_bytes, expected_apparent);
    let top_names: Vec<&str> = capped
        .tree
        .children_sorted(NodeId::ROOT, SizeMetric::Apparent)
        .into_iter()
        .map(|n| n.name.as_str())
        .collect();
    assert_eq!(
        top_names,
        vec![
            "item_120.dat",
            "item_119.dat",
            "item_118.dat",
            "item_117.dat",
            "item_116.dat",
        ]
    );

    let zero_cap = analyze_path_quiet(
        &AnalyzerConfig::new(tmp.path())
            .with_metric(SizeMetric::Apparent)
            .with_max_files_per_dir(0),
        &CancelToken::new(),
    )
    .expect("analyze 120 files with cap 0");
    let zero_root = zero_cap.tree.root();
    assert_eq!(zero_root.direct_file_count, 120);
    assert!(zero_root.children.is_empty());
    assert_eq!(zero_root.omitted_file_count, 120);
    assert_eq!(zero_root.omitted_apparent_bytes, expected_apparent);
    assert_eq!(zero_root.apparent_bytes, expected_apparent);
}

#[test]
fn omitted_files_and_overflow_preserve_category_totals_without_double_counting() {
    let tmp = TempDir::new().expect("tempdir");
    // 50 larger .bin files fill default cap=50; 100 .log files (400 KiB = 50% of dir) are evicted.
    for idx in 0..50usize {
        write_bytes(&tmp.path().join(format!("blob_{idx:03}.bin")), 8 * 1024);
    }
    for idx in 0..100usize {
        write_bytes(&tmp.path().join(format!("app_{idx:03}.log")), 4 * 1024);
    }

    let capped = analyze_path_quiet(
        &AnalyzerConfig::new(tmp.path())
            .with_metric(SizeMetric::Apparent)
            .with_max_files_per_dir(50),
        &CancelToken::new(),
    )
    .expect("analyze capped mixed dir");
    let uncapped = analyze_path_quiet(
        &AnalyzerConfig::new(tmp.path())
            .with_metric(SizeMetric::Apparent)
            .with_max_files_per_dir(150),
        &CancelToken::new(),
    )
    .expect("analyze uncapped mixed dir");

    let capped_logs = capped
        .root_insights(SizeMetric::Apparent)
        .into_iter()
        .find(|i| {
            i.kind == InsightKind::CategoryFootprint
                && i.category == Some(FootprintCategory::LogsAndCrashData)
        })
        .expect("evicted .log files must still produce LogsAndCrashData insight");
    let uncapped_logs = uncapped
        .root_insights(SizeMetric::Apparent)
        .into_iter()
        .find(|i| {
            i.kind == InsightKind::CategoryFootprint
                && i.category == Some(FootprintCategory::LogsAndCrashData)
        })
        .expect("uncapped LogsAndCrashData insight");

    assert_eq!(capped_logs.bytes, 100 * 4 * 1024);
    assert_eq!(capped_logs.bytes, uncapped_logs.bytes);
    assert!(capped_logs.title.contains("across 100 files"));
    assert!(capped_logs.detail.contains("log and crash-report files"));
    assert!(!capped_logs.detail.contains("directories"));
    assert_neutral_text("capped logs title", &capped_logs.title);
    assert_neutral_text("capped logs detail", &capped_logs.detail);

    // Mixed file + directory category matches use neutral "paths" wording.
    let mixed_tmp = TempDir::new().expect("mixed tempdir");
    write_bytes(&mixed_tmp.path().join("app.log"), 40 * 1024);
    write_bytes(&mixed_tmp.path().join("logs/server.txt"), 40 * 1024);
    write_bytes(&mixed_tmp.path().join("data.bin"), 20 * 1024);
    let mixed_report = analyze_path_quiet(
        &AnalyzerConfig::new(mixed_tmp.path()).with_metric(SizeMetric::Apparent),
        &CancelToken::new(),
    )
    .expect("analyze mixed log dir and file");
    let mixed_logs = mixed_report
        .root_insights(SizeMetric::Apparent)
        .into_iter()
        .find(|i| {
            i.kind == InsightKind::CategoryFootprint
                && i.category == Some(FootprintCategory::LogsAndCrashData)
        })
        .expect("mixed LogsAndCrashData insight");
    assert!(mixed_logs.title.contains("across 2 paths"));
    assert!(mixed_logs.detail.contains("log and crash-report paths"));

    // Categorized ancestor (`node_modules`) containing `.log` files must NOT double-count logs,
    // even when overflowed under max_nodes = 1.
    let nested_tmp = TempDir::new().expect("nested tempdir");
    write_bytes(
        &nested_tmp.path().join("node_modules/pkg/debug.log"),
        50 * 1024,
    );
    write_bytes(&nested_tmp.path().join("other.bin"), 10 * 1024);
    for max_nodes in [100usize, 1] {
        let nested = analyze_path_quiet(
            &AnalyzerConfig::new(nested_tmp.path())
                .with_metric(SizeMetric::Apparent)
                .with_max_nodes(max_nodes),
            &CancelToken::new(),
        )
        .expect("analyze categorized ancestor");
        let insights = nested.root_insights(SizeMetric::Apparent);
        assert!(
            insights.iter().any(
                |i| i.category == Some(FootprintCategory::Dependencies) && i.bytes == 50 * 1024
            ),
            "expected Dependencies=50 KiB for max_nodes={max_nodes}: {insights:?}"
        );
        assert!(
            insights
                .iter()
                .all(|i| i.category != Some(FootprintCategory::LogsAndCrashData)),
            "nested .log inside node_modules must not be double-counted (max_nodes={max_nodes})"
        );
    }
}

#[test]
fn overflow_traversal_bounds_open_handles_and_pending_frontier() {
    // Wide overflow directory: 120 child directories under max_nodes = 1 must process incrementally
    // with zero spilled pending paths and at most 2 open directory handles.
    let wide = TempDir::new().expect("wide tempdir");
    let container = wide.path().join("overflow");
    for idx in 0..120usize {
        fs::create_dir_all(container.join(format!("child_{idx:03}"))).expect("mkdir child");
    }
    write_bytes(&container.join("child_050/leaf.bin"), 4_096);

    let (wide_report, wide_metrics) = scanner::analyze_with_limits(
        &AnalyzerConfig::new(wide.path())
            .with_metric(SizeMetric::Apparent)
            .with_max_nodes(1),
        &CancelToken::new(),
        &mut |_| {},
        scanner::OverflowLimits {
            max_open_dirs: 8,
            simulated_fd_cap: None,
        },
    )
    .expect("wide overflow scan");
    assert!(wide_report.summary.truncated);
    assert_eq!(wide_report.summary.dir_count, 121);
    assert_eq!(wide_report.summary.file_count, 1);
    assert_eq!(wide_report.summary.apparent_bytes, 4_096);
    assert_eq!(wide_metrics.peak_pending_dirs, 0);
    assert!(wide_metrics.peak_open_streams <= 8);

    // Deep overflow chain: depth 12 with max_open_dirs = 3 spills cleanly without exceeding handle cap.
    let deep = TempDir::new().expect("deep tempdir");
    let mut cursor = deep.path().join("d00");
    for depth in 1..12usize {
        cursor = cursor.join(format!("d{depth:02}"));
    }
    write_bytes(&cursor.join("payload.bin"), 8_192);

    let (deep_report, deep_metrics) = scanner::analyze_with_limits(
        &AnalyzerConfig::new(deep.path())
            .with_metric(SizeMetric::Apparent)
            .with_max_nodes(1),
        &CancelToken::new(),
        &mut |_| {},
        scanner::OverflowLimits {
            max_open_dirs: 3,
            simulated_fd_cap: None,
        },
    )
    .expect("deep overflow scan");
    assert!(deep_report.summary.truncated);
    assert_eq!(deep_report.summary.dir_count, 12);
    assert_eq!(deep_report.summary.file_count, 1);
    assert_eq!(deep_report.summary.apparent_bytes, 8_192);
    assert!(
        deep_metrics.peak_open_streams <= 3,
        "peak_open_streams {} exceeded cap 3",
        deep_metrics.peak_open_streams
    );
}

#[cfg(unix)]
#[test]
fn dir_walk_nofollow_blocks_symlink_replaced_directories() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new().expect("tempdir");
    let scan_root = tmp.path().join("scan_root");
    let outside = tmp.path().join("outside");
    let sub = scan_root.join("sub");
    fs::create_dir_all(&sub).expect("mkdir sub");
    write_bytes(&outside.join("secret.bin"), 4_096);

    let root_fd = dir_walk::DirFd::open_root(&scan_root).expect("open root fd");
    let root_stream = root_fd.open_self_stream().expect("open root stream");

    // Simulate another process replacing queued `sub` with a symlink to `outside`.
    fs::remove_dir(&sub).expect("remove sub");
    symlink(&outside, &sub).expect("symlink sub -> outside");

    assert!(
        root_fd.open_rel_nofollow(Path::new("sub")).is_err(),
        "open_rel_nofollow must refuse symlink-replaced directory"
    );
    assert!(
        root_stream.open_child_nofollow(c"sub").is_err(),
        "open_child_nofollow must refuse symlink-replaced directory"
    );
    assert!(
        root_fd.open_rel_nofollow(Path::new("sub/nested")).is_err(),
        "open_rel_nofollow must refuse symlink intermediate component"
    );
}

#[test]
fn one_file_system_applies_only_to_directories() {
    let root = Path::new("/overlay/root");
    let file_path = Path::new("/overlay/root/data.bin");
    let dir_path = Path::new("/overlay/root/mount");

    // Ordinary file reporting a different st_dev (e.g. overlayfs upper/lower) must NOT be skipped.
    assert!(!scanner::should_skip_entry_fs(
        file_path,
        root,
        HostPlatform::Linux,
        true,
        Some(109),
        Some(110),
        false,
    ));
    // Directory on a different device IS skipped when one_file_system is enabled.
    assert!(scanner::should_skip_entry_fs(
        dir_path,
        root,
        HostPlatform::Linux,
        true,
        Some(109),
        Some(110),
        true,
    ));
    // Directory on a different device is allowed when cross-devices (one_file_system = false) is set.
    assert!(!scanner::should_skip_entry_fs(
        dir_path,
        root,
        HostPlatform::Linux,
        false,
        Some(109),
        Some(110),
        true,
    ));
}

#[test]
fn overflow_emfile_spills_additional_frame_for_multicomponent_reopen() {
    let tmp = TempDir::new().expect("tempdir");
    let canonical = fs::canonicalize(tmp.path()).expect("canonicalize tempdir");

    // Deep chain where `max_open_dirs = 16` would normally keep frames open,
    // but simulated EMFILE at FD cap = 2 forces spilling multiple frames to reopen `d00/d01/...`.
    let mut cursor = canonical.join("d00");
    for depth in 1..8usize {
        cursor = cursor.join(format!("d{depth:02}"));
    }
    write_bytes(&cursor.join("payload.bin"), 4_096);
    write_bytes(&canonical.join("d00/root_sibling.bin"), 1_024);
    write_bytes(&canonical.join("d00/d01/Caches/blob.bin"), 2_048);

    let (report, metrics) = scanner::analyze_with_limits(
        &AnalyzerConfig::new(&canonical)
            .with_metric(SizeMetric::Apparent)
            .with_max_nodes(1),
        &CancelToken::new(),
        &mut |_| {},
        scanner::OverflowLimits {
            max_open_dirs: 16,
            simulated_fd_cap: Some(2),
        },
    )
    .expect("overflow EMFILE recovery scan");

    assert!(report.summary.truncated);
    assert_eq!(report.summary.unreadable_entries, 0);
    assert_eq!(report.summary.file_count, 3);
    assert_eq!(report.summary.dir_count, 9);
    assert_eq!(report.summary.apparent_bytes, 4_096 + 1_024 + 2_048);
    assert!(
        metrics.peak_open_streams <= 2,
        "peak_open_streams {} exceeded simulated cap 2",
        metrics.peak_open_streams
    );

    let caches_total = report
        .tree
        .omitted_categories(NodeId::ROOT)
        .iter()
        .find(|entry| entry.category == FootprintCategory::Caches)
        .map_or(0, |entry| entry.apparent_bytes);
    assert_eq!(caches_total, 2_048);
}
