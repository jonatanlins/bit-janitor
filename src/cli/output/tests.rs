use super::*;
use crate::core::platform::HostCapabilities;
use crate::core::types::ScanReport;

#[test]
fn unavailable_module_renders_na_without_root_or_byte_suffix() {
    let report = ScanReport {
        module_id: "generations".to_string(),
        module_name: "NixOS & Home Manager Generations".to_string(),
        module_description: "desc".to_string(),
        category: ModuleCategory::Nix,
        retention_mode: RetentionMode::None,
        risk_level: RiskLevel::Moderate,
        requires_root: false,
        available: false,
        unavailable_reason: Some(
            "Nix is not installed (no NixOS system or Home Manager profiles found)".to_string(),
        ),
        items: vec![],
        warnings: vec![],
    };

    let mut buf = Vec::new();
    write_scan_human(&mut buf, None, &[report]).expect("write scan human");
    let rendered = String::from_utf8(buf).expect("utf8");
    assert!(rendered.contains("[Moderate] NixOS & Home Manager Generations (generations) — N/A"));
    assert!(rendered.contains("Unavailable: Nix is not installed"));
    assert!(!rendered.contains("pkexec"));
}

#[test]
fn modules_human_and_json_render_capabilities_and_metadata() {
    use crate::core::platform::LinuxDistro;
    use crate::core::types::RetentionUnit;

    let mut caps = HostCapabilities::linux(LinuxDistro::OpenSuse);
    caps.has_zypper = true;
    caps.has_snapper = true;

    let mods = vec![
        ModuleDescriptor {
            id: "snapper".to_string(),
            short_name: "Snapper".to_string(),
            name: "Btrfs Snapper Snapshots".to_string(),
            category: ModuleCategory::System,
            risk_level: RiskLevel::Moderate,
            requires_root: true,
            retention_mode: RetentionMode::GenerationsAndAge {
                unit: RetentionUnit::Snapshots,
            },
            active_on_host: true,
            description: "Safely prunes old Snapper snapshots".to_string(),
        },
        ModuleDescriptor {
            id: "homebrew".to_string(),
            short_name: "Homebrew".to_string(),
            name: "Homebrew Cache & Cleanup".to_string(),
            category: ModuleCategory::PackageManager,
            risk_level: RiskLevel::Safe,
            requires_root: false,
            retention_mode: RetentionMode::None,
            active_on_host: false,
            description: "macOS Homebrew cache".to_string(),
        },
    ];

    let mut human = Vec::new();
    write_modules_human(&mut human, &caps, &mods, true).expect("human");
    let human_str = String::from_utf8(human).unwrap();
    assert!(human_str.contains("Btrfs Snapper Snapshots (snapper) [active] [root]"));
    assert!(human_str.contains("keep + min-age (snapshots)"));
    assert!(human_str.contains("Homebrew Cache & Cleanup (homebrew) [inactive]"));

    let json = render_modules_json(&caps, &mods).expect("json");
    assert!(json.contains("\"distro\": \"open_suse\""));
    assert!(json.contains("\"short_name\": \"Snapper\""));
    assert!(json.contains("\"active_on_host\": true"));
}

const FORBIDDEN_ANALYZE_PHRASES: &[&str] = &[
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
    "clean",
];

fn assert_strictly_read_only_copy(context: &str, text: &str) {
    let lower = text.to_ascii_lowercase();
    for phrase in FORBIDDEN_ANALYZE_PHRASES {
        assert!(
            !lower.contains(phrase),
            "forbidden phrase `{phrase}` appeared in {context}:\n{text}"
        );
    }
}

fn write_fixture_file(path: &std::path::Path, size: usize) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("create fixture parent");
    }
    std::fs::write(path, vec![b'a'; size]).expect("write fixture file");
}

fn build_sample_analyze_report() -> (tempfile::TempDir, crate::core::analyzer::AnalysisReport) {
    use crate::core::analyzer::{AnalyzerConfig, SizeMetric, analyze_path_quiet};
    use crate::core::cancel::CancelToken;

    let tmp = tempfile::tempdir().expect("tempdir");
    write_fixture_file(&tmp.path().join("app/node_modules/pkg.bin"), 60_000);
    write_fixture_file(&tmp.path().join("api/target/out.bin"), 25_000);
    write_fixture_file(&tmp.path().join("media/archive.tar.gz"), 10_000);
    write_fixture_file(&tmp.path().join("notes/a.txt"), 3_000);
    write_fixture_file(&tmp.path().join("root_big.bin"), 1_500);
    write_fixture_file(&tmp.path().join("root_small_1.bin"), 300);
    write_fixture_file(&tmp.path().join("root_small_2.bin"), 200);

    let config = AnalyzerConfig::new(tmp.path())
        .with_metric(SizeMetric::Apparent)
        .with_max_files_per_dir(1);
    let report = analyze_path_quiet(&config, &CancelToken::new()).expect("analyze fixture");
    (tmp, report)
}

#[test]
fn analyze_human_renders_bars_insights_notes_and_zero_forbidden_words() {
    use crate::core::analyzer::SizeMetric;
    use crate::core::sys::DiskUsage;
    use std::path::PathBuf;

    let (_tmp, mut report) = build_sample_analyze_report();
    report.disk_usage = Some(DiskUsage {
        total_bytes: 500_000_000_000,
        used_bytes: 120_000_000_000,
        available_bytes: 380_000_000_000,
    });
    report.summary.truncated = true;
    report.summary.unreadable_entries = 4;
    report.summary.unreadable_samples = vec![
        PathBuf::from("/sample/locked-1"),
        PathBuf::from("/sample/locked-2"),
        PathBuf::from("/sample/locked-3"),
        PathBuf::from("/sample/locked-4"),
    ];
    report.summary.skipped_other_fs_count = 2;
    report.summary.hardlink_duplicates_skipped = 3;

    let opts = AnalyzeRenderOptions {
        metric: SizeMetric::Apparent,
        top: 4,
        depth: 2,
        min_percent: 0.0,
    };
    let mut buf = Vec::new();
    write_analyze_human(&mut buf, &report, &opts).expect("write analyze human");
    let rendered = String::from_utf8(buf).expect("utf8");

    assert!(rendered.contains("BitJanitor — Disk Space Analyzer (Read-Only)"));
    assert!(rendered.contains("Metric:   Apparent logical size"));
    assert!(rendered.contains("Scope:    same filesystem, hidden included, top 4, depth 2"));
    assert!(rendered.contains("Volume:"));
    assert!(rendered.contains("Largest Entries (top 4, depth 2)"));
    assert!(rendered.contains("app/"));
    assert!(rendered.contains("node_modules/  [Dependencies]"));
    assert!(rendered.contains("target/  [Build Artifacts]"));
    assert!(rendered.contains("[##########......]") || rendered.contains("[#########.......]"));
    assert!(rendered.contains("additional entry not shown (increase --top to view more)"));
    assert!(rendered.contains("2 smaller direct files"));
    assert!(rendered.contains("Space Insights (Observational)"));
    assert!(rendered.contains("Primary space holder: app"));
    assert!(rendered.contains("Notes"));
    assert!(rendered.contains("Node retention limit reached"));
    assert!(rendered.contains("4 paths could not be read; totals reflect readable entries only."));
    assert!(!rendered.contains("due to permissions"));
    assert!(rendered.contains("(+1 more)"));
    assert!(rendered.contains("2 paths on other filesystems or virtual mounts were skipped"));
    assert!(rendered.contains("3 duplicate hardlinks were deduplicated"));
    assert!(rendered.contains("Read-only report: BitJanitor made no changes to your files."));
    assert_strictly_read_only_copy("analyze human output", &rendered);
}

#[test]
fn analyze_human_handles_empty_dir_and_min_percent_empty_filter() {
    use crate::core::analyzer::{AnalyzerConfig, SizeMetric, analyze_path_quiet};
    use crate::core::cancel::CancelToken;

    let empty_dir = tempfile::tempdir().expect("empty tempdir");
    let empty_report = analyze_path_quiet(
        &AnalyzerConfig::new(empty_dir.path()).with_metric(SizeMetric::Apparent),
        &CancelToken::new(),
    )
    .expect("analyze empty");
    let mut empty_buf = Vec::new();
    write_analyze_human(
        &mut empty_buf,
        &empty_report,
        &AnalyzeRenderOptions {
            metric: SizeMetric::Apparent,
            ..AnalyzeRenderOptions::default()
        },
    )
    .expect("write empty human");
    let empty_str = String::from_utf8(empty_buf).expect("utf8");
    assert!(empty_str.contains("Directory is empty."));
    assert!(empty_str.contains("Read-only report:"));
    assert_strictly_read_only_copy("empty analyze output", &empty_str);

    let (_tmp, report) = build_sample_analyze_report();
    let mut filtered_buf = Vec::new();
    write_analyze_human(
        &mut filtered_buf,
        &report,
        &AnalyzeRenderOptions {
            metric: SizeMetric::Apparent,
            top: 15,
            depth: 1,
            min_percent: 95.0,
        },
    )
    .expect("write filtered human");
    let filtered_str = String::from_utf8(filtered_buf).expect("utf8");
    assert!(filtered_str.contains("No entries meet the --min-percent filter (95.0%)."));
    assert!(filtered_str.contains("2 smaller direct files"));
    assert_strictly_read_only_copy("filtered analyze output", &filtered_str);
}

#[test]
fn analyze_json_enforces_schema_depth_top_and_min_percent() {
    use crate::core::analyzer::SizeMetric;

    let (_tmp, report) = build_sample_analyze_report();

    // depth = 1, top = 2, min_percent = 15.0
    let json_d1 = render_analyze_json(
        &report,
        &AnalyzeRenderOptions {
            metric: SizeMetric::Apparent,
            top: 2,
            depth: 1,
            min_percent: 15.0,
        },
    )
    .expect("render analyze json depth 1");
    let val: serde_json::Value = serde_json::from_str(&json_d1).expect("valid json");

    assert_eq!(val["read_only"], true);
    assert_eq!(val["metric"], "apparent");
    assert_eq!(val["one_file_system"], true);
    assert_eq!(val["include_hidden"], true);
    assert!(val.get("root_path").is_some());
    assert!(val.get("disk_usage").is_some());

    for key in [
        "size_bytes",
        "allocated_bytes",
        "apparent_bytes",
        "file_count",
        "dir_count",
        "unreadable_entries",
        "unreadable_samples",
        "skipped_other_fs_count",
        "hardlink_duplicates_skipped",
        "truncated",
        "duration_ms",
    ] {
        assert!(
            val["summary"].get(key).is_some(),
            "missing summary key `{key}`"
        );
    }
    assert_eq!(val["summary"]["size_bytes"], 100_000);
    assert_eq!(val["summary"]["apparent_bytes"], 100_000);

    let entries = val["entries"].as_array().expect("entries array");
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0]["name"], "app");
    assert_eq!(entries[0]["kind"], "directory");
    assert_eq!(entries[0]["size_bytes"], 60_000);
    assert_eq!(entries[0]["children"].as_array().unwrap().len(), 0);
    assert_eq!(entries[1]["name"], "api");

    for key in [
        "name",
        "path",
        "kind",
        "category",
        "size_bytes",
        "allocated_bytes",
        "apparent_bytes",
        "share_of_parent_pct",
        "share_of_root_pct",
        "file_count",
        "dir_count",
        "unreadable_count",
        "children",
    ] {
        assert!(entries[0].get(key).is_some(), "missing entry key `{key}`");
    }

    let insights = val["insights"].as_array().expect("insights array");
    assert!(!insights.is_empty());
    for insight in insights {
        assert!(insight.get("target_node").is_none());
        assert_strictly_read_only_copy(
            "json insight title",
            insight["title"].as_str().unwrap_or(""),
        );
        assert_strictly_read_only_copy(
            "json insight detail",
            insight["detail"].as_str().unwrap_or(""),
        );
    }

    // depth = 2 expands direct child directories by one additional level.
    let json_d2 = render_analyze_json(
        &report,
        &AnalyzeRenderOptions {
            metric: SizeMetric::Apparent,
            top: 5,
            depth: 2,
            min_percent: 0.0,
        },
    )
    .expect("render analyze json depth 2");
    let val_d2: serde_json::Value = serde_json::from_str(&json_d2).expect("valid json");
    let app_children = val_d2["entries"][0]["children"]
        .as_array()
        .expect("depth 2 children");
    assert_eq!(app_children.len(), 1);
    assert_eq!(app_children[0]["name"], "node_modules");
    assert_eq!(app_children[0]["category"], "dependencies");
    assert_eq!(app_children[0]["children"].as_array().unwrap().len(), 0);
}

#[test]
fn analyze_human_disclosures_handle_truncation_cross_devices_depth_and_unreadable_root() {
    use crate::core::analyzer::{AnalyzerConfig, SizeMetric, analyze_path_quiet};
    use crate::core::cancel::CancelToken;

    // 1. Truncated root uses "omitted files and overflowed subtrees" + cross-devices note omits flag hint
    let tmp = tempfile::tempdir().expect("tempdir");
    write_fixture_file(&tmp.path().join("a/sub1/big.bin"), 40_000);
    write_fixture_file(&tmp.path().join("b/sub2/mid.bin"), 30_000);
    write_fixture_file(&tmp.path().join("c/sub3/small.bin"), 20_000);
    write_fixture_file(&tmp.path().join("root_f.bin"), 10_000);

    let mut trunc_report = analyze_path_quiet(
        &AnalyzerConfig::new(tmp.path())
            .with_metric(SizeMetric::Apparent)
            .with_one_file_system(false)
            .with_max_nodes(2),
        &CancelToken::new(),
    )
    .expect("truncated analyze");
    trunc_report.summary.skipped_other_fs_count = 2;

    let mut trunc_buf = Vec::new();
    write_analyze_human(
        &mut trunc_buf,
        &trunc_report,
        &AnalyzeRenderOptions {
            metric: SizeMetric::Apparent,
            top: 15,
            depth: 1,
            min_percent: 0.0,
        },
    )
    .expect("write truncated human");
    let trunc_str = String::from_utf8(trunc_buf).expect("utf8");
    assert!(trunc_str.contains("omitted files and overflowed subtrees"));
    assert!(!trunc_str.contains("smaller direct file"));
    assert!(trunc_str.contains("2 virtual/system mounts were skipped."));
    assert!(!trunc_str.contains("pass --cross-devices"));
    assert_strictly_read_only_copy("truncated cross-devices human", &trunc_str);

    // 2. Depth > 1 clarifies "--min-percent" disclosure as "of root", depth == 1 omits "of root"
    let (_sample_tmp, sample_report) = build_sample_analyze_report();
    let mut d1_buf = Vec::new();
    write_analyze_human(
        &mut d1_buf,
        &sample_report,
        &AnalyzeRenderOptions {
            metric: SizeMetric::Apparent,
            top: 15,
            depth: 1,
            min_percent: 5.0,
        },
    )
    .expect("depth 1 min-percent");
    let d1_str = String::from_utf8(d1_buf).expect("utf8");
    assert!(d1_str.contains("below 5.0% threshold hidden"));
    assert!(!d1_str.contains("below 5.0% of root threshold hidden"));

    let mut d2_buf = Vec::new();
    write_analyze_human(
        &mut d2_buf,
        &sample_report,
        &AnalyzeRenderOptions {
            metric: SizeMetric::Apparent,
            top: 15,
            depth: 2,
            min_percent: 5.0,
        },
    )
    .expect("depth 2 min-percent");
    let d2_str = String::from_utf8(d2_buf).expect("utf8");
    assert!(d2_str.contains("below 5.0% of root threshold hidden"));
    assert_strictly_read_only_copy("depth 2 min-percent human", &d2_str);

    // 3. Unreadable root displays read-failure message instead of "Directory is empty."
    #[cfg(unix)]
    if !crate::core::sys::is_running_as_root() {
        use std::os::unix::fs::PermissionsExt;

        let locked_tmp = tempfile::tempdir().expect("locked tempdir");
        let locked_root = locked_tmp.path().join("locked_root");
        std::fs::create_dir_all(&locked_root).expect("create locked_root");
        std::fs::set_permissions(&locked_root, std::fs::Permissions::from_mode(0o000))
            .expect("chmod 000");
        let locked_report = analyze_path_quiet(
            &AnalyzerConfig::new(&locked_root).with_metric(SizeMetric::Apparent),
            &CancelToken::new(),
        );
        let _ = std::fs::set_permissions(&locked_root, std::fs::Permissions::from_mode(0o755));
        let locked_report = locked_report.expect("analyze unreadable root");

        let mut locked_buf = Vec::new();
        write_analyze_human(
            &mut locked_buf,
            &locked_report,
            &AnalyzeRenderOptions {
                metric: SizeMetric::Apparent,
                ..AnalyzeRenderOptions::default()
            },
        )
        .expect("write unreadable root human");
        let locked_str = String::from_utf8(locked_buf).expect("utf8");
        assert!(locked_str.contains("Directory could not be read."));
        assert!(!locked_str.contains("due to permissions"));
        assert!(!locked_str.contains("Directory is empty."));
        assert_strictly_read_only_copy("unreadable root human", &locked_str);
    }
}

#[test]
fn analyze_human_escapes_terminal_control_characters() {
    use crate::core::analyzer::{AnalyzerConfig, SizeMetric, analyze_path_quiet};
    use crate::core::cancel::CancelToken;
    use std::path::PathBuf;

    let tmp = tempfile::tempdir().expect("tempdir");
    let tricky_name = "bad\x1b[2J\nforged-report";
    std::fs::create_dir_all(tmp.path().join(tricky_name)).expect("create tricky dir");
    std::fs::write(
        tmp.path().join(tricky_name).join("big.bin"),
        vec![1u8; 8_192],
    )
    .expect("write big.bin");
    std::fs::write(tmp.path().join("other.bin"), vec![2u8; 1_024]).expect("write other.bin");

    let mut report = analyze_path_quiet(
        &AnalyzerConfig::new(tmp.path()).with_metric(SizeMetric::Apparent),
        &CancelToken::new(),
    )
    .expect("analyze tricky fixture");
    report.root_path = PathBuf::from("/tmp/root\x1b[31m\r\nforged-root");
    report.summary.unreadable_entries = 1;
    report.summary.unreadable_samples =
        vec![PathBuf::from("/tmp/unreadable\x1b[2J\nforged-sample")];

    let mut buf = Vec::new();
    write_analyze_human(
        &mut buf,
        &report,
        &AnalyzeRenderOptions {
            metric: SizeMetric::Apparent,
            ..AnalyzeRenderOptions::default()
        },
    )
    .expect("write escaped human output");
    let rendered = String::from_utf8(buf).expect("utf8");

    assert!(
        !rendered.contains('\x1b'),
        "raw ESC sequence leaked into human output:\n{rendered}"
    );
    assert!(
        !rendered.contains('\r'),
        "raw CR leaked into human output:\n{rendered}"
    );
    assert!(
        !rendered.lines().any(|line| line.starts_with("forged-")),
        "unescaped newline forged a report line:\n{rendered}"
    );
    assert!(rendered.contains("bad\\u{1b}[2J\\nforged-report/"));
    assert!(rendered.contains("/tmp/root\\u{1b}[31m\\r\\nforged-root"));
    assert!(rendered.contains("/tmp/unreadable\\u{1b}[2J\\nforged-sample"));
    assert!(rendered.contains("Primary space holder: bad\\u{1b}[2J\\nforged-report"));
}

#[cfg(unix)]
#[test]
fn analyze_json_handles_non_utf8_unix_paths_lossily() {
    use crate::core::analyzer::{
        AnalysisReport, AnalysisSummary, AnalysisTree, AnalyzerNode, FootprintCategory, NodeId,
        NodeKind, SizeMetric,
    };
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    use std::path::PathBuf;

    let non_utf8_root = PathBuf::from(OsStr::from_bytes(b"/tmp/root-\xff"));
    let non_utf8_dir = PathBuf::from(OsStr::from_bytes(b"/tmp/root-\xff/logs-\xfe"));
    let non_utf8_sample = PathBuf::from(OsStr::from_bytes(b"/tmp/root-\xff/locked-\xfd"));

    let root = AnalyzerNode {
        id: NodeId::ROOT,
        parent: None,
        name: "root-\u{fffd}".to_string(),
        path: non_utf8_root.clone(),
        kind: NodeKind::Directory,
        category: None,
        allocated_bytes: 8_192,
        apparent_bytes: 8_192,
        file_count: 2,
        dir_count: 1,
        direct_file_count: 1,
        omitted_file_count: 0,
        omitted_allocated_bytes: 0,
        omitted_apparent_bytes: 0,
        unreadable_count: 1,
        truncated: false,
        children: vec![NodeId(1), NodeId(2)],
    };
    let dir_child = AnalyzerNode {
        id: NodeId(1),
        parent: Some(NodeId::ROOT),
        name: "logs-\u{fffd}".to_string(),
        path: non_utf8_dir,
        kind: NodeKind::Directory,
        category: Some(FootprintCategory::LogsAndCrashData),
        allocated_bytes: 7_168,
        apparent_bytes: 7_168,
        file_count: 1,
        dir_count: 0,
        direct_file_count: 1,
        omitted_file_count: 0,
        omitted_allocated_bytes: 0,
        omitted_apparent_bytes: 0,
        unreadable_count: 0,
        truncated: false,
        children: vec![],
    };
    let sibling_file = AnalyzerNode {
        id: NodeId(2),
        parent: Some(NodeId::ROOT),
        name: "other.bin".to_string(),
        path: PathBuf::from(OsStr::from_bytes(b"/tmp/root-\xff/other.bin")),
        kind: NodeKind::File,
        category: None,
        allocated_bytes: 1_024,
        apparent_bytes: 1_024,
        file_count: 1,
        dir_count: 0,
        direct_file_count: 0,
        omitted_file_count: 0,
        omitted_allocated_bytes: 0,
        omitted_apparent_bytes: 0,
        unreadable_count: 0,
        truncated: false,
        children: vec![],
    };

    let report = AnalysisReport {
        root_path: non_utf8_root,
        default_metric: SizeMetric::Apparent,
        one_file_system: true,
        include_hidden: true,
        disk_usage: None,
        summary: AnalysisSummary {
            allocated_bytes: 8_192,
            apparent_bytes: 8_192,
            file_count: 2,
            dir_count: 1,
            unreadable_entries: 1,
            unreadable_samples: vec![non_utf8_sample],
            skipped_other_fs_count: 0,
            skipped_other_fs_samples: vec![],
            hardlink_duplicates_skipped: 0,
            truncated: false,
            duration_ms: 1,
        },
        tree: AnalysisTree::new(vec![root, dir_child, sibling_file], vec![]),
    };

    let json = render_analyze_json(
        &report,
        &AnalyzeRenderOptions {
            metric: SizeMetric::Apparent,
            ..AnalyzeRenderOptions::default()
        },
    )
    .expect("non-UTF-8 paths must serialize lossily without failing");
    let parsed: serde_json::Value = serde_json::from_str(&json).expect("valid JSON");

    assert_eq!(parsed["read_only"], true);
    assert_eq!(parsed["root_path"], "/tmp/root-\u{fffd}");
    assert_eq!(
        parsed["entries"][0]["path"],
        "/tmp/root-\u{fffd}/logs-\u{fffd}"
    );
    assert_eq!(
        parsed["summary"]["unreadable_samples"][0],
        "/tmp/root-\u{fffd}/locked-\u{fffd}"
    );
    assert!(
        parsed["insights"]
            .as_array()
            .expect("insights array")
            .iter()
            .any(|i| i["path"] == "/tmp/root-\u{fffd}/logs-\u{fffd}"),
        "expected insight with lossily encoded non-UTF-8 path: {parsed}"
    );
}
