use crate::common::write_sized_file;
use bit_janitor::cli::{self, Cli, CliRuntime};
use bit_janitor::core::analyzer::{
    AnalyzeProgress, AnalyzerConfig, FootprintCategory, InsightKind, SizeMetric, analyze_path,
    analyze_path_quiet,
};
use bit_janitor::core::cancel::CancelToken;
use bit_janitor::core::command::{CommandRunner, MockCommandRunner};
use bit_janitor::core::error::CleanerError;
use bit_janitor::core::platform::{HostCapabilities, LinuxDistro};
use bit_janitor::core::sys::DiskUsage;
use bit_janitor::core::types::{ScanContext, ScanPolicy};
use clap::Parser;
use std::collections::BTreeMap;
use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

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

#[derive(Debug, Clone, PartialEq, Eq)]
enum EntryKind {
    Dir,
    File,
    Symlink,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct EntrySnapshot {
    kind: EntryKind,
    len: u64,
    modified: Option<SystemTime>,
    symlink_target: Option<PathBuf>,
    contents: Option<Vec<u8>>,
    #[cfg(unix)]
    mode: u32,
    #[cfg(unix)]
    nlink: u64,
    #[cfg(unix)]
    ino: u64,
}

fn snapshot_tree(root: &Path) -> BTreeMap<PathBuf, EntrySnapshot> {
    let mut map = BTreeMap::new();
    let mut stack = vec![root.to_path_buf()];

    while let Some(path) = stack.pop() {
        let meta = fs::symlink_metadata(&path).expect("symlink_metadata for snapshot");
        let file_type = meta.file_type();
        let rel = path
            .strip_prefix(root)
            .expect("strip snapshot root")
            .to_path_buf();

        let (kind, symlink_target, contents) = if file_type.is_symlink() {
            (
                EntryKind::Symlink,
                Some(fs::read_link(&path).expect("read_link")),
                None,
            )
        } else if file_type.is_dir() {
            for entry in fs::read_dir(&path).expect("read_dir for snapshot") {
                stack.push(entry.expect("dir entry").path());
            }
            (EntryKind::Dir, None, None)
        } else {
            (
                EntryKind::File,
                None,
                Some(fs::read(&path).expect("read file")),
            )
        };

        #[cfg(unix)]
        let (mode, nlink, ino) = {
            use std::os::unix::fs::MetadataExt;
            (meta.mode(), meta.nlink(), meta.ino())
        };

        map.insert(
            rel,
            EntrySnapshot {
                kind,
                len: meta.len(),
                modified: meta.modified().ok(),
                symlink_target,
                contents,
                #[cfg(unix)]
                mode,
                #[cfg(unix)]
                nlink,
                #[cfg(unix)]
                ino,
            },
        );
    }

    map
}

fn make_cli_runtime(
    home: &Path,
    runner: Arc<dyn CommandRunner>,
    cancel: Option<CancelToken>,
    policy: ScanPolicy,
) -> CliRuntime {
    let mut scan_ctx = ScanContext::for_home(runner, home.to_path_buf());
    scan_ctx.capabilities = HostCapabilities::linux(LinuxDistro::Other);
    scan_ctx.policy = policy;
    if let Some(token) = cancel {
        scan_ctx.cancel = token;
    }
    CliRuntime {
        disk_usage: Some(DiskUsage {
            total_bytes: 200 * 1024 * 1024 * 1024,
            available_bytes: 80 * 1024 * 1024 * 1024,
            used_bytes: 120 * 1024 * 1024 * 1024,
        }),
        scan_ctx,
        schedule_runtime: None,
    }
}

fn run_cli_analyze(
    args: &[&str],
    home: &Path,
    runner: Arc<MockCommandRunner>,
    cancel: Option<CancelToken>,
) -> bit_janitor::core::error::Result<String> {
    let parsed = Cli::try_parse_from(args).expect("parse cli analyze args");
    let command = parsed.command.expect("subcommand");
    let mut stdin = Cursor::new(Vec::<u8>::new());
    let mut stdout = Vec::new();
    let home_owned = home.to_path_buf();

    cli::run_with(
        command,
        move |_elev, _json, policy| Ok(make_cli_runtime(&home_owned, runner, cancel, policy)),
        &mut stdin,
        &mut stdout,
    )?;

    Ok(String::from_utf8(stdout).expect("utf-8 cli output"))
}

fn assert_neutral_output(context: &str, text: &str, root: &Path) {
    let mut sanitized = text.replace(root.to_string_lossy().as_ref(), "<ROOT>");
    if let Ok(canon) = fs::canonicalize(root) {
        sanitized = sanitized.replace(canon.to_string_lossy().as_ref(), "<ROOT>");
    }
    let lower = sanitized.to_ascii_lowercase();
    for forbidden in FORBIDDEN_WORDING_FRAGMENTS {
        assert!(
            !lower.contains(forbidden),
            "forbidden deletion-suggesting wording `{forbidden}` found in {context}:\n{sanitized}"
        );
    }
}

#[test]
fn strict_zero_mutation_invariant_across_core_and_cli() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();

    // Multi-level tree with recognized categories, hidden directories, and regular files.
    write_sized_file(&root.join("projects/web/node_modules/pkg/index.js"), 24_000);
    write_sized_file(
        &root.join("projects/web/node_modules/pkg/nested/bundle.bin"),
        16_000,
    );
    write_sized_file(&root.join("projects/api/target/debug/server.bin"), 20_000);
    write_sized_file(&root.join(".cache/pip/wheel.whl"), 12_000);
    write_sized_file(&root.join("docs/manual.txt"), 4_000);
    let shared_file = root.join("shared/original.dat");
    write_sized_file(&shared_file, 8_000);

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        fs::hard_link(&shared_file, root.join("shared/hardlink_copy.dat")).expect("hardlink");
        fs::create_dir_all(root.join("links")).expect("links dir");
        symlink("../docs/manual.txt", root.join("links/to_manual.txt")).expect("file symlink");
        symlink("../projects/api", root.join("links/to_api")).expect("dir symlink");
        symlink("../..", root.join("projects/api/loop_root")).expect("cyclic symlink");
    }

    let before = snapshot_tree(root);
    assert!(
        before.len() >= 10,
        "expected rich multi-level fixture tree, got {} entries",
        before.len()
    );

    // 1. Core streaming analyze_path (Allocated)
    let mut progress_snapshots: Vec<AnalyzeProgress> = Vec::new();
    let core_alloc = analyze_path(&AnalyzerConfig::new(root), &CancelToken::new(), &mut |p| {
        progress_snapshots.push(p.clone())
    })
    .expect("core analyze_path allocated");
    assert!(!progress_snapshots.is_empty());
    assert_eq!(
        progress_snapshots.last().unwrap().scanned_files,
        core_alloc.summary.file_count
    );
    assert_eq!(
        snapshot_tree(root),
        before,
        "core analyze_path (allocated) must never mutate any file or metadata"
    );

    // 2. Core analyze_path_quiet (Apparent)
    let core_apparent = analyze_path_quiet(
        &AnalyzerConfig::new(root).with_metric(SizeMetric::Apparent),
        &CancelToken::new(),
    )
    .expect("core analyze_path_quiet apparent");
    assert_eq!(
        snapshot_tree(root),
        before,
        "core analyze_path_quiet (apparent) must never mutate any file or metadata"
    );

    // 3. CLI human and JSON outputs via cli::run_with
    let runner = Arc::new(MockCommandRunner::new());
    let root_arg = root.to_string_lossy().into_owned();

    let human = run_cli_analyze(
        &["bit-janitor", "analyze", &root_arg, "--depth", "2"],
        root,
        Arc::clone(&runner),
        None,
    )
    .expect("cli analyze human");
    assert_eq!(
        snapshot_tree(root),
        before,
        "CLI human analyze must never mutate any file or metadata"
    );

    let json = run_cli_analyze(
        &[
            "bit-janitor",
            "analyze",
            &root_arg,
            "--depth",
            "2",
            "--apparent-size",
            "--json",
        ],
        root,
        Arc::clone(&runner),
        None,
    )
    .expect("cli analyze json");
    assert_eq!(
        snapshot_tree(root),
        before,
        "CLI JSON analyze must never mutate any file or metadata"
    );

    // Zero shell commands or privilege escalations ever executed.
    assert!(runner.recorded_commands().is_empty());
    assert!(runner.recorded_privileged_batches().is_empty());

    // Strict neutral-wording invariant across core insights, human output, and JSON output.
    let apparent_insights = core_apparent.root_insights(SizeMetric::Apparent);
    assert!(
        apparent_insights
            .iter()
            .any(|i| i.kind == InsightKind::CategoryFootprint
                && i.category == Some(FootprintCategory::Dependencies)),
        "expected Dependencies category insight on fixture tree: {apparent_insights:?}"
    );
    for insight in core_alloc
        .root_insights(SizeMetric::Allocated)
        .into_iter()
        .chain(apparent_insights)
    {
        assert_neutral_output("core insight title", &insight.title, root);
        assert_neutral_output("core insight detail", &insight.detail, root);
    }
    assert_neutral_output("cli human output", &human, root);
    assert_neutral_output("cli json output", &json, root);
}

#[cfg(unix)]
#[test]
fn symlink_cycles_non_following_and_unix_hardlink_dedup() {
    use std::os::unix::fs::symlink;

    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();

    let real_file = root.join("real/data.bin");
    write_sized_file(&real_file, 16_384);
    write_sized_file(&root.join("sub/nested.bin"), 8_192);

    // Symlink cycles (parent, self, mutual sibling cycle), file symlink, dir symlink, broken symlink.
    symlink("..", root.join("sub/loop_parent")).expect("parent cycle");
    symlink(".", root.join("sub/loop_self")).expect("self cycle");
    fs::create_dir_all(root.join("dir_a")).expect("dir_a");
    fs::create_dir_all(root.join("dir_b")).expect("dir_b");
    symlink("../dir_b", root.join("dir_a/to_b")).expect("dir_a -> dir_b");
    symlink("../dir_a", root.join("dir_b/to_a")).expect("dir_b -> dir_a");
    symlink(&real_file, root.join("link_to_real_file")).expect("symlink to file");
    symlink(root.join("sub"), root.join("link_to_sub_dir")).expect("symlink to dir");
    symlink("nonexistent_target", root.join("broken_link")).expect("broken symlink");

    // Hardlinks both inside the same directory and across directories.
    let hl_base = root.join("hl/base.bin");
    write_sized_file(&hl_base, 12_288);
    fs::hard_link(&hl_base, root.join("hl/same_dir_link.bin")).expect("same-dir hardlink");
    fs::create_dir_all(root.join("other_dir")).expect("other_dir");
    fs::hard_link(&hl_base, root.join("other_dir/cross_dir_link.bin")).expect("cross-dir hardlink");

    let before = snapshot_tree(root);

    let report = analyze_path_quiet(
        &AnalyzerConfig::new(root).with_metric(SizeMetric::Apparent),
        &CancelToken::new(),
    )
    .expect("analyze symlink cycles and hardlinks");

    // Only real subdirectories counted: real, sub, dir_a, dir_b, hl, other_dir = 6.
    assert_eq!(report.summary.dir_count, 6);
    assert_eq!(report.summary.hardlink_duplicates_skipped, 2);

    let regular_data_bytes = 16_384 + 8_192 + 12_288;
    assert!(
        report.summary.apparent_bytes >= regular_data_bytes
            && report.summary.apparent_bytes < regular_data_bytes + 1_024,
        "symlinks must not be followed and hardlinks must be deduplicated (got {} bytes, regular bytes = {})",
        report.summary.apparent_bytes,
        regular_data_bytes
    );

    let largest_names: Vec<&str> = report
        .tree
        .largest_files()
        .iter()
        .map(|f| f.name.as_str())
        .collect();
    assert_eq!(largest_names.len(), 3);
    assert!(largest_names.contains(&"data.bin"));
    assert!(largest_names.contains(&"nested.bin"));
    assert!(
        largest_names.contains(&"base.bin")
            || largest_names.contains(&"same_dir_link.bin")
            || largest_names.contains(&"cross_dir_link.bin"),
        "hardlinked inode should appear once in largest_files: {largest_names:?}"
    );

    // Verify CLI human + JSON report hardlink deduplication cleanly.
    let runner = Arc::new(MockCommandRunner::new());
    let root_arg = root.to_string_lossy().into_owned();

    let json_text = run_cli_analyze(
        &[
            "bit-janitor",
            "analyze",
            &root_arg,
            "--apparent-size",
            "--json",
        ],
        root,
        Arc::clone(&runner),
        None,
    )
    .expect("cli json");
    let parsed: serde_json::Value = serde_json::from_str(&json_text).expect("valid json");
    assert_eq!(parsed["read_only"], true);
    assert_eq!(parsed["summary"]["hardlink_duplicates_skipped"], 2);
    assert_eq!(parsed["summary"]["dir_count"], 6);

    let human_text = run_cli_analyze(
        &["bit-janitor", "analyze", &root_arg, "--apparent-size"],
        root,
        runner,
        None,
    )
    .expect("cli human");
    assert!(
        human_text.contains("2 duplicate hardlinks were deduplicated"),
        "expected hardlink deduplication note in human output:\n{human_text}"
    );
    assert_neutral_output("symlink/hardlink human output", &human_text, root);
    assert_eq!(snapshot_tree(root), before);
}

#[test]
fn end_to_end_cli_analyze_flags_json_schema_totals_and_neutral_wording() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();

    // Deterministic 100,000-byte tree for exact share percentages:
    // web (50%), api (25%), .cache (15%), docs (8%), misc (2%).
    write_sized_file(&root.join("web/node_modules/pkg.bin"), 50_000);
    write_sized_file(&root.join("api/target/app.bin"), 25_000);
    write_sized_file(&root.join(".cache/pip/pkg.whl"), 15_000);
    write_sized_file(&root.join("docs/guide.txt"), 8_000);
    write_sized_file(&root.join("misc/tiny.txt"), 2_000);

    let canonical_root = fs::canonicalize(root).expect("canonicalize root");
    let runner = Arc::new(MockCommandRunner::new());

    // 1. Default path (omitted path targets home_dir) + --apparent-size + --json
    let json_default_text = run_cli_analyze(
        &["bit-janitor", "analyze", "--apparent-size", "--json"],
        root,
        Arc::clone(&runner),
        None,
    )
    .expect("cli analyze default home json");
    assert_neutral_output("cli default json", &json_default_text, root);

    let val: serde_json::Value = serde_json::from_str(&json_default_text).expect("parse json");
    assert_eq!(val["read_only"], true);
    assert_eq!(val["root_path"], canonical_root.to_string_lossy().as_ref());
    assert_eq!(val["metric"], "apparent");
    assert_eq!(val["one_file_system"], true);
    assert_eq!(val["include_hidden"], true);
    assert!(val["disk_usage"]["total_bytes"].as_u64().unwrap() > 0);

    let summary = &val["summary"];
    assert_eq!(summary["size_bytes"], 100_000);
    assert_eq!(summary["apparent_bytes"], 100_000);
    assert!(summary["allocated_bytes"].is_u64());
    assert_eq!(summary["file_count"], 5);
    assert_eq!(summary["dir_count"], 8);
    assert_eq!(summary["unreadable_entries"], 0);
    assert_eq!(summary["unreadable_samples"].as_array().unwrap().len(), 0);
    assert_eq!(summary["skipped_other_fs_count"], 0);
    assert_eq!(summary["hardlink_duplicates_skipped"], 0);
    assert_eq!(summary["truncated"], false);
    assert!(summary["duration_ms"].is_u64());

    let entries = val["entries"].as_array().expect("entries array");
    let names_and_pcts: Vec<(&str, u64, f64)> = entries
        .iter()
        .map(|e| {
            (
                e["name"].as_str().unwrap(),
                e["size_bytes"].as_u64().unwrap(),
                e["share_of_root_pct"].as_f64().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        names_and_pcts,
        vec![
            ("web", 50_000, 50.0),
            ("api", 25_000, 25.0),
            (".cache", 15_000, 15.0),
            ("docs", 8_000, 8.0),
            ("misc", 2_000, 2.0),
        ]
    );
    // Depth 1 leaves children arrays empty.
    assert!(
        entries
            .iter()
            .all(|e| e["children"].as_array().unwrap().is_empty())
    );

    let insights = val["insights"].as_array().expect("insights array");
    assert!(
        insights.iter().any(|i| i["kind"] == "dominant_entry"),
        "expected dominant_entry insight for web (50%): {insights:?}"
    );
    assert!(
        insights.iter().any(|i| i["kind"] == "top_concentration"),
        "expected top_concentration insight for top 3 (90%): {insights:?}"
    );
    assert!(
        insights
            .iter()
            .any(|i| i["kind"] == "category_footprint" && i["category"] == "dependencies"),
        "expected dependencies category_footprint insight: {insights:?}"
    );
    assert!(
        insights
            .iter()
            .any(|i| i["kind"] == "category_footprint" && i["category"] == "build_artifacts"),
        "expected build_artifacts category_footprint insight: {insights:?}"
    );
    assert!(
        insights.iter().all(|i| i.get("target_node").is_none()),
        "internal target_node arena id must not leak into JSON"
    );

    // 2. --depth 2 --top 3 --min-percent 10 --apparent-size --json
    let root_arg = root.to_string_lossy().into_owned();
    let json_depth_text = run_cli_analyze(
        &[
            "bit-janitor",
            "analyze",
            &root_arg,
            "--depth",
            "2",
            "--top",
            "3",
            "--min-percent",
            "10",
            "--apparent-size",
            "--json",
        ],
        root,
        Arc::clone(&runner),
        None,
    )
    .expect("cli analyze depth 2 json");
    let depth_val: serde_json::Value = serde_json::from_str(&json_depth_text).expect("json");
    let depth_entries = depth_val["entries"].as_array().unwrap();
    let depth_names: Vec<&str> = depth_entries
        .iter()
        .map(|e| e["name"].as_str().unwrap())
        .collect();
    assert_eq!(depth_names, vec!["web", "api", ".cache"]);
    assert_eq!(depth_entries[0]["children"][0]["name"], "node_modules");
    assert_eq!(depth_entries[0]["children"][0]["category"], "dependencies");
    assert!(
        (depth_entries[0]["children"][0]["share_of_parent_pct"]
            .as_f64()
            .unwrap()
            - 100.0)
            .abs()
            < 1e-6
    );
    assert!(
        (depth_entries[0]["children"][0]["share_of_root_pct"]
            .as_f64()
            .unwrap()
            - 50.0)
            .abs()
            < 1e-6
    );
    assert_eq!(depth_entries[1]["children"][0]["name"], "target");
    assert_eq!(
        depth_entries[1]["children"][0]["category"],
        "build_artifacts"
    );

    // 3. Human output with --top 2 --depth 2 --min-percent 5 --apparent-size
    let human_text = run_cli_analyze(
        &[
            "bit-janitor",
            "analyze",
            &root_arg,
            "--top",
            "2",
            "--depth",
            "2",
            "--min-percent",
            "5",
            "--apparent-size",
        ],
        root,
        Arc::clone(&runner),
        None,
    )
    .expect("cli analyze human");
    assert!(human_text.contains("BitJanitor — Disk Space Analyzer (Read-Only)"));
    assert!(human_text.contains("Metric:   Apparent logical size"));
    assert!(human_text.contains("top 2, depth 2, min 5.0%"));
    assert!(human_text.contains("web/"));
    assert!(human_text.contains("node_modules/"));
    assert!(human_text.contains("[Dependencies]"));
    assert!(human_text.contains("api/"));
    assert!(human_text.contains("target/"));
    assert!(human_text.contains("[Build Artifacts]"));
    assert!(human_text.contains("... 2 additional entries not shown"));
    assert!(human_text.contains("... 1 entry below 5.0% of root threshold hidden"));
    assert!(human_text.contains("Space Insights (Observational)"));
    assert!(human_text.contains("Read-only report: BitJanitor made no changes to your files."));
    assert_neutral_output("cli human filtered output", &human_text, root);

    // 4. --exclude-hidden + --cross-devices
    let json_no_hidden_text = run_cli_analyze(
        &[
            "bit-janitor",
            "analyze",
            &root_arg,
            "--exclude-hidden",
            "--cross-devices",
            "--apparent-size",
            "--json",
        ],
        root,
        Arc::clone(&runner),
        None,
    )
    .expect("cli analyze exclude-hidden json");
    let no_hidden: serde_json::Value = serde_json::from_str(&json_no_hidden_text).expect("json");
    assert_eq!(no_hidden["include_hidden"], false);
    assert_eq!(no_hidden["one_file_system"], false);
    assert_eq!(no_hidden["summary"]["apparent_bytes"], 85_000);
    assert_eq!(no_hidden["summary"]["file_count"], 4);
    assert_eq!(no_hidden["summary"]["dir_count"], 6);
    assert!(
        !no_hidden["entries"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["name"] == ".cache")
    );

    // 5. Default metric (Allocated)
    let json_alloc_text = run_cli_analyze(
        &["bit-janitor", "analyze", &root_arg, "--json"],
        root,
        runner,
        None,
    )
    .expect("cli analyze allocated json");
    let alloc_val: serde_json::Value = serde_json::from_str(&json_alloc_text).expect("json");
    assert_eq!(alloc_val["metric"], "allocated");
    assert_eq!(
        alloc_val["summary"]["size_bytes"],
        alloc_val["summary"]["allocated_bytes"]
    );
    assert_neutral_output("cli allocated json", &json_alloc_text, root);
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

#[test]
fn error_and_edge_cases_missing_file_empty_unreadable_and_cancellation() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let runner = Arc::new(MockCommandRunner::new());

    // 1. Non-existent path fails loudly in both core and CLI.
    let missing = root.join("does-not-exist");
    let core_missing = analyze_path_quiet(&AnalyzerConfig::new(&missing), &CancelToken::new())
        .expect_err("core missing path");
    assert!(matches!(core_missing, CleanerError::Io { .. }));

    let missing_arg = missing.to_string_lossy().into_owned();
    let cli_missing = run_cli_analyze(
        &["bit-janitor", "analyze", &missing_arg],
        root,
        Arc::clone(&runner),
        None,
    )
    .expect_err("cli missing path");
    assert!(matches!(cli_missing, CleanerError::Io { .. }));

    // 2. Regular file path instead of directory fails loudly with InvalidConfig.
    let regular_file = root.join("plain.txt");
    write_sized_file(&regular_file, 128);
    let core_file = analyze_path_quiet(&AnalyzerConfig::new(&regular_file), &CancelToken::new())
        .expect_err("core file target");
    assert!(matches!(core_file, CleanerError::InvalidConfig(_)));

    let file_arg = regular_file.to_string_lossy().into_owned();
    let cli_file = run_cli_analyze(
        &["bit-janitor", "analyze", &file_arg],
        root,
        Arc::clone(&runner),
        None,
    )
    .expect_err("cli file target");
    assert!(matches!(cli_file, CleanerError::InvalidConfig(_)));

    // 3. Empty directory succeeds cleanly across core, human CLI, and JSON CLI.
    let empty_dir = root.join("empty_folder");
    fs::create_dir_all(&empty_dir).expect("empty dir");
    let empty_report = analyze_path_quiet(&AnalyzerConfig::new(&empty_dir), &CancelToken::new())
        .expect("core empty dir");
    assert_eq!(empty_report.summary.apparent_bytes, 0);
    assert_eq!(empty_report.summary.allocated_bytes, 0);
    assert_eq!(empty_report.summary.file_count, 0);
    assert_eq!(empty_report.summary.dir_count, 0);
    assert!(empty_report.root_insights(SizeMetric::Apparent).is_empty());

    let empty_arg = empty_dir.to_string_lossy().into_owned();
    let empty_human = run_cli_analyze(
        &["bit-janitor", "analyze", &empty_arg],
        root,
        Arc::clone(&runner),
        None,
    )
    .expect("cli empty human");
    assert!(empty_human.contains("Directory is empty."));
    assert!(empty_human.contains("Read-only report: BitJanitor made no changes to your files."));
    assert_neutral_output("empty dir human", &empty_human, root);

    let empty_json_text = run_cli_analyze(
        &["bit-janitor", "analyze", &empty_arg, "--json"],
        root,
        Arc::clone(&runner),
        None,
    )
    .expect("cli empty json");
    let empty_json: serde_json::Value = serde_json::from_str(&empty_json_text).expect("json");
    assert_eq!(empty_json["read_only"], true);
    assert_eq!(empty_json["summary"]["size_bytes"], 0);
    assert!(empty_json["entries"].as_array().unwrap().is_empty());

    // 4. Pre-cancelled CancelToken aborts cleanly in both core and CLI, plus mid-scan cancel.
    let cancel_tree = root.join("cancel_tree");
    for idx in 0..32usize {
        write_sized_file(&cancel_tree.join(format!("sub_{idx}/file.bin")), 64);
    }

    let pre_cancelled = CancelToken::new();
    pre_cancelled.cancel();
    let core_cancelled = analyze_path_quiet(&AnalyzerConfig::new(&cancel_tree), &pre_cancelled)
        .expect_err("core pre-cancelled");
    assert!(matches!(core_cancelled, CleanerError::Cancelled));

    let cancel_arg = cancel_tree.to_string_lossy().into_owned();
    let cli_cancelled = run_cli_analyze(
        &["bit-janitor", "analyze", &cancel_arg],
        root,
        Arc::clone(&runner),
        Some(pre_cancelled),
    )
    .expect_err("cli pre-cancelled");
    assert!(matches!(cli_cancelled, CleanerError::Cancelled));

    let mid_cancel = CancelToken::new();
    let mid_cancel_handle = mid_cancel.clone();
    let mut progress_hits = 0usize;
    let mid_err = analyze_path(&AnalyzerConfig::new(&cancel_tree), &mid_cancel, &mut |_| {
        progress_hits += 1;
        mid_cancel_handle.cancel();
    })
    .expect_err("core mid-scan cancel");
    assert!(progress_hits >= 1);
    assert!(matches!(mid_err, CleanerError::Cancelled));

    // 5. Unreadable directory (chmod 000 on Unix; skipped cleanly when running as uid 0).
    #[cfg(unix)]
    if !bit_janitor::core::sys::is_running_as_root() {
        use std::os::unix::fs::PermissionsExt;

        let perm_root = root.join("perm_tree");
        write_sized_file(&perm_root.join("readable/ok.bin"), 4_096);
        let locked = perm_root.join("restricted");
        write_sized_file(&locked.join("hidden.bin"), 8_192);
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).expect("chmod 000");
        let _guard = RestorePermissionsGuard {
            path: locked,
            mode: 0o755,
        };

        let perm_report = analyze_path_quiet(
            &AnalyzerConfig::new(&perm_root).with_metric(SizeMetric::Apparent),
            &CancelToken::new(),
        )
        .expect("core non-fatal unreadable scan");
        assert_eq!(perm_report.summary.apparent_bytes, 4_096);
        assert_eq!(perm_report.summary.file_count, 1);
        assert_eq!(perm_report.summary.unreadable_entries, 1);
        assert!(!perm_report.summary.unreadable_samples.is_empty());
        assert!(
            perm_report
                .root_insights(SizeMetric::Apparent)
                .iter()
                .any(|i| i.kind == InsightKind::UnreadablePaths && i.category.is_none())
        );

        let perm_arg = perm_root.to_string_lossy().into_owned();
        let perm_human = run_cli_analyze(
            &["bit-janitor", "analyze", &perm_arg, "--apparent-size"],
            root,
            Arc::clone(&runner),
            None,
        )
        .expect("cli unreadable human");
        assert!(perm_human.contains("Partial visibility: 1 unreadable path"));
        assert!(perm_human.contains("could not be read; totals reflect readable entries only."));
        assert!(!perm_human.contains("due to permissions"));
        assert_neutral_output("unreadable human output", &perm_human, root);

        let perm_json_text = run_cli_analyze(
            &[
                "bit-janitor",
                "analyze",
                &perm_arg,
                "--apparent-size",
                "--json",
            ],
            root,
            runner,
            None,
        )
        .expect("cli unreadable json");
        let perm_json: serde_json::Value = serde_json::from_str(&perm_json_text).expect("json");
        assert_eq!(perm_json["read_only"], true);
        assert_eq!(perm_json["summary"]["unreadable_entries"], 1);
        assert!(
            perm_json["insights"]
                .as_array()
                .unwrap()
                .iter()
                .any(|i| i["kind"] == "unreadable_paths")
        );
        assert_neutral_output("unreadable json output", &perm_json_text, root);

        // Unreadable target root itself reports read-failure message instead of "Directory is empty."
        let locked_root = root.join("locked_target_root");
        fs::create_dir_all(&locked_root).expect("create locked_target_root");
        fs::set_permissions(&locked_root, fs::Permissions::from_mode(0o000)).expect("chmod 000");
        let _root_guard = RestorePermissionsGuard {
            path: locked_root.clone(),
            mode: 0o755,
        };
        let locked_root_arg = locked_root.to_string_lossy().into_owned();
        let locked_root_human = run_cli_analyze(
            &["bit-janitor", "analyze", &locked_root_arg],
            root,
            Arc::new(MockCommandRunner::new()),
            None,
        )
        .expect("cli unreadable root human");
        assert!(locked_root_human.contains("Directory could not be read."));
        assert!(!locked_root_human.contains("due to permissions"));
        assert!(!locked_root_human.contains("Directory is empty."));
        assert_neutral_output("unreadable root human output", &locked_root_human, root);
    }
}

#[test]
fn cli_binary_analyze_explicit_path_succeeds_when_home_env_is_unset() {
    let dir = tempfile::tempdir().expect("tempdir");
    write_sized_file(&dir.path().join("data/blob.bin"), 4_096);

    let output = std::process::Command::new(env!("CARGO_BIN_EXE_bit-janitor"))
        .env_remove("HOME")
        .args([
            "analyze",
            dir.path().to_str().expect("utf-8 tempdir path"),
            "--apparent-size",
            "--json",
        ])
        .output()
        .expect("spawn bit-janitor analyze without HOME");

    assert!(
        output.status.success(),
        "bit-janitor analyze with explicit path should succeed without HOME; stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let parsed: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("valid analyze json");
    assert_eq!(parsed["read_only"], true);
    assert_eq!(parsed["summary"]["apparent_bytes"], 4_096);
    assert_eq!(parsed["summary"]["file_count"], 1);
}
