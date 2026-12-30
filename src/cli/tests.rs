use super::*;
use crate::core::error::CleanerError;
use crate::core::sys::DiskUsage;
use crate::core::types::{ScanContext, ScanPolicy};
use clap::Parser;
use std::io;
use std::sync::Arc;

#[test]
fn parses_no_subcommand_for_gui_launch() {
    let cli = Cli::try_parse_from(["bit-janitor"]).expect("parse empty");
    assert!(cli.command.is_none());
}

#[test]
fn parses_scan_and_clean_flags() {
    let scan = Cli::try_parse_from([
        "bit-janitor",
        "scan",
        "--json",
        "--keep",
        "3",
        "--days",
        "14",
        "-m",
        "generations",
        "-m",
        "dev_caches",
    ])
    .expect("parse scan");

    match scan.command {
        Some(Commands::Scan(s)) => {
            assert!(s.json);
            assert_eq!(s.policy.keep, 3);
            assert_eq!(s.policy.days, Some(14));
            assert_eq!(s.policy.modules, vec!["generations", "dev_caches"]);
        }
        _ => panic!("expected Scan"),
    }

    let clean = Cli::try_parse_from([
        "bit-janitor",
        "clean",
        "--dry-run",
        "--keep",
        "7",
        "--include-volumes",
        "--optimise-store",
        "--include-autoremove",
        "--include-orphans",
        "--include-xcode-archives",
        "--include-apfs-snapshots",
        "--include-ostree-rollback",
        "-y",
    ])
    .expect("parse clean");

    match clean.command {
        Some(Commands::Clean(c)) => {
            assert!(c.dry_run);
            assert_eq!(c.policy.keep, 7);
            assert!(c.include_volumes);
            assert!(c.optimise_store);
            assert!(c.include_autoremove);
            assert!(c.include_orphans);
            assert!(c.include_xcode_archives);
            assert!(c.include_apfs_snapshots);
            assert!(c.include_ostree_rollback);
            assert_eq!(c.elevator, ElevatorArg::Auto);
            assert!(c.yes);
        }
        _ => panic!("expected Clean"),
    }

    let scan_all = Cli::try_parse_from(["bit-janitor", "scan", "--all-modules"])
        .expect("parse scan --all-modules");
    match scan_all.command {
        Some(Commands::Scan(s)) => assert!(s.all_modules),
        _ => panic!("expected Scan"),
    }

    let mods =
        Cli::try_parse_from(["bit-janitor", "modules", "--all", "--json"]).expect("parse modules");
    match mods.command {
        Some(Commands::Modules(m)) => {
            assert!(m.all);
            assert!(m.json);
        }
        _ => panic!("expected Modules"),
    }

    for (flag, expected) in [
        ("auto", ElevatorArg::Auto),
        ("run0", ElevatorArg::Run0),
        ("pkexec", ElevatorArg::Pkexec),
        ("osascript", ElevatorArg::Osascript),
        ("sudo", ElevatorArg::Sudo),
    ] {
        let parsed = Cli::try_parse_from(["bit-janitor", "clean", "--elevator", flag])
            .expect("parse --elevator");
        match parsed.command {
            Some(Commands::Clean(c)) => assert_eq!(c.elevator, expected),
            _ => panic!("expected Clean"),
        }
    }
}

fn test_runtime(
    runner: Arc<dyn crate::core::command::CommandRunner>,
    home: std::path::PathBuf,
    caps: crate::core::platform::HostCapabilities,
    policy: ScanPolicy,
) -> CliRuntime {
    let mut scan_ctx = ScanContext::for_home(runner, home);
    scan_ctx.capabilities = caps;
    scan_ctx.policy = policy;
    CliRuntime {
        disk_usage: Some(DiskUsage {
            total_bytes: 100_000,
            available_bytes: 40_000,
            used_bytes: 60_000,
        }),
        scan_ctx,
    }
}

struct CliTestHarness {
    dir: tempfile::TempDir,
    runner: Arc<crate::core::command::MockCommandRunner>,
    caps: crate::core::platform::HostCapabilities,
}

impl CliTestHarness {
    fn new(runner: Arc<crate::core::command::MockCommandRunner>) -> Self {
        Self {
            dir: tempfile::tempdir().expect("tempdir"),
            runner,
            caps: crate::core::platform::HostCapabilities::linux(
                crate::core::platform::LinuxDistro::Other,
            ),
        }
    }

    fn write_cargo_fixture(&self, size: usize) -> std::path::PathBuf {
        let cargo_pkg = self.dir.path().join(".cargo/registry/cache/crate.crate");
        std::fs::create_dir_all(cargo_pkg.parent().unwrap()).unwrap();
        std::fs::write(&cargo_pkg, vec![0u8; size]).unwrap();
        cargo_pkg
    }

    fn run(&self, args: &[&str], stdin_bytes: &[u8]) -> crate::core::error::Result<String> {
        let cmd = Cli::try_parse_from(args)
            .expect("parse")
            .command
            .expect("subcommand");
        let mut out = Vec::new();
        let mut input = io::Cursor::new(stdin_bytes.to_vec());
        let runner = self.runner.clone();
        let home = self.dir.path().to_path_buf();
        let caps = self.caps.clone();
        run_with(
            cmd,
            |_, _, policy| Ok(test_runtime(runner, home, caps, policy)),
            &mut input,
            &mut out,
        )?;
        Ok(String::from_utf8(out).expect("utf8"))
    }
}

#[test]
fn run_with_modules_json_and_human_filter_by_capabilities() {
    let harness = CliTestHarness::new(Arc::new(crate::core::command::MockCommandRunner::new()));
    let out = harness
        .run(&["bit-janitor", "modules", "--json"], b"")
        .expect("modules --json");

    let parsed: serde_json::Value = serde_json::from_str(&out).expect("valid json");
    let mods = parsed["modules"].as_array().expect("modules array");
    assert!(mods.iter().any(|m| m["id"] == "dev_caches"));
    assert!(!mods.iter().any(|m| m["id"] == "generations"));

    let out_all = harness
        .run(&["bit-janitor", "modules", "--all", "--json"], b"")
        .expect("modules --all --json");

    let parsed_all: serde_json::Value = serde_json::from_str(&out_all).expect("valid json");
    assert_eq!(parsed_all["modules"].as_array().unwrap().len(), 16);
}

#[test]
fn run_with_scan_json_outputs_reports_and_reclaimable_bytes() {
    let harness = CliTestHarness::new(Arc::new(crate::core::command::MockCommandRunner::new()));
    harness.write_cargo_fixture(2048);

    let out = harness
        .run(&["bit-janitor", "scan", "--json", "-m", "dev_caches"], b"")
        .expect("scan --json");

    let parsed: serde_json::Value = serde_json::from_str(&out).expect("valid json");
    assert_eq!(parsed["total_reclaimable_bytes"].as_u64(), Some(2048));
    assert_eq!(parsed["reports"][0]["module_id"], "dev_caches");
}

#[test]
fn run_with_clean_dry_run_does_not_delete_files() {
    let harness = CliTestHarness::new(Arc::new(crate::core::command::MockCommandRunner::new()));
    let cargo_pkg = harness.write_cargo_fixture(1024);

    let stdout_text = harness
        .run(
            &["bit-janitor", "clean", "--dry-run", "-m", "dev_caches"],
            b"",
        )
        .expect("clean --dry-run");
    assert!(stdout_text.contains("Dry-Run Preview"));
    assert!(cargo_pkg.exists());
}

#[test]
fn run_with_clean_json_without_yes_refuses_to_delete() {
    let harness = CliTestHarness::new(Arc::new(crate::core::command::MockCommandRunner::new()));
    let cargo_pkg = harness.write_cargo_fixture(1024);

    let err = harness
        .run(&["bit-janitor", "clean", "--json", "-m", "dev_caches"], b"")
        .unwrap_err();
    assert!(matches!(err, CleanerError::InvalidConfig(_)));
    assert!(cargo_pkg.exists());
}

#[test]
fn run_with_clean_interactive_decline_aborts_without_cleaning() {
    let harness = CliTestHarness::new(Arc::new(crate::core::command::MockCommandRunner::new()));
    let cargo_pkg = harness.write_cargo_fixture(1024);

    let stdout_text = harness
        .run(&["bit-janitor", "clean", "-m", "dev_caches"], b"n\n")
        .expect("clean decline");
    assert!(stdout_text.contains("Proceed? [y/N]:"));
    assert!(stdout_text.contains("Aborted."));
    assert!(cargo_pkg.exists());
}

#[test]
fn run_with_clean_interactive_accept_cleans_and_reports_errors() {
    let harness = CliTestHarness::new(Arc::new(crate::core::command::MockCommandRunner::new()));
    let cargo_pkg = harness.write_cargo_fixture(1024);

    harness
        .run(&["bit-janitor", "clean", "-m", "dev_caches"], b"y\n")
        .expect("clean accept");
    assert!(!cargo_pkg.exists());

    // Verify error propagation returns CleanerError::CleanFailed
    let fail_runner = Arc::new(
        crate::core::command::MockCommandRunner::new()
            .with_available("docker")
            .on_command(
                "docker",
                &["system", "df", "--format", "{{json .}}"],
                Ok(crate::core::command::CommandOutput::ok(
                    "{\"Type\":\"Build Cache\",\"Size\":\"10MB\",\"Reclaimable\":\"10MB\"}",
                )),
            )
            .on_command(
                "docker",
                &["builder", "prune", "-af"],
                Err("docker daemon error".to_string()),
            ),
    );
    let fail_harness = CliTestHarness::new(fail_runner);
    let err = fail_harness
        .run(&["bit-janitor", "clean", "-y", "-m", "containers"], b"")
        .unwrap_err();
    assert!(matches!(err, CleanerError::CleanFailed));
}

#[test]
fn rejects_invalid_journal_size_and_skips_prompt_when_nothing_to_clean() {
    let harness = CliTestHarness::new(Arc::new(crate::core::command::MockCommandRunner::new()));
    let err = harness
        .run(
            &[
                "bit-janitor",
                "scan",
                "--journal-size",
                "not-a-size",
                "-m",
                "dev_caches",
            ],
            b"",
        )
        .unwrap_err();
    assert!(matches!(err, CleanerError::InvalidConfig(_)));

    // Interactive clean on an empty home should print "Nothing to clean." and skip prompt.
    let text = harness
        .run(&["bit-janitor", "clean", "-m", "dev_caches"], b"")
        .expect("empty interactive clean");
    assert!(text.contains("Nothing to clean."));
    assert!(!text.contains("Proceed?"));
}

#[test]
fn parses_analyze_defaults_all_flags_and_rejects_destructive_flags() {
    let default_cmd = Cli::try_parse_from(["bit-janitor", "analyze"]).expect("parse default");
    match default_cmd.command {
        Some(Commands::Analyze(a)) => {
            assert!(a.path.is_none());
            assert_eq!(a.top, 15);
            assert_eq!(a.depth, 1);
            assert_eq!(a.min_percent, 0.0);
            assert!(!a.apparent_size);
            assert!(!a.cross_devices);
            assert!(!a.exclude_hidden);
            assert!(!a.json);
        }
        _ => panic!("expected Analyze"),
    }

    let custom_cmd = Cli::try_parse_from([
        "bit-janitor",
        "analyze",
        "/tmp/sample-target",
        "--top",
        "5",
        "--depth",
        "3",
        "--min-percent",
        "2.5",
        "--apparent-size",
        "--cross-devices",
        "--exclude-hidden",
        "--json",
    ])
    .expect("parse custom analyze");
    match custom_cmd.command {
        Some(Commands::Analyze(a)) => {
            assert_eq!(a.path, Some(std::path::PathBuf::from("/tmp/sample-target")));
            assert_eq!(a.top, 5);
            assert_eq!(a.depth, 3);
            assert!((a.min_percent - 2.5).abs() < f64::EPSILON);
            assert!(a.apparent_size);
            assert!(a.cross_devices);
            assert!(a.exclude_hidden);
            assert!(a.json);
        }
        _ => panic!("expected Analyze"),
    }

    for forbidden_flag in ["--clean", "--delete", "--remove", "--yes", "--elevator"] {
        assert!(
            Cli::try_parse_from(["bit-janitor", "analyze", forbidden_flag]).is_err(),
            "analyze subcommand must never accept destructive flag `{forbidden_flag}`"
        );
    }
}

#[test]
fn analyze_validates_arguments_and_target_paths_loudly() {
    let harness = CliTestHarness::new(Arc::new(crate::core::command::MockCommandRunner::new()));

    for (args, expected_fragment) in [
        (vec!["bit-janitor", "analyze", "--top", "0"], "--top"),
        (vec!["bit-janitor", "analyze", "--depth", "0"], "--depth"),
        (vec!["bit-janitor", "analyze", "--depth", "17"], "--depth"),
        (
            vec!["bit-janitor", "analyze", "--min-percent=-0.1"],
            "--min-percent",
        ),
        (
            vec!["bit-janitor", "analyze", "--min-percent=100.1"],
            "--min-percent",
        ),
        (
            vec!["bit-janitor", "analyze", "--min-percent=NaN"],
            "--min-percent",
        ),
        (
            vec!["bit-janitor", "analyze", "--min-percent=inf"],
            "--min-percent",
        ),
    ] {
        let err = harness
            .run(&args, b"")
            .expect_err("invalid analyze args must fail loudly");
        assert!(
            matches!(err, CleanerError::InvalidConfig(ref msg) if msg.contains(expected_fragment)),
            "unexpected error for {args:?}: {err}"
        );
    }

    assert!(
        Cli::try_parse_from(["bit-janitor", "analyze", ""]).is_err(),
        "clap rejects empty path argument"
    );
    let empty_path_args = AnalyzeArgs {
        path: Some(std::path::PathBuf::new()),
        top: 15,
        depth: 1,
        min_percent: 0.0,
        apparent_size: false,
        cross_devices: false,
        exclude_hidden: false,
        json: false,
    };
    assert!(matches!(
        empty_path_args.validate(),
        Err(CleanerError::InvalidConfig(ref msg)) if msg.contains("target path")
    ));

    let missing = harness.dir.path().join("does-not-exist");
    let missing_str = missing.to_string_lossy().into_owned();
    let missing_err = harness
        .run(&["bit-janitor", "analyze", &missing_str], b"")
        .expect_err("missing target must fail");
    assert!(matches!(missing_err, CleanerError::Io { .. }));

    let plain_file = harness.write_cargo_fixture(512);
    let plain_str = plain_file.to_string_lossy().into_owned();
    let file_err = harness
        .run(&["bit-janitor", "analyze", &plain_str], b"")
        .expect_err("file target must fail");
    assert!(matches!(file_err, CleanerError::InvalidConfig(_)));
}

#[test]
fn run_with_analyze_defaults_to_home_respects_flags_and_is_strictly_read_only() {
    let harness = CliTestHarness::new(Arc::new(crate::core::command::MockCommandRunner::new()));
    let hidden_file = harness.write_cargo_fixture(4_096);
    let dep_file = harness.dir.path().join("projects/node_modules/lib.bin");
    std::fs::create_dir_all(dep_file.parent().unwrap()).unwrap();
    std::fs::write(&dep_file, vec![b'd'; 12_000]).unwrap();
    let doc_file = harness.dir.path().join("docs/readme.txt");
    std::fs::create_dir_all(doc_file.parent().unwrap()).unwrap();
    std::fs::write(&doc_file, vec![b'r'; 2_000]).unwrap();

    // 1. Default target = home_dir, hidden included
    let out_default = harness
        .run(
            &["bit-janitor", "analyze", "--apparent-size", "--json"],
            b"",
        )
        .expect("analyze default home json");
    let json_default: serde_json::Value = serde_json::from_str(&out_default).expect("valid json");
    assert_eq!(json_default["read_only"], true);
    assert_eq!(json_default["metric"], "apparent");
    assert_eq!(json_default["one_file_system"], true);
    assert_eq!(json_default["include_hidden"], true);
    assert_eq!(json_default["summary"]["apparent_bytes"], 18_096);
    assert_eq!(json_default["summary"]["file_count"], 3);

    // 2. Explicit path + --exclude-hidden + --cross-devices + --depth 2 + --top 2
    let target_str = harness.dir.path().to_string_lossy().into_owned();
    let out_custom = harness
        .run(
            &[
                "bit-janitor",
                "analyze",
                &target_str,
                "--exclude-hidden",
                "--cross-devices",
                "--depth",
                "2",
                "--top",
                "2",
                "--apparent-size",
                "--json",
            ],
            b"",
        )
        .expect("analyze custom flags json");
    let json_custom: serde_json::Value = serde_json::from_str(&out_custom).expect("valid json");
    assert_eq!(json_custom["include_hidden"], false);
    assert_eq!(json_custom["one_file_system"], false);
    assert_eq!(json_custom["summary"]["apparent_bytes"], 14_000);
    assert_eq!(json_custom["summary"]["file_count"], 2);
    let projects_children = json_custom["entries"][0]["children"]
        .as_array()
        .expect("nested children");
    assert_eq!(projects_children[0]["name"], "node_modules");

    // 3. Human output contains read-only notice and zero deletion-suggesting phrasing
    let out_human = harness
        .run(
            &["bit-janitor", "analyze", &target_str, "--apparent-size"],
            b"",
        )
        .expect("analyze human");
    assert!(out_human.contains("BitJanitor — Disk Space Analyzer (Read-Only)"));
    assert!(out_human.contains("Read-only report: BitJanitor made no changes to your files."));
    assert!(out_human.contains("projects/"));
    let lower = out_human.to_ascii_lowercase();
    for forbidden in ["delete", "remove", "purge", "wipe", "trash", "safe to"] {
        assert!(
            !lower.contains(forbidden),
            "forbidden wording `{forbidden}` in CLI analyze output"
        );
    }

    // 4. Strict read-only invariant: every file untouched and zero shell commands executed
    assert_eq!(std::fs::metadata(&hidden_file).unwrap().len(), 4_096);
    assert_eq!(std::fs::metadata(&dep_file).unwrap().len(), 12_000);
    assert_eq!(std::fs::metadata(&doc_file).unwrap().len(), 2_000);
    assert!(harness.runner.recorded_commands().is_empty());
}

#[test]
fn resolve_analyze_target_allows_explicit_path_without_home_and_validates_fallback() {
    use std::ffi::OsStr;
    use std::path::PathBuf;

    let explicit = commands::resolve_analyze_target(Some(PathBuf::from("/var/log")), None)
        .expect("explicit path must not require HOME");
    assert_eq!(explicit, PathBuf::from("/var/log"));

    let from_home =
        commands::resolve_analyze_target(None, Some(OsStr::new("/home/tester"))).expect("HOME");
    assert_eq!(from_home, PathBuf::from("/home/tester"));

    let missing_home = commands::resolve_analyze_target(None, None)
        .expect_err("omitted path without HOME must fail loudly");
    assert!(matches!(missing_home, CleanerError::InvalidConfig(_)));

    let relative_home = commands::resolve_analyze_target(None, Some(OsStr::new("relative/home")))
        .expect_err("relative HOME must fail loudly");
    assert!(matches!(relative_home, CleanerError::InvalidConfig(_)));
}
