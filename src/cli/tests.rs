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
