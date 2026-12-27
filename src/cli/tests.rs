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
            assert_eq!(s.keep, 3);
            assert_eq!(s.days, Some(14));
            assert_eq!(s.modules, vec!["generations", "dev_caches"]);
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
            assert_eq!(c.keep, 7);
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

#[test]
fn run_with_modules_json_and_human_filter_by_capabilities() {
    let dir = tempfile::tempdir().expect("tempdir");
    let runner = Arc::new(crate::core::command::MockCommandRunner::new());
    let caps =
        crate::core::platform::HostCapabilities::linux(crate::core::platform::LinuxDistro::Other);

    let cmd = match Cli::try_parse_from(["bit-janitor", "modules", "--json"])
        .expect("parse")
        .command
        .unwrap()
    {
        command @ Commands::Modules(_) => command,
        _ => unreachable!(),
    };
    let mut out = Vec::new();
    run_with(
        cmd,
        |_, _, policy| {
            Ok(test_runtime(
                runner.clone(),
                dir.path().to_path_buf(),
                caps.clone(),
                policy,
            ))
        },
        &mut io::Cursor::new(Vec::<u8>::new()),
        &mut out,
    )
    .expect("modules --json");

    let parsed: serde_json::Value = serde_json::from_slice(&out).expect("valid json");
    let mods = parsed["modules"].as_array().expect("modules array");
    assert!(mods.iter().any(|m| m["id"] == "dev_caches"));
    assert!(!mods.iter().any(|m| m["id"] == "generations"));

    let all_cmd = Cli::try_parse_from(["bit-janitor", "modules", "--all", "--json"])
        .expect("parse --all")
        .command
        .unwrap();
    let mut out_all = Vec::new();
    run_with(
        all_cmd,
        |_, _, policy| Ok(test_runtime(runner, dir.path().to_path_buf(), caps, policy)),
        &mut io::Cursor::new(Vec::<u8>::new()),
        &mut out_all,
    )
    .expect("modules --all --json");

    let parsed_all: serde_json::Value = serde_json::from_slice(&out_all).expect("valid json");
    assert_eq!(parsed_all["modules"].as_array().unwrap().len(), 16);
}

#[test]
fn run_with_scan_json_outputs_reports_and_reclaimable_bytes() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cargo_pkg = dir.path().join(".cargo/registry/cache/crate.crate");
    std::fs::create_dir_all(cargo_pkg.parent().unwrap()).unwrap();
    std::fs::write(&cargo_pkg, vec![0u8; 2048]).unwrap();

    let runner = Arc::new(crate::core::command::MockCommandRunner::new());
    let caps =
        crate::core::platform::HostCapabilities::linux(crate::core::platform::LinuxDistro::Other);
    let cmd = Cli::try_parse_from(["bit-janitor", "scan", "--json", "-m", "dev_caches"])
        .expect("parse scan")
        .command
        .unwrap();

    let mut out = Vec::new();
    run_with(
        cmd,
        |_, _, policy| Ok(test_runtime(runner, dir.path().to_path_buf(), caps, policy)),
        &mut io::Cursor::new(Vec::<u8>::new()),
        &mut out,
    )
    .expect("scan --json");

    let parsed: serde_json::Value = serde_json::from_slice(&out).expect("valid json");
    assert_eq!(parsed["total_reclaimable_bytes"].as_u64(), Some(2048));
    assert_eq!(parsed["reports"][0]["module_id"], "dev_caches");
}

#[test]
fn run_with_clean_dry_run_does_not_delete_files() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cargo_pkg = dir.path().join(".cargo/registry/cache/crate.crate");
    std::fs::create_dir_all(cargo_pkg.parent().unwrap()).unwrap();
    std::fs::write(&cargo_pkg, vec![0u8; 1024]).unwrap();

    let runner = Arc::new(crate::core::command::MockCommandRunner::new());
    let caps =
        crate::core::platform::HostCapabilities::linux(crate::core::platform::LinuxDistro::Other);
    let cmd = Cli::try_parse_from(["bit-janitor", "clean", "--dry-run", "-m", "dev_caches"])
        .expect("parse clean")
        .command
        .unwrap();

    let mut out = Vec::new();
    run_with(
        cmd,
        |_, _, policy| Ok(test_runtime(runner, dir.path().to_path_buf(), caps, policy)),
        &mut io::Cursor::new(Vec::<u8>::new()),
        &mut out,
    )
    .expect("clean --dry-run");

    let stdout_text = String::from_utf8(out).expect("utf8");
    assert!(stdout_text.contains("Dry-Run Preview"));
    assert!(cargo_pkg.exists());
}

#[test]
fn run_with_clean_interactive_decline_aborts_without_cleaning() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cargo_pkg = dir.path().join(".cargo/registry/cache/crate.crate");
    std::fs::create_dir_all(cargo_pkg.parent().unwrap()).unwrap();
    std::fs::write(&cargo_pkg, vec![0u8; 1024]).unwrap();

    let runner = Arc::new(crate::core::command::MockCommandRunner::new());
    let caps =
        crate::core::platform::HostCapabilities::linux(crate::core::platform::LinuxDistro::Other);
    let cmd = Cli::try_parse_from(["bit-janitor", "clean", "-m", "dev_caches"])
        .expect("parse clean")
        .command
        .unwrap();

    let mut out = Vec::new();
    let mut input = io::Cursor::new(b"n\n".to_vec());
    run_with(
        cmd,
        |_, _, policy| Ok(test_runtime(runner, dir.path().to_path_buf(), caps, policy)),
        &mut input,
        &mut out,
    )
    .expect("clean decline");

    let stdout_text = String::from_utf8(out).expect("utf8");
    assert!(stdout_text.contains("Proceed? [y/N]:"));
    assert!(stdout_text.contains("Aborted."));
    assert!(cargo_pkg.exists());
}

#[test]
fn run_with_clean_interactive_accept_cleans_and_reports_errors() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cargo_pkg = dir.path().join(".cargo/registry/cache/crate.crate");
    std::fs::create_dir_all(cargo_pkg.parent().unwrap()).unwrap();
    std::fs::write(&cargo_pkg, vec![0u8; 1024]).unwrap();

    let runner = Arc::new(crate::core::command::MockCommandRunner::new());
    let caps =
        crate::core::platform::HostCapabilities::linux(crate::core::platform::LinuxDistro::Other);
    let cmd = Cli::try_parse_from(["bit-janitor", "clean", "-m", "dev_caches"])
        .expect("parse clean")
        .command
        .unwrap();

    let mut out = Vec::new();
    let mut input = io::Cursor::new(b"y\n".to_vec());
    run_with(
        cmd,
        |_, _, policy| {
            Ok(test_runtime(
                runner.clone(),
                dir.path().to_path_buf(),
                caps.clone(),
                policy,
            ))
        },
        &mut input,
        &mut out,
    )
    .expect("clean accept");
    assert!(!cargo_pkg.exists());

    // Verify error propagation returns exit status 1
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
    let fail_cmd = Cli::try_parse_from(["bit-janitor", "clean", "-y", "-m", "containers"])
        .expect("parse clean fail")
        .command
        .unwrap();
    let mut fail_out = Vec::new();
    let err = run_with(
        fail_cmd,
        |_, _, policy| {
            Ok(test_runtime(
                fail_runner,
                dir.path().to_path_buf(),
                caps,
                policy,
            ))
        },
        &mut io::Cursor::new(Vec::<u8>::new()),
        &mut fail_out,
    )
    .unwrap_err();
    assert!(matches!(
        err,
        CleanerError::CommandFailed {
            status: Some(1),
            ..
        }
    ));
}

#[test]
fn rejects_invalid_journal_size_and_skips_prompt_when_nothing_to_clean() {
    let dir = tempfile::tempdir().expect("tempdir");
    let runner = Arc::new(crate::core::command::MockCommandRunner::new());
    let caps =
        crate::core::platform::HostCapabilities::linux(crate::core::platform::LinuxDistro::Other);

    let bad_cmd = Cli::try_parse_from([
        "bit-janitor",
        "scan",
        "--journal-size",
        "not-a-size",
        "-m",
        "dev_caches",
    ])
    .expect("parse")
    .command
    .unwrap();
    let mut out = Vec::new();
    let err = run_with(
        bad_cmd,
        |_, _, policy| {
            Ok(test_runtime(
                runner.clone(),
                dir.path().to_path_buf(),
                caps.clone(),
                policy,
            ))
        },
        &mut io::Cursor::new(Vec::<u8>::new()),
        &mut out,
    )
    .unwrap_err();
    assert!(matches!(err, CleanerError::InvalidConfig(_)));

    // Interactive clean on an empty home should print "Nothing to clean." and skip prompt.
    let clean_cmd = Cli::try_parse_from(["bit-janitor", "clean", "-m", "dev_caches"])
        .expect("parse clean")
        .command
        .unwrap();
    let mut clean_out = Vec::new();
    run_with(
        clean_cmd,
        |_, _, policy| Ok(test_runtime(runner, dir.path().to_path_buf(), caps, policy)),
        &mut io::Cursor::new(Vec::<u8>::new()),
        &mut clean_out,
    )
    .expect("empty interactive clean");
    let text = String::from_utf8(clean_out).expect("utf8");
    assert!(text.contains("Nothing to clean."));
    assert!(!text.contains("Proceed?"));
}
