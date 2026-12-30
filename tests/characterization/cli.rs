use crate::common::write_file;
use bit_janitor::cli::{self, CleanArgs, Cli, CliRuntime, Commands, ElevatorArg};
use bit_janitor::core::command::{
    CommandRunner, HostPlatform, MockCommandRunner, PrivilegeEscalator,
};
use bit_janitor::core::error::CleanerError;
use bit_janitor::core::platform::{HostCapabilities, LinuxDistro};
use bit_janitor::core::sys::DiskUsage;
use bit_janitor::core::types::{OptInKind, ScanContext};
use clap::Parser;
use std::io::Cursor;
use std::path::Path;
use std::sync::Arc;

fn make_cli_runtime(
    home: &Path,
    runner: Arc<dyn CommandRunner>,
    caps: HostCapabilities,
    policy: bit_janitor::core::types::ScanPolicy,
) -> CliRuntime {
    let mut scan_ctx = match caps.platform {
        HostPlatform::Linux => ScanContext::for_home(runner, home.to_path_buf()),
        HostPlatform::MacOs => ScanContext::for_macos_home(runner, home.to_path_buf()),
    };
    scan_ctx.capabilities = caps;
    scan_ctx.policy = policy;
    CliRuntime {
        disk_usage: Some(DiskUsage {
            total_bytes: 100 * 1024 * 1024 * 1024,
            available_bytes: 40 * 1024 * 1024 * 1024,
            used_bytes: 60 * 1024 * 1024 * 1024,
        }),
        scan_ctx,
        schedule_runtime: None,
    }
}

#[test]
fn cli_modules_human_and_json_contract() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut caps = HostCapabilities::linux(LinuxDistro::Fedora);
    caps.has_dnf = true;
    caps.has_flatpak = true;
    caps.is_ostree = true;

    // Default (active-only) human output
    let parsed = Cli::try_parse_from(["bit-janitor", "modules"]).expect("parse modules");
    let mut stdin = Cursor::new(Vec::<u8>::new());
    let mut stdout = Vec::new();
    let home = dir.path().to_path_buf();
    let caps_clone = caps.clone();
    cli::run_with(
        parsed.command.unwrap(),
        move |_elev, _json, policy| {
            Ok(make_cli_runtime(
                &home,
                Arc::new(MockCommandRunner::new()),
                caps_clone,
                policy,
            ))
        },
        &mut stdin,
        &mut stdout,
    )
    .expect("modules human");
    let human = String::from_utf8(stdout).expect("utf8");
    assert!(human.contains("BitJanitor — Cleaner Modules"));
    assert!(human.contains("Host: Fedora (Nix: no, ostree: yes)"));
    assert!(human.contains("Scope: active on this host (6; pass --all for full catalog)"));
    assert!(human.contains("Fedora Packages (DNF / rpm-ostree) (fedora_dnf) [root]"));
    assert!(human.contains("Flatpak Unused Runtimes (flatpak)"));
    assert!(!human.contains("(homebrew)"));

    // --all --json output schema
    let parsed_json =
        Cli::try_parse_from(["bit-janitor", "modules", "--all", "--json"]).expect("parse");
    let mut stdout_json = Vec::new();
    let home = dir.path().to_path_buf();
    let caps_clone = caps.clone();
    cli::run_with(
        parsed_json.command.unwrap(),
        move |_elev, _json, policy| {
            Ok(make_cli_runtime(
                &home,
                Arc::new(MockCommandRunner::new()),
                caps_clone,
                policy,
            ))
        },
        &mut stdin,
        &mut stdout_json,
    )
    .expect("modules json");
    let val: serde_json::Value = serde_json::from_slice(&stdout_json).expect("valid json");
    assert_eq!(val["capabilities"]["distro"], "fedora");
    assert_eq!(val["capabilities"]["is_ostree"], true);
    let mods = val["modules"].as_array().expect("modules array");
    assert_eq!(mods.len(), 16);
    let active_count = mods
        .iter()
        .filter(|m| m["active_on_host"] == serde_json::Value::Bool(true))
        .count();
    assert_eq!(active_count, 6);
    for key in [
        "id",
        "short_name",
        "name",
        "category",
        "risk_level",
        "requires_root",
        "retention_mode",
        "active_on_host",
        "description",
    ] {
        assert!(mods[0].get(key).is_some(), "missing JSON key `{key}`");
    }
}

#[test]
fn cli_scan_validates_policy_and_module_filters_and_renders_outputs() {
    let dir = tempfile::tempdir().expect("tempdir");
    write_file(&dir.path().join(".cache/nix/eval.sqlite"), &[b'a'; 2048]);

    // Invalid journal sizes must fail before running modules
    for bad_size in ["", "   ", "-5M", "0M", "10 MB", "not-a-size"] {
        let arg = format!("--journal-size={bad_size}");
        let parsed = Cli::try_parse_from(["bit-janitor", "scan", &arg]).expect("clap parse");
        let mut stdin = Cursor::new(Vec::<u8>::new());
        let mut stdout = Vec::new();
        let home = dir.path().to_path_buf();
        let err = cli::run_with(
            parsed.command.unwrap(),
            move |_e, _j, policy| {
                Ok(make_cli_runtime(
                    &home,
                    Arc::new(MockCommandRunner::new()),
                    HostCapabilities::linux(LinuxDistro::Other),
                    policy,
                ))
            },
            &mut stdin,
            &mut stdout,
        )
        .expect_err("expected invalid journal size error");
        assert!(
            matches!(err, CleanerError::InvalidConfig(ref m) if m.contains("--journal-size")),
            "unexpected error for `{bad_size}`: {err}"
        );
    }

    // Inactive module vs unknown module filter errors
    let inactive_cmd =
        Cli::try_parse_from(["bit-janitor", "scan", "-m", "homebrew"]).expect("parse");
    let mut stdin = Cursor::new(Vec::<u8>::new());
    let mut stdout = Vec::new();
    let home = dir.path().to_path_buf();
    let inactive_err = cli::run_with(
        inactive_cmd.command.unwrap(),
        move |_e, _j, policy| {
            Ok(make_cli_runtime(
                &home,
                Arc::new(MockCommandRunner::new()),
                HostCapabilities::linux(LinuxDistro::Other),
                policy,
            ))
        },
        &mut stdin,
        &mut stdout,
    )
    .expect_err("inactive module must error");
    assert!(
        matches!(inactive_err, CleanerError::InvalidConfig(ref m) if m.contains("not active on this host"))
    );

    let unknown_cmd =
        Cli::try_parse_from(["bit-janitor", "scan", "-m", "does_not_exist"]).expect("parse");
    let home = dir.path().to_path_buf();
    let unknown_err = cli::run_with(
        unknown_cmd.command.unwrap(),
        move |_e, _j, policy| {
            Ok(make_cli_runtime(
                &home,
                Arc::new(MockCommandRunner::new()),
                HostCapabilities::linux(LinuxDistro::Other),
                policy,
            ))
        },
        &mut stdin,
        &mut stdout,
    )
    .expect_err("unknown module must error");
    assert!(
        matches!(unknown_err, CleanerError::InvalidConfig(ref m) if m.contains("unknown module"))
    );

    // Valid JSON scan with --module dev_caches
    let json_cmd =
        Cli::try_parse_from(["bit-janitor", "scan", "--json", "-m", "dev_caches"]).expect("parse");
    let mut json_out = Vec::new();
    let home = dir.path().to_path_buf();
    cli::run_with(
        json_cmd.command.unwrap(),
        move |_e, _j, policy| {
            Ok(make_cli_runtime(
                &home,
                Arc::new(MockCommandRunner::new()),
                HostCapabilities::linux(LinuxDistro::Other),
                policy,
            ))
        },
        &mut stdin,
        &mut json_out,
    )
    .expect("scan json");
    let val: serde_json::Value = serde_json::from_slice(&json_out).expect("json");
    assert_eq!(val["total_reclaimable_bytes"], 2048);
    assert!(val["disk_usage"]["total_bytes"].as_u64().unwrap() > 0);
    assert_eq!(val["reports"].as_array().unwrap().len(), 1);
    assert_eq!(val["reports"][0]["module_id"], "dev_caches");
}

#[test]
fn cli_clean_confirmation_dry_run_yes_json_and_error_exit_contract() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cache_file = dir.path().join(".cache/nix/cache.bin");
    write_file(&cache_file, &[b'z'; 1024]);

    // 1. Dry-run skips confirmation prompt and preserves file
    let dry_cmd = Cli::try_parse_from(["bit-janitor", "clean", "--dry-run", "-m", "dev_caches"])
        .expect("parse");
    let mut stdin = Cursor::new(b"" as &[u8]);
    let mut stdout = Vec::new();
    let home = dir.path().to_path_buf();
    cli::run_with(
        dry_cmd.command.unwrap(),
        move |_e, _j, policy| {
            Ok(make_cli_runtime(
                &home,
                Arc::new(MockCommandRunner::new()),
                HostCapabilities::linux(LinuxDistro::Other),
                policy,
            ))
        },
        &mut stdin,
        &mut stdout,
    )
    .expect("dry-run clean");
    let rendered = String::from_utf8(stdout).expect("utf8");
    assert!(rendered.contains("BitJanitor — Dry-Run Preview (no changes made)"));
    assert!(rendered.contains("[DRY-RUN]"));
    assert!(cache_file.exists());

    // 2. Interactive decline aborts cleanly without deleting file
    let abort_cmd = Cli::try_parse_from(["bit-janitor", "clean", "-m", "dev_caches"]).expect("p");
    let mut stdin_no = Cursor::new(b"n\n" as &[u8]);
    let mut stdout_no = Vec::new();
    let home = dir.path().to_path_buf();
    cli::run_with(
        abort_cmd.command.unwrap(),
        move |_e, _j, policy| {
            Ok(make_cli_runtime(
                &home,
                Arc::new(MockCommandRunner::new()),
                HostCapabilities::linux(LinuxDistro::Other),
                policy,
            ))
        },
        &mut stdin_no,
        &mut stdout_no,
    )
    .expect("abort returns Ok");
    let abort_txt = String::from_utf8(stdout_no).expect("utf8");
    assert!(abort_txt.contains("Proceed? [y/N]: "));
    assert!(abort_txt.contains("Aborted."));
    assert!(cache_file.exists());

    // 3. Interactive confirm ("yes") deletes file and prints Clean Summary
    let confirm_cmd = Cli::try_parse_from(["bit-janitor", "clean", "-m", "dev_caches"]).expect("p");
    let mut stdin_yes = Cursor::new(b"yes\n" as &[u8]);
    let mut stdout_yes = Vec::new();
    let home = dir.path().to_path_buf();
    cli::run_with(
        confirm_cmd.command.unwrap(),
        move |_e, _j, policy| {
            Ok(make_cli_runtime(
                &home,
                Arc::new(MockCommandRunner::new()),
                HostCapabilities::linux(LinuxDistro::Other),
                policy,
            ))
        },
        &mut stdin_yes,
        &mut stdout_yes,
    )
    .expect("confirmed clean");
    let confirm_txt = String::from_utf8(stdout_yes).expect("utf8");
    assert!(confirm_txt.contains("BitJanitor — Clean Summary"));
    assert!(confirm_txt.contains("[CLEANED]"));
    assert!(!cache_file.exists());

    // 4. Empty clean without --yes prints "Nothing to clean."
    let empty_cmd = Cli::try_parse_from(["bit-janitor", "clean", "-m", "dev_caches"]).expect("p");
    let mut stdin_empty = Cursor::new(b"" as &[u8]);
    let mut stdout_empty = Vec::new();
    let home = dir.path().to_path_buf();
    cli::run_with(
        empty_cmd.command.unwrap(),
        move |_e, _j, policy| {
            Ok(make_cli_runtime(
                &home,
                Arc::new(MockCommandRunner::new()),
                HostCapabilities::linux(LinuxDistro::Other),
                policy,
            ))
        },
        &mut stdin_empty,
        &mut stdout_empty,
    )
    .expect("nothing to clean returns Ok");
    assert_eq!(
        String::from_utf8(stdout_empty).expect("utf8").trim(),
        "Nothing to clean."
    );

    // 5. All 7 opt-in flags + ElevatorArg mapping
    let all_flags = Cli::try_parse_from([
        "bit-janitor",
        "clean",
        "--include-volumes",
        "--optimise-store",
        "--include-autoremove",
        "--include-orphans",
        "--include-xcode-archives",
        "--include-apfs-snapshots",
        "--include-ostree-rollback",
        "--elevator",
        "run0",
    ])
    .expect("parse all flags");
    let Commands::Clean(clean_args) = all_flags.command.unwrap() else {
        panic!("expected Clean command");
    };
    let opt_ins = clean_args.opt_ins();
    assert_eq!(opt_ins.len(), 7);
    for kind in [
        OptInKind::ContainerVolumes,
        OptInKind::NixStoreOptimise,
        OptInKind::DnfAutoremove,
        OptInKind::PacmanOrphans,
        OptInKind::XcodeArchives,
        OptInKind::ApfsSnapshots,
        OptInKind::OstreeRollback,
    ] {
        assert!(opt_ins.contains(&kind));
    }
    assert_eq!(
        PrivilegeEscalator::from(clean_args.elevator),
        PrivilegeEscalator::Run0
    );
    assert_eq!(
        PrivilegeEscalator::from(ElevatorArg::Auto),
        PrivilegeEscalator::Auto
    );
    assert_eq!(
        PrivilegeEscalator::from(ElevatorArg::Pkexec),
        PrivilegeEscalator::Pkexec
    );
    assert_eq!(
        PrivilegeEscalator::from(ElevatorArg::Osascript),
        PrivilegeEscalator::Osascript
    );
    assert_eq!(
        PrivilegeEscalator::from(ElevatorArg::Sudo),
        PrivilegeEscalator::Sudo
    );

    // 6. When a clean action fails, JSON is still written AND run_with returns CleanFailed
    let fail_file = dir.path().join(".cache/pip/wheel.whl");
    write_file(&fail_file, &[b'p'; 512]);
    let fail_cmd = Cli::try_parse_from([
        "bit-janitor",
        "clean",
        "--yes",
        "--json",
        "-m",
        "dev_caches",
    ])
    .expect("p");
    let failing_runner = Arc::new(MockCommandRunner::new().on_command(
        "pip",
        &["cache", "purge"],
        Err("pip purge boom".to_string()),
    ));
    let mut fail_out = Vec::new();
    let home = dir.path().to_path_buf();
    let err = cli::run_with(
        fail_cmd.command.unwrap(),
        move |_e, _j, policy| {
            Ok(make_cli_runtime(
                &home,
                failing_runner,
                HostCapabilities::linux(LinuxDistro::Other),
                policy,
            ))
        },
        &mut Cursor::new(b"" as &[u8]),
        &mut fail_out,
    )
    .expect_err("clean error must return Err");
    assert!(matches!(err, CleanerError::CleanFailed));
    let json_val: serde_json::Value = serde_json::from_slice(&fail_out).expect("json emitted");
    assert_eq!(json_val["dry_run"], false);
    assert!(
        !json_val["reports"][0]["errors"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let _ = std::mem::size_of::<CleanArgs>();
}

#[test]
fn cli_schedule_json_and_human_lifecycle_contract() {
    use bit_janitor::core::command::CommandOutput;
    use bit_janitor::core::schedule::ScheduleRuntime;
    use bit_janitor::core::schedule::backend::systemd::SYSTEMD_TIMER_NAME;
    use chrono::TimeZone;

    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().to_path_buf();
    let cache_file = home.join(".cache/nix/eval.sqlite");
    write_file(&cache_file, &[b's'; 2048]);

    let runner = Arc::new(
        MockCommandRunner::new()
            .on_command(
                "systemctl",
                &["--user", "show-environment"],
                Ok(CommandOutput::ok("PATH=/usr/bin")),
            )
            .on_command(
                "systemctl",
                &["--user", "daemon-reload"],
                Ok(CommandOutput::ok("")),
            )
            .on_command(
                "systemctl",
                &["--user", "enable", "--now", SYSTEMD_TIMER_NAME],
                Ok(CommandOutput::ok("")),
            )
            .on_command(
                "systemctl",
                &["--user", "is-enabled", SYSTEMD_TIMER_NAME],
                Ok(CommandOutput::ok("enabled\n")),
            )
            .on_command(
                "systemctl",
                &["--user", "disable", "--now", SYSTEMD_TIMER_NAME],
                Ok(CommandOutput::ok("")),
            ),
    );
    let now = chrono::Local
        .with_ymd_and_hms(2026, 12, 29, 3, 0, 0)
        .single()
        .expect("valid local datetime");

    let invoke = |args: &[&str]| -> serde_json::Value {
        let parsed = Cli::try_parse_from(args).expect("parse schedule cli");
        let mut stdin = Cursor::new(Vec::<u8>::new());
        let mut stdout = Vec::new();
        let home_clone = home.clone();
        let runner_clone = runner.clone();
        cli::run_with(
            parsed.command.unwrap(),
            move |_elev, non_interactive, policy| {
                assert!(
                    non_interactive,
                    "schedule commands must always build a non-interactive runner"
                );
                let caps = HostCapabilities::linux(LinuxDistro::Other);
                let mut rt = make_cli_runtime(&home_clone, runner_clone, caps.clone(), policy);
                rt.schedule_runtime = Some(
                    ScheduleRuntime::for_test(
                        caps,
                        rt.scan_ctx.paths.clone(),
                        std::path::PathBuf::from("/usr/bin/bit-janitor"),
                    )?
                    .with_systemd_runtime(true)
                    .with_now(now),
                );
                Ok(rt)
            },
            &mut stdin,
            &mut stdout,
        )
        .expect("schedule command succeeds");
        serde_json::from_slice(&stdout).expect("valid schedule JSON")
    };

    // 1. status --json (initial disabled contract)
    let status = invoke(&["bit-janitor", "schedule", "status", "--json"]);
    for key in [
        "config",
        "backend",
        "next_run_at",
        "history",
        "eligible_modules",
    ] {
        assert!(
            status.get(key).is_some(),
            "missing schedule status key `{key}`"
        );
    }
    assert_eq!(status["config"]["enabled"], false);
    assert_eq!(status["backend"]["backend"], "systemd_user");
    assert!(status["next_run_at"].is_null());

    // 2. set --enabled true ... --json
    let set_out = invoke(&[
        "bit-janitor",
        "schedule",
        "set",
        "--enabled",
        "true",
        "--frequency",
        "weekly",
        "--weekday",
        "sun",
        "--time",
        "03:30",
        "--profile",
        "safe",
        "--keep",
        "4",
        "--days",
        "14",
        "--exclude-module",
        "trash",
        "--json",
    ]);
    assert_eq!(set_out["config"]["enabled"], true);
    assert_eq!(set_out["config"]["frequency"], "weekly");
    assert_eq!(set_out["config"]["weekday"], "sun");
    assert_eq!(set_out["config"]["profile"], "safe");
    assert_eq!(set_out["config"]["retention"]["keep_generations"], 4);
    assert_eq!(set_out["config"]["retention"]["older_than_days"], 14);
    assert_eq!(set_out["backend"]["installed"], true);
    assert_eq!(set_out["backend"]["active"], true);
    assert!(set_out["next_run_at"].is_string());

    // 3. run --json (manual execution cleans Safe fixture & persists history)
    let run_out = invoke(&["bit-janitor", "schedule", "run", "--json"]);
    assert_eq!(run_out["status"], "executed");
    assert_eq!(run_out["dry_run"], false);
    assert_eq!(run_out["entry"]["trigger"], "manual");
    assert_eq!(run_out["entry"]["outcome"], "success");
    assert!(run_out["entry"]["total_bytes_reclaimed"].as_u64().unwrap() >= 2048);
    assert!(!cache_file.exists());

    // 4. history --json
    let hist_out = invoke(&["bit-janitor", "schedule", "history", "--json"]);
    assert_eq!(hist_out["total_entries"], 1);
    assert_eq!(hist_out["entries"].as_array().unwrap().len(), 1);
    assert_eq!(hist_out["entries"][0]["outcome"], "success");

    // 5. disable --json
    let disable_out = invoke(&["bit-janitor", "schedule", "disable", "--json"]);
    assert_eq!(disable_out["config"]["enabled"], false);
    assert_eq!(disable_out["backend"]["installed"], false);
    assert!(disable_out["next_run_at"].is_null());

    // 6. run --scheduled --json after disable skips cleanly
    let skipped = invoke(&["bit-janitor", "schedule", "run", "--scheduled", "--json"]);
    assert_eq!(skipped["status"], "skipped_not_enabled");
}
