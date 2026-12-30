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
        schedule_runtime: None,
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
fn parses_schedule_subcommands_and_rejects_invalid_values() {
    let status = Cli::try_parse_from(["bit-janitor", "schedule", "status", "--json"])
        .expect("parse schedule status");
    assert!(matches!(
        status.command,
        Some(Commands::Schedule(ScheduleArgs {
            command: ScheduleCommand::Status(ScheduleStatusArgs { json: true })
        }))
    ));

    let set = Cli::try_parse_from([
        "bit-janitor",
        "schedule",
        "set",
        "--enabled",
        "true",
        "--frequency",
        "every-2-days",
        "--time",
        "04:45",
        "--weekday",
        "wed",
        "--day-of-month",
        "15",
        "--profile",
        "complete",
        "--keep",
        "3",
        "--days",
        "21",
        "--exclude-module",
        "trash",
        "--exclude-module",
        "dev_caches",
        "--include-module",
        "system_temp",
        "--optimise-store",
        "--include-volumes",
        "--include-xcode-archives",
        "--json",
    ])
    .expect("parse schedule set");

    match set.command {
        Some(Commands::Schedule(ScheduleArgs {
            command: ScheduleCommand::Set(s),
        })) => {
            assert_eq!(s.enabled, Some(true));
            assert_eq!(s.frequency, Some(FrequencyArg::Every2Days));
            assert_eq!(
                s.time,
                Some(crate::core::schedule::TimeOfDay::new(4, 45).unwrap())
            );
            assert_eq!(s.weekday, Some(WeekdayArg::Wed));
            assert_eq!(s.day_of_month, Some(15));
            assert_eq!(s.profile, Some(ProfileArg::Complete));
            assert_eq!(s.keep, Some(3));
            assert_eq!(s.days, Some(21));
            assert!(!s.no_days);
            assert_eq!(s.exclude_modules, vec!["trash", "dev_caches"]);
            assert_eq!(s.include_modules, vec!["system_temp"]);
            assert!(s.optimise_store);
            assert!(s.include_volumes);
            assert!(s.include_xcode_archives);
            assert!(s.json);
        }
        _ => panic!("expected Schedule Set"),
    }

    let disable = Cli::try_parse_from(["bit-janitor", "schedule", "disable", "--json"])
        .expect("parse disable");
    assert!(matches!(
        disable.command,
        Some(Commands::Schedule(ScheduleArgs {
            command: ScheduleCommand::Disable(ScheduleDisableArgs { json: true })
        }))
    ));

    let history = Cli::try_parse_from([
        "bit-janitor",
        "schedule",
        "history",
        "--limit",
        "5",
        "--json",
    ])
    .expect("parse history");
    match history.command {
        Some(Commands::Schedule(ScheduleArgs {
            command: ScheduleCommand::History(h),
        })) => {
            assert_eq!(h.limit, 5);
            assert!(!h.clear);
            assert!(h.json);
        }
        _ => panic!("expected Schedule History"),
    }

    let run_cmd = Cli::try_parse_from([
        "bit-janitor",
        "schedule",
        "run",
        "--scheduled",
        "--dry-run",
        "--json",
    ])
    .expect("parse run");
    match run_cmd.command {
        Some(Commands::Schedule(ScheduleArgs {
            command: ScheduleCommand::Run(r),
        })) => {
            assert!(r.scheduled);
            assert!(r.dry_run);
            assert!(r.json);
        }
        _ => panic!("expected Schedule Run"),
    }

    // Invalid time, day-of-month, frequency, profile, and conflicting toggles must fail at parse time.
    for bad_args in [
        &["bit-janitor", "schedule", "set", "--time", "25:00"][..],
        &["bit-janitor", "schedule", "set", "--time", "03:60"],
        &["bit-janitor", "schedule", "set", "--time", "noon"],
        &["bit-janitor", "schedule", "set", "--day-of-month", "0"],
        &["bit-janitor", "schedule", "set", "--day-of-month", "29"],
        &["bit-janitor", "schedule", "set", "--frequency", "hourly"],
        &["bit-janitor", "schedule", "set", "--profile", "aggressive"],
        &["bit-janitor", "schedule", "set", "--days", "7", "--no-days"],
        &[
            "bit-janitor",
            "schedule",
            "set",
            "--optimise-store",
            "--no-optimise-store",
        ],
        &[
            "bit-janitor",
            "schedule",
            "set",
            "--include-volumes",
            "--no-include-volumes",
        ],
        &[
            "bit-janitor",
            "schedule",
            "set",
            "--include-xcode-archives",
            "--no-include-xcode-archives",
        ],
    ] {
        assert!(
            Cli::try_parse_from(bad_args).is_err(),
            "expected clap parse error for {bad_args:?}"
        );
    }
}

struct ScheduleCliHarness {
    dir: tempfile::TempDir,
    runner: Arc<crate::core::command::MockCommandRunner>,
    caps: crate::core::platform::HostCapabilities,
    now: chrono::DateTime<chrono::Local>,
    systemd_available: bool,
}

impl ScheduleCliHarness {
    fn new_systemd(now: chrono::DateTime<chrono::Local>) -> Self {
        use crate::core::command::{CommandOutput, MockCommandRunner};
        use crate::core::schedule::backend::systemd::SYSTEMD_TIMER_NAME;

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
        Self {
            dir: tempfile::tempdir().expect("tempdir"),
            runner,
            caps: crate::core::platform::HostCapabilities::linux(
                crate::core::platform::LinuxDistro::Other,
            ),
            now,
            systemd_available: true,
        }
    }

    fn write_cargo_fixture(&self, size: usize) -> std::path::PathBuf {
        let cargo_pkg = self.dir.path().join(".cargo/registry/cache/crate.crate");
        std::fs::create_dir_all(cargo_pkg.parent().unwrap()).unwrap();
        std::fs::write(&cargo_pkg, vec![0u8; size]).unwrap();
        cargo_pkg
    }

    fn run_with_now(
        &self,
        args: &[&str],
        now: chrono::DateTime<chrono::Local>,
    ) -> (crate::core::error::Result<String>, Option<bool>) {
        let cmd = Cli::try_parse_from(args)
            .expect("parse")
            .command
            .expect("subcommand");
        let mut out = Vec::new();
        let mut input = io::Cursor::new(Vec::<u8>::new());
        let runner = self.runner.clone();
        let home = self.dir.path().to_path_buf();
        let caps = self.caps.clone();
        let systemd_available = self.systemd_available;
        let mut observed_non_interactive = None;

        let res = run_with(
            cmd,
            |_, non_interactive, policy| {
                observed_non_interactive = Some(non_interactive);
                let mut rt = test_runtime(runner, home, caps.clone(), policy);
                let sched_rt = crate::core::schedule::ScheduleRuntime::for_test(
                    caps,
                    rt.scan_ctx.paths.clone(),
                    std::path::PathBuf::from("/usr/bin/bit-janitor"),
                )?
                .with_systemd_runtime(systemd_available)
                .with_now(now);
                rt.schedule_runtime = Some(sched_rt);
                Ok(rt)
            },
            &mut input,
            &mut out,
        );
        let output = String::from_utf8(out).expect("utf8");
        (res.map(|()| output), observed_non_interactive)
    }

    fn run(&self, args: &[&str]) -> crate::core::error::Result<String> {
        self.run_with_now(args, self.now).0
    }
}

fn fixed_local_time(y: i32, m: u32, d: u32, hh: u32, mm: u32) -> chrono::DateTime<chrono::Local> {
    use chrono::TimeZone;
    chrono::Local
        .with_ymd_and_hms(y, m, d, hh, mm, 0)
        .single()
        .expect("valid local datetime")
}

#[test]
fn run_with_schedule_status_set_partial_updates_and_disable() {
    let now = fixed_local_time(2026, 12, 29, 2, 0);
    let harness = ScheduleCliHarness::new_systemd(now);

    // 1. Initial status (disabled) in both JSON and human modes
    let status_json = harness
        .run(&["bit-janitor", "schedule", "status", "--json"])
        .expect("status json");
    let parsed: serde_json::Value = serde_json::from_str(&status_json).expect("valid json");
    assert_eq!(parsed["config"]["enabled"], false);
    assert_eq!(parsed["backend"]["backend"], "systemd_user");
    assert_eq!(parsed["backend"]["installed"], false);
    assert!(parsed["next_run_at"].is_null());

    let status_human = harness
        .run(&["bit-janitor", "schedule", "status"])
        .expect("status human");
    assert!(status_human.contains("State:            Paused"));
    assert!(status_human.contains("systemd user timer (not installed)"));
    assert!(status_human.contains("Not scheduled (paused)"));

    // 2. Enable schedule with full configuration
    let set_json = harness
        .run(&[
            "bit-janitor",
            "schedule",
            "set",
            "--enabled",
            "true",
            "--frequency",
            "weekly",
            "--weekday",
            "fri",
            "--time",
            "02:15",
            "--profile",
            "complete",
            "--keep",
            "4",
            "--days",
            "10",
            "--exclude-module",
            "trash",
            "--include-volumes",
            "--json",
        ])
        .expect("schedule set");
    let set_val: serde_json::Value = serde_json::from_str(&set_json).expect("valid json");
    assert_eq!(set_val["config"]["enabled"], true);
    assert_eq!(set_val["config"]["frequency"], "weekly");
    assert_eq!(set_val["config"]["weekday"], "fri");
    assert_eq!(set_val["config"]["time"]["hour"], 2);
    assert_eq!(set_val["config"]["time"]["minute"], 15);
    assert_eq!(set_val["config"]["profile"], "complete");
    assert_eq!(set_val["config"]["retention"]["keep_generations"], 4);
    assert_eq!(set_val["config"]["retention"]["older_than_days"], 10);
    assert_eq!(
        set_val["config"]["excluded_modules"],
        serde_json::json!(["trash"])
    );
    assert_eq!(
        set_val["config"]["opt_ins"],
        serde_json::json!(["container_volumes"])
    );
    assert_eq!(set_val["backend"]["installed"], true);
    assert_eq!(set_val["backend"]["active"], true);
    assert!(set_val["next_run_at"].is_string());

    // 3. Partial update preserves untouched fields while applying mutations
    let partial_json = harness
        .run(&[
            "bit-janitor",
            "schedule",
            "set",
            "--time",
            "05:30",
            "--no-days",
            "--include-module",
            "trash",
            "--no-include-volumes",
            "--json",
        ])
        .expect("partial schedule set");
    let partial_val: serde_json::Value = serde_json::from_str(&partial_json).expect("valid json");
    assert_eq!(partial_val["config"]["enabled"], true);
    assert_eq!(partial_val["config"]["frequency"], "weekly");
    assert_eq!(partial_val["config"]["weekday"], "fri");
    assert_eq!(partial_val["config"]["time"]["hour"], 5);
    assert_eq!(partial_val["config"]["time"]["minute"], 30);
    assert_eq!(partial_val["config"]["profile"], "complete");
    assert_eq!(partial_val["config"]["retention"]["keep_generations"], 4);
    assert!(partial_val["config"]["retention"]["older_than_days"].is_null());
    assert_eq!(
        partial_val["config"]["excluded_modules"],
        serde_json::json!([])
    );
    assert_eq!(partial_val["config"]["opt_ins"], serde_json::json!([]));

    // 4. Human status reflects active schedule
    let active_human = harness
        .run(&["bit-janitor", "schedule", "status"])
        .expect("active status human");
    assert!(active_human.contains("State:            Enabled"));
    assert!(active_human.contains("systemd user timer (installed, active)"));
    assert!(active_human.contains("Fridays at 05:30"));
    assert!(active_human.contains("Complete Clean"));
    assert!(active_human.contains("keep newest 4"));

    // 5. Rejects unknown, inactive, and contradictory module filters loudly
    assert!(matches!(
        harness.run(&[
            "bit-janitor",
            "schedule",
            "set",
            "--exclude-module",
            "unknown_mod"
        ]),
        Err(CleanerError::InvalidConfig(_))
    ));
    assert!(matches!(
        harness.run(&[
            "bit-janitor",
            "schedule",
            "set",
            "--include-module",
            "homebrew"
        ]),
        Err(CleanerError::InvalidConfig(_))
    ));
    assert!(matches!(
        harness.run(&[
            "bit-janitor",
            "schedule",
            "set",
            "--exclude-module",
            "dev_caches",
            "--include-module",
            "dev_caches",
        ]),
        Err(CleanerError::InvalidConfig(_))
    ));

    // 6. Disable unregisters timer and marks schedule paused
    let disable_json = harness
        .run(&["bit-janitor", "schedule", "disable", "--json"])
        .expect("schedule disable");
    let disable_val: serde_json::Value = serde_json::from_str(&disable_json).expect("valid json");
    assert_eq!(disable_val["config"]["enabled"], false);
    assert_eq!(disable_val["backend"]["installed"], false);
    assert!(disable_val["next_run_at"].is_null());
}

#[test]
fn run_with_schedule_run_history_and_non_interactive_enforcement() {
    let now_before = fixed_local_time(2026, 12, 29, 2, 0);
    let now_due = fixed_local_time(2026, 12, 29, 3, 0);
    let harness = ScheduleCliHarness::new_systemd(now_before);

    // 1. Even without `--json`, `schedule run` MUST request a non-interactive runner.
    let (res_disabled, non_interactive) = harness.run_with_now(
        &["bit-janitor", "schedule", "run", "--scheduled"],
        now_before,
    );
    assert_eq!(non_interactive, Some(true));
    assert!(
        res_disabled
            .expect("disabled scheduled run returns Ok")
            .contains("schedule is disabled")
    );

    let skipped_json = harness
        .run(&["bit-janitor", "schedule", "run", "--scheduled", "--json"])
        .expect("skipped json");
    let skipped_val: serde_json::Value = serde_json::from_str(&skipped_json).expect("valid json");
    assert_eq!(skipped_val["status"], "skipped_not_enabled");

    // 2. Enable Every2Days at 03:00 — at 02:00 a scheduled trigger must skip as not due.
    harness
        .run(&[
            "bit-janitor",
            "schedule",
            "set",
            "--enabled",
            "true",
            "--frequency",
            "every-2-days",
            "--time",
            "03:00",
        ])
        .expect("enable every-2-days");
    let not_due_json = harness
        .run(&["bit-janitor", "schedule", "run", "--scheduled", "--json"])
        .expect("not due returns Ok");
    let not_due_val: serde_json::Value = serde_json::from_str(&not_due_json).expect("valid json");
    assert_eq!(not_due_val["status"], "skipped_not_due");
    assert!(not_due_val["next_run_at"].is_string());

    let not_due_human = harness
        .run(&["bit-janitor", "schedule", "run", "--scheduled"])
        .expect("not due human");
    assert!(not_due_human.contains("not due yet"));

    // 3. Manual dry-run previews without deleting files or recording history.
    let cargo_file = harness.write_cargo_fixture(2048);
    let dry_json = harness
        .run(&["bit-janitor", "schedule", "run", "--dry-run", "--json"])
        .expect("dry run json");
    let dry_val: serde_json::Value = serde_json::from_str(&dry_json).expect("valid json");
    assert_eq!(dry_val["status"], "executed");
    assert_eq!(dry_val["dry_run"], true);
    assert_eq!(dry_val["entry"]["trigger"], "manual");
    assert!(cargo_file.exists());

    // 4. Manual live run cleans fixture and writes history entry #1.
    let manual_human = harness
        .run(&["bit-janitor", "schedule", "run"])
        .expect("manual live run");
    assert!(manual_human.contains("BitJanitor — Scheduled Clean Run"));
    assert!(manual_human.contains("Outcome:   Success"));
    assert!(manual_human.contains("Trigger:   Manual"));
    assert!(!cargo_file.exists());

    // 5. Scheduled run at 03:00 executes and writes history entry #2.
    let cargo_file_2 = harness.write_cargo_fixture(1024);
    let (sched_res, _) = harness.run_with_now(
        &["bit-janitor", "schedule", "run", "--scheduled", "--json"],
        now_due,
    );
    let sched_val: serde_json::Value =
        serde_json::from_str(&sched_res.expect("due scheduled run")).expect("valid json");
    assert_eq!(sched_val["status"], "executed");
    assert_eq!(sched_val["entry"]["trigger"], "scheduled");
    assert_eq!(sched_val["entry"]["outcome"], "success");
    assert!(!cargo_file_2.exists());

    // 6. History listing with --limit and human output + --clear
    let hist_limited = harness
        .run(&[
            "bit-janitor",
            "schedule",
            "history",
            "--limit",
            "1",
            "--json",
        ])
        .expect("history limit");
    let hist_val: serde_json::Value = serde_json::from_str(&hist_limited).expect("valid json");
    assert_eq!(hist_val["total_entries"], 2);
    assert_eq!(hist_val["entries"].as_array().unwrap().len(), 1);
    assert_eq!(hist_val["entries"][0]["trigger"], "scheduled");

    let hist_human = harness
        .run(&["bit-janitor", "schedule", "history"])
        .expect("history human");
    assert!(hist_human.contains("Showing 2 of 2 runs (newest first)"));
    assert!(hist_human.contains("[Success]"));

    let clear_json = harness
        .run(&["bit-janitor", "schedule", "history", "--clear", "--json"])
        .expect("history clear");
    let clear_val: serde_json::Value = serde_json::from_str(&clear_json).expect("valid json");
    assert_eq!(clear_val, serde_json::json!({"cleared": true}));

    let empty_human = harness
        .run(&["bit-janitor", "schedule", "history"])
        .expect("empty history human");
    assert!(empty_human.contains("No scheduled clean runs recorded yet."));
}

#[test]
fn run_with_schedule_run_failure_emits_output_records_history_and_returns_clean_failed() {
    let now = fixed_local_time(2026, 12, 29, 3, 0);
    let fail_runner = Arc::new(crate::core::command::MockCommandRunner::new().on_command(
        "pip",
        &["cache", "purge"],
        Err("pip purge failure".to_string()),
    ));
    let dir = tempfile::tempdir().expect("tempdir");
    let pip_file = dir.path().join(".cache/pip/wheel.whl");
    std::fs::create_dir_all(pip_file.parent().unwrap()).unwrap();
    std::fs::write(&pip_file, vec![b'p'; 512]).unwrap();

    let cmd = Cli::try_parse_from(["bit-janitor", "schedule", "run", "--json"])
        .expect("parse")
        .command
        .expect("cmd");
    let mut out = Vec::new();
    let mut input = io::Cursor::new(Vec::<u8>::new());
    let home = dir.path().to_path_buf();
    let caps =
        crate::core::platform::HostCapabilities::linux(crate::core::platform::LinuxDistro::Other);

    let err = run_with(
        cmd,
        |_, _, policy| {
            let mut rt = test_runtime(fail_runner, home.clone(), caps.clone(), policy);
            rt.schedule_runtime = Some(
                crate::core::schedule::ScheduleRuntime::for_test(
                    caps,
                    rt.scan_ctx.paths.clone(),
                    std::path::PathBuf::from("/usr/bin/bit-janitor"),
                )?
                .with_now(now),
            );
            Ok(rt)
        },
        &mut input,
        &mut out,
    )
    .expect_err("failed run must return CleanFailed");
    assert!(matches!(err, CleanerError::CleanFailed));

    let payload: serde_json::Value = serde_json::from_slice(&out).expect("json emitted");
    assert_eq!(payload["status"], "executed");
    assert_eq!(payload["entry"]["outcome"], "failed");

    let hist_path = dir
        .path()
        .join(".local/state/bit-janitor/schedule-history.json");
    let history = crate::core::schedule::load_history(&hist_path).expect("load history");
    assert_eq!(history.len(), 1);
    assert_eq!(
        history[0].outcome,
        crate::core::schedule::RunOutcome::Failed
    );
}

#[test]
fn run_with_schedule_rejects_root_only_modules_and_annotates_safe_opt_ins() {
    let now = fixed_local_time(2026, 12, 29, 2, 0);
    let mut harness = ScheduleCliHarness::new_systemd(now);
    harness.caps.has_systemd_coredump = true;
    harness.caps.has_nix = true;

    // Root-only host-active modules are rejected cleanly on --exclude-module and --include-module
    let exclude_err = harness
        .run(&[
            "bit-janitor",
            "schedule",
            "set",
            "--exclude-module",
            "coredumps",
        ])
        .expect_err("root-only module must be rejected on --exclude-module");
    assert!(
        matches!(exclude_err, CleanerError::InvalidConfig(ref m) if m.contains("coredumps") && m.contains("root") && m.contains("skipped")),
        "unexpected error: {exclude_err}"
    );

    let include_err = harness
        .run(&[
            "bit-janitor",
            "schedule",
            "set",
            "--include-module",
            "coredumps",
        ])
        .expect_err("root-only module must be rejected on --include-module");
    assert!(
        matches!(include_err, CleanerError::InvalidConfig(ref m) if m.contains("coredumps") && m.contains("root")),
        "unexpected error: {include_err}"
    );

    // Safe profile status annotates Caution opt-ins with "(Complete Clean only)" while keeping Safe opt-ins plain
    harness
        .run(&[
            "bit-janitor",
            "schedule",
            "set",
            "--profile",
            "safe",
            "--include-volumes",
            "--optimise-store",
        ])
        .expect("set opt-ins under safe profile");
    let safe_status = harness
        .run(&["bit-janitor", "schedule", "status"])
        .expect("safe status human");
    assert!(
        safe_status.contains("container-volumes (Complete Clean only)"),
        "expected Complete Clean annotation in:\n{safe_status}"
    );
    assert!(safe_status.contains("nix-optimise"));
    assert!(!safe_status.contains("nix-optimise (Complete Clean only)"));

    // Switching to Complete profile removes the annotation
    harness
        .run(&["bit-janitor", "schedule", "set", "--profile", "complete"])
        .expect("switch to complete profile");
    let complete_status = harness
        .run(&["bit-janitor", "schedule", "status"])
        .expect("complete status human");
    assert!(complete_status.contains("Opt-ins:          container-volumes, nix-optimise"));
    assert!(!complete_status.contains("(Complete Clean only)"));
}
