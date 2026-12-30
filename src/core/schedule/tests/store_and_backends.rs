use crate::core::command::{CommandOutput, HostPlatform, MockCommandRunner};
use crate::core::error::CleanerError;
use crate::core::platform::HostPaths;
use crate::core::schedule::backend::{cron, launchd, nix_stable_candidates, systemd};
use crate::core::schedule::*;
use chrono::{NaiveDate, TimeZone, Utc};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicU64;

fn sample_config(freq: ScheduleFrequency) -> ScheduleConfig {
    ScheduleConfig {
        schema_version: SCHEDULE_SCHEMA_VERSION,
        enabled: true,
        frequency: freq,
        time: TimeOfDay::new(3, 15).unwrap(),
        weekday: Weekday::Thu,
        day_of_month: 12,
        profile: ScheduleProfile::Safe,
        retention: Default::default(),
        excluded_modules: Vec::new(),
        opt_ins: Vec::new(),
        anchor_date: NaiveDate::from_ymd_opt(2026, 12, 29).unwrap(),
        last_scheduled_run_at: None,
        updated_at: Utc.with_ymd_and_hms(2026, 12, 29, 12, 0, 0).unwrap(),
    }
}

fn sample_entry(id: &str) -> ScheduleHistoryEntry {
    let ts = Utc.with_ymd_and_hms(2026, 12, 29, 3, 0, 0).unwrap();
    ScheduleHistoryEntry {
        id: id.to_string(),
        started_at: ts,
        finished_at: ts,
        duration_ms: 125,
        trigger: ScheduleTrigger::Scheduled,
        profile: ScheduleProfile::Safe,
        outcome: RunOutcome::Success,
        total_bytes_reclaimed: 4096,
        modules_cleaned: 1,
        modules_failed: 0,
        summary: "Cleaned 1 module".to_string(),
        modules: Vec::new(),
        errors: Vec::new(),
    }
}

#[test]
fn schedule_paths_resolve_linux_and_macos_and_fail_loudly_when_missing() {
    let linux_home = HostPaths::for_home(HostPlatform::Linux, PathBuf::from("/home/alice"));
    let linux = SchedulePaths::resolve(HostPlatform::Linux, &linux_home).unwrap();
    assert_eq!(
        linux.config_file,
        PathBuf::from("/home/alice/.config/bit-janitor/schedule.json")
    );
    assert_eq!(
        linux.history_file,
        PathBuf::from("/home/alice/.local/state/bit-janitor/schedule-history.json")
    );
    assert_eq!(
        linux.lock_file,
        PathBuf::from("/home/alice/.local/state/bit-janitor/schedule.lock")
    );
    assert_eq!(
        linux.systemd_user_dir,
        Some(PathBuf::from("/home/alice/.config/systemd/user"))
    );
    assert_eq!(linux.launch_agents_dir, None);

    let mac_home = HostPaths::for_home(HostPlatform::MacOs, PathBuf::from("/Users/alice"));
    let mac = SchedulePaths::resolve(HostPlatform::MacOs, &mac_home).unwrap();
    assert_eq!(
        mac.config_file,
        PathBuf::from(
            "/Users/alice/Library/Application Support/io.github.jonatanlins.bit-janitor/schedule.json"
        )
    );
    assert_eq!(
        mac.launch_agents_dir,
        Some(PathBuf::from("/Users/alice/Library/LaunchAgents"))
    );
    assert_eq!(
        mac.log_file,
        PathBuf::from(
            "/Users/alice/Library/Logs/io.github.jonatanlins.bit-janitor/scheduled-clean.log"
        )
    );
    assert_eq!(mac.systemd_user_dir, None);

    let empty_linux = HostPaths::system_defaults(HostPlatform::Linux);
    assert!(matches!(
        SchedulePaths::resolve(HostPlatform::Linux, &empty_linux),
        Err(CleanerError::InvalidConfig(_))
    ));
    let empty_mac = HostPaths::system_defaults(HostPlatform::MacOs);
    assert!(matches!(
        SchedulePaths::resolve(HostPlatform::MacOs, &empty_mac),
        Err(CleanerError::InvalidConfig(_))
    ));
}

#[test]
fn config_history_and_lock_storage_work_atomically_and_fail_loudly_on_corruption() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg_path = tmp.path().join("cfg/schedule.json");
    let hist_path = tmp.path().join("state/schedule-history.json");
    let lock_path = tmp.path().join("state/schedule.lock");

    assert_eq!(load_config(&cfg_path).unwrap(), None);
    assert!(load_history(&hist_path).unwrap().is_empty());

    let cfg = sample_config(ScheduleFrequency::Weekly);
    save_config(&cfg_path, &cfg).unwrap();
    assert_eq!(load_config(&cfg_path).unwrap(), Some(cfg));

    // Corrupt config JSON fails loudly (no silent default)
    fs::write(&cfg_path, "{ not valid json").unwrap();
    assert!(matches!(
        load_config(&cfg_path),
        Err(CleanerError::ParseError(_))
    ));

    // Unsupported history schema fails loudly
    fs::create_dir_all(hist_path.parent().unwrap()).unwrap();
    fs::write(&hist_path, r#"{"schema_version": 42, "entries": []}"#).unwrap();
    assert!(matches!(
        load_history(&hist_path),
        Err(CleanerError::InvalidConfig(_))
    ));
    fs::write(&hist_path, "corrupt").unwrap();
    assert!(matches!(
        load_history(&hist_path),
        Err(CleanerError::ParseError(_))
    ));
    fs::remove_file(&hist_path).unwrap();

    // History newest-first cap at MAX_HISTORY_ENTRIES
    for i in 0..(MAX_HISTORY_ENTRIES + 5) {
        append_history_entry(&hist_path, sample_entry(&format!("run-{i}"))).unwrap();
    }
    let loaded = load_history(&hist_path).unwrap();
    assert_eq!(loaded.len(), MAX_HISTORY_ENTRIES);
    assert_eq!(loaded[0].id, format!("run-{}", MAX_HISTORY_ENTRIES + 4));
    assert_eq!(loaded[MAX_HISTORY_ENTRIES - 1].id, "run-5");

    store::clear_history(&hist_path).unwrap();
    assert!(load_history(&hist_path).unwrap().is_empty());

    // Exclusive advisory lock contention + release on drop
    let guard = acquire_run_lock(&lock_path).unwrap();
    assert!(matches!(
        acquire_run_lock(&lock_path),
        Err(CleanerError::ScheduleLocked(_))
    ));
    drop(guard);
    let reacquired = acquire_run_lock(&lock_path);
    assert!(reacquired.is_ok());
}

#[test]
fn resolve_nix_stable_executable_prefers_profile_symlink_for_nix_store_bins() {
    let tmp = tempfile::tempdir().unwrap();
    let stable = tmp.path().join("bin/bit-janitor");
    fs::create_dir_all(stable.parent().unwrap()).unwrap();
    fs::write(&stable, b"#!/bin/sh\n").unwrap();

    let store_exe = Path::new("/nix/store/abc123-bit-janitor-0.4.0/bin/bit-janitor");
    let missing = tmp.path().join("missing/bit-janitor");
    assert_eq!(
        resolve_nix_stable_executable(store_exe, &[missing.clone(), stable.clone()]),
        stable
    );
    assert_eq!(
        resolve_nix_stable_executable(store_exe, std::slice::from_ref(&missing)),
        store_exe
    );

    let usr_exe = Path::new("/usr/bin/bit-janitor");
    assert_eq!(resolve_nix_stable_executable(usr_exe, &[stable]), usr_exe);
}

#[test]
fn detect_backend_covers_linux_and_macos_matrix() {
    let systemd_ok = MockCommandRunner::new().on_command(
        "systemctl",
        &["--user", "show-environment"],
        Ok(CommandOutput::ok("PATH=/usr/bin")),
    );
    assert_eq!(
        detect_backend(HostPlatform::Linux, &systemd_ok, true),
        SchedulerBackendKind::SystemdUser
    );
    assert_eq!(
        detect_backend(HostPlatform::Linux, &systemd_ok, false),
        SchedulerBackendKind::Unavailable
    );

    let systemd_fail_with_cron = MockCommandRunner::new()
        .on_command(
            "systemctl",
            &["--user", "show-environment"],
            Err("Failed to connect to bus".into()),
        )
        .with_available("crontab");
    assert_eq!(
        detect_backend(HostPlatform::Linux, &systemd_fail_with_cron, true),
        SchedulerBackendKind::Cron
    );

    let mac_ok = MockCommandRunner::new().with_available("launchctl");
    assert_eq!(
        detect_backend(HostPlatform::MacOs, &mac_ok, false),
        SchedulerBackendKind::Launchd
    );
    assert_eq!(
        detect_backend(HostPlatform::MacOs, &MockCommandRunner::new(), false),
        SchedulerBackendKind::Unavailable
    );
}

#[test]
fn systemd_backend_renders_escapes_applies_inspects_and_disables() {
    let tmp = tempfile::tempdir().unwrap();
    let host_paths = HostPaths::for_home(HostPlatform::Linux, tmp.path().to_path_buf());
    let sched_paths = SchedulePaths::resolve(HostPlatform::Linux, &host_paths).unwrap();

    assert_eq!(
        systemd::render_on_calendar(&sample_config(ScheduleFrequency::Daily)),
        "*-*-* 03:15:00"
    );
    assert_eq!(
        systemd::render_on_calendar(&sample_config(ScheduleFrequency::Every2Days)),
        "*-*-* 03:15:00"
    );
    assert_eq!(
        systemd::render_on_calendar(&sample_config(ScheduleFrequency::Weekly)),
        "Thu *-*-* 03:15:00"
    );
    assert_eq!(
        systemd::render_on_calendar(&sample_config(ScheduleFrequency::Monthly)),
        "*-*-12 03:15:00"
    );

    let weird_exe = Path::new("/opt/100% \"quoted\"\\bit-janitor");
    let svc = systemd::render_service_unit(weird_exe).unwrap();
    assert!(
        svc.contains(r#"ExecStart="/opt/100%% \"quoted\"\\bit-janitor" schedule run --scheduled"#)
    );
    assert!(svc.contains("IOSchedulingClass=idle"));
    assert!(systemd::render_service_unit(Path::new("/bad\npath")).is_err());

    let runner = MockCommandRunner::new()
        .on_command(
            "systemctl",
            &["--user", "daemon-reload"],
            Ok(CommandOutput::ok("")),
        )
        .on_command(
            "systemctl",
            &["--user", "enable", "--now", systemd::SYSTEMD_TIMER_NAME],
            Ok(CommandOutput::ok("")),
        )
        .on_command(
            "systemctl",
            &["--user", "is-enabled", systemd::SYSTEMD_TIMER_NAME],
            Ok(CommandOutput::ok("enabled\n")),
        )
        .on_command(
            "systemctl",
            &["--user", "is-active", systemd::SYSTEMD_TIMER_NAME],
            Ok(CommandOutput::ok("active\n")),
        )
        .on_command(
            "systemctl",
            &["--user", "disable", "--now", systemd::SYSTEMD_TIMER_NAME],
            Ok(CommandOutput::ok("")),
        );

    let cfg = sample_config(ScheduleFrequency::Weekly);
    systemd::apply(
        &sched_paths,
        &cfg,
        Path::new("/usr/bin/bit-janitor"),
        true,
        &runner,
    )
    .unwrap();
    let unit_dir = sched_paths.systemd_user_dir.as_ref().unwrap();
    assert!(unit_dir.join(systemd::SYSTEMD_SERVICE_NAME).is_file());
    let timer_text = fs::read_to_string(unit_dir.join(systemd::SYSTEMD_TIMER_NAME)).unwrap();
    assert!(timer_text.contains("OnCalendar=Thu *-*-* 03:15:00"));
    assert!(timer_text.contains("Persistent=true"));

    let status = systemd::inspect(&sched_paths, &runner);
    assert!(status.installed);
    assert!(status.active);

    systemd::disable(&sched_paths, &runner).unwrap();
    assert!(!unit_dir.join(systemd::SYSTEMD_SERVICE_NAME).exists());
    assert!(!unit_dir.join(systemd::SYSTEMD_TIMER_NAME).exists());

    // Disabling again when unit does not exist succeeds cleanly
    let absent_runner = MockCommandRunner::new().on_command_status(
        "systemctl",
        &["--user", "disable", "--now", systemd::SYSTEMD_TIMER_NAME],
        CommandOutput {
            status_code: 1,
            stdout: String::new(),
            stderr: "Unit bit-janitor-scheduled-clean.timer does not exist.".to_string(),
        },
    );
    systemd::disable(&sched_paths, &absent_runner).unwrap();
}

#[test]
fn systemd_clean_state_is_active_detection_and_rollback_work() {
    let tmp = tempfile::tempdir().unwrap();
    let host_paths = HostPaths::for_home(HostPlatform::Linux, tmp.path().to_path_buf());
    let sched_paths = SchedulePaths::resolve(HostPlatform::Linux, &host_paths).unwrap();
    let unit_dir = sched_paths.systemd_user_dir.as_ref().unwrap();
    let service_path = unit_dir.join(systemd::SYSTEMD_SERVICE_NAME);
    let timer_path = unit_dir.join(systemd::SYSTEMD_TIMER_NAME);

    // 1. reset_timer_state=true runs `clean --what=state` BEFORE `enable --now`
    let reset_runner = MockCommandRunner::new().with_available("systemctl");
    systemd::apply(
        &sched_paths,
        &sample_config(ScheduleFrequency::Daily),
        Path::new("/usr/bin/bit-janitor"),
        true,
        &reset_runner,
    )
    .unwrap();
    let cmds = reset_runner.recorded_commands();
    let clean_idx = cmds
        .iter()
        .position(|(p, a)| {
            p == "systemctl"
                && a == &[
                    "--user",
                    "clean",
                    "--what=state",
                    systemd::SYSTEMD_TIMER_NAME,
                ]
        })
        .expect("clean --what=state called on reset");
    let enable_idx = cmds
        .iter()
        .position(|(p, a)| {
            p == "systemctl" && a == &["--user", "enable", "--now", systemd::SYSTEMD_TIMER_NAME]
        })
        .expect("enable --now called");
    assert!(clean_idx < enable_idx);

    // 2. reset_timer_state=false preserves persistent stamp (does NOT call `clean --what=state`)
    let preserve_runner = MockCommandRunner::new().with_available("systemctl");
    systemd::apply(
        &sched_paths,
        &sample_config(ScheduleFrequency::Daily),
        Path::new("/usr/bin/bit-janitor"),
        false,
        &preserve_runner,
    )
    .unwrap();
    assert!(
        !preserve_runner
            .recorded_commands()
            .iter()
            .any(|(p, a)| p == "systemctl" && a.iter().any(|arg| arg == "clean")),
        "non-cadence edit must NOT wipe persistent timer stamp"
    );

    // 3. inspect detects enabled-but-inactive timer accurately
    let inactive_runner = MockCommandRunner::new()
        .on_command(
            "systemctl",
            &["--user", "is-enabled", systemd::SYSTEMD_TIMER_NAME],
            Ok(CommandOutput::ok("enabled\n")),
        )
        .on_command_status(
            "systemctl",
            &["--user", "is-active", systemd::SYSTEMD_TIMER_NAME],
            CommandOutput {
                status_code: 3,
                stdout: "inactive\n".to_string(),
                stderr: String::new(),
            },
        );
    let inspected = systemd::inspect(&sched_paths, &inactive_runner);
    assert!(inspected.installed);
    assert!(!inspected.active);
    assert!(inspected.detail.contains("enabled but timer is inactive"));
    assert!(inspected.detail.contains("inactive"));

    // 4. Rollback restores previous unit files when `enable --now` fails
    let prior_service = fs::read_to_string(&service_path).unwrap();
    let prior_timer = fs::read_to_string(&timer_path).unwrap();
    let fail_enable = MockCommandRunner::new()
        .on_command(
            "systemctl",
            &["--user", "daemon-reload"],
            Ok(CommandOutput::ok("")),
        )
        .on_command(
            "systemctl",
            &["--user", "enable", "--now", systemd::SYSTEMD_TIMER_NAME],
            Err("Failed to enable unit".to_string()),
        );
    assert!(
        systemd::apply(
            &sched_paths,
            &sample_config(ScheduleFrequency::Monthly),
            Path::new("/usr/local/bin/bit-janitor"),
            true,
            &fail_enable,
        )
        .is_err()
    );
    assert_eq!(fs::read_to_string(&service_path).unwrap(), prior_service);
    assert_eq!(fs::read_to_string(&timer_path).unwrap(), prior_timer);

    // 5. disable runs `clean --what=state` AFTER `disable --now` and BEFORE `daemon-reload`
    let disable_runner = MockCommandRunner::new().with_available("systemctl");
    systemd::disable(&sched_paths, &disable_runner).unwrap();
    let dcmds = disable_runner.recorded_commands();
    let dis_idx = dcmds
        .iter()
        .position(|(p, a)| {
            p == "systemctl" && a == &["--user", "disable", "--now", systemd::SYSTEMD_TIMER_NAME]
        })
        .expect("disable --now");
    let dclean_idx = dcmds
        .iter()
        .position(|(p, a)| {
            p == "systemctl"
                && a == &[
                    "--user",
                    "clean",
                    "--what=state",
                    systemd::SYSTEMD_TIMER_NAME,
                ]
        })
        .expect("clean --what=state on disable");
    let dreload_idx = dcmds
        .iter()
        .position(|(p, a)| p == "systemctl" && a == &["--user", "daemon-reload"])
        .expect("daemon-reload");
    assert!(dis_idx < dclean_idx && dclean_idx < dreload_idx);

    // 6. Fresh apply rollback removes newly written unit files when `enable --now` fails
    assert!(!service_path.exists() && !timer_path.exists());
    assert!(
        systemd::apply(
            &sched_paths,
            &sample_config(ScheduleFrequency::Daily),
            Path::new("/usr/bin/bit-janitor"),
            true,
            &fail_enable,
        )
        .is_err()
    );
    assert!(!service_path.exists());
    assert!(!timer_path.exists());
}

#[test]
fn cron_backend_preserves_user_entries_and_installs_via_temp_file() {
    let tmp = tempfile::tempdir().unwrap();
    let host_paths = HostPaths::for_home(HostPlatform::Linux, tmp.path().to_path_buf());
    let sched_paths = SchedulePaths::resolve(HostPlatform::Linux, &host_paths).unwrap();

    assert_eq!(
        cron::render_cron_expression(&sample_config(ScheduleFrequency::Daily)),
        "15 3 * * *"
    );
    assert_eq!(
        cron::render_cron_expression(&sample_config(ScheduleFrequency::Every3Days)),
        "15 3 * * *"
    );
    assert_eq!(
        cron::render_cron_expression(&sample_config(ScheduleFrequency::Weekly)),
        "15 3 * * 4"
    );
    assert_eq!(
        cron::render_cron_expression(&sample_config(ScheduleFrequency::Monthly)),
        "15 3 12 * *"
    );

    let line = cron::render_cron_command_line(
        &sample_config(ScheduleFrequency::Weekly),
        Path::new("/opt/my 100%/bit-janitor"),
        Path::new("/home/o'brien/.local/state/bit-janitor/scheduled-clean.log"),
    )
    .unwrap();
    assert_eq!(
        line,
        "15 3 * * 4 PATH=\"/run/current-system/sw/bin:/usr/local/bin:/usr/bin:/bin:${PATH:-/usr/bin:/bin}\" '/opt/my 100\\%/bit-janitor' schedule run --scheduled >> '/home/o'\\''brien/.local/state/bit-janitor/scheduled-clean.log' 2>&1"
    );

    let existing = "0 1 * * * /usr/local/bin/backup.sh\n";
    let inserted = cron::upsert_managed_cron_block(existing, &line).unwrap();
    assert!(inserted.contains("/usr/local/bin/backup.sh"));
    assert!(cron::has_managed_cron_block(&inserted));

    let updated =
        cron::upsert_managed_cron_block(&inserted, "0 4 * * * /bin/bj schedule run --scheduled")
            .unwrap();
    assert_eq!(updated.matches(cron::CRON_BEGIN_MARKER).count(), 1);
    assert!(updated.contains("0 4 * * * /bin/bj"));
    assert!(!updated.contains("15 3 * * 4"));

    let (stripped, was_present) = cron::remove_managed_cron_block(&updated).unwrap();
    assert!(was_present);
    assert_eq!(stripped, existing);
    assert!(!cron::has_managed_cron_block(&stripped));

    // Apply when user has no existing crontab
    let runner = MockCommandRunner::new()
        .on_command_status(
            "crontab",
            &["-l"],
            CommandOutput {
                status_code: 1,
                stdout: String::new(),
                stderr: "no crontab for alice\n".to_string(),
            },
        )
        .on_program("crontab", Ok(CommandOutput::ok("")));
    cron::apply(
        &sched_paths,
        &sample_config(ScheduleFrequency::Daily),
        Path::new("/usr/bin/bit-janitor"),
        &runner,
    )
    .unwrap();
    assert!(sched_paths.log_file.parent().unwrap().is_dir());

    // Temp crontab file must be cleaned up after execution
    let cfg_dir = sched_paths.config_file.parent().unwrap();
    let leftovers: Vec<_> = fs::read_dir(cfg_dir).unwrap().collect();
    assert!(leftovers.is_empty(), "temp crontab file must be removed");

    // Inspect sees installed block
    let inspect_runner =
        MockCommandRunner::new().on_command("crontab", &["-l"], Ok(CommandOutput::ok(inserted)));
    let status = cron::inspect(&inspect_runner);
    assert!(status.installed && status.active);

    // Real crontab -l failure must propagate
    let err_runner = MockCommandRunner::new().on_command_status(
        "crontab",
        &["-l"],
        CommandOutput {
            status_code: 1,
            stdout: String::new(),
            stderr: "permission denied".to_string(),
        },
    );
    assert!(matches!(
        cron::apply(
            &sched_paths,
            &sample_config(ScheduleFrequency::Daily),
            Path::new("/usr/bin/bit-janitor"),
            &err_runner
        ),
        Err(CleanerError::CommandFailed { .. })
    ));
}

#[test]
fn cron_rejects_unterminated_marker_handles_busybox_and_uses_crontab_r_when_empty() {
    let tmp = tempfile::tempdir().unwrap();
    let host_paths = HostPaths::for_home(HostPlatform::Linux, tmp.path().to_path_buf());
    let sched_paths = SchedulePaths::resolve(HostPlatform::Linux, &host_paths).unwrap();

    // 1. Unterminated `# BEGIN` marker returns ParseError instead of dropping subsequent user jobs
    let corrupt = format!(
        "0 1 * * * /usr/local/bin/before.sh\n{}\n0 3 * * * /usr/bin/bit-janitor\n0 2 * * * /usr/local/bin/after.sh\n",
        cron::CRON_BEGIN_MARKER
    );
    assert!(matches!(
        cron::remove_managed_cron_block(&corrupt),
        Err(CleanerError::ParseError(_))
    ));
    assert!(matches!(
        cron::upsert_managed_cron_block(&corrupt, "0 4 * * * /bin/bj"),
        Err(CleanerError::ParseError(_))
    ));
    let corrupt_runner =
        MockCommandRunner::new().on_command("crontab", &["-l"], Ok(CommandOutput::ok(corrupt)));
    assert!(matches!(
        cron::apply(
            &sched_paths,
            &sample_config(ScheduleFrequency::Daily),
            Path::new("/usr/bin/bit-janitor"),
            &corrupt_runner,
        ),
        Err(CleanerError::ParseError(_))
    ));
    assert!(matches!(
        cron::disable(&sched_paths, &corrupt_runner),
        Err(CleanerError::ParseError(_))
    ));
    assert_eq!(corrupt_runner.recorded_commands().len(), 2);

    // 2. BusyBox/Alpine empty crontab message ("can't open ... No such file") is handled cleanly
    let busybox_runner = MockCommandRunner::new()
        .on_command_status(
            "crontab",
            &["-l"],
            CommandOutput {
                status_code: 1,
                stdout: String::new(),
                stderr: "crontab: can't open 'alice': No such file or directory\n".to_string(),
            },
        )
        .on_program("crontab", Ok(CommandOutput::ok("")));
    cron::apply(
        &sched_paths,
        &sample_config(ScheduleFrequency::Daily),
        Path::new("/usr/bin/bit-janitor"),
        &busybox_runner,
    )
    .unwrap();

    // 3. Disabling when BitJanitor's block is the sole entry invokes `crontab -r`
    let sole_block = format!(
        "{}\n15 3 * * * '/usr/bin/bit-janitor' schedule run --scheduled\n{}\n",
        cron::CRON_BEGIN_MARKER,
        cron::CRON_END_MARKER
    );
    let remove_runner = MockCommandRunner::new()
        .on_command("crontab", &["-l"], Ok(CommandOutput::ok(sole_block)))
        .on_command("crontab", &["-r"], Ok(CommandOutput::ok("")));
    cron::disable(&sched_paths, &remove_runner).unwrap();
    assert!(
        remove_runner
            .recorded_commands()
            .iter()
            .any(|(p, a)| p == "crontab" && a == &["-r"]),
        "expected `crontab -r` when disabling sole managed block"
    );
}

#[test]
fn launchd_backend_renders_escaped_plist_and_runs_bootout_bootstrap_print() {
    let tmp = tempfile::tempdir().unwrap();
    let host_paths = HostPaths::for_home(HostPlatform::MacOs, tmp.path().to_path_buf());
    let sched_paths = SchedulePaths::resolve(HostPlatform::MacOs, &host_paths).unwrap();

    let xml = launchd::render_plist(
        &sample_config(ScheduleFrequency::Weekly),
        Path::new("/Applications/Bit & <Janitor>.app/bit-janitor"),
        &sched_paths.log_file,
    )
    .unwrap();
    assert!(
        xml.contains("<string>/Applications/Bit &amp; &lt;Janitor&gt;.app/bit-janitor</string>")
    );
    assert!(xml.contains("<key>Weekday</key>\n        <integer>4</integer>"));
    assert!(xml.contains("<key>LowPriorityIO</key>\n    <true/>"));

    let monthly_xml = launchd::render_plist(
        &sample_config(ScheduleFrequency::Monthly),
        Path::new("/opt/homebrew/bin/bit-janitor"),
        &sched_paths.log_file,
    )
    .unwrap();
    assert!(monthly_xml.contains("<key>Day</key>\n        <integer>12</integer>"));

    let plist_path = sched_paths
        .launch_agents_dir
        .as_ref()
        .unwrap()
        .join(launchd::LAUNCHD_PLIST_NAME);
    let plist_str = plist_path.to_string_lossy().into_owned();
    let service = format!("gui/501/{}", launchd::LAUNCHD_LABEL);

    let runner = MockCommandRunner::new()
        .on_command_status(
            "launchctl",
            &["bootout", service.as_str()],
            CommandOutput {
                status_code: 3,
                stdout: String::new(),
                stderr: "No such process".to_string(),
            },
        )
        .on_command(
            "launchctl",
            &["bootstrap", "gui/501", plist_str.as_str()],
            Ok(CommandOutput::ok("")),
        )
        .on_command(
            "launchctl",
            &["print", service.as_str()],
            Ok(CommandOutput::ok("state = waiting")),
        );

    launchd::apply(
        &sched_paths,
        &sample_config(ScheduleFrequency::Daily),
        Path::new("/opt/homebrew/bin/bit-janitor"),
        501,
        &runner,
    )
    .unwrap();
    assert!(plist_path.is_file());
    assert!(sched_paths.log_file.parent().unwrap().is_dir());

    let status = launchd::inspect(&sched_paths, 501, &runner);
    assert!(status.installed);
    assert!(status.active);

    launchd::disable(&sched_paths, 501, &runner).unwrap();
    assert!(!plist_path.exists());
}

#[test]
fn launchd_rolls_back_on_bootstrap_failure_and_propagates_real_bootout_errors() {
    let tmp = tempfile::tempdir().unwrap();
    let host_paths = HostPaths::for_home(HostPlatform::MacOs, tmp.path().to_path_buf());
    let sched_paths = SchedulePaths::resolve(HostPlatform::MacOs, &host_paths).unwrap();
    let plist_path = sched_paths
        .launch_agents_dir
        .as_ref()
        .unwrap()
        .join(launchd::LAUNCHD_PLIST_NAME);
    let plist_str = plist_path.to_string_lossy().into_owned();
    let service = format!("gui/501/{}", launchd::LAUNCHD_LABEL);

    // 1. Fresh apply: bootstrap failure deletes newly written plist
    let fail_fresh = MockCommandRunner::new()
        .on_command_status(
            "launchctl",
            &["bootout", service.as_str()],
            CommandOutput {
                status_code: 113,
                stdout: String::new(),
                stderr: "Could not find specified service".to_string(),
            },
        )
        .on_command(
            "launchctl",
            &["bootstrap", "gui/501", plist_str.as_str()],
            Err("Bootstrap failed: 5: Input/output error".to_string()),
        );
    assert!(
        launchd::apply(
            &sched_paths,
            &sample_config(ScheduleFrequency::Daily),
            Path::new("/opt/homebrew/bin/bit-janitor"),
            501,
            &fail_fresh,
        )
        .is_err()
    );
    assert!(!plist_path.exists());

    // 2. Existing plist: bootstrap failure restores prior plist AND attempts to re-bootstrap it
    fs::create_dir_all(plist_path.parent().unwrap()).unwrap();
    let prior_plist = "<plist>old-valid-agent</plist>\n";
    fs::write(&plist_path, prior_plist).unwrap();

    let fail_update = MockCommandRunner::new()
        .on_command(
            "launchctl",
            &["bootout", service.as_str()],
            Ok(CommandOutput::ok("")),
        )
        .on_command(
            "launchctl",
            &["bootstrap", "gui/501", plist_str.as_str()],
            Err("Bootstrap failed".to_string()),
        );
    assert!(
        launchd::apply(
            &sched_paths,
            &sample_config(ScheduleFrequency::Weekly),
            Path::new("/opt/homebrew/bin/bit-janitor"),
            501,
            &fail_update,
        )
        .is_err()
    );
    assert_eq!(fs::read_to_string(&plist_path).unwrap(), prior_plist);
    let bootstrap_attempts = fail_update
        .recorded_commands()
        .iter()
        .filter(|(p, a)| p == "launchctl" && a.first().map(String::as_str) == Some("bootstrap"))
        .count();
    assert_eq!(
        bootstrap_attempts, 2,
        "rollback must attempt to re-bootstrap restored prior plist"
    );

    // 3. disable propagates real bootout failure and does NOT delete plist
    let real_err = MockCommandRunner::new().on_command_status(
        "launchctl",
        &["bootout", service.as_str()],
        CommandOutput {
            status_code: 1,
            stdout: String::new(),
            stderr: "Operation not permitted".to_string(),
        },
    );
    assert!(matches!(
        launchd::disable(&sched_paths, 501, &real_err),
        Err(CleanerError::CommandFailed { .. })
    ));
    assert!(
        plist_path.exists(),
        "plist must not be deleted when launchctl bootout fails with a real error"
    );

    // 4. disable ignores exit code 113 (not loaded) and removes plist
    let not_loaded_113 = MockCommandRunner::new().on_command_status(
        "launchctl",
        &["bootout", service.as_str()],
        CommandOutput {
            status_code: 113,
            stdout: String::new(),
            stderr: "Boot-out failed: 113: Could not find specified service".to_string(),
        },
    );
    launchd::disable(&sched_paths, 501, &not_loaded_113).unwrap();
    assert!(!plist_path.exists());
}

#[test]
fn validate_scheduler_path_rejects_relative_and_control_chars_and_nix_candidates_include_default() {
    let cfg = sample_config(ScheduleFrequency::Daily);
    let valid_log = Path::new("/var/log/bit-janitor.log");

    for bad in [
        Path::new("bin/bit-janitor"),
        Path::new("./bit-janitor"),
        Path::new("/usr/bin/bit\tjanitor"),
        Path::new("/usr/bin/bit\x1bjanitor"),
        Path::new("/usr/bin/bit\x7fjanitor"),
        Path::new("/usr/bin/bit\rjanitor"),
    ] {
        assert!(
            matches!(
                systemd::render_service_unit(bad),
                Err(CleanerError::InvalidConfig(_))
            ),
            "systemd should reject {bad:?}"
        );
        assert!(
            matches!(
                cron::render_cron_command_line(&cfg, bad, valid_log),
                Err(CleanerError::InvalidConfig(_))
            ),
            "cron should reject exe {bad:?}"
        );
        assert!(
            matches!(
                cron::render_cron_command_line(&cfg, Path::new("/usr/bin/bit-janitor"), bad),
                Err(CleanerError::InvalidConfig(_))
            ),
            "cron should reject log {bad:?}"
        );
        assert!(
            matches!(
                launchd::render_plist(&cfg, bad, valid_log),
                Err(CleanerError::InvalidConfig(_))
            ),
            "launchd should reject {bad:?}"
        );
    }

    let host_paths = HostPaths::for_home(HostPlatform::Linux, PathBuf::from("/home/alice"));
    let candidates = nix_stable_candidates(&host_paths);
    assert!(
        candidates.contains(&PathBuf::from(
            "/nix/var/nix/profiles/default/bin/bit-janitor"
        )),
        "expected default Nix profile candidate in {candidates:?}"
    );
}

#[test]
fn write_atomic_retries_on_already_exists_temp_collision() {
    let tmp = tempfile::tempdir().unwrap();
    let target = tmp.path().join("schedule.json");
    let pid = std::process::id();
    let collider_1 = tmp.path().join(format!(".bit-janitor-atomic.{pid}.1.tmp"));
    let collider_2 = tmp.path().join(format!(".bit-janitor-atomic.{pid}.2.tmp"));
    fs::write(&collider_1, b"pre-existing-1").unwrap();
    fs::write(&collider_2, b"pre-existing-2").unwrap();

    let seq = AtomicU64::new(1);
    store::write_atomic_with_seq(&target, b"{\"ok\":true}\n", &seq).unwrap();

    assert_eq!(fs::read_to_string(&target).unwrap(), "{\"ok\":true}\n");
    assert_eq!(fs::read_to_string(&collider_1).unwrap(), "pre-existing-1");
    assert_eq!(fs::read_to_string(&collider_2).unwrap(), "pre-existing-2");
}
