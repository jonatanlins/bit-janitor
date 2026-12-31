use crate::core::command::{CommandOutput, CommandRunner, HostPlatform, MockCommandRunner};
use crate::core::error::CleanerError;
use crate::core::platform::HostPaths;
use crate::core::schedule::backend::{
    BackendRollback, cron, launchd, nix_stable_candidates, systemd,
};
use crate::core::schedule::*;
use chrono::{NaiveDate, TimeZone, Utc};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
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
        instance_id: String::new(),
        cadence_generation: 0,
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
    let custom_xdg_paths = SchedulePaths {
        config_file: PathBuf::from("/home/alice/my 100% \"cfg\"\\dir/bit-janitor/schedule.json"),
        history_file: PathBuf::from(
            "/var/tmp/my 50% \"state\"\\dir/bit-janitor/schedule-history.json",
        ),
        lock_file: PathBuf::from("/var/tmp/my 50% \"state\"\\dir/bit-janitor/schedule.lock"),
        systemd_user_dir: None,
        launch_agents_dir: None,
        log_file: PathBuf::from("/var/tmp/my 50% \"state\"\\dir/bit-janitor/scheduled-clean.log"),
    };
    let svc = systemd::render_service_unit(weird_exe, &custom_xdg_paths).unwrap();
    assert!(svc.contains(r#"Environment="XDG_CONFIG_HOME=/home/alice/my 100%% \"cfg\"\\dir""#));
    assert!(svc.contains(r#"Environment="XDG_STATE_HOME=/var/tmp/my 50%% \"state\"\\dir""#));
    assert!(
        svc.contains(r#"ExecStart="/opt/100%% \"quoted\"\\bit-janitor" schedule run --scheduled"#)
    );
    assert!(svc.contains("IOSchedulingClass=idle"));
    assert!(systemd::render_service_unit(Path::new("/bad\npath"), &sched_paths).is_err());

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

    // 4. Rollback restores previous unit files when `enable --now` fails,
    //    and restarts the timer only if it was active before stopping it.
    let prior_service = fs::read_to_string(&service_path).unwrap();
    let prior_timer = fs::read_to_string(&timer_path).unwrap();
    let fail_enable = MockCommandRunner::new()
        .on_command(
            "systemctl",
            &["--user", "is-active", systemd::SYSTEMD_TIMER_NAME],
            Ok(CommandOutput::ok("active\n")),
        )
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
    let rcmds = fail_enable.recorded_commands();
    let is_active_idx = rcmds
        .iter()
        .position(|(p, a)| {
            p == "systemctl" && a == &["--user", "is-active", systemd::SYSTEMD_TIMER_NAME]
        })
        .expect("is-active queried before stopping timer");
    let stop_idx = rcmds
        .iter()
        .position(|(p, a)| {
            p == "systemctl" && a == &["--user", "stop", systemd::SYSTEMD_TIMER_NAME]
        })
        .expect("stop called before daemon-reload");
    let rollback_reload_idx = rcmds
        .iter()
        .rposition(|(p, a)| p == "systemctl" && a == &["--user", "daemon-reload"])
        .expect("rollback daemon-reload called");
    let start_idx = rcmds
        .iter()
        .position(|(p, a)| {
            p == "systemctl" && a == &["--user", "start", systemd::SYSTEMD_TIMER_NAME]
        })
        .expect("start called during rollback for previously active timer");
    assert!(is_active_idx < stop_idx);
    assert!(rollback_reload_idx < start_idx);

    let fail_enable_inactive = MockCommandRunner::new()
        .on_command_status(
            "systemctl",
            &["--user", "is-active", systemd::SYSTEMD_TIMER_NAME],
            CommandOutput {
                status_code: 3,
                stdout: "inactive\n".to_string(),
                stderr: String::new(),
            },
        )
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
            &fail_enable_inactive,
        )
        .is_err()
    );
    assert_eq!(fs::read_to_string(&service_path).unwrap(), prior_service);
    assert_eq!(fs::read_to_string(&timer_path).unwrap(), prior_timer);
    let icmds = fail_enable_inactive.recorded_commands();
    assert!(icmds.iter().any(|(p, a)| {
        p == "systemctl" && a == &["--user", "is-active", systemd::SYSTEMD_TIMER_NAME]
    }));
    assert!(
        !icmds.iter().any(|(p, a)| {
            p == "systemctl" && a == &["--user", "start", systemd::SYSTEMD_TIMER_NAME]
        }),
        "rollback must NOT start a timer that was inactive before stopping"
    );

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
fn systemd_disable_rolls_back_when_daemon_reload_fails() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct FailDaemonReloadRunner {
        inner: MockCommandRunner,
        service_path: PathBuf,
        timer_path: PathBuf,
        wants_symlink_path: PathBuf,
        reload_calls: AtomicUsize,
        fail_rollback_reload: bool,
    }

    impl FailDaemonReloadRunner {
        fn handle_daemon_reload(
            &self,
            allow_nonzero: bool,
        ) -> crate::core::error::Result<CommandOutput> {
            let idx = self.reload_calls.fetch_add(1, Ordering::SeqCst);
            let stderr = if idx == 0 {
                assert!(
                    !self.service_path.exists(),
                    "service unit should be deleted before daemon-reload"
                );
                assert!(
                    !self.timer_path.exists(),
                    "timer unit should be deleted before daemon-reload"
                );
                "primary daemon-reload failed"
            } else if self.fail_rollback_reload {
                "rollback daemon-reload failed"
            } else {
                return Ok(CommandOutput::ok(""));
            };

            if allow_nonzero {
                Ok(CommandOutput {
                    status_code: 1,
                    stdout: String::new(),
                    stderr: stderr.to_string(),
                })
            } else {
                Err(CleanerError::CommandFailed {
                    program: "systemctl".to_string(),
                    args: vec!["--user".to_string(), "daemon-reload".to_string()],
                    status: Some(1),
                    stderr: stderr.to_string(),
                })
            }
        }
    }

    impl CommandRunner for FailDaemonReloadRunner {
        fn run(&self, program: &str, args: &[&str]) -> crate::core::error::Result<CommandOutput> {
            let out = self.inner.run(program, args)?;
            if program == "systemctl" && matches!(args, ["--user", "daemon-reload"]) {
                return self.handle_daemon_reload(false);
            }
            Ok(out)
        }

        fn run_allow_nonzero(
            &self,
            program: &str,
            args: &[&str],
        ) -> crate::core::error::Result<CommandOutput> {
            let out = self.inner.run_allow_nonzero(program, args)?;
            if program == "systemctl"
                && matches!(
                    args,
                    ["--user", "disable", "--now", systemd::SYSTEMD_TIMER_NAME]
                )
            {
                let _ = fs::remove_file(&self.wants_symlink_path);
            }
            if program == "systemctl" && matches!(args, ["--user", "daemon-reload"]) {
                return self.handle_daemon_reload(true);
            }
            Ok(out)
        }

        fn run_privileged_tasks(
            &self,
            tasks: &[crate::core::types::PrivilegedTask],
        ) -> crate::core::error::Result<Vec<crate::core::privilege::PrivilegedTaskOutcome>>
        {
            self.inner.run_privileged_tasks(tasks)
        }

        fn command_exists(&self, program: &str) -> bool {
            self.inner.command_exists(program)
        }
    }

    let tmp = tempfile::tempdir().unwrap();
    let host_paths = HostPaths::for_home(HostPlatform::Linux, tmp.path().to_path_buf());
    let sched_paths = SchedulePaths::resolve(HostPlatform::Linux, &host_paths).unwrap();
    let unit_dir = sched_paths.systemd_user_dir.as_ref().unwrap();
    let service_path = unit_dir.join(systemd::SYSTEMD_SERVICE_NAME);
    let timer_path = unit_dir.join(systemd::SYSTEMD_TIMER_NAME);
    let wants_symlink_path = unit_dir
        .join("timers.target.wants")
        .join(systemd::SYSTEMD_TIMER_NAME);
    let service_body = "[Unit]\nDescription=svc\n";
    let timer_body = "[Unit]\nDescription=tmr\n";

    let seed_units = || {
        fs::create_dir_all(wants_symlink_path.parent().unwrap()).unwrap();
        fs::write(&service_path, service_body).unwrap();
        fs::write(&timer_path, timer_body).unwrap();
        let _ = fs::remove_file(&wants_symlink_path);
        std::os::unix::fs::symlink(&timer_path, &wants_symlink_path).unwrap();
    };

    let make_inner = || {
        MockCommandRunner::new()
            .with_available("systemctl")
            .on_command(
                "systemctl",
                &["--user", "is-active", systemd::SYSTEMD_TIMER_NAME],
                Ok(CommandOutput::ok("active\n")),
            )
    };

    // 1. Primary daemon-reload fails after unit deletion, rollback succeeds:
    //    restores both unit files + wants symlink, runs daemon-reload + enable --now,
    //    and returns the original daemon-reload error.
    seed_units();
    let ok_inner = make_inner();
    let ok_runner = FailDaemonReloadRunner {
        inner: ok_inner.clone(),
        service_path: service_path.clone(),
        timer_path: timer_path.clone(),
        wants_symlink_path: wants_symlink_path.clone(),
        reload_calls: AtomicUsize::new(0),
        fail_rollback_reload: false,
    };
    let err = systemd::disable_with_rollback(&sched_paths, &ok_runner).unwrap_err();
    match err {
        CleanerError::CommandFailed {
            program,
            args,
            status,
            stderr,
        } => {
            assert_eq!(program, "systemctl");
            assert_eq!(args, vec!["--user", "daemon-reload"]);
            assert_eq!(status, Some(1));
            assert_eq!(stderr, "primary daemon-reload failed");
        }
        other => panic!("expected CommandFailed, got {other:?}"),
    }
    assert_eq!(fs::read_to_string(&service_path).unwrap(), service_body);
    assert_eq!(fs::read_to_string(&timer_path).unwrap(), timer_body);
    assert_eq!(fs::read_link(&wants_symlink_path).unwrap(), timer_path);
    let ok_cmds = ok_inner.recorded_commands();
    let first_reload_idx = ok_cmds
        .iter()
        .position(|(p, a)| p == "systemctl" && a == &["--user", "daemon-reload"])
        .expect("primary daemon-reload called");
    let rollback_reload_idx = ok_cmds
        .iter()
        .rposition(|(p, a)| p == "systemctl" && a == &["--user", "daemon-reload"])
        .expect("rollback daemon-reload called");
    let enable_idx = ok_cmds
        .iter()
        .position(|(p, a)| {
            p == "systemctl" && a == &["--user", "enable", "--now", systemd::SYSTEMD_TIMER_NAME]
        })
        .expect("rollback enable --now called");
    assert!(first_reload_idx < rollback_reload_idx);
    assert!(rollback_reload_idx < enable_idx);

    // 2. Rollback daemon-reload also fails:
    //    returns RollbackFailed containing both the original error and the rollback error.
    seed_units();
    let fail_inner = make_inner();
    let fail_runner = FailDaemonReloadRunner {
        inner: fail_inner.clone(),
        service_path: service_path.clone(),
        timer_path: timer_path.clone(),
        wants_symlink_path: wants_symlink_path.clone(),
        reload_calls: AtomicUsize::new(0),
        fail_rollback_reload: true,
    };
    let err = systemd::disable_with_rollback(&sched_paths, &fail_runner).unwrap_err();
    match &err {
        CleanerError::RollbackFailed {
            primary,
            rollback_errors,
        } => {
            match primary.as_ref() {
                CleanerError::CommandFailed {
                    program,
                    args,
                    status,
                    stderr,
                } => {
                    assert_eq!(program, "systemctl");
                    assert_eq!(args, &["--user", "daemon-reload"]);
                    assert_eq!(*status, Some(1));
                    assert_eq!(stderr, "primary daemon-reload failed");
                }
                other => panic!("expected CommandFailed primary error, got {other:?}"),
            }
            assert!(
                rollback_errors.iter().any(|e| {
                    e.contains("systemctl --user daemon-reload")
                        && e.contains("rollback daemon-reload failed")
                }),
                "expected rollback daemon-reload error in {rollback_errors:?}"
            );
        }
        other => panic!("expected RollbackFailed, got {other:?}"),
    }
    let rendered = err.to_string();
    assert!(
        rendered.contains("primary daemon-reload failed"),
        "missing primary error in {rendered}"
    );
    assert!(
        rendered.contains("rollback daemon-reload failed"),
        "missing rollback error in {rendered}"
    );
    assert_eq!(fs::read_to_string(&service_path).unwrap(), service_body);
    assert_eq!(fs::read_to_string(&timer_path).unwrap(), timer_body);
    assert_eq!(fs::read_link(&wants_symlink_path).unwrap(), timer_path);
    assert!(fail_inner.recorded_commands().iter().any(|(p, a)| {
        p == "systemctl" && a == &["--user", "enable", "--now", systemd::SYSTEMD_TIMER_NAME]
    }));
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

    let custom_paths = SchedulePaths {
        config_file: PathBuf::from("/home/o'brien/.config/bit-janitor/schedule.json"),
        history_file: PathBuf::from("/home/o'brien/.local/state/bit-janitor/schedule-history.json"),
        lock_file: PathBuf::from("/home/o'brien/.local/state/bit-janitor/schedule.lock"),
        systemd_user_dir: None,
        launch_agents_dir: None,
        log_file: PathBuf::from("/home/o'brien/.local/state/bit-janitor/scheduled-clean.log"),
    };
    let line = cron::render_cron_command_line(
        &sample_config(ScheduleFrequency::Weekly),
        Path::new("/opt/my 100%/bit-janitor"),
        &custom_paths,
    )
    .unwrap();
    assert_eq!(
        line,
        "15 3 * * 4 PATH=\"/run/current-system/sw/bin:/usr/local/bin:/usr/bin:/bin:${PATH:-/usr/bin:/bin}\" XDG_CONFIG_HOME='/home/o'\\''brien/.config' XDG_STATE_HOME='/home/o'\\''brien/.local/state' '/opt/my 100'\\%'/bit-janitor' schedule run --scheduled >> '/home/o'\\''brien/.local/state/bit-janitor/scheduled-clean.log' 2>&1"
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
fn cron_install_and_disable_rollback_fall_back_when_config_dir_unwritable() {
    let tmp = tempfile::tempdir().unwrap();
    // Place `config_file` under an existing regular file so creating a temp file in
    // `config_file.parent()` fails deterministically (even as root in a Nix sandbox).
    let cfg_blocker = tmp.path().join("cfg-file");
    fs::write(&cfg_blocker, b"not a directory").unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();

    let paths = SchedulePaths {
        config_file: cfg_blocker.join("schedule.json"),
        history_file: state_dir.join("schedule-history.json"),
        lock_file: state_dir.join("schedule.lock"),
        systemd_user_dir: None,
        launch_agents_dir: None,
        log_file: state_dir.join("scheduled-clean.log"),
    };

    let sample_crontab = format!(
        "{}\n15 3 * * * '/usr/bin/bit-janitor' schedule run --scheduled\n{}\n",
        cron::CRON_BEGIN_MARKER,
        cron::CRON_END_MARKER
    );

    // 1. Direct `install_user_crontab` falls back to `lock_file.parent()` and removes temp file.
    let install_runner = MockCommandRunner::new().on_program("crontab", Ok(CommandOutput::ok("")));
    cron::install_user_crontab(&paths, &sample_crontab, &install_runner).unwrap();
    let install_cmds = install_runner.recorded_commands();
    assert_eq!(install_cmds.len(), 1);
    assert_eq!(install_cmds[0].0, "crontab");
    assert_eq!(install_cmds[0].1.len(), 1);
    let installed_tmp = Path::new(&install_cmds[0].1[0]);
    assert_eq!(installed_tmp.parent(), Some(state_dir.as_path()));
    assert!(
        !installed_tmp.exists(),
        "fallback temp crontab must be removed"
    );

    // 2. `install_user_crontab` also removes temp file when `crontab` fails.
    let fail_runner =
        MockCommandRunner::new().on_program("crontab", Err("crontab failed".to_string()));
    assert!(matches!(
        cron::install_user_crontab(&paths, &sample_crontab, &fail_runner),
        Err(CleanerError::CommandFailed { .. })
    ));
    let fail_cmds = fail_runner.recorded_commands();
    assert_eq!(fail_cmds.len(), 1);
    let failed_tmp = Path::new(&fail_cmds[0].1[0]);
    assert_eq!(failed_tmp.parent(), Some(state_dir.as_path()));
    assert!(
        !failed_tmp.exists(),
        "temp crontab must be removed on error"
    );

    // 3. `disable_with_rollback` removes sole managed entry via `crontab -r`, and rollback
    //    `BackendRollback::Cron::restore` restores it via the fallback state dir cleanly.
    let disable_runner = MockCommandRunner::new()
        .on_command(
            "crontab",
            &["-l"],
            Ok(CommandOutput::ok(sample_crontab.as_str())),
        )
        .on_command("crontab", &["-r"], Ok(CommandOutput::ok("")));
    let rollback = cron::disable_with_rollback(&paths, &disable_runner).unwrap();
    assert!(matches!(rollback, BackendRollback::Cron { .. }));
    assert!(
        disable_runner
            .recorded_commands()
            .iter()
            .any(|(p, a)| p == "crontab" && a == &["-r"])
    );

    let restore_runner = MockCommandRunner::new().on_program("crontab", Ok(CommandOutput::ok("")));
    rollback.restore(&restore_runner).unwrap();
    let restore_cmds = restore_runner.recorded_commands();
    assert_eq!(restore_cmds.len(), 1);
    assert_eq!(restore_cmds[0].0, "crontab");
    assert_eq!(restore_cmds[0].1.len(), 1);
    let restored_tmp = Path::new(&restore_cmds[0].1[0]);
    assert_eq!(restored_tmp.parent(), Some(state_dir.as_path()));
    assert!(
        !restored_tmp.exists(),
        "rollback temp crontab must be removed"
    );

    let leftovers: Vec<_> = fs::read_dir(&state_dir).unwrap().collect();
    assert!(
        leftovers.is_empty(),
        "state dir must have no leftover temp files"
    );

    // 4. When both config and lock parents are unwritable, falls back to `std::env::temp_dir()`.
    let lock_blocker = tmp.path().join("lock-file");
    fs::write(&lock_blocker, b"not a directory").unwrap();
    let both_blocked_paths = SchedulePaths {
        lock_file: lock_blocker.join("schedule.lock"),
        ..paths.clone()
    };
    let env_tmp_runner = MockCommandRunner::new().on_program("crontab", Ok(CommandOutput::ok("")));
    cron::install_user_crontab(&both_blocked_paths, &sample_crontab, &env_tmp_runner).unwrap();
    let env_tmp_cmds = env_tmp_runner.recorded_commands();
    assert_eq!(env_tmp_cmds.len(), 1);
    let env_tmp_path = Path::new(&env_tmp_cmds[0].1[0]);
    let expected_env_tmp = std::env::temp_dir();
    assert_eq!(env_tmp_path.parent(), Some(expected_env_tmp.as_path()));
    assert!(
        !env_tmp_path.exists(),
        "env temp_dir fallback crontab must be removed"
    );
}

#[test]
fn cron_shell_quote_escapes_percent_outside_single_quotes_for_busybox_and_cronie() {
    let cases = [
        ("/opt/100%/bit-janitor", r"'/opt/100'\%'/bit-janitor'"),
        ("/tmp/a'b%c/log", r"'/tmp/a'\''b'\%'c/log'"),
        ("%leading", r"''\%'leading'"),
        ("trailing%", r"'trailing'\%''"),
        ("/opt/100%%/bin", r"'/opt/100'\%''\%'/bin'"),
        ("'%", r"''\'''\%''"),
    ];

    for (raw, expected) in cases {
        let quoted = cron::cron_shell_quote(raw);
        assert_eq!(quoted, expected, "unexpected cron quoting for {raw:?}");

        // BusyBox cron passes the command directly to `/bin/sh` without unescaping `\%`.
        let busybox_out = Command::new("/bin/sh")
            .arg("-c")
            .arg(format!("printf '%s' {quoted}"))
            .output()
            .expect("invoke /bin/sh for BusyBox cron simulation");
        assert!(
            busybox_out.status.success(),
            "BusyBox /bin/sh failed for {raw:?}: {}",
            String::from_utf8_lossy(&busybox_out.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&busybox_out.stdout),
            raw,
            "BusyBox /bin/sh mismatch for {raw:?} (quoted: {quoted})"
        );

        // Cronie/Vixie cron unescapes `\%` to `%` before invoking `/bin/sh`.
        let cronie_quoted = quoted.replace(r"\%", "%");
        let cronie_out = Command::new("/bin/sh")
            .arg("-c")
            .arg(format!("printf '%s' {cronie_quoted}"))
            .output()
            .expect("invoke /bin/sh for Cronie cron simulation");
        assert!(
            cronie_out.status.success(),
            "Cronie /bin/sh failed for {raw:?}: {}",
            String::from_utf8_lossy(&cronie_out.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&cronie_out.stdout),
            raw,
            "Cronie /bin/sh mismatch for {raw:?} (cronie_quoted: {cronie_quoted})"
        );
    }
}

#[test]
fn cron_render_preserves_custom_xdg_dirs_for_busybox_and_cronie() {
    let cfg_home = "/home/o'brien/my 100% config";
    let state_home = "/var/tmp/a'b 50% state";
    let paths = SchedulePaths {
        config_file: PathBuf::from(cfg_home).join("bit-janitor/schedule.json"),
        history_file: PathBuf::from(state_home).join("bit-janitor/schedule-history.json"),
        lock_file: PathBuf::from(state_home).join("bit-janitor/schedule.lock"),
        systemd_user_dir: None,
        launch_agents_dir: None,
        log_file: PathBuf::from(state_home).join("bit-janitor/scheduled-clean.log"),
    };
    let line = cron::render_cron_command_line(
        &sample_config(ScheduleFrequency::Daily),
        Path::new("/opt/bin/bit-janitor"),
        &paths,
    )
    .unwrap();

    // Isolate the environment assignments prefix passed before the executable so `/bin/sh`
    // evaluates the exact quoting emitted for BusyBox and Cronie cron.
    let (assignments, _) = line
        .split_once(" '/opt/bin/bit-janitor' schedule run --scheduled")
        .expect("cron line must contain executable invocation");
    let assignments = assignments
        .strip_prefix("15 3 * * * ")
        .expect("cron line must start with schedule expression");

    for (variant, shell_prefix) in [
        ("BusyBox", assignments.to_string()),
        ("Cronie", assignments.replace(r"\%", "%")),
    ] {
        let out = Command::new("/bin/sh")
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("XDG_STATE_HOME")
            .arg("-c")
            .arg(format!(
                "{shell_prefix} /bin/sh -c 'printf \"%s\\n%s\" \"$XDG_CONFIG_HOME\" \"$XDG_STATE_HOME\"'"
            ))
            .output()
            .expect("invoke /bin/sh for cron env simulation");
        assert!(
            out.status.success(),
            "{variant} /bin/sh failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        let (got_cfg, got_state) = stdout
            .split_once('\n')
            .expect("expected two newline-separated env values");
        assert_eq!(got_cfg, cfg_home, "{variant} XDG_CONFIG_HOME mismatch");
        assert_eq!(got_state, state_home, "{variant} XDG_STATE_HOME mismatch");
    }
}

#[test]
fn cron_upsert_isolates_active_cron_tz_for_local_timezone_and_is_idempotent() {
    let begin = cron::CRON_BEGIN_MARKER;
    let end = cron::CRON_END_MARKER;
    let entry = "15 3 * * * '/usr/bin/bit-janitor' schedule run --scheduled";

    // 1. Active unquoted CRON_TZ=UTC wraps entry with CRON_TZ= and SHELL=/bin/sh, restoring
    //    CRON_TZ=UTC afterward; removal restores the exact original crontab.
    let utc_crontab = "CRON_TZ=UTC\n0 1 * * * /usr/local/bin/backup.sh\n";
    let utc_updated = cron::upsert_managed_cron_block(utc_crontab, entry).unwrap();
    let expected_utc =
        format!("{utc_crontab}{begin}\nCRON_TZ=\nSHELL=/bin/sh\n{entry}\nCRON_TZ=UTC\n{end}\n");
    assert_eq!(utc_updated, expected_utc);
    let (restored, was_present) = cron::remove_managed_cron_block(&utc_updated).unwrap();
    assert!(was_present);
    assert_eq!(restored, utc_crontab);

    // 2. Re-upserting an already CRON_TZ-isolated block is idempotent.
    let reupserted = cron::upsert_managed_cron_block(&utc_updated, entry).unwrap();
    assert_eq!(reupserted, expected_utc);
    assert_eq!(reupserted.matches(begin).count(), 1);
    assert_eq!(reupserted.matches(end).count(), 1);
    assert_eq!(reupserted.lines().filter(|l| *l == "CRON_TZ=").count(), 1);
    assert_eq!(
        reupserted.lines().filter(|l| *l == "CRON_TZ=UTC").count(),
        2
    );

    // 3. Quoted CRON_TZ value (and quoted name/whitespace around `=`) preserves raw RHS.
    let quoted_crontab = "CRON_TZ=\"America/Sao_Paulo\"\n0 2 * * * /usr/local/bin/job.sh\n";
    let quoted_updated = cron::upsert_managed_cron_block(quoted_crontab, entry).unwrap();
    assert_eq!(
        quoted_updated,
        format!(
            "{quoted_crontab}{begin}\nCRON_TZ=\nSHELL=/bin/sh\n{entry}\nCRON_TZ=\"America/Sao_Paulo\"\n{end}\n"
        )
    );

    let quoted_lhs_crontab = "  \"CRON_TZ\" = 'Europe/Berlin'\n0 2 * * * /usr/local/bin/job.sh\n";
    let quoted_lhs_updated = cron::upsert_managed_cron_block(quoted_lhs_crontab, entry).unwrap();
    assert_eq!(
        quoted_lhs_updated,
        format!(
            "{quoted_lhs_crontab}{begin}\nCRON_TZ=\nSHELL=/bin/sh\n{entry}\nCRON_TZ='Europe/Berlin'\n{end}\n"
        )
    );

    // Quoted whitespace is preserved by Cronie's `load_env` and treated as non-empty.
    for ws_rhs in ["\"  \"", "'  '"] {
        let ws_crontab = format!("CRON_TZ={ws_rhs}\n0 2 * * * /usr/local/bin/job.sh\n");
        let ws_updated = cron::upsert_managed_cron_block(&ws_crontab, entry).unwrap();
        assert_eq!(
            ws_updated,
            format!(
                "{ws_crontab}{begin}\nCRON_TZ=\nSHELL=/bin/sh\n{entry}\nCRON_TZ={ws_rhs}\n{end}\n"
            ),
            "quoted whitespace CRON_TZ={ws_rhs} should be treated as active"
        );
    }

    // 4. CRON_TZ=UTC followed by clearing assignment emits NO CRON_TZ lines inside managed block.
    for clear_line in ["CRON_TZ=", "CRON_TZ=   ", "CRON_TZ=\"\"", "CRON_TZ=''"] {
        let cleared = format!("CRON_TZ=UTC\n0 1 * * * /bin/a\n{clear_line}\n0 2 * * * /bin/b\n");
        let updated = cron::upsert_managed_cron_block(&cleared, entry).unwrap();
        assert_eq!(
            updated,
            format!("{cleared}{begin}\nSHELL=/bin/sh\n{entry}\n{end}\n"),
            "clear assignment {clear_line:?} should suppress CRON_TZ isolation"
        );
    }

    // 5. Crontab without CRON_TZ (including comments, job prefixes, and other vars) emits none.
    let no_tz = "# CRON_TZ=UTC\nMY_CRON_TZ=UTC\n0 1 * * * CRON_TZ=UTC /usr/local/bin/job.sh\n";
    let no_tz_updated = cron::upsert_managed_cron_block(no_tz, entry).unwrap();
    assert_eq!(
        no_tz_updated,
        format!("{no_tz}{begin}\nSHELL=/bin/sh\n{entry}\n{end}\n")
    );
    let block_body = no_tz_updated
        .split_once(begin)
        .and_then(|(_, rest)| rest.split_once(end))
        .map(|(body, _)| body)
        .unwrap();
    assert!(!block_body.contains("CRON_TZ"));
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
fn launchd_disable_rebootstraps_retained_plist_when_remove_fails() {
    struct SwapPlistOnBootoutRunner {
        inner: MockCommandRunner,
        plist_path: PathBuf,
    }

    impl CommandRunner for SwapPlistOnBootoutRunner {
        fn run(&self, program: &str, args: &[&str]) -> crate::core::error::Result<CommandOutput> {
            self.inner.run(program, args)
        }

        fn run_allow_nonzero(
            &self,
            program: &str,
            args: &[&str],
        ) -> crate::core::error::Result<CommandOutput> {
            let out = self.inner.run_allow_nonzero(program, args)?;
            if program == "launchctl" && args.first().copied() == Some("bootout") {
                fs::remove_file(&self.plist_path).unwrap();
                fs::create_dir(&self.plist_path).unwrap();
                fs::write(self.plist_path.join("blocker"), b"prevent unlink").unwrap();
            }
            Ok(out)
        }

        fn run_privileged_tasks(
            &self,
            tasks: &[crate::core::types::PrivilegedTask],
        ) -> crate::core::error::Result<Vec<crate::core::privilege::PrivilegedTaskOutcome>>
        {
            self.inner.run_privileged_tasks(tasks)
        }

        fn command_exists(&self, program: &str) -> bool {
            self.inner.command_exists(program)
        }
    }

    let tmp = tempfile::tempdir().unwrap();
    let host_paths = HostPaths::for_home(HostPlatform::MacOs, tmp.path().to_path_buf());
    let sched_paths = SchedulePaths::resolve(HostPlatform::MacOs, &host_paths).unwrap();
    let plist_path = sched_paths
        .launch_agents_dir
        .as_ref()
        .unwrap()
        .join(launchd::LAUNCHD_PLIST_NAME);
    let plist_str = plist_path.to_string_lossy().into_owned();
    let uid = 501;
    let domain = format!("gui/{uid}");
    let service = format!("{domain}/{}", launchd::LAUNCHD_LABEL);

    let reset_plist = |path: &Path| {
        if path.is_dir() {
            fs::remove_dir_all(path).unwrap();
        }
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, "<plist>retained</plist>\n").unwrap();
    };

    // 1. bootstrap succeeds -> returns primary Io error and reloaded the retained plist.
    reset_plist(&plist_path);
    let ok_inner = MockCommandRunner::new()
        .on_command(
            "launchctl",
            &["bootout", service.as_str()],
            Ok(CommandOutput::ok("")),
        )
        .on_command(
            "launchctl",
            &["bootstrap", domain.as_str(), plist_str.as_str()],
            Ok(CommandOutput::ok("")),
        );
    let ok_runner = SwapPlistOnBootoutRunner {
        inner: ok_inner.clone(),
        plist_path: plist_path.clone(),
    };
    let err = launchd::disable_with_rollback(&sched_paths, uid, &ok_runner).unwrap_err();
    assert!(matches!(err, CleanerError::Io { .. }), "got {err:?}");
    assert!(
        ok_inner.recorded_commands().iter().any(|(p, a)| {
            p == "launchctl" && a == &["bootstrap", domain.as_str(), plist_str.as_str()]
        }),
        "expected launchctl bootstrap rollback command"
    );

    // 2. bootstrap fails -> returns RollbackFailed containing both removal and bootstrap errors.
    reset_plist(&plist_path);
    let fail_inner = MockCommandRunner::new()
        .on_command(
            "launchctl",
            &["bootout", service.as_str()],
            Ok(CommandOutput::ok("")),
        )
        .on_command_status(
            "launchctl",
            &["bootstrap", domain.as_str(), plist_str.as_str()],
            CommandOutput {
                status_code: 5,
                stdout: String::new(),
                stderr: "Bootstrap failed: 5: Input/output error".to_string(),
            },
        );
    let fail_runner = SwapPlistOnBootoutRunner {
        inner: fail_inner.clone(),
        plist_path: plist_path.clone(),
    };
    let err = launchd::disable_with_rollback(&sched_paths, uid, &fail_runner).unwrap_err();
    match &err {
        CleanerError::RollbackFailed {
            primary,
            rollback_errors,
        } => {
            assert!(
                matches!(primary.as_ref(), CleanerError::Io { .. }),
                "expected Io primary error, got {primary:?}"
            );
            assert!(
                rollback_errors
                    .iter()
                    .any(|e| e.contains("launchctl bootstrap") && e.contains("Bootstrap failed")),
                "expected bootstrap failure in rollback_errors, got {rollback_errors:?}"
            );
        }
        other => panic!("expected RollbackFailed, got {other:?}"),
    }
    let rendered = err.to_string();
    assert!(
        rendered.contains(&plist_str),
        "missing plist path in {rendered}"
    );
    assert!(
        rendered.contains("Bootstrap failed: 5: Input/output error"),
        "missing bootstrap failure in {rendered}"
    );

    // 3. was_loaded == false (bootout returned exit 3 / not loaded) -> bootstrap is NOT called.
    reset_plist(&plist_path);
    let not_loaded_inner = MockCommandRunner::new().on_command_status(
        "launchctl",
        &["bootout", service.as_str()],
        CommandOutput {
            status_code: 3,
            stdout: String::new(),
            stderr: "No such process".to_string(),
        },
    );
    let not_loaded_runner = SwapPlistOnBootoutRunner {
        inner: not_loaded_inner.clone(),
        plist_path,
    };
    let err = launchd::disable_with_rollback(&sched_paths, uid, &not_loaded_runner).unwrap_err();
    assert!(matches!(err, CleanerError::Io { .. }), "got {err:?}");
    assert!(
        !not_loaded_inner
            .recorded_commands()
            .iter()
            .any(|(p, a)| p == "launchctl" && a.first().map(String::as_str) == Some("bootstrap")),
        "must not bootstrap agent that was not loaded"
    );
}

#[test]
fn validate_scheduler_path_rejects_relative_and_control_chars_and_nix_candidates_include_default() {
    let cfg = sample_config(ScheduleFrequency::Daily);
    let valid_log = Path::new("/var/log/bit-janitor.log");
    let valid_exe = Path::new("/usr/bin/bit-janitor");
    let valid_paths = SchedulePaths {
        config_file: PathBuf::from("/home/alice/.config/bit-janitor/schedule.json"),
        history_file: PathBuf::from("/home/alice/.local/state/bit-janitor/schedule-history.json"),
        lock_file: PathBuf::from("/home/alice/.local/state/bit-janitor/schedule.lock"),
        systemd_user_dir: None,
        launch_agents_dir: None,
        log_file: valid_log.to_path_buf(),
    };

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
                systemd::render_service_unit(bad, &valid_paths),
                Err(CleanerError::InvalidConfig(_))
            ),
            "systemd should reject exe {bad:?}"
        );
        assert!(
            matches!(
                systemd::render_service_unit(
                    valid_exe,
                    &SchedulePaths {
                        config_file: bad.join("bit-janitor/schedule.json"),
                        ..valid_paths.clone()
                    }
                ),
                Err(CleanerError::InvalidConfig(_))
            ),
            "systemd should reject config_home {bad:?}"
        );
        assert!(
            matches!(
                systemd::render_service_unit(
                    valid_exe,
                    &SchedulePaths {
                        history_file: bad.join("bit-janitor/schedule-history.json"),
                        ..valid_paths.clone()
                    }
                ),
                Err(CleanerError::InvalidConfig(_))
            ),
            "systemd should reject state_home {bad:?}"
        );
        assert!(
            matches!(
                cron::render_cron_command_line(&cfg, bad, &valid_paths),
                Err(CleanerError::InvalidConfig(_))
            ),
            "cron should reject exe {bad:?}"
        );
        assert!(
            matches!(
                cron::render_cron_command_line(
                    &cfg,
                    valid_exe,
                    &SchedulePaths {
                        log_file: bad.to_path_buf(),
                        ..valid_paths.clone()
                    }
                ),
                Err(CleanerError::InvalidConfig(_))
            ),
            "cron should reject log {bad:?}"
        );
        assert!(
            matches!(
                cron::render_cron_command_line(
                    &cfg,
                    valid_exe,
                    &SchedulePaths {
                        config_file: bad.join("bit-janitor/schedule.json"),
                        ..valid_paths.clone()
                    }
                ),
                Err(CleanerError::InvalidConfig(_))
            ),
            "cron should reject config_home {bad:?}"
        );
        assert!(
            matches!(
                cron::render_cron_command_line(
                    &cfg,
                    valid_exe,
                    &SchedulePaths {
                        history_file: bad.join("bit-janitor/schedule-history.json"),
                        ..valid_paths.clone()
                    }
                ),
                Err(CleanerError::InvalidConfig(_))
            ),
            "cron should reject state_home {bad:?}"
        );
        assert!(
            matches!(
                launchd::render_plist(&cfg, bad, valid_log),
                Err(CleanerError::InvalidConfig(_))
            ),
            "launchd should reject {bad:?}"
        );
    }

    for missing_parent in [Path::new("/schedule.json"), Path::new("schedule.json")] {
        assert!(
            matches!(
                systemd::render_service_unit(
                    valid_exe,
                    &SchedulePaths {
                        config_file: missing_parent.to_path_buf(),
                        ..valid_paths.clone()
                    }
                ),
                Err(CleanerError::InvalidConfig(_))
            ),
            "systemd should reject config_file without config_home parent: {missing_parent:?}"
        );
        assert!(
            matches!(
                systemd::render_service_unit(
                    valid_exe,
                    &SchedulePaths {
                        history_file: missing_parent.to_path_buf(),
                        ..valid_paths.clone()
                    }
                ),
                Err(CleanerError::InvalidConfig(_))
            ),
            "systemd should reject history_file without state_home parent: {missing_parent:?}"
        );
        assert!(
            matches!(
                cron::render_cron_command_line(
                    &cfg,
                    valid_exe,
                    &SchedulePaths {
                        config_file: missing_parent.to_path_buf(),
                        ..valid_paths.clone()
                    }
                ),
                Err(CleanerError::InvalidConfig(_))
            ),
            "cron should reject config_file without config_home parent: {missing_parent:?}"
        );
        assert!(
            matches!(
                cron::render_cron_command_line(
                    &cfg,
                    valid_exe,
                    &SchedulePaths {
                        history_file: missing_parent.to_path_buf(),
                        ..valid_paths.clone()
                    }
                ),
                Err(CleanerError::InvalidConfig(_))
            ),
            "cron should reject history_file without state_home parent: {missing_parent:?}"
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

#[test]
fn write_atomic_creates_and_syncs_nested_parent_directories() {
    let tmp = tempfile::tempdir().unwrap();
    let target = tmp
        .path()
        .join("nested")
        .join("a")
        .join("b")
        .join("schedule.json");
    store::write_atomic(&target, b"{\"nested\":true}\n").unwrap();
    assert_eq!(fs::read_to_string(&target).unwrap(), "{\"nested\":true}\n");
}

#[test]
fn cron_upsert_pins_posix_shell_and_restores_prior_shell_assignment() {
    let begin = cron::CRON_BEGIN_MARKER;
    let end = cron::CRON_END_MARKER;
    let entry = "15 3 * * * '/usr/bin/bit-janitor' schedule run --scheduled";

    // 1. Non-POSIX SHELL=/usr/bin/fish is pinned to /bin/sh and restored; idempotent and removable.
    let fish_crontab = "SHELL=/usr/bin/fish\n0 1 * * * backup.fish\n";
    let fish_updated = cron::upsert_managed_cron_block(fish_crontab, entry).unwrap();
    let expected_fish =
        format!("{fish_crontab}{begin}\nSHELL=/bin/sh\n{entry}\nSHELL=/usr/bin/fish\n{end}\n");
    assert_eq!(fish_updated, expected_fish);
    let reupserted = cron::upsert_managed_cron_block(&fish_updated, entry).unwrap();
    assert_eq!(reupserted, expected_fish);
    let (restored, was_present) = cron::remove_managed_cron_block(&fish_updated).unwrap();
    assert!(was_present);
    assert_eq!(restored, fish_crontab);

    // 2. Quoted values and quoted variable names preserve raw RHS verbatim.
    let quoted = "SHELL=\"/usr/bin/fish\"\n0 2 * * * job.fish\n";
    assert_eq!(
        cron::upsert_managed_cron_block(quoted, entry).unwrap(),
        format!("{quoted}{begin}\nSHELL=/bin/sh\n{entry}\nSHELL=\"/usr/bin/fish\"\n{end}\n")
    );
    let quoted_lhs = "  \"SHELL\" = '/bin/tcsh'\n0 2 * * * job.csh\n";
    assert_eq!(
        cron::upsert_managed_cron_block(quoted_lhs, entry).unwrap(),
        format!("{quoted_lhs}{begin}\nSHELL=/bin/sh\n{entry}\nSHELL='/bin/tcsh'\n{end}\n")
    );

    // 3. Empty SHELL= is NOT treated as unset by Cronie and is restored verbatim.
    let empty_shell = "SHELL=/bin/bash\n0 1 * * * /bin/a\nSHELL=\n0 2 * * * /bin/b\n";
    assert_eq!(
        cron::upsert_managed_cron_block(empty_shell, entry).unwrap(),
        format!("{empty_shell}{begin}\nSHELL=/bin/sh\n{entry}\nSHELL=\n{end}\n")
    );

    // 4. Crontab without SHELL writes SHELL=/bin/sh and NO restore line.
    let no_shell = "# SHELL=/bin/fish\nMY_SHELL=/bin/fish\n0 1 * * * /bin/job\n";
    assert_eq!(
        cron::upsert_managed_cron_block(no_shell, entry).unwrap(),
        format!("{no_shell}{begin}\nSHELL=/bin/sh\n{entry}\n{end}\n")
    );

    // 5. Combined CRON_TZ + SHELL isolates and restores both cleanly.
    let both = "CRON_TZ=UTC\nSHELL=/usr/bin/fish\n0 1 * * * job.fish\n";
    let both_updated = cron::upsert_managed_cron_block(both, entry).unwrap();
    assert_eq!(
        both_updated,
        format!(
            "{both}{begin}\nCRON_TZ=\nSHELL=/bin/sh\n{entry}\nSHELL=/usr/bin/fish\nCRON_TZ=UTC\n{end}\n"
        )
    );
    let (both_restored, _) = cron::remove_managed_cron_block(&both_updated).unwrap();
    assert_eq!(both_restored, both);
}

#[test]
fn systemd_apply_and_disable_propagate_stop_and_clean_state_errors_and_restore_wants_symlink() {
    let tmp = tempfile::tempdir().unwrap();
    let host_paths = HostPaths::for_home(HostPlatform::Linux, tmp.path().to_path_buf());
    let sched_paths = SchedulePaths::resolve(HostPlatform::Linux, &host_paths).unwrap();
    let unit_dir = sched_paths.systemd_user_dir.as_ref().unwrap();
    let service_path = unit_dir.join(systemd::SYSTEMD_SERVICE_NAME);
    let timer_path = unit_dir.join(systemd::SYSTEMD_TIMER_NAME);
    let wants_symlink = unit_dir
        .join("timers.target.wants")
        .join(systemd::SYSTEMD_TIMER_NAME);
    let cfg = sample_config(ScheduleFrequency::Daily);

    // 1. Fresh unit: missing-unit errors from `clean --what=state` are tolerated.
    let missing_clean_runner = MockCommandRunner::new()
        .with_available("systemctl")
        .on_command_status(
            "systemctl",
            &[
                "--user",
                "clean",
                "--what=state",
                systemd::SYSTEMD_TIMER_NAME,
            ],
            CommandOutput {
                status_code: 1,
                stdout: String::new(),
                stderr: "Failed to clean unit: Unit not found.".to_string(),
            },
        );
    systemd::apply(
        &sched_paths,
        &cfg,
        Path::new("/usr/bin/bit-janitor"),
        true,
        &missing_clean_runner,
    )
    .unwrap();
    let orig_service = fs::read_to_string(&service_path).unwrap();
    let orig_timer = fs::read_to_string(&timer_path).unwrap();

    // 2. Non-missing failure from `stop` during reset propagates and rolls back unit files.
    let stop_fail_runner = MockCommandRunner::new()
        .with_available("systemctl")
        .on_command(
            "systemctl",
            &["--user", "is-active", systemd::SYSTEMD_TIMER_NAME],
            Ok(CommandOutput::ok("active\n")),
        )
        .on_command_status(
            "systemctl",
            &["--user", "stop", systemd::SYSTEMD_TIMER_NAME],
            CommandOutput {
                status_code: 1,
                stdout: String::new(),
                stderr: "Access denied".to_string(),
            },
        );
    let stop_err = systemd::apply(
        &sched_paths,
        &sample_config(ScheduleFrequency::Weekly),
        Path::new("/usr/bin/bit-janitor"),
        true,
        &stop_fail_runner,
    )
    .expect_err("non-missing stop failure must propagate");
    assert!(matches!(stop_err, CleanerError::CommandFailed { .. }));
    assert_eq!(fs::read_to_string(&service_path).unwrap(), orig_service);
    assert_eq!(fs::read_to_string(&timer_path).unwrap(), orig_timer);

    // 3. Non-missing failure from `clean --what=state` during apply propagates and rolls back.
    let clean_fail_runner = MockCommandRunner::new()
        .with_available("systemctl")
        .on_command_status(
            "systemctl",
            &[
                "--user",
                "clean",
                "--what=state",
                systemd::SYSTEMD_TIMER_NAME,
            ],
            CommandOutput {
                status_code: 1,
                stdout: String::new(),
                stderr: "Permission denied".to_string(),
            },
        );
    let clean_err = systemd::apply(
        &sched_paths,
        &sample_config(ScheduleFrequency::Weekly),
        Path::new("/usr/bin/bit-janitor"),
        true,
        &clean_fail_runner,
    )
    .expect_err("non-missing clean --what=state failure must propagate");
    assert!(matches!(clean_err, CleanerError::CommandFailed { .. }));
    assert_eq!(fs::read_to_string(&service_path).unwrap(), orig_service);
    assert_eq!(fs::read_to_string(&timer_path).unwrap(), orig_timer);

    // 4. Non-missing failure from `clean --what=state` during disable propagates and rolls back.
    let disable_clean_fail = MockCommandRunner::new()
        .with_available("systemctl")
        .on_command_status(
            "systemctl",
            &[
                "--user",
                "clean",
                "--what=state",
                systemd::SYSTEMD_TIMER_NAME,
            ],
            CommandOutput {
                status_code: 1,
                stdout: String::new(),
                stderr: "Permission denied".to_string(),
            },
        );
    let disable_err = systemd::disable(&sched_paths, &disable_clean_fail)
        .expect_err("non-missing clean --what=state failure during disable must propagate");
    assert!(matches!(disable_err, CleanerError::CommandFailed { .. }));
    assert_eq!(fs::read_to_string(&service_path).unwrap(), orig_service);
    assert_eq!(fs::read_to_string(&timer_path).unwrap(), orig_timer);

    // 5. Rollback after `enable --now` creates the wants symlink removes it on first install.
    struct SymlinkCreatingEnableFailRunner {
        wants_link: PathBuf,
        target: PathBuf,
        recorded: std::sync::Mutex<Vec<(String, Vec<String>)>>,
    }
    impl CommandRunner for SymlinkCreatingEnableFailRunner {
        fn run(&self, program: &str, args: &[&str]) -> crate::core::error::Result<CommandOutput> {
            let out = self.run_allow_nonzero(program, args)?;
            if !out.success() {
                return Err(CleanerError::CommandFailed {
                    program: program.to_string(),
                    args: args.iter().map(|s| (*s).to_string()).collect(),
                    status: Some(out.status_code),
                    stderr: out.combined().trim().to_string(),
                });
            }
            Ok(out)
        }
        fn run_allow_nonzero(
            &self,
            program: &str,
            args: &[&str],
        ) -> crate::core::error::Result<CommandOutput> {
            self.recorded.lock().unwrap().push((
                program.to_string(),
                args.iter().map(|s| (*s).to_string()).collect(),
            ));
            if program == "systemctl"
                && args == ["--user", "enable", "--now", systemd::SYSTEMD_TIMER_NAME]
            {
                if let Some(parent) = self.wants_link.parent() {
                    fs::create_dir_all(parent).unwrap();
                }
                let _ = fs::remove_file(&self.wants_link);
                std::os::unix::fs::symlink(&self.target, &self.wants_link).unwrap();
                return Ok(CommandOutput {
                    status_code: 1,
                    stdout: String::new(),
                    stderr: "failed to start timer".to_string(),
                });
            }
            Ok(CommandOutput::ok(""))
        }
        fn run_privileged_tasks(
            &self,
            _tasks: &[crate::core::types::PrivilegedTask],
        ) -> crate::core::error::Result<Vec<crate::core::privilege::PrivilegedTaskOutcome>>
        {
            panic!("unexpected privileged call")
        }
        fn command_exists(&self, program: &str) -> bool {
            program == "systemctl"
        }
    }

    let fresh_tmp = tempfile::tempdir().unwrap();
    let fresh_host = HostPaths::for_home(HostPlatform::Linux, fresh_tmp.path().to_path_buf());
    let fresh_paths = SchedulePaths::resolve(HostPlatform::Linux, &fresh_host).unwrap();
    let fresh_unit_dir = fresh_paths.systemd_user_dir.as_ref().unwrap();
    let fresh_timer = fresh_unit_dir.join(systemd::SYSTEMD_TIMER_NAME);
    let fresh_wants = fresh_unit_dir
        .join("timers.target.wants")
        .join(systemd::SYSTEMD_TIMER_NAME);
    let symlink_runner = SymlinkCreatingEnableFailRunner {
        wants_link: fresh_wants.clone(),
        target: fresh_timer.clone(),
        recorded: std::sync::Mutex::new(Vec::new()),
    };
    let err = systemd::apply(
        &fresh_paths,
        &cfg,
        Path::new("/usr/bin/bit-janitor"),
        false,
        &symlink_runner,
    )
    .expect_err("enable --now failure must return error");
    assert!(matches!(err, CleanerError::CommandFailed { .. }));
    assert!(fresh_wants.symlink_metadata().is_err());
    assert!(!fresh_timer.exists());

    // 6. Rollback restores a pre-existing wants symlink target if enable --now overwrites it.
    let prior_target = fresh_unit_dir.join("custom-target.timer");
    fs::create_dir_all(fresh_wants.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(&prior_target, &fresh_wants).unwrap();
    let restore_runner = SymlinkCreatingEnableFailRunner {
        wants_link: fresh_wants.clone(),
        target: fresh_timer,
        recorded: std::sync::Mutex::new(Vec::new()),
    };
    let _ = systemd::apply(
        &fresh_paths,
        &cfg,
        Path::new("/usr/bin/bit-janitor"),
        false,
        &restore_runner,
    )
    .unwrap_err();
    assert_eq!(fs::read_link(&fresh_wants).unwrap(), prior_target);
    let _ = wants_symlink;
}

#[cfg(unix)]
#[test]
fn write_atomic_replacing_flags_post_rename_sync_dir_failure() {
    use crate::core::sys::current_uid;
    use std::os::unix::fs::PermissionsExt;

    if current_uid() == 0 {
        return;
    }

    struct ModeGuard {
        path: PathBuf,
        mode: u32,
    }
    impl Drop for ModeGuard {
        fn drop(&mut self) {
            let _ = fs::set_permissions(&self.path, fs::Permissions::from_mode(self.mode));
        }
    }

    let tmp = tempfile::tempdir().unwrap();
    let cfg_dir = tmp.path().join("cfg");
    fs::create_dir_all(&cfg_dir).unwrap();
    let target = cfg_dir.join("schedule.json");
    fs::write(&target, b"old\n").unwrap();

    fs::set_permissions(&cfg_dir, fs::Permissions::from_mode(0o300)).unwrap();
    let _guard = ModeGuard {
        path: cfg_dir.clone(),
        mode: 0o700,
    };

    let err = store::write_atomic_replacing(&target, b"new\n")
        .expect_err("mode 0300 must fail sync_dir with EACCES");
    assert!(
        err.replaced_target,
        "expected replaced_target=true after rename succeeded, got {err:?}"
    );
    assert!(matches!(err.error, CleanerError::Io { .. }));
    drop(_guard);
    assert_eq!(fs::read_to_string(&target).unwrap(), "new\n");
}

#[test]
fn launchd_skips_bootout_for_unchanged_loaded_plist_and_guards_active_run() {
    let tmp = tempfile::tempdir().unwrap();
    let host_paths = HostPaths::for_home(HostPlatform::MacOs, tmp.path().to_path_buf());
    let sched_paths = SchedulePaths::resolve(HostPlatform::MacOs, &host_paths).unwrap();
    let plist_path = sched_paths
        .launch_agents_dir
        .as_ref()
        .unwrap()
        .join(launchd::LAUNCHD_PLIST_NAME);
    let plist_str = plist_path.to_string_lossy().into_owned();
    let uid = 501;
    let service = format!("gui/{uid}/{}", launchd::LAUNCHD_LABEL);
    let exe = Path::new("/opt/homebrew/bin/bit-janitor");
    let cfg = sample_config(ScheduleFrequency::Daily);
    let rendered = launchd::render_plist(&cfg, exe, &sched_paths.log_file).unwrap();
    fs::create_dir_all(plist_path.parent().unwrap()).unwrap();
    fs::write(&plist_path, &rendered).unwrap();

    // 1. Matching plist + loaded agent + active run lock -> NoOp without bootout/bootstrap.
    let loaded_runner = MockCommandRunner::new().on_command(
        "launchctl",
        &["print", service.as_str()],
        Ok(CommandOutput::ok("state = running")),
    );
    let run_guard = acquire_run_lock(&sched_paths.lock_file).unwrap();
    let rb = launchd::apply_with_rollback(&sched_paths, &cfg, exe, uid, &loaded_runner).unwrap();
    assert!(matches!(rb, BackendRollback::NoOp));
    let cmds = loaded_runner.recorded_commands();
    assert!(
        cmds.iter()
            .any(|(p, a)| p == "launchctl" && a == &["print", service.as_str()])
    );
    assert!(!cmds.iter().any(|(p, a)| p == "launchctl"
        && matches!(a.first().map(String::as_str), Some("bootout" | "bootstrap"))));
    drop(run_guard);

    // 2. Matching plist + agent NOT loaded + lock free -> proceeds with bootout + bootstrap.
    let unloaded_runner = MockCommandRunner::new()
        .on_command_status(
            "launchctl",
            &["print", service.as_str()],
            CommandOutput {
                status_code: 113,
                stdout: String::new(),
                stderr: "Could not find service".to_string(),
            },
        )
        .on_command(
            "launchctl",
            &["bootout", service.as_str()],
            Ok(CommandOutput::ok("")),
        )
        .on_command(
            "launchctl",
            &["bootstrap", "gui/501", plist_str.as_str()],
            Ok(CommandOutput::ok("")),
        );
    let rb2 = launchd::apply_with_rollback(&sched_paths, &cfg, exe, uid, &unloaded_runner).unwrap();
    assert!(matches!(rb2, BackendRollback::Launchd { .. }));
    let ucmds = unloaded_runner.recorded_commands();
    assert!(
        ucmds
            .iter()
            .any(|(p, a)| p == "launchctl" && a == &["bootout", service.as_str()])
    );
    assert!(
        ucmds
            .iter()
            .any(|(p, a)| p == "launchctl" && a == &["bootstrap", "gui/501", plist_str.as_str()])
    );

    // 3. Cadence/time changed (plist differs) while run lock held -> ScheduleLocked, plist untouched.
    let mut changed = cfg.clone();
    changed.frequency = ScheduleFrequency::Weekly;
    let locked_runner = MockCommandRunner::new();
    let run_guard = acquire_run_lock(&sched_paths.lock_file).unwrap();
    let err = launchd::apply_with_rollback(&sched_paths, &changed, exe, uid, &locked_runner)
        .expect_err("reloading changed plist during active run must fail with ScheduleLocked");
    assert!(matches!(err, CleanerError::ScheduleLocked(_)));
    assert_eq!(fs::read_to_string(&plist_path).unwrap(), rendered);
    assert!(locked_runner.recorded_commands().is_empty());

    // 4. disable_with_rollback while run lock held -> ScheduleLocked, plist untouched, no bootout.
    let err_dis = launchd::disable_with_rollback(&sched_paths, uid, &locked_runner)
        .expect_err("unloading agent during active run must fail with ScheduleLocked");
    assert!(matches!(err_dis, CleanerError::ScheduleLocked(_)));
    assert_eq!(fs::read_to_string(&plist_path).unwrap(), rendered);
    assert!(locked_runner.recorded_commands().is_empty());
    drop(run_guard);
}
