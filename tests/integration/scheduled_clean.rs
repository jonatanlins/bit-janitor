use crate::common::{days_from_now, set_modified, write_sized_file};
use bit_janitor::core::command::{CommandOutput, CommandRunner, HostPlatform, MockCommandRunner};
use bit_janitor::core::error::{CleanerError, Result};
use bit_janitor::core::platform::{HostCapabilities, HostPaths, LinuxDistro};
use bit_janitor::core::privilege::PrivilegedTaskOutcome;
use bit_janitor::core::schedule::backend::{cron, launchd, systemd};
use bit_janitor::core::schedule::{
    RunOutcome, ScheduleConfig, ScheduleFrequency, ScheduleProfile, ScheduleRuntime,
    ScheduleTrigger, ScheduledRunResult, SchedulerBackendKind, TimeOfDay, Weekday, disable,
    inspect_status, load_history, local_datetime_on, run_scheduled_clean, save_and_apply,
};
use bit_janitor::core::types::PrivilegedTask;
use chrono::{DateTime, Days, Local, NaiveDate, TimeZone};
use std::fs;
use std::os::unix::fs::symlink;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

fn local_dt(year: i32, month: u32, day: u32, hour: u32, min: u32) -> DateTime<Local> {
    Local
        .with_ymd_and_hms(year, month, day, hour, min, 0)
        .single()
        .expect("valid local datetime")
}

#[test]
fn linux_systemd_scheduled_clean_lifecycle_safe_complete_and_disable() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let home = root.join("home");
    let tmp_dir = root.join("tmp");
    let sys_profiles = root.join("sys_profiles");
    let nix_store = root.join("nix/store");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&tmp_dir).unwrap();
    fs::create_dir_all(&sys_profiles).unwrap();
    fs::create_dir_all(&nix_store).unwrap();

    // System generations (root-only): must NEVER trigger privileged batch during scheduled runs
    let sys10 = sys_profiles.join("system-10-link");
    let sys11 = sys_profiles.join("system-11-link");
    symlink("/nix/store/aaaa-sys10", &sys10).unwrap();
    symlink("/nix/store/bbbb-sys11", &sys11).unwrap();
    symlink("system-11-link", sys_profiles.join("system")).unwrap();

    // Safe dev caches + protected binary
    let cargo_crate = home.join(".cargo/registry/cache/serde.crate");
    let cargo_bin_keep = home.join(".cargo/bin/keep-me");
    let nix_eval_cache = home.join(".cache/nix/eval-cache.sqlite");
    write_sized_file(&cargo_crate, 4096);
    write_sized_file(&cargo_bin_keep, 128);
    write_sized_file(&nix_eval_cache, 2048);

    // Safe stale temp + fresh temp
    let stale_tmp = tmp_dir.join("stale-build.tmp");
    let fresh_tmp = tmp_dir.join("fresh-build.tmp");
    write_sized_file(&stale_tmp, 1024);
    write_sized_file(&fresh_tmp, 512);
    set_modified(&fresh_tmp, days_from_now(14));

    // Moderate user Trash (untouched in Safe mode, cleaned in Complete mode)
    let trash_file = home.join(".local/share/Trash/files/old-backup.tar");
    let trash_info = home.join(".local/share/Trash/info/old-backup.tar.trashinfo");
    write_sized_file(&trash_file, 3072);
    write_sized_file(&trash_info, 64);

    let runner = Arc::new(
        MockCommandRunner::new()
            .with_available_all(["systemctl", "journalctl"])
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
            )
            .on_command(
                "journalctl",
                &["--disk-usage"],
                Ok(CommandOutput::ok(
                    "Archived and active journals take up 450.0M in the file system.\n",
                )),
            ),
    );

    let mut host_paths = HostPaths::for_home(HostPlatform::Linux, home.clone());
    host_paths.tmp_dirs = vec![tmp_dir];
    host_paths.system_profiles_dir = sys_profiles;
    host_paths.nix_store_dir = nix_store;

    let today = days_from_now(14).with_timezone(&Local).date_naive();
    let at_three =
        |date: NaiveDate| local_datetime_on(&Local, date, TimeOfDay { hour: 3, minute: 0 });
    let day1 = at_three(today);
    let runtime = ScheduleRuntime::for_test(
        HostCapabilities::nixos(),
        host_paths,
        PathBuf::from("/run/current-system/sw/bin/bit-janitor"),
    )
    .expect("schedule runtime")
    .with_systemd_runtime(true)
    .with_now(day1);

    let unit_dir = runtime.paths.systemd_user_dir.as_ref().unwrap();
    let service_path = unit_dir.join(systemd::SYSTEMD_SERVICE_NAME);
    let timer_path = unit_dir.join(systemd::SYSTEMD_TIMER_NAME);

    // 1. Verify Daily, Every2Days, Weekly, and Monthly unit rendering + systemctl commands
    for (freq, expected_calendar) in [
        (ScheduleFrequency::Daily, "OnCalendar=*-*-* 03:00:00"),
        (ScheduleFrequency::Every2Days, "OnCalendar=*-*-* 03:00:00"),
        (ScheduleFrequency::Weekly, "OnCalendar=Wed *-*-* 03:00:00"),
        (ScheduleFrequency::Monthly, "OnCalendar=*-*-15 03:00:00"),
    ] {
        let mut cfg = ScheduleConfig::default_at(day1);
        cfg.enabled = true;
        cfg.frequency = freq;
        cfg.time = TimeOfDay::new(3, 0).unwrap();
        cfg.weekday = Weekday::Wed;
        cfg.day_of_month = 15;
        cfg.profile = ScheduleProfile::Safe;

        let status = save_and_apply(&runtime, runner.as_ref(), cfg).expect("save_and_apply");
        assert_eq!(status.backend.backend, SchedulerBackendKind::SystemdUser);
        assert!(status.backend.installed);
        assert!(status.backend.active);
        assert!(service_path.is_file());
        assert!(timer_path.is_file());

        let service_text = fs::read_to_string(&service_path).unwrap();
        assert!(service_text.contains(
            r#"ExecStart="/run/current-system/sw/bin/bit-janitor" schedule run --scheduled"#
        ));
        let timer_text = fs::read_to_string(&timer_path).unwrap();
        assert!(timer_text.contains(expected_calendar));
        assert!(timer_text.contains("Persistent=true"));
    }

    // Verify systemctl enable commands were recorded
    let cmds = runner.recorded_commands();
    assert!(
        cmds.iter()
            .any(|(p, a)| p == "systemctl" && a == &["--user", "daemon-reload"])
    );
    assert!(cmds.iter().any(|(p, a)| {
        p == "systemctl" && a == &["--user", "enable", "--now", systemd::SYSTEMD_TIMER_NAME]
    }));

    // 2. Execute scheduled clean in Safe profile: cleans Safe files only, leaves Trash + root items intact
    let safe_res = run_scheduled_clean(&runtime, runner.clone(), ScheduleTrigger::Scheduled, false)
        .expect("safe scheduled clean");
    match safe_res {
        ScheduledRunResult::Executed { entry, dry_run, .. } => {
            assert!(!dry_run);
            assert_eq!(entry.outcome, RunOutcome::Success);
            assert_eq!(entry.trigger, ScheduleTrigger::Scheduled);
            assert_eq!(entry.profile, ScheduleProfile::Safe);
            assert!(entry.total_bytes_reclaimed >= 4096 + 2048 + 1024);
        }
        other => panic!("expected Executed, got {other:?}"),
    }
    assert!(!cargo_crate.exists());
    assert!(!nix_eval_cache.exists());
    assert!(!stale_tmp.exists());
    assert!(cargo_bin_keep.exists());
    assert!(fresh_tmp.exists());
    assert!(trash_file.exists(), "Safe profile must never touch Trash");
    assert!(trash_info.exists(), "Safe profile must never touch Trash");
    assert!(fs::symlink_metadata(&sys10).is_ok());
    assert!(
        runner.recorded_privileged_batches().is_empty(),
        "scheduled runs must never escalate privileges"
    );

    // 3. Switch to Complete profile and advance to next day: Trash is now cleaned, still zero root batches
    let day2 = at_three(today + Days::new(1));
    let runtime_day2 = runtime.clone().with_now(day2);
    let mut complete_cfg = ScheduleConfig::default_at(day2);
    complete_cfg.enabled = true;
    complete_cfg.frequency = ScheduleFrequency::Daily;
    complete_cfg.time = TimeOfDay::new(3, 0).unwrap();
    complete_cfg.profile = ScheduleProfile::Complete;
    save_and_apply(&runtime_day2, runner.as_ref(), complete_cfg).expect("switch to complete");

    let complete_res = run_scheduled_clean(
        &runtime_day2,
        runner.clone(),
        ScheduleTrigger::Scheduled,
        false,
    )
    .expect("complete scheduled clean");
    match complete_res {
        ScheduledRunResult::Executed { entry, .. } => {
            assert_eq!(entry.outcome, RunOutcome::Success);
            assert_eq!(entry.profile, ScheduleProfile::Complete);
            assert!(entry.total_bytes_reclaimed >= 3072);
        }
        other => panic!("expected Executed, got {other:?}"),
    }
    assert!(!trash_file.exists(), "Complete profile must empty Trash");
    assert!(!trash_info.exists(), "Complete profile must empty Trash");
    assert!(cargo_bin_keep.exists());
    assert!(fs::symlink_metadata(&sys10).is_ok());
    assert!(runner.recorded_privileged_batches().is_empty());

    // 4. History persisted newest-first
    let history = load_history(&runtime.paths.history_file).expect("load history");
    assert_eq!(history.len(), 2);
    assert_eq!(history[0].profile, ScheduleProfile::Complete);
    assert_eq!(history[1].profile, ScheduleProfile::Safe);

    // 5. Disable removes unit files and unregisters timer
    let disabled = disable(&runtime_day2, runner.as_ref()).expect("disable");
    assert!(!disabled.config.enabled);
    assert!(!disabled.backend.installed);
    assert!(!service_path.exists());
    assert!(!timer_path.exists());
    assert!(runner.recorded_commands().iter().any(|(p, a)| {
        p == "systemctl" && a == &["--user", "disable", "--now", systemd::SYSTEMD_TIMER_NAME]
    }));

    let after_disable =
        run_scheduled_clean(&runtime_day2, runner, ScheduleTrigger::Scheduled, false)
            .expect("scheduled run after disable");
    assert!(matches!(
        after_disable,
        ScheduledRunResult::SkippedNotEnabled
    ));
}

/// Stateful mock runner simulating `crontab -l` and `crontab <tmpfile>` against an in-memory buffer.
struct CronMockRunner {
    crontab: Mutex<String>,
    privileged_calls: Mutex<usize>,
}

impl CronMockRunner {
    fn with_existing_crontab(contents: &str) -> Self {
        Self {
            crontab: Mutex::new(contents.to_string()),
            privileged_calls: Mutex::new(0),
        }
    }

    fn current_crontab(&self) -> String {
        self.crontab.lock().unwrap().clone()
    }
}

impl CommandRunner for CronMockRunner {
    fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutput> {
        self.run_allow_nonzero(program, args)
    }

    fn run_allow_nonzero(&self, program: &str, args: &[&str]) -> Result<CommandOutput> {
        if program != "crontab" {
            return Err(CleanerError::CommandNotFound {
                program: program.to_string(),
            });
        }
        match args {
            ["-l"] => Ok(CommandOutput::ok(self.crontab.lock().unwrap().clone())),
            ["-r"] => {
                self.crontab.lock().unwrap().clear();
                Ok(CommandOutput::ok(""))
            }
            [tmp_path] => {
                let installed =
                    fs::read_to_string(tmp_path).map_err(|e| CleanerError::io(tmp_path, e))?;
                *self.crontab.lock().unwrap() = installed;
                Ok(CommandOutput::ok(""))
            }
            _ => Err(CleanerError::InvalidConfig(format!(
                "unexpected crontab args: {args:?}"
            ))),
        }
    }

    fn run_privileged_tasks(&self, tasks: &[PrivilegedTask]) -> Result<Vec<PrivilegedTaskOutcome>> {
        *self.privileged_calls.lock().unwrap() += tasks.len();
        Ok(Vec::new())
    }

    fn command_exists(&self, program: &str) -> bool {
        program == "crontab"
    }
}

#[test]
fn linux_crontab_fallback_preserves_existing_jobs_and_removes_only_managed_block() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().to_path_buf();
    let existing_job = "0 1 * * * /usr/local/bin/backup.sh\n";
    let runner = Arc::new(CronMockRunner::with_existing_crontab(existing_job));

    let now = local_dt(2026, 12, 29, 3, 0);
    let host_paths = HostPaths::for_home(HostPlatform::Linux, home);
    let runtime = ScheduleRuntime::for_test(
        HostCapabilities::linux(LinuxDistro::Other),
        host_paths,
        PathBuf::from("/usr/local/bin/bit-janitor"),
    )
    .expect("runtime")
    .with_systemd_runtime(false)
    .with_now(now);

    // 1. Enable Weekly schedule via cron fallback
    let mut cfg = ScheduleConfig::default_at(now);
    cfg.enabled = true;
    cfg.frequency = ScheduleFrequency::Weekly;
    cfg.weekday = Weekday::Sun;
    cfg.time = TimeOfDay::new(3, 30).unwrap();

    let status = save_and_apply(&runtime, runner.as_ref(), cfg.clone()).expect("apply cron");
    assert_eq!(status.backend.backend, SchedulerBackendKind::Cron);
    assert!(status.backend.installed);
    assert!(status.backend.active);

    let log_str = runtime.paths.log_file.display().to_string();
    let after_enable = runner.current_crontab();
    assert!(after_enable.contains(existing_job));
    assert!(after_enable.contains(cron::CRON_BEGIN_MARKER));
    assert!(after_enable.contains("30 3 * * 0 PATH="));
    assert!(after_enable.contains(&format!(
        "'/usr/local/bin/bit-janitor' schedule run --scheduled >> '{log_str}' 2>&1"
    )));
    assert!(after_enable.contains(cron::CRON_END_MARKER));

    // 2. Updating cadence replaces only the managed block idempotently
    cfg.frequency = ScheduleFrequency::Daily;
    cfg.time = TimeOfDay::new(4, 15).unwrap();
    save_and_apply(&runtime, runner.as_ref(), cfg).expect("update cron");
    let after_update = runner.current_crontab();
    assert_eq!(after_update.matches(cron::CRON_BEGIN_MARKER).count(), 1);
    assert!(after_update.contains(existing_job));
    assert!(after_update.contains("15 4 * * * PATH="));
    assert!(after_update.contains(&format!(
        "'/usr/local/bin/bit-janitor' schedule run --scheduled >> '{log_str}' 2>&1"
    )));
    assert!(!after_update.contains("30 3 * * 0"));

    // 3. Disabling removes ONLY BitJanitor's managed block, leaving user's job verbatim
    let disabled = disable(&runtime, runner.as_ref()).expect("disable cron");
    assert!(!disabled.config.enabled);
    assert!(!disabled.backend.installed);
    assert!(!disabled.backend.active);
    assert_eq!(runner.current_crontab(), existing_job);
    assert_eq!(*runner.privileged_calls.lock().unwrap(), 0);
}

#[test]
fn macos_launchd_end_to_end_writes_plist_bootstraps_runs_and_disables() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("Users/alice");
    fs::create_dir_all(&home).unwrap();

    // Safe macOS dev cache vs Moderate ~/.Trash
    let pip_wheel = home.join("Library/Caches/pip/wheels/pkg.whl");
    let trash_dmg = home.join(".Trash/old-installer.dmg");
    write_sized_file(&pip_wheel, 2048);
    write_sized_file(&trash_dmg, 4096);

    let now = local_dt(2026, 12, 29, 4, 0);
    let host_paths = HostPaths::for_home(HostPlatform::MacOs, home.clone());
    let runtime = ScheduleRuntime::for_test(
        HostCapabilities::macos(),
        host_paths,
        PathBuf::from("/opt/homebrew/bin/bit-janitor"),
    )
    .expect("macos schedule runtime")
    .with_uid(501)
    .with_now(now);

    let plist_path = runtime
        .paths
        .launch_agents_dir
        .as_ref()
        .unwrap()
        .join(launchd::LAUNCHD_PLIST_NAME);
    let plist_str = plist_path.to_string_lossy().into_owned();
    let service = format!("gui/501/{}", launchd::LAUNCHD_LABEL);

    let runner = Arc::new(
        MockCommandRunner::new()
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
            ),
    );

    // 1. Enable Weekly schedule on macOS
    let mut cfg = ScheduleConfig::default_at(now);
    cfg.enabled = true;
    cfg.frequency = ScheduleFrequency::Weekly;
    cfg.weekday = Weekday::Sat;
    cfg.time = TimeOfDay::new(4, 0).unwrap();
    cfg.profile = ScheduleProfile::Safe;

    let status = save_and_apply(&runtime, runner.as_ref(), cfg).expect("apply launchd");
    assert_eq!(status.backend.backend, SchedulerBackendKind::Launchd);
    assert!(status.backend.installed);
    assert!(status.backend.active);
    assert!(plist_path.is_file());

    let plist_xml = fs::read_to_string(&plist_path).expect("read plist");
    assert!(plist_xml.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"));
    assert!(plist_xml.contains(launchd::LAUNCHD_LABEL));
    assert!(plist_xml.contains("<string>/opt/homebrew/bin/bit-janitor</string>"));
    assert!(plist_xml.contains("<string>schedule</string>"));
    assert!(plist_xml.contains("<string>run</string>"));
    assert!(plist_xml.contains("<string>--scheduled</string>"));
    assert!(plist_xml.contains("<key>Hour</key>\n        <integer>4</integer>"));
    assert!(plist_xml.contains("<key>Weekday</key>\n        <integer>6</integer>"));
    assert!(plist_xml.contains("<key>LowPriorityIO</key>\n    <true/>"));

    let cmds = runner.recorded_commands();
    let bootout_idx = cmds
        .iter()
        .position(|(p, a)| p == "launchctl" && a == &["bootout", service.as_str()])
        .expect("launchctl bootout");
    let bootstrap_idx = cmds
        .iter()
        .position(|(p, a)| p == "launchctl" && a == &["bootstrap", "gui/501", plist_str.as_str()])
        .expect("launchctl bootstrap");
    assert!(bootout_idx < bootstrap_idx);

    // 2. Run scheduled clean in Safe mode: cleans pip cache, preserves ~/.Trash, zero root batches
    let run_res = run_scheduled_clean(&runtime, runner.clone(), ScheduleTrigger::Scheduled, false)
        .expect("macos scheduled run");
    assert!(matches!(
        run_res,
        ScheduledRunResult::Executed { ref entry, .. } if entry.outcome == RunOutcome::Success
    ));
    assert!(!pip_wheel.exists());
    assert!(trash_dmg.exists());
    assert!(runner.recorded_privileged_batches().is_empty());

    // 3. Disable unloads LaunchAgent and deletes plist
    let disabled = disable(&runtime, runner.as_ref()).expect("disable launchd");
    assert!(!disabled.config.enabled);
    assert!(!disabled.backend.installed);
    assert!(!plist_path.exists());

    let inspected = inspect_status(&runtime, runner.as_ref()).expect("inspect after disable");
    assert!(!inspected.backend.installed);
    assert!(!inspected.backend.active);
}
