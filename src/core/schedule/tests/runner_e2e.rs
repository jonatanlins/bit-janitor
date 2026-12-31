use crate::core::command::{
    CommandOutput, CommandRunner, CommandSpec, HostPlatform, MockCommandRunner,
};
use crate::core::error::{CleanerError, Result};
use crate::core::platform::{HostCapabilities, HostPaths, LinuxDistro};
use crate::core::privilege::PrivilegedTaskOutcome;
use crate::core::schedule::backend::{cron, launchd, systemd};
use crate::core::schedule::runner::{
    HistoryBuildInput, ScanFailure, UnprivilegedOnlyRunner, build_history_entry,
};
use crate::core::schedule::*;
use crate::core::types::{ActionStatus, CleanActionResult, CleanReport, OptInKind, PrivilegedTask};
use chrono::{Local, NaiveDate, TimeZone, Utc};
use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::Duration;

fn local_dt(y: i32, m: u32, d: u32, hh: u32, mm: u32) -> chrono::DateTime<Local> {
    Local
        .with_ymd_and_hms(y, m, d, hh, mm, 0)
        .earliest()
        .expect("valid local datetime")
}

fn mock_systemd_runner() -> MockCommandRunner {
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
}

fn seed_dev_cache_and_trash(host_paths: &HostPaths) -> (PathBuf, PathBuf) {
    let pip_cache = host_paths.xdg_cache_home.join("pip");
    fs::create_dir_all(&pip_cache).unwrap();
    let pip_file = pip_cache.join("wheel.whl");
    fs::write(&pip_file, vec![b'a'; 2048]).unwrap();

    let trash_files = host_paths.xdg_data_home.join("Trash/files");
    fs::create_dir_all(&trash_files).unwrap();
    let trash_file = trash_files.join("old.txt");
    fs::write(&trash_file, vec![b'b'; 4096]).unwrap();

    (pip_file, trash_file)
}

#[test]
fn eligible_modules_match_every_os_platform_and_omit_root_only_cleaners() {
    let mut nixos = HostCapabilities::nixos();
    nixos.has_flatpak = true;
    nixos.has_systemd_coredump = true;
    let nixos_map: HashMap<_, _> = eligible_modules_for(&nixos)
        .into_iter()
        .map(|m| (m.id.clone(), m))
        .collect();
    assert!(!nixos_map.contains_key("coredumps"));
    assert!(nixos_map["dev_caches"].safe_profile_eligible);
    assert!(!nixos_map["dev_caches"].has_partial_root_items);
    assert!(nixos_map["system_temp"].safe_profile_eligible);
    assert!(nixos_map["system_temp"].has_partial_root_items);
    assert!(nixos_map["flatpak"].safe_profile_eligible);
    assert!(nixos_map["flatpak"].has_partial_root_items);
    assert!(nixos_map["nix_store"].safe_profile_eligible);
    assert!(!nixos_map["generations"].safe_profile_eligible);
    assert!(nixos_map["generations"].complete_profile_eligible);
    assert!(nixos_map["generations"].has_partial_root_items);
    assert!(!nixos_map["trash"].safe_profile_eligible);
    assert!(nixos_map["trash"].complete_profile_eligible);
    assert!(!nixos_map["containers"].safe_profile_eligible);
    assert!(nixos_map["containers"].complete_profile_eligible);

    let mut arch = HostCapabilities::linux(LinuxDistro::Arch);
    arch.has_pacman = true;
    let arch_map: HashMap<_, _> = eligible_modules_for(&arch)
        .into_iter()
        .map(|m| (m.id.clone(), m))
        .collect();
    assert!(arch_map["arch_pacman"].safe_profile_eligible);
    assert!(arch_map["arch_pacman"].has_partial_root_items);

    let mut fedora = HostCapabilities::linux(LinuxDistro::Fedora);
    fedora.has_dnf = true;
    let fedora_ids: Vec<_> = eligible_modules_for(&fedora)
        .into_iter()
        .map(|m| m.id)
        .collect();
    assert!(!fedora_ids.contains(&"fedora_dnf".to_string()));

    let mut suse = HostCapabilities::linux(LinuxDistro::OpenSuse);
    suse.has_zypper = true;
    suse.has_snapper = true;
    let suse_ids: Vec<_> = eligible_modules_for(&suse)
        .into_iter()
        .map(|m| m.id)
        .collect();
    assert!(!suse_ids.contains(&"opensuse_zypper".to_string()));
    assert!(!suse_ids.contains(&"snapper".to_string()));

    let mut mac = HostCapabilities::macos();
    mac.has_homebrew = true;
    mac.has_xcode = true;
    mac.has_tmutil = true;
    let mac_map: HashMap<_, _> = eligible_modules_for(&mac)
        .into_iter()
        .map(|m| (m.id.clone(), m))
        .collect();
    assert!(!mac_map.contains_key("apfs_snapshots"));
    assert!(mac_map["homebrew"].safe_profile_eligible);
    assert!(mac_map["xcode"].safe_profile_eligible);
    assert!(mac_map["macos_caches"].safe_profile_eligible);
    assert!(mac_map["system_temp"].safe_profile_eligible);
    assert!(!mac_map["system_temp"].has_partial_root_items);
}

#[test]
fn inspect_save_reanchor_fail_consistently_and_disable() {
    let tmp = tempfile::tempdir().unwrap();
    let host_paths = HostPaths::for_home(HostPlatform::Linux, tmp.path().to_path_buf());
    let caps = HostCapabilities::linux(LinuxDistro::Other);
    let now = local_dt(2026, 12, 29, 14, 0);
    let runtime =
        ScheduleRuntime::for_test(caps, host_paths, PathBuf::from("/usr/bin/bit-janitor"))
            .unwrap()
            .with_systemd_runtime(true)
            .with_now(now);

    // 1. Fresh inspect does not create schedule.json
    let runner = mock_systemd_runner();
    let initial = inspect_status(&runtime, &runner).unwrap();
    assert!(!initial.config.enabled);
    assert_eq!(initial.next_run_at, None);
    assert!(!runtime.paths.config_file.exists());

    // 2. Enabling when backend is unavailable fails loudly and does NOT write enabled=true
    let unavailable_runner = MockCommandRunner::new();
    let mut enable_cfg = initial.config.clone();
    enable_cfg.enabled = true;
    enable_cfg.frequency = ScheduleFrequency::Every2Days;
    assert!(matches!(
        save_and_apply(&runtime, &unavailable_runner, enable_cfg.clone()),
        Err(CleanerError::SchedulerUnavailable(_))
    ));
    assert!(!runtime.paths.config_file.exists());

    // 3. Enabling on systemd writes units, resets stale timer state, activates timer, and persists config
    let applied = save_and_apply(&runtime, &runner, enable_cfg).unwrap();
    assert!(applied.config.enabled);
    assert!(applied.backend.installed && applied.backend.active);
    assert!(applied.next_run_at.is_some());
    assert_eq!(
        applied.config.anchor_date,
        NaiveDate::from_ymd_opt(2026, 12, 31).unwrap()
    );
    let clean_count_after_enable = runner
        .recorded_commands()
        .iter()
        .filter(|(p, a)| {
            p == "systemctl"
                && a == &[
                    "--user",
                    "clean",
                    "--what=state",
                    systemd::SYSTEMD_TIMER_NAME,
                ]
        })
        .count();
    assert_eq!(clean_count_after_enable, 1);

    // 4. Updating exclusions later preserves anchor_date and does NOT wipe timer state; changing cadence re-anchors and resets timer state
    let later = runtime.clone().with_now(local_dt(2027, 1, 1, 10, 0));
    let mut excl_cfg = applied.config.clone();
    excl_cfg.excluded_modules = vec!["trash".to_string()];
    let preserved = save_and_apply(&later, &runner, excl_cfg).unwrap();
    assert_eq!(
        preserved.config.anchor_date,
        NaiveDate::from_ymd_opt(2026, 12, 31).unwrap()
    );
    let clean_count_after_excl = runner
        .recorded_commands()
        .iter()
        .filter(|(p, a)| {
            p == "systemctl"
                && a == &[
                    "--user",
                    "clean",
                    "--what=state",
                    systemd::SYSTEMD_TIMER_NAME,
                ]
        })
        .count();
    assert_eq!(
        clean_count_after_excl, clean_count_after_enable,
        "non-cadence edit must NOT call systemctl clean --what=state"
    );

    let mut reanchor_cfg = preserved.config;
    reanchor_cfg.frequency = ScheduleFrequency::Every3Days;
    let reanchored = save_and_apply(&later, &runner, reanchor_cfg).unwrap();
    assert_eq!(
        reanchored.config.anchor_date,
        NaiveDate::from_ymd_opt(2027, 1, 4).unwrap()
    );
    let clean_count_after_reanchor = runner
        .recorded_commands()
        .iter()
        .filter(|(p, a)| {
            p == "systemctl"
                && a == &[
                    "--user",
                    "clean",
                    "--what=state",
                    systemd::SYSTEMD_TIMER_NAME,
                ]
        })
        .count();
    assert_eq!(clean_count_after_reanchor, clean_count_after_enable + 1);

    // 5. Disable tears down OS timer and writes enabled=false
    let disabled = disable(&later, &runner).unwrap();
    assert!(!disabled.config.enabled);
    assert!(!disabled.backend.installed);
    assert_eq!(disabled.next_run_at, None);
}

#[test]
fn run_scheduled_clean_enforces_profiles_non_root_invariant_exclusions_and_dry_run() {
    let tmp = tempfile::tempdir().unwrap();
    let host_paths = HostPaths::for_home(HostPlatform::Linux, tmp.path().to_path_buf());
    let (pip_file, trash_file) = seed_dev_cache_and_trash(&host_paths);

    // Seed journalctl (root-required) and a container engine so Safe vs Complete differences show up
    let runner = Arc::new(mock_systemd_runner().on_command(
        "journalctl",
        &["--disk-usage"],
        Ok(CommandOutput::ok(
            "Archived and active journals take up 600.0M in the file system.",
        )),
    ));
    let caps = HostCapabilities::linux(LinuxDistro::Other);
    let t0 = local_dt(2026, 12, 29, 14, 0);
    let runtime =
        ScheduleRuntime::for_test(caps, host_paths, PathBuf::from("/usr/bin/bit-janitor"))
            .unwrap()
            .with_systemd_runtime(true)
            .with_now(t0);

    // Missing config -> Scheduled returns SkippedNotEnabled
    assert_eq!(
        run_scheduled_clean(
            &runtime,
            Arc::clone(&runner) as _,
            ScheduleTrigger::Scheduled,
            false
        )
        .unwrap(),
        ScheduledRunResult::SkippedNotEnabled
    );

    // Save Every2Days Safe schedule -> off-day returns SkippedNotDue
    let mut cfg = ScheduleConfig::default_at(t0);
    cfg.enabled = true;
    cfg.frequency = ScheduleFrequency::Every2Days;
    cfg.profile = ScheduleProfile::Safe;
    save_and_apply(&runtime, runner.as_ref(), cfg).unwrap();

    let off_day = runtime.clone().with_now(local_dt(2026, 12, 30, 3, 0));
    assert!(matches!(
        run_scheduled_clean(
            &off_day,
            Arc::clone(&runner) as _,
            ScheduleTrigger::Scheduled,
            false
        )
        .unwrap(),
        ScheduledRunResult::SkippedNotDue {
            next_run_at: Some(_)
        }
    ));

    // Dry-run on due day previews dev_caches, deletes nothing, records no history
    let due_day = runtime.clone().with_now(local_dt(2026, 12, 31, 3, 2));
    let dry = run_scheduled_clean(
        &due_day,
        Arc::clone(&runner) as _,
        ScheduleTrigger::Scheduled,
        true,
    )
    .unwrap();
    match dry {
        ScheduledRunResult::Executed { entry, dry_run, .. } => {
            assert!(dry_run);
            assert_eq!(entry.outcome, RunOutcome::Success);
            assert_eq!(entry.total_bytes_reclaimed, 2048);
            assert!(entry.summary.starts_with("Dry run:"));
        }
        other => panic!("expected Executed dry-run, got {other:?}"),
    }
    assert!(pip_file.exists());
    assert!(trash_file.exists());
    assert!(
        load_history(&due_day.paths.history_file)
            .unwrap()
            .is_empty()
    );

    // Live Safe scheduled run deletes pip cache, preserves Trash, never runs root journalctl!
    let live_safe = run_scheduled_clean(
        &due_day,
        Arc::clone(&runner) as _,
        ScheduleTrigger::Scheduled,
        false,
    )
    .unwrap();
    match live_safe {
        ScheduledRunResult::Executed { entry, dry_run, .. } => {
            assert!(!dry_run);
            assert_eq!(entry.outcome, RunOutcome::Success);
            assert_eq!(entry.total_bytes_reclaimed, 2048);
            assert_eq!(entry.modules_cleaned, 1);
            assert_eq!(entry.trigger, ScheduleTrigger::Scheduled);
        }
        other => panic!("expected Executed live safe, got {other:?}"),
    }
    assert!(!pip_file.exists(), "Safe profile must clean dev_caches");
    assert!(trash_file.exists(), "Safe profile must NOT empty Trash");
    assert!(
        runner.recorded_privileged_batches().is_empty(),
        "Scheduled clean must NEVER run privileged batches"
    );

    // Config last_scheduled_run_at updated; immediate re-trigger is deduplicated
    let stored = load_config(&due_day.paths.config_file).unwrap().unwrap();
    assert!(stored.last_scheduled_run_at.is_some());
    assert!(matches!(
        run_scheduled_clean(
            &due_day,
            Arc::clone(&runner) as _,
            ScheduleTrigger::Scheduled,
            false
        )
        .unwrap(),
        ScheduledRunResult::SkippedNotDue { .. }
    ));

    // Switch to Complete profile and run Manual -> empties Trash while still zero privileged batches
    let mut complete_cfg = stored;
    complete_cfg.profile = ScheduleProfile::Complete;
    complete_cfg.enabled = false;
    let prev_last_run = complete_cfg.last_scheduled_run_at;
    save_and_apply(&due_day, runner.as_ref(), complete_cfg).unwrap();

    let manual = run_scheduled_clean(
        &due_day,
        Arc::clone(&runner) as _,
        ScheduleTrigger::Manual,
        false,
    )
    .unwrap();
    match manual {
        ScheduledRunResult::Executed { entry, .. } => {
            assert_eq!(entry.trigger, ScheduleTrigger::Manual);
            assert_eq!(entry.outcome, RunOutcome::Success);
            assert_eq!(entry.total_bytes_reclaimed, 4096);
        }
        other => panic!("expected Executed manual complete, got {other:?}"),
    }
    assert!(!trash_file.exists(), "Complete profile must empty Trash");
    assert!(runner.recorded_privileged_batches().is_empty());
    // Manual run must not overwrite last_scheduled_run_at
    assert_eq!(
        load_config(&due_day.paths.config_file)
            .unwrap()
            .unwrap()
            .last_scheduled_run_at,
        prev_last_run
    );

    // Running again when clean produces Already clean summary
    let clean_again = run_scheduled_clean(
        &due_day,
        Arc::clone(&runner) as _,
        ScheduleTrigger::Manual,
        false,
    )
    .unwrap();
    match clean_again {
        ScheduledRunResult::Executed { entry, .. } => {
            assert_eq!(entry.outcome, RunOutcome::Success);
            assert_eq!(entry.total_bytes_reclaimed, 0);
            assert_eq!(entry.summary, "Already clean — nothing to remove");
        }
        other => panic!("expected Executed already-clean, got {other:?}"),
    }
}

#[test]
fn complete_profile_cleans_hm_generations_respecting_retention_and_never_touches_system_generations()
 {
    let tmp = tempfile::tempdir().unwrap();
    let host_paths = HostPaths::for_home(HostPlatform::Linux, tmp.path().to_path_buf());
    fs::create_dir_all(&host_paths.system_profiles_dir).unwrap();
    fs::create_dir_all(&host_paths.hm_profiles_dir).unwrap();
    fs::create_dir_all(&host_paths.nix_store_dir).unwrap();

    for n in 1..=3 {
        symlink(
            format!("/nix/store/{n}-sys"),
            host_paths
                .system_profiles_dir
                .join(format!("system-{n}-link")),
        )
        .unwrap();
        symlink(
            format!("/nix/store/{n}-hm"),
            host_paths
                .hm_profiles_dir
                .join(format!("home-manager-{n}-link")),
        )
        .unwrap();
    }
    symlink(
        "system-3-link",
        host_paths.system_profiles_dir.join("system"),
    )
    .unwrap();
    symlink(
        "home-manager-3-link",
        host_paths.hm_profiles_dir.join("home-manager"),
    )
    .unwrap();

    let runner = Arc::new(
        MockCommandRunner::new()
            .with_available_all(["nix-env", "nix-collect-garbage"])
            .on_command(
                "nix-collect-garbage",
                &[],
                Ok(CommandOutput::ok("0 store paths deleted, 0.00 MiB freed")),
            ),
    );
    let caps = HostCapabilities::nixos();
    let now = local_dt(2026, 12, 29, 10, 0);
    let runtime =
        ScheduleRuntime::for_test(caps, host_paths, PathBuf::from("/usr/bin/bit-janitor"))
            .unwrap()
            .with_now(now);

    let mut cfg = ScheduleConfig::default_at(now);
    cfg.profile = ScheduleProfile::Complete;
    cfg.retention.keep_generations = Some(1);
    cfg.excluded_modules = vec!["nix_store".to_string()];
    save_config(&runtime.paths.config_file, &cfg).unwrap();

    let res = run_scheduled_clean(
        &runtime,
        Arc::clone(&runner) as _,
        ScheduleTrigger::Manual,
        false,
    )
    .unwrap();
    assert!(matches!(res, ScheduledRunResult::Executed { .. }));
    assert!(
        runner.recorded_privileged_batches().is_empty(),
        "system generations require root and must NEVER be queued"
    );

    let hm_delete_called = runner
        .recorded_commands()
        .iter()
        .any(|(prog, args)| prog == "nix-env" && args.iter().any(|a| a == "--delete-generations"));
    assert!(
        hm_delete_called,
        "Home Manager generations should be pruned unprivileged"
    );
}

#[test]
fn opt_ins_partial_failure_and_lock_contention_are_reported_accurately() {
    let tmp = tempfile::tempdir().unwrap();
    let host_paths = HostPaths::for_home(HostPlatform::Linux, tmp.path().to_path_buf());
    let (pip_file, _) = seed_dev_cache_and_trash(&host_paths);

    // Partial failure: dev_caches succeeds while flatpak --user uninstall fails
    let mut caps = HostCapabilities::linux(LinuxDistro::Other);
    caps.has_flatpak = true;
    let runner = Arc::new(
        MockCommandRunner::new()
            .on_command_status(
                "flatpak",
                &["uninstall", "--user", "--unused"],
                CommandOutput {
                    status_code: 1,
                    stdout:
                        " 1. org.freedesktop.Platform 23.08\nProceed with these changes? [Y/n]: "
                            .to_string(),
                    stderr: String::new(),
                },
            )
            .on_command(
                "flatpak",
                &[
                    "list",
                    "--user",
                    "--runtime",
                    "--columns=application,branch,size",
                ],
                Ok(CommandOutput::ok(
                    "org.freedesktop.Platform\t23.08\t10.0 MB\n",
                )),
            )
            .on_command_status(
                "flatpak",
                &["uninstall", "--system", "--unused"],
                CommandOutput {
                    status_code: 0,
                    stdout: "Nothing unused to uninstall\n".to_string(),
                    stderr: String::new(),
                },
            )
            .on_command(
                "flatpak",
                &["uninstall", "--user", "--unused", "-y", "--noninteractive"],
                Err("flatpak repo locked".to_string()),
            ),
    );

    let now = local_dt(2026, 12, 29, 10, 0);
    let runtime =
        ScheduleRuntime::for_test(caps, host_paths, PathBuf::from("/usr/bin/bit-janitor"))
            .unwrap()
            .with_now(now);

    let mut cfg = ScheduleConfig::default_at(now);
    cfg.profile = ScheduleProfile::Safe;
    save_config(&runtime.paths.config_file, &cfg).unwrap();

    let res = run_scheduled_clean(
        &runtime,
        Arc::clone(&runner) as _,
        ScheduleTrigger::Manual,
        false,
    )
    .unwrap();
    match res {
        ScheduledRunResult::Executed { entry, .. } => {
            assert_eq!(entry.outcome, RunOutcome::Partial);
            assert_eq!(entry.modules_cleaned, 1);
            assert_eq!(entry.modules_failed, 1);
            assert!(!entry.errors.is_empty());
        }
        other => panic!("expected Partial Executed, got {other:?}"),
    }
    assert!(!pip_file.exists());

    // Holding lock prevents concurrent scheduled run
    let _guard = acquire_run_lock(&runtime.paths.lock_file).unwrap();
    assert!(matches!(
        run_scheduled_clean(
            &runtime,
            Arc::clone(&runner) as _,
            ScheduleTrigger::Manual,
            false
        ),
        Err(CleanerError::ScheduleLocked(_))
    ));
}

#[test]
fn safe_profile_allows_nix_optimise_opt_in_but_blocks_caution_container_volumes() {
    let tmp = tempfile::tempdir().unwrap();
    let host_paths = HostPaths::for_home(HostPlatform::Linux, tmp.path().to_path_buf());
    fs::create_dir_all(&host_paths.nix_store_dir).unwrap();

    let df_json =
        r#"{"Type":"Local Volumes","TotalCount":"2","Size":"200MB","Reclaimable":"100MB (50%)"}"#;
    let runner = Arc::new(
        MockCommandRunner::new()
            .on_command(
                "nix-collect-garbage",
                &[],
                Ok(CommandOutput::ok("0 store paths deleted, 0 MiB freed")),
            )
            .on_command(
                "nix",
                &[
                    "--extra-experimental-features",
                    "nix-command",
                    "store",
                    "optimise",
                ],
                Ok(CommandOutput::ok("10.00 MiB freed by hard-linking")),
            )
            .on_command(
                "docker",
                &["system", "df", "--format", "{{json .}}"],
                Ok(CommandOutput::ok(df_json)),
            )
            .on_command(
                "docker",
                &["volume", "prune", "-af"],
                Ok(CommandOutput::ok("deleted")),
            ),
    );

    let caps = HostCapabilities::nixos();
    let now = local_dt(2026, 12, 29, 10, 0);
    let runtime =
        ScheduleRuntime::for_test(caps, host_paths, PathBuf::from("/usr/bin/bit-janitor"))
            .unwrap()
            .with_now(now);

    // Safe profile with both opt-ins: NixStoreOptimise runs, ContainerVolumes does NOT
    let mut cfg = ScheduleConfig::default_at(now);
    cfg.profile = ScheduleProfile::Safe;
    cfg.opt_ins = vec![OptInKind::NixStoreOptimise, OptInKind::ContainerVolumes];
    save_config(&runtime.paths.config_file, &cfg).unwrap();

    run_scheduled_clean(
        &runtime,
        Arc::clone(&runner) as _,
        ScheduleTrigger::Manual,
        false,
    )
    .unwrap();
    let cmds = runner.recorded_commands();
    assert!(cmds.iter().any(|(p, a)| {
        p == "nix"
            && a == &[
                "--extra-experimental-features",
                "nix-command",
                "store",
                "optimise",
            ]
    }));
    assert!(
        !cmds
            .iter()
            .any(|(p, a)| p == "docker" && a.first().map(String::as_str) == Some("volume"))
    );

    // Complete profile with ContainerVolumes opt-in: volume prune runs!
    cfg.profile = ScheduleProfile::Complete;
    cfg.excluded_modules = vec!["nix_store".to_string(), "generations".to_string()];
    save_config(&runtime.paths.config_file, &cfg).unwrap();

    run_scheduled_clean(
        &runtime,
        Arc::clone(&runner) as _,
        ScheduleTrigger::Manual,
        false,
    )
    .unwrap();
    assert!(
        runner
            .recorded_commands()
            .iter()
            .any(|(p, a)| p == "docker" && a == &["volume", "prune", "-af"])
    );
}

#[test]
fn every_2_days_same_day_reanchor_overdue_non_cadence_edit_and_midnight_crossing() {
    let tmp = tempfile::tempdir().unwrap();
    let host_paths = HostPaths::for_home(HostPlatform::Linux, tmp.path().to_path_buf());
    let caps = HostCapabilities::linux(LinuxDistro::Other);
    let runner = Arc::new(mock_systemd_runner());

    // Bug 4a: After a 03:00 run on Dec 29, changing cadence time to 14:00 at 10:00 runs TODAY at 14:00
    let dec29_02 = local_dt(2026, 12, 29, 2, 0);
    let rt = ScheduleRuntime::for_test(caps, host_paths, PathBuf::from("/usr/bin/bit-janitor"))
        .unwrap()
        .with_systemd_runtime(true)
        .with_now(dec29_02);

    let mut cfg = ScheduleConfig::default_at(dec29_02);
    cfg.enabled = true;
    cfg.frequency = ScheduleFrequency::Every2Days;
    cfg.time = TimeOfDay::new(3, 0).unwrap();
    let applied = save_and_apply(&rt, runner.as_ref(), cfg).unwrap();
    assert_eq!(
        applied.config.anchor_date,
        NaiveDate::from_ymd_opt(2026, 12, 29).unwrap()
    );

    let rt_03 = rt.clone().with_now(local_dt(2026, 12, 29, 3, 0));
    assert!(matches!(
        run_scheduled_clean(
            &rt_03,
            Arc::clone(&runner) as _,
            ScheduleTrigger::Scheduled,
            false
        )
        .unwrap(),
        ScheduledRunResult::Executed { .. }
    ));

    let rt_10 = rt.clone().with_now(local_dt(2026, 12, 29, 10, 0));
    let mut changed_time = load_config(&rt.paths.config_file).unwrap().unwrap();
    changed_time.time = TimeOfDay::new(14, 0).unwrap();
    let reanchored = save_and_apply(&rt_10, runner.as_ref(), changed_time).unwrap();
    assert_eq!(reanchored.config.last_scheduled_run_at, None);
    assert_eq!(
        reanchored.config.anchor_date,
        NaiveDate::from_ymd_opt(2026, 12, 29).unwrap()
    );
    assert_eq!(
        reanchored.next_run_at,
        Some(local_dt(2026, 12, 29, 14, 0).with_timezone(&Utc))
    );

    let rt_14 = rt.clone().with_now(local_dt(2026, 12, 29, 14, 0));
    assert!(matches!(
        run_scheduled_clean(
            &rt_14,
            Arc::clone(&runner) as _,
            ScheduleTrigger::Scheduled,
            false
        )
        .unwrap(),
        ScheduledRunResult::Executed { .. }
    ));

    // Bug 4b: Non-cadence edit at 09:00 after sleeping past 03:00 first slot keeps overdue run due!
    let dec30_01 = local_dt(2026, 12, 30, 1, 0);
    let rt_dec30_01 = rt.clone().with_now(dec30_01);
    let mut fresh_cfg = load_config(&rt.paths.config_file).unwrap().unwrap();
    fresh_cfg.time = TimeOfDay::new(3, 0).unwrap();
    fresh_cfg.profile = ScheduleProfile::Safe;
    save_and_apply(&rt_dec30_01, runner.as_ref(), fresh_cfg).unwrap();

    let rt_dec30_09 = rt.clone().with_now(local_dt(2026, 12, 30, 9, 0));
    let mut profile_edit = load_config(&rt.paths.config_file).unwrap().unwrap();
    profile_edit.profile = ScheduleProfile::Complete;
    let after_edit = save_and_apply(&rt_dec30_09, runner.as_ref(), profile_edit).unwrap();
    assert_eq!(
        after_edit.config.anchor_date,
        NaiveDate::from_ymd_opt(2026, 12, 30).unwrap()
    );
    assert!(is_due(&after_edit.config, local_dt(2026, 12, 30, 9, 0)));
    assert!(matches!(
        run_scheduled_clean(
            &rt_dec30_09,
            Arc::clone(&runner) as _,
            ScheduleTrigger::Scheduled,
            false
        )
        .unwrap(),
        ScheduledRunResult::Executed { .. }
    ));

    // Bug 4c: 23:58 slot delayed to 00:01 next day anchors to scheduled day (Dec 30 -> next Jan 1 23:58)
    let rt_dec30_20 = rt.clone().with_now(local_dt(2026, 12, 30, 20, 0));
    let mut late_cfg = load_config(&rt.paths.config_file).unwrap().unwrap();
    late_cfg.time = TimeOfDay::new(23, 58).unwrap();
    save_and_apply(&rt_dec30_20, runner.as_ref(), late_cfg).unwrap();

    let delayed_start = local_dt(2026, 12, 31, 0, 1);
    let rt_delayed = rt.clone().with_now(delayed_start);
    let delayed_res = run_scheduled_clean(
        &rt_delayed,
        Arc::clone(&runner) as _,
        ScheduleTrigger::Scheduled,
        false,
    )
    .unwrap();
    match delayed_res {
        ScheduledRunResult::Executed { entry, .. } => {
            assert_eq!(entry.started_at, delayed_start.with_timezone(&Utc));
        }
        other => panic!("expected Executed for delayed 23:58 run, got {other:?}"),
    }
    let post_delayed = load_config(&rt.paths.config_file).unwrap().unwrap();
    assert_eq!(
        post_delayed.anchor_date,
        NaiveDate::from_ymd_opt(2026, 12, 30).unwrap()
    );
    assert_eq!(
        compute_next_run(&post_delayed, local_dt(2026, 12, 31, 0, 5)),
        Some(local_dt(2027, 1, 1, 23, 58).with_timezone(&Utc))
    );
}

/// Mock runner that invokes a one-shot hook during command execution to simulate concurrent
/// `schedule.json` mutations while a scheduled clean is in flight.
struct MidRunMutatingRunner {
    inner: MockCommandRunner,
    hook: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl MidRunMutatingRunner {
    fn new(inner: MockCommandRunner, hook: impl FnOnce() + Send + 'static) -> Self {
        Self {
            inner,
            hook: Mutex::new(Some(Box::new(hook))),
        }
    }

    fn trigger_hook(&self) {
        if let Some(hook) = self.hook.lock().unwrap().take() {
            hook();
        }
    }
}

impl CommandRunner for MidRunMutatingRunner {
    fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutput> {
        self.trigger_hook();
        self.inner.run(program, args)
    }

    fn run_allow_nonzero(&self, program: &str, args: &[&str]) -> Result<CommandOutput> {
        self.trigger_hook();
        self.inner.run_allow_nonzero(program, args)
    }

    fn run_privileged_tasks(&self, tasks: &[PrivilegedTask]) -> Result<Vec<PrivilegedTaskOutcome>> {
        self.inner.run_privileged_tasks(tasks)
    }

    fn command_exists(&self, program: &str) -> bool {
        self.trigger_hook();
        self.inner.command_exists(program)
    }
}

#[test]
fn concurrent_config_edits_and_removal_during_scheduled_run_are_preserved() {
    let tmp = tempfile::tempdir().unwrap();
    let host_paths = HostPaths::for_home(HostPlatform::Linux, tmp.path().to_path_buf());
    seed_dev_cache_and_trash(&host_paths);

    let now = local_dt(2026, 12, 29, 3, 0);
    let caps = HostCapabilities::linux(LinuxDistro::Other);
    let rt = ScheduleRuntime::for_test(caps, host_paths, PathBuf::from("/usr/bin/bit-janitor"))
        .unwrap()
        .with_now(now);

    // 1. User disables schedule & switches profile mid-run -> preserved after run finishes
    let mut cfg = ScheduleConfig::default_at(now);
    cfg.enabled = true;
    cfg.frequency = ScheduleFrequency::Daily;
    cfg.profile = ScheduleProfile::Safe;
    save_config(&rt.paths.config_file, &cfg).unwrap();

    let cfg_path_1 = rt.paths.config_file.clone();
    let mutating_1 = Arc::new(MidRunMutatingRunner::new(
        MockCommandRunner::new(),
        move || {
            let mut latest = load_config(&cfg_path_1).unwrap().unwrap();
            latest.enabled = false;
            latest.profile = ScheduleProfile::Complete;
            latest.excluded_modules = vec!["trash".to_string()];
            save_config(&cfg_path_1, &latest).unwrap();
        },
    ));
    run_scheduled_clean(&rt, mutating_1, ScheduleTrigger::Scheduled, false).unwrap();

    let after_1 = load_config(&rt.paths.config_file).unwrap().unwrap();
    assert!(!after_1.enabled, "mid-run disable must not be clobbered");
    assert_eq!(after_1.profile, ScheduleProfile::Complete);
    assert_eq!(after_1.excluded_modules, vec!["trash"]);
    assert_eq!(after_1.last_scheduled_run_at, Some(now.with_timezone(&Utc)));

    // 2. User changes cadence mid-run -> user's new cadence & anchor_date are preserved
    let mut cfg_2 = ScheduleConfig::default_at(now);
    cfg_2.enabled = true;
    cfg_2.frequency = ScheduleFrequency::Daily;
    save_config(&rt.paths.config_file, &cfg_2).unwrap();

    let cfg_path_2 = rt.paths.config_file.clone();
    let user_new_anchor = NaiveDate::from_ymd_opt(2027, 1, 10).unwrap();
    let mutating_2 = Arc::new(MidRunMutatingRunner::new(
        MockCommandRunner::new(),
        move || {
            let mut latest = load_config(&cfg_path_2).unwrap().unwrap();
            latest.frequency = ScheduleFrequency::Every3Days;
            latest.anchor_date = user_new_anchor;
            save_config(&cfg_path_2, &latest).unwrap();
        },
    ));
    run_scheduled_clean(&rt, mutating_2, ScheduleTrigger::Scheduled, false).unwrap();

    let after_2 = load_config(&rt.paths.config_file).unwrap().unwrap();
    assert_eq!(after_2.frequency, ScheduleFrequency::Every3Days);
    assert_eq!(after_2.anchor_date, user_new_anchor);
    assert!(after_2.last_scheduled_run_at.is_none());
    assert_eq!(
        compute_next_run(&after_2, now),
        Some(local_datetime_on(&now.timezone(), user_new_anchor, after_2.time).with_timezone(&Utc))
    );

    // 3. User deletes schedule.json mid-run -> post-run persistence must NOT recreate it
    let mut cfg_3 = ScheduleConfig::default_at(now);
    cfg_3.enabled = true;
    cfg_3.frequency = ScheduleFrequency::Daily;
    save_config(&rt.paths.config_file, &cfg_3).unwrap();

    let cfg_path_3 = rt.paths.config_file.clone();
    let mutating_3 = Arc::new(MidRunMutatingRunner::new(
        MockCommandRunner::new(),
        move || {
            let _ = fs::remove_file(&cfg_path_3);
        },
    ));
    run_scheduled_clean(&rt, mutating_3, ScheduleTrigger::Scheduled, false).unwrap();
    assert!(!rt.paths.config_file.exists());

    // 4. Every2Days run starts at Dec 29 03:00; mid-run user changes time to 14:00 (resetting
    //    next slot to Dec 29 14:00) -> completion must not advance it to Dec 31 14:00
    let dec_29 = NaiveDate::from_ymd_opt(2026, 12, 29).unwrap();
    let new_time = TimeOfDay::new(14, 0).unwrap();
    let mut cfg_4 = ScheduleConfig::default_at(now);
    cfg_4.enabled = true;
    cfg_4.frequency = ScheduleFrequency::Every2Days;
    cfg_4.time = TimeOfDay::new(3, 0).unwrap();
    cfg_4.anchor_date = dec_29;
    cfg_4.last_scheduled_run_at = None;
    save_config(&rt.paths.config_file, &cfg_4).unwrap();

    let cfg_path_4 = rt.paths.config_file.clone();
    let mutating_4 = Arc::new(MidRunMutatingRunner::new(
        MockCommandRunner::new(),
        move || {
            let mut latest = load_config(&cfg_path_4).unwrap().unwrap();
            latest.time = new_time;
            latest.anchor_date = dec_29;
            latest.last_scheduled_run_at = None;
            save_config(&cfg_path_4, &latest).unwrap();
        },
    ));
    let res_4 = run_scheduled_clean(&rt, mutating_4, ScheduleTrigger::Scheduled, false).unwrap();
    assert!(matches!(res_4, ScheduledRunResult::Executed { .. }));

    let after_4 = load_config(&rt.paths.config_file).unwrap().unwrap();
    assert_eq!(after_4.frequency, ScheduleFrequency::Every2Days);
    assert_eq!(after_4.time, new_time);
    assert_eq!(after_4.anchor_date, dec_29);
    assert!(after_4.last_scheduled_run_at.is_none());
    assert_eq!(
        compute_next_run(&after_4, now),
        Some(local_datetime_on(&now.timezone(), dec_29, new_time).with_timezone(&Utc))
    );
}

#[test]
fn unprivileged_only_runner_blocks_privileged_tasks_and_delegates_unprivileged_calls() {
    let inner = Arc::new(
        MockCommandRunner::new()
            .on_command("echo", &["hi"], Ok(CommandOutput::ok("hi\n")))
            .with_available("echo"),
    );
    let guarded = UnprivilegedOnlyRunner(Arc::clone(&inner) as Arc<dyn CommandRunner>);

    assert!(guarded.command_exists("echo"));
    assert_eq!(guarded.run("echo", &["hi"]).unwrap().stdout, "hi\n");
    assert_eq!(
        guarded.run_allow_nonzero("echo", &["hi"]).unwrap().stdout,
        "hi\n"
    );
    assert_eq!(
        guarded.privilege_backend_label(),
        inner.privilege_backend_label()
    );

    let task = PrivilegedTask {
        module_id: "root_test".to_string(),
        item_ids: vec!["root_test:item".to_string()],
        description: "root-test".to_string(),
        estimated_bytes: 0,
        commands: vec![CommandSpec::new("rm", ["-rf", "/tmp/never"], true)],
    };
    let err = guarded
        .run_privileged_tasks(&[task])
        .expect_err("UnprivilegedOnlyRunner must refuse privileged tasks");
    assert!(matches!(
        err,
        CleanerError::PrivilegeEscalationFailed { ref backend, .. }
            if backend == "unattended-scheduled-clean"
    ));
    assert!(inner.recorded_privileged_batches().is_empty());
}

#[test]
fn partial_run_summary_counts_mixed_module_failures_and_scan_failures_accurately() {
    let ts = Utc.with_ymd_and_hms(2026, 12, 29, 3, 0, 0).unwrap();

    // 1. Single module cleans 1 item AND fails 1 item -> 1 cleaned, 1 failed (NOT 0 cleaned, 1 failed)
    let mixed_report = CleanReport {
        module_id: "dev_caches".to_string(),
        module_name: "Developer Caches".to_string(),
        dry_run: false,
        actions: vec![
            CleanActionResult {
                item_id: "dev_caches:cargo".to_string(),
                description: "Cargo cache".to_string(),
                bytes_reclaimed: 2048,
                bytes_estimated: false,
                command: None,
                status: ActionStatus::Cleaned,
            },
            CleanActionResult {
                item_id: "dev_caches:pip".to_string(),
                description: "Pip cache".to_string(),
                bytes_reclaimed: 0,
                bytes_estimated: false,
                command: None,
                status: ActionStatus::Failed("pip failed".to_string()),
            },
        ],
        bytes_reclaimed: 2048,
        logs: Vec::new(),
        errors: Vec::new(),
    };
    let mixed_entry = build_history_entry(HistoryBuildInput {
        started_at: ts,
        finished_at: ts,
        duration_ms: 50,
        trigger: ScheduleTrigger::Scheduled,
        profile: ScheduleProfile::Safe,
        dry_run: false,
        reports: &[mixed_report],
        scan_failures: Vec::new(),
    });
    assert_eq!(mixed_entry.outcome, RunOutcome::Partial);
    assert_eq!(mixed_entry.modules_cleaned, 1);
    assert_eq!(mixed_entry.modules_failed, 1);
    assert_eq!(mixed_entry.summary, "1 cleaned, 1 failed");

    // 2. Clean success on one module + scan failure on another -> 1 cleaned, 1 failed (NOT 1 cleaned, 0 failed)
    let clean_report = CleanReport {
        module_id: "dev_caches".to_string(),
        module_name: "Developer Caches".to_string(),
        dry_run: false,
        actions: vec![CleanActionResult {
            item_id: "dev_caches:cargo".to_string(),
            description: "Cargo cache".to_string(),
            bytes_reclaimed: 4096,
            bytes_estimated: false,
            command: None,
            status: ActionStatus::Cleaned,
        }],
        bytes_reclaimed: 4096,
        logs: Vec::new(),
        errors: Vec::new(),
    };
    let scan_failure_entry = build_history_entry(HistoryBuildInput {
        started_at: ts,
        finished_at: ts,
        duration_ms: 50,
        trigger: ScheduleTrigger::Scheduled,
        profile: ScheduleProfile::Safe,
        dry_run: false,
        reports: &[clean_report],
        scan_failures: vec![ScanFailure {
            module_id: "flatpak".to_string(),
            module_name: "Flatpak".to_string(),
            reason: "Scan failed: flatpak bus error".to_string(),
        }],
    });
    assert_eq!(scan_failure_entry.outcome, RunOutcome::Partial);
    assert_eq!(scan_failure_entry.modules_cleaned, 1);
    assert_eq!(scan_failure_entry.modules_failed, 1);
    assert_eq!(scan_failure_entry.summary, "1 cleaned, 1 failed");
    assert!(
        scan_failure_entry
            .modules
            .iter()
            .any(|m| m.module_id == "flatpak" && !m.errors.is_empty())
    );
    assert!(
        scan_failure_entry
            .errors
            .iter()
            .any(|e| e == "flatpak: Scan failed: flatpak bus error")
    );
}

#[test]
fn update_and_apply_serializes_with_config_lock_and_preserves_concurrent_disable() {
    let tmp = tempfile::tempdir().unwrap();
    let host_paths = HostPaths::for_home(HostPlatform::Linux, tmp.path().to_path_buf());
    let caps = HostCapabilities::linux(LinuxDistro::Other);
    let now = local_dt(2026, 12, 29, 14, 0);
    let runtime =
        ScheduleRuntime::for_test(caps, host_paths, PathBuf::from("/usr/bin/bit-janitor"))
            .unwrap()
            .with_systemd_runtime(true)
            .with_now(now);

    assert_ne!(runtime.paths.config_lock_file(), runtime.paths.lock_file);

    // Seed an enabled schedule first.
    let setup_runner = mock_systemd_runner();
    let mut initial = ScheduleConfig::default_at(now);
    initial.enabled = true;
    save_and_apply(&runtime, &setup_runner, initial).unwrap();

    // Holding schedule.lock (an active cleanup run) must NOT block config edits.
    let _run_guard = acquire_run_lock(&runtime.paths.lock_file).unwrap();

    let (started_tx, started_rx) = mpsc::channel();
    let (mutate_tx, mutate_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let (locked_tx, locked_rx) = mpsc::channel();

    let lock_path = runtime.paths.config_lock_file();
    let config_path = runtime.paths.config_file.clone();
    let locker_handle = thread::spawn(move || {
        let guard = acquire_config_lock(&lock_path).unwrap();
        locked_tx.send(()).unwrap();
        release_rx.recv().unwrap();

        let mut latest = load_config(&config_path).unwrap().unwrap();
        latest.enabled = false;
        save_config(&config_path, &latest).unwrap();
        drop(guard);
    });

    locked_rx.recv().unwrap();

    let rt_update = runtime.clone();
    let update_runner = Arc::new(mock_systemd_runner());
    let update_runner_ref = Arc::clone(&update_runner);
    let updater_handle = thread::spawn(move || {
        started_tx.send(()).unwrap();
        update_and_apply(&rt_update, update_runner_ref.as_ref(), |config| {
            mutate_tx.send(()).unwrap();
            config.retention.keep_generations = Some(7);
            Ok(())
        })
    });

    started_rx.recv().unwrap();
    assert!(
        mutate_rx.recv_timeout(Duration::from_millis(50)).is_err(),
        "update_and_apply must wait for schedule-config.lock before loading/mutating config"
    );

    release_tx.send(()).unwrap();
    locker_handle.join().unwrap();

    mutate_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("update_and_apply should proceed once schedule-config.lock is released");
    let updated = updater_handle.join().unwrap().unwrap();

    assert!(
        !updated.config.enabled,
        "update_and_apply must preserve concurrent disable instead of overwriting with stale enabled=true"
    );
    assert_eq!(updated.config.retention.keep_generations, Some(7));

    let persisted = load_config(&runtime.paths.config_file).unwrap().unwrap();
    assert!(!persisted.enabled);
    assert_eq!(persisted.retention.keep_generations, Some(7));

    let cmds = update_runner.recorded_commands();
    assert!(
        !cmds.iter().any(|(prog, args)| {
            prog == "systemctl"
                && args == &["--user", "enable", "--now", systemd::SYSTEMD_TIMER_NAME]
        }),
        "update_and_apply must NOT re-enable the OS timer after a concurrent disable"
    );
    assert!(cmds.iter().any(|(prog, args)| {
        prog == "systemctl" && args == &["--user", "disable", "--now", systemd::SYSTEMD_TIMER_NAME]
    }));
}

#[test]
fn history_append_and_clear_serialize_on_history_lock() {
    let tmp = tempfile::tempdir().unwrap();
    let host_paths = HostPaths::for_home(HostPlatform::Linux, tmp.path().to_path_buf());
    let caps = HostCapabilities::linux(LinuxDistro::Other);
    let runtime =
        ScheduleRuntime::for_test(caps, host_paths, PathBuf::from("/usr/bin/bit-janitor")).unwrap();

    let history_lock_path = runtime.paths.history_lock_file();
    assert_ne!(history_lock_path, runtime.paths.lock_file);
    assert_ne!(history_lock_path, runtime.paths.config_lock_file());
    assert_eq!(
        history_lock_path,
        runtime
            .paths
            .history_file
            .with_file_name("schedule-history.lock")
    );

    let make_entry = |ts| {
        build_history_entry(HistoryBuildInput {
            started_at: ts,
            finished_at: ts,
            duration_ms: 10,
            trigger: ScheduleTrigger::Scheduled,
            profile: ScheduleProfile::Safe,
            dry_run: false,
            reports: &[],
            scan_failures: Vec::new(),
        })
    };

    let old_entry = make_entry(Utc.with_ymd_and_hms(2026, 12, 29, 3, 0, 0).unwrap());
    let new_entry = make_entry(Utc.with_ymd_and_hms(2026, 12, 30, 3, 0, 0).unwrap());
    append_history_entry(&runtime.paths.history_file, old_entry.clone()).unwrap();

    // Holding schedule-history.lock blocks append_history_entry; once a clear finishes before
    // release, the subsequent append must NOT restore the cleared old entry.
    let guard = acquire_history_lock(&history_lock_path).unwrap();
    let (append_started_tx, append_started_rx) = mpsc::channel();
    let (append_done_tx, append_done_rx) = mpsc::channel();
    let history_path = runtime.paths.history_file.clone();
    let entry_for_thread = new_entry.clone();
    let append_handle = thread::spawn(move || {
        append_started_tx.send(()).unwrap();
        let res = append_history_entry(&history_path, entry_for_thread);
        append_done_tx.send(res).unwrap();
    });

    append_started_rx.recv().unwrap();
    assert!(
        append_done_rx
            .recv_timeout(Duration::from_millis(50))
            .is_err(),
        "append_history_entry must wait for schedule-history.lock"
    );

    let cleared = ScheduleHistoryFile {
        schema_version: SCHEDULE_SCHEMA_VERSION,
        entries: Vec::new(),
    };
    let cleared_json = serde_json::to_vec_pretty(&cleared).unwrap();
    write_atomic(&runtime.paths.history_file, &cleared_json).unwrap();
    drop(guard);

    let appended = append_done_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("append_history_entry should finish once schedule-history.lock is released")
        .unwrap();
    append_handle.join().unwrap();

    assert_eq!(appended.len(), 1);
    assert_eq!(appended[0].id, new_entry.id);
    let persisted = load_history(&runtime.paths.history_file).unwrap();
    assert_eq!(persisted.len(), 1);
    assert_eq!(persisted[0].id, new_entry.id);
    assert_ne!(persisted[0].id, old_entry.id);

    // Holding schedule-history.lock also blocks clear_history until release.
    let guard = acquire_history_lock(&history_lock_path).unwrap();
    let (clear_started_tx, clear_started_rx) = mpsc::channel();
    let (clear_done_tx, clear_done_rx) = mpsc::channel();
    let rt_clear = runtime.clone();
    let clear_handle = thread::spawn(move || {
        clear_started_tx.send(()).unwrap();
        let res = clear_history(&rt_clear);
        clear_done_tx.send(res).unwrap();
    });

    clear_started_rx.recv().unwrap();
    assert!(
        clear_done_rx
            .recv_timeout(Duration::from_millis(50))
            .is_err(),
        "clear_history must wait for schedule-history.lock"
    );
    drop(guard);

    clear_done_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("clear_history should finish once schedule-history.lock is released")
        .unwrap();
    clear_handle.join().unwrap();
    assert!(
        load_history(&runtime.paths.history_file)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn save_and_apply_fails_before_backend_or_config_mutation_when_history_is_corrupt() {
    let tmp = tempfile::tempdir().unwrap();
    let host_paths = HostPaths::for_home(HostPlatform::Linux, tmp.path().to_path_buf());
    let caps = HostCapabilities::linux(LinuxDistro::Other);
    let now = local_dt(2026, 12, 29, 14, 0);
    let runtime =
        ScheduleRuntime::for_test(caps, host_paths, PathBuf::from("/usr/bin/bit-janitor"))
            .unwrap()
            .with_systemd_runtime(true)
            .with_now(now);

    fs::create_dir_all(runtime.paths.history_file.parent().unwrap()).unwrap();
    fs::write(&runtime.paths.history_file, "{not valid json").unwrap();

    let runner = mock_systemd_runner();
    let mut cfg = ScheduleConfig::default_at(now);
    cfg.enabled = true;

    let err = save_and_apply(&runtime, &runner, cfg)
        .expect_err("corrupt schedule-history.json must fail before committing schedule");
    assert!(matches!(err, CleanerError::ParseError(_)));
    assert!(
        runner.recorded_commands().is_empty(),
        "save_and_apply must not touch OS scheduler backend when history is corrupt: {:?}",
        runner.recorded_commands()
    );
    assert!(
        !runtime.paths.config_file.exists(),
        "save_and_apply must not write schedule.json when history is corrupt"
    );
}

#[test]
fn disable_fails_before_backend_or_config_mutation_when_history_is_corrupt() {
    let tmp = tempfile::tempdir().unwrap();
    let host_paths = HostPaths::for_home(HostPlatform::Linux, tmp.path().to_path_buf());
    let caps = HostCapabilities::linux(LinuxDistro::Other);
    let now = local_dt(2026, 12, 29, 14, 0);
    let runtime =
        ScheduleRuntime::for_test(caps, host_paths, PathBuf::from("/usr/bin/bit-janitor"))
            .unwrap()
            .with_systemd_runtime(true)
            .with_now(now);

    let mut cfg = ScheduleConfig::default_at(now);
    cfg.enabled = true;
    save_config(&runtime.paths.config_file, &cfg).unwrap();
    fs::create_dir_all(runtime.paths.history_file.parent().unwrap()).unwrap();
    fs::write(&runtime.paths.history_file, "{not valid json").unwrap();

    let runner = mock_systemd_runner();
    let err = disable(&runtime, &runner)
        .expect_err("corrupt schedule-history.json must fail before disabling schedule");
    assert!(matches!(err, CleanerError::ParseError(_)));
    assert!(
        runner.recorded_commands().is_empty(),
        "disable must not touch OS scheduler backend when history is corrupt: {:?}",
        runner.recorded_commands()
    );
    let persisted = load_config(&runtime.paths.config_file).unwrap().unwrap();
    assert!(
        persisted.enabled,
        "disable must not overwrite schedule.json when history is corrupt"
    );
}

#[test]
fn scheduled_run_persists_timestamps_even_when_history_append_fails() {
    let tmp = tempfile::tempdir().unwrap();
    let host_paths = HostPaths::for_home(HostPlatform::Linux, tmp.path().to_path_buf());
    let caps = HostCapabilities::linux(LinuxDistro::Other);
    let t0 = local_dt(2026, 12, 29, 14, 0);
    let due_day = local_dt(2026, 12, 31, 3, 2);
    let next_day = local_dt(2027, 1, 1, 3, 2);

    let runtime =
        ScheduleRuntime::for_test(caps, host_paths, PathBuf::from("/usr/bin/bit-janitor"))
            .unwrap()
            .with_now(due_day);

    let mut cfg = ScheduleConfig::default_at(t0);
    cfg.enabled = true;
    cfg.frequency = ScheduleFrequency::Every2Days;
    cfg.time = TimeOfDay::new(3, 0).unwrap();
    cfg.anchor_date = NaiveDate::from_ymd_opt(2026, 12, 31).unwrap();
    save_config(&runtime.paths.config_file, &cfg).unwrap();
    fs::create_dir_all(runtime.paths.history_file.parent().unwrap()).unwrap();
    fs::write(&runtime.paths.history_file, "{not valid json").unwrap();

    let runner = Arc::new(MockCommandRunner::new());
    let err = run_scheduled_clean(&runtime, runner, ScheduleTrigger::Scheduled, false)
        .expect_err("corrupt schedule-history.json must still surface parse error");
    assert!(matches!(err, CleanerError::ParseError(_)));

    let saved = load_config(&runtime.paths.config_file).unwrap().unwrap();
    assert_eq!(
        saved.last_scheduled_run_at,
        Some(due_day.with_timezone(&Utc)),
        "last_scheduled_run_at must be persisted even when history append fails"
    );
    assert!(
        !is_due(&saved, next_day),
        "Every2Days cadence must not re-run on the off-day after a history write failure"
    );
}

/// Stateful mock runner simulating both `systemctl --user` and `crontab` with toggleable
/// systemd availability to test backend switching and rollback behavior.
struct DualSchedulerMockRunner {
    systemd_reachable: Mutex<bool>,
    crontab: Mutex<String>,
    recorded: Mutex<Vec<(String, Vec<String>)>>,
}

impl DualSchedulerMockRunner {
    fn new(systemd_reachable: bool, initial_crontab: &str) -> Self {
        Self {
            systemd_reachable: Mutex::new(systemd_reachable),
            crontab: Mutex::new(initial_crontab.to_string()),
            recorded: Mutex::new(Vec::new()),
        }
    }

    fn set_systemd_reachable(&self, reachable: bool) {
        *self.systemd_reachable.lock().unwrap() = reachable;
    }

    fn set_crontab(&self, contents: &str) {
        *self.crontab.lock().unwrap() = contents.to_string();
    }

    fn current_crontab(&self) -> String {
        self.crontab.lock().unwrap().clone()
    }

    fn recorded_commands(&self) -> Vec<(String, Vec<String>)> {
        self.recorded.lock().unwrap().clone()
    }

    fn clear_recorded(&self) {
        self.recorded.lock().unwrap().clear();
    }
}

impl CommandRunner for DualSchedulerMockRunner {
    fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutput> {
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

    fn run_allow_nonzero(&self, program: &str, args: &[&str]) -> Result<CommandOutput> {
        self.recorded.lock().unwrap().push((
            program.to_string(),
            args.iter().map(|s| (*s).to_string()).collect(),
        ));
        match program {
            "systemctl" => match args {
                ["--user", "show-environment"] => {
                    if *self.systemd_reachable.lock().unwrap() {
                        Ok(CommandOutput::ok("PATH=/usr/bin"))
                    } else {
                        Ok(CommandOutput {
                            status_code: 1,
                            stdout: String::new(),
                            stderr: "Failed to connect to bus: No medium found".to_string(),
                        })
                    }
                }
                ["--user", "is-enabled", systemd::SYSTEMD_TIMER_NAME] => {
                    Ok(CommandOutput::ok("enabled\n"))
                }
                ["--user", "is-active", systemd::SYSTEMD_TIMER_NAME] => {
                    Ok(CommandOutput::ok("active\n"))
                }
                ["--user", ..] => Ok(CommandOutput::ok("")),
                _ => Err(CleanerError::CommandNotFound {
                    program: program.to_string(),
                }),
            },
            "crontab" => match args {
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
            },
            _ => Err(CleanerError::CommandNotFound {
                program: program.to_string(),
            }),
        }
    }

    fn run_privileged_tasks(
        &self,
        _tasks: &[PrivilegedTask],
    ) -> Result<Vec<PrivilegedTaskOutcome>> {
        Ok(Vec::new())
    }

    fn command_exists(&self, program: &str) -> bool {
        matches!(program, "systemctl" | "crontab")
    }
}

#[test]
fn switching_from_cron_to_systemd_removes_managed_cron_block() {
    let tmp = tempfile::tempdir().unwrap();
    let host_paths = HostPaths::for_home(HostPlatform::Linux, tmp.path().to_path_buf());
    let caps = HostCapabilities::linux(LinuxDistro::Other);
    let now = local_dt(2026, 12, 29, 14, 0);
    let runtime =
        ScheduleRuntime::for_test(caps, host_paths, PathBuf::from("/usr/bin/bit-janitor"))
            .unwrap()
            .with_systemd_runtime(true)
            .with_now(now);

    let existing_job = "0 1 * * * /usr/local/bin/backup.sh\n";
    let runner = DualSchedulerMockRunner::new(false, existing_job);

    // 1. Initial save selects cron while systemd --user is unreachable
    let mut cfg = ScheduleConfig::default_at(now);
    cfg.enabled = true;
    cfg.frequency = ScheduleFrequency::Daily;
    cfg.time = TimeOfDay::new(3, 0).unwrap();
    let cron_status = save_and_apply(&runtime, &runner, cfg.clone()).unwrap();
    assert_eq!(cron_status.backend.backend, SchedulerBackendKind::Cron);
    assert!(cron::has_managed_cron_block(&runner.current_crontab()));
    assert!(runner.current_crontab().contains(existing_job));

    // 2. systemd --user becomes available; saving Weekly installs timer and removes cron block
    runner.set_systemd_reachable(true);
    cfg.frequency = ScheduleFrequency::Weekly;
    cfg.weekday = Weekday::Sun;
    cfg.time = TimeOfDay::new(4, 30).unwrap();
    let systemd_status = save_and_apply(&runtime, &runner, cfg).unwrap();
    assert_eq!(
        systemd_status.backend.backend,
        SchedulerBackendKind::SystemdUser
    );
    assert!(systemd_status.backend.installed);
    assert!(systemd_status.backend.active);

    let unit_dir = runtime.paths.systemd_user_dir.as_ref().unwrap();
    let service_path = unit_dir.join(systemd::SYSTEMD_SERVICE_NAME);
    let timer_path = unit_dir.join(systemd::SYSTEMD_TIMER_NAME);
    assert!(service_path.is_file());
    assert!(timer_path.is_file());
    assert!(
        fs::read_to_string(&timer_path)
            .unwrap()
            .contains("OnCalendar=Sun *-*-* 04:30:00")
    );
    assert_eq!(runner.current_crontab(), existing_job);
}

#[test]
fn switching_from_systemd_to_cron_removes_stale_unit_files_and_wants_symlink() {
    let tmp = tempfile::tempdir().unwrap();
    let host_paths = HostPaths::for_home(HostPlatform::Linux, tmp.path().to_path_buf());
    let caps = HostCapabilities::linux(LinuxDistro::Other);
    let now = local_dt(2026, 12, 29, 14, 0);
    let runtime =
        ScheduleRuntime::for_test(caps, host_paths, PathBuf::from("/usr/bin/bit-janitor"))
            .unwrap()
            .with_systemd_runtime(true)
            .with_now(now);

    let runner = DualSchedulerMockRunner::new(true, "");

    // 1. Initial save installs systemd units; simulate enablement symlink in timers.target.wants
    let mut cfg = ScheduleConfig::default_at(now);
    cfg.enabled = true;
    cfg.frequency = ScheduleFrequency::Daily;
    cfg.time = TimeOfDay::new(3, 0).unwrap();
    let systemd_status = save_and_apply(&runtime, &runner, cfg.clone()).unwrap();
    assert_eq!(
        systemd_status.backend.backend,
        SchedulerBackendKind::SystemdUser
    );

    let unit_dir = runtime.paths.systemd_user_dir.as_ref().unwrap();
    let service_path = unit_dir.join(systemd::SYSTEMD_SERVICE_NAME);
    let timer_path = unit_dir.join(systemd::SYSTEMD_TIMER_NAME);
    let wants_dir = unit_dir.join("timers.target.wants");
    fs::create_dir_all(&wants_dir).unwrap();
    let wants_link = wants_dir.join(systemd::SYSTEMD_TIMER_NAME);
    if wants_link.symlink_metadata().is_ok() {
        fs::remove_file(&wants_link).unwrap();
    }
    symlink(&timer_path, &wants_link).unwrap();
    assert!(service_path.is_file());
    assert!(timer_path.is_file());
    assert!(fs::symlink_metadata(&wants_link).is_ok());

    // 2. Host has no booted systemd runtime; saving Weekly switches to cron and cleans unit files
    let non_systemd_runtime = runtime.clone().with_systemd_runtime(false);
    runner.set_systemd_reachable(false);
    runner.clear_recorded();
    cfg.frequency = ScheduleFrequency::Weekly;
    cfg.weekday = Weekday::Wed;
    cfg.time = TimeOfDay::new(5, 15).unwrap();
    let cron_status = save_and_apply(&non_systemd_runtime, &runner, cfg).unwrap();
    assert_eq!(cron_status.backend.backend, SchedulerBackendKind::Cron);
    assert!(cron_status.backend.installed);
    assert!(cron_status.backend.active);

    assert!(!service_path.exists());
    assert!(!timer_path.exists());
    assert!(fs::symlink_metadata(&wants_link).is_err());
    assert!(cron::has_managed_cron_block(&runner.current_crontab()));
    assert!(runner.current_crontab().contains("15 5 * * 3 PATH="));

    let systemctl_calls: Vec<_> = runner
        .recorded_commands()
        .into_iter()
        .filter(|(prog, _)| prog == "systemctl")
        .collect();
    assert!(
        systemctl_calls.is_empty(),
        "stale unit cleanup on a non-systemd host must NOT invoke systemctl: {systemctl_calls:?}"
    );
}

#[test]
fn failed_stale_cron_cleanup_rolls_back_new_systemd_installation() {
    let tmp = tempfile::tempdir().unwrap();
    let host_paths = HostPaths::for_home(HostPlatform::Linux, tmp.path().to_path_buf());
    let caps = HostCapabilities::linux(LinuxDistro::Other);
    let now = local_dt(2026, 12, 29, 14, 0);
    let runtime =
        ScheduleRuntime::for_test(caps, host_paths, PathBuf::from("/usr/bin/bit-janitor"))
            .unwrap()
            .with_systemd_runtime(true)
            .with_now(now);

    let broken_crontab = format!(
        "0 1 * * * /usr/local/bin/backup.sh\n{}\n30 3 * * * /usr/bin/bit-janitor schedule run --scheduled\n",
        cron::CRON_BEGIN_MARKER
    );
    let runner = DualSchedulerMockRunner::new(true, &broken_crontab);

    let unit_dir = runtime.paths.systemd_user_dir.as_ref().unwrap();
    let service_path = unit_dir.join(systemd::SYSTEMD_SERVICE_NAME);
    let timer_path = unit_dir.join(systemd::SYSTEMD_TIMER_NAME);

    // 1. No prior config: failing to remove stale cron block disables & removes new systemd units
    let mut cfg = ScheduleConfig::default_at(now);
    cfg.enabled = true;
    cfg.frequency = ScheduleFrequency::Weekly;
    cfg.weekday = Weekday::Mon;
    let err = save_and_apply(&runtime, &runner, cfg.clone())
        .expect_err("unterminated cron block must fail stale-backend cleanup");
    assert!(matches!(err, CleanerError::ParseError(_)));
    assert!(!service_path.exists());
    assert!(!timer_path.exists());
    assert!(!runtime.paths.config_file.exists());
    assert!(runner.recorded_commands().iter().any(|(prog, args)| {
        prog == "systemctl" && args == &["--user", "disable", "--now", systemd::SYSTEMD_TIMER_NAME]
    }));

    // 2. Prior enabled Daily schedule: failing cleanup restores previous Daily systemd unit
    runner.set_crontab("");
    cfg.frequency = ScheduleFrequency::Daily;
    cfg.time = TimeOfDay::new(3, 0).unwrap();
    save_and_apply(&runtime, &runner, cfg.clone()).unwrap();
    assert!(
        fs::read_to_string(&timer_path)
            .unwrap()
            .contains("OnCalendar=*-*-* 03:00:00")
    );

    runner.set_crontab(&broken_crontab);
    cfg.frequency = ScheduleFrequency::Weekly;
    cfg.weekday = Weekday::Fri;
    cfg.time = TimeOfDay::new(6, 0).unwrap();
    let err_update = save_and_apply(&runtime, &runner, cfg)
        .expect_err("unterminated cron block must fail cleanup on update");
    assert!(matches!(err_update, CleanerError::ParseError(_)));
    assert!(
        fs::read_to_string(&timer_path)
            .unwrap()
            .contains("OnCalendar=*-*-* 03:00:00"),
        "failed stale-cron cleanup must restore the previous systemd timer unit"
    );
    assert_eq!(
        load_config(&runtime.paths.config_file)
            .unwrap()
            .unwrap()
            .frequency,
        ScheduleFrequency::Daily
    );
}

#[test]
fn disable_and_saving_disabled_clean_up_stale_alternate_backend() {
    let tmp = tempfile::tempdir().unwrap();
    let host_paths = HostPaths::for_home(HostPlatform::Linux, tmp.path().to_path_buf());
    let caps = HostCapabilities::linux(LinuxDistro::Other);
    let now = local_dt(2026, 12, 29, 14, 0);
    let runtime =
        ScheduleRuntime::for_test(caps, host_paths, PathBuf::from("/usr/bin/bit-janitor"))
            .unwrap()
            .with_systemd_runtime(true)
            .with_now(now);

    let existing_job = "0 1 * * * /usr/local/bin/backup.sh\n";
    let stale_crontab = format!(
        "{existing_job}{}\n0 3 * * * /usr/bin/bit-janitor schedule run --scheduled\n{}\n",
        cron::CRON_BEGIN_MARKER,
        cron::CRON_END_MARKER
    );
    let runner = DualSchedulerMockRunner::new(true, &stale_crontab);

    // 1. disable() on systemd also removes a leftover cron block
    let disabled = disable(&runtime, &runner).unwrap();
    assert!(!disabled.config.enabled);
    assert_eq!(runner.current_crontab(), existing_job);

    // 2. Saving enabled=false on cron also removes leftover systemd unit files and symlink
    let unit_dir = runtime.paths.systemd_user_dir.as_ref().unwrap();
    let service_path = unit_dir.join(systemd::SYSTEMD_SERVICE_NAME);
    let timer_path = unit_dir.join(systemd::SYSTEMD_TIMER_NAME);
    let wants_dir = unit_dir.join("timers.target.wants");
    fs::create_dir_all(&wants_dir).unwrap();
    fs::write(&service_path, "service").unwrap();
    fs::write(&timer_path, "timer").unwrap();
    let wants_link = wants_dir.join(systemd::SYSTEMD_TIMER_NAME);
    if wants_link.symlink_metadata().is_ok() {
        fs::remove_file(&wants_link).unwrap();
    }
    symlink(&timer_path, &wants_link).unwrap();

    let non_systemd_runtime = runtime.clone().with_systemd_runtime(false);
    runner.set_systemd_reachable(false);
    let mut cfg = ScheduleConfig::default_at(now);
    cfg.enabled = false;
    save_and_apply(&non_systemd_runtime, &runner, cfg).unwrap();
    assert!(!service_path.exists());
    assert!(!timer_path.exists());
    assert!(fs::symlink_metadata(&wants_link).is_err());
}

type CommandHook = Box<dyn FnOnce() + Send>;
type CommandMatcher = Box<dyn Fn(&str, &[&str]) -> bool + Send + Sync>;

/// Stateful mock runner covering `systemctl --user`, `crontab` (distinguishing absent crontab
/// from an empty existing crontab), and `launchctl`, with an optional one-shot hook that fires
/// when a matching command executes (used to replace `schedule.json` with a directory right
/// before `save_config` runs).
struct TransactionalMockRunner {
    has_systemctl: bool,
    has_crontab: bool,
    has_launchctl: bool,
    systemd_active: Mutex<String>,
    crontab: Mutex<Option<String>>,
    recorded: Mutex<Vec<(String, Vec<String>)>>,
    trigger: Mutex<Option<(CommandMatcher, CommandHook)>>,
}

impl TransactionalMockRunner {
    fn systemd_only() -> Self {
        Self {
            has_systemctl: true,
            has_crontab: false,
            has_launchctl: false,
            systemd_active: Mutex::new("active\n".to_string()),
            crontab: Mutex::new(None),
            recorded: Mutex::new(Vec::new()),
            trigger: Mutex::new(None),
        }
    }

    fn cron_only(initial_crontab: Option<&str>) -> Self {
        Self {
            has_systemctl: false,
            has_crontab: true,
            has_launchctl: false,
            systemd_active: Mutex::new("active\n".to_string()),
            crontab: Mutex::new(initial_crontab.map(str::to_string)),
            recorded: Mutex::new(Vec::new()),
            trigger: Mutex::new(None),
        }
    }

    fn launchd_only() -> Self {
        Self {
            has_systemctl: false,
            has_crontab: false,
            has_launchctl: true,
            systemd_active: Mutex::new("active\n".to_string()),
            crontab: Mutex::new(None),
            recorded: Mutex::new(Vec::new()),
            trigger: Mutex::new(None),
        }
    }

    fn set_systemd_active(&self, state: &str) {
        *self.systemd_active.lock().unwrap() = state.to_string();
    }

    fn fail_save_config_on(
        &self,
        config_file: PathBuf,
        matcher: impl Fn(&str, &[&str]) -> bool + Send + Sync + 'static,
    ) {
        *self.trigger.lock().unwrap() = Some((
            Box::new(matcher),
            Box::new(move || {
                if config_file.is_file() {
                    fs::remove_file(&config_file).unwrap();
                }
                fs::create_dir_all(&config_file).unwrap();
            }),
        ));
    }

    fn current_crontab(&self) -> Option<String> {
        self.crontab.lock().unwrap().clone()
    }

    fn recorded_commands(&self) -> Vec<(String, Vec<String>)> {
        self.recorded.lock().unwrap().clone()
    }

    fn clear_recorded(&self) {
        self.recorded.lock().unwrap().clear();
    }

    fn maybe_trigger(&self, program: &str, args: &[&str]) {
        let mut guard = self.trigger.lock().unwrap();
        if let Some((matcher, _)) = guard.as_ref()
            && matcher(program, args)
            && let Some((_, hook)) = guard.take()
        {
            drop(guard);
            hook();
        }
    }
}

impl CommandRunner for TransactionalMockRunner {
    fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutput> {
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

    fn run_allow_nonzero(&self, program: &str, args: &[&str]) -> Result<CommandOutput> {
        self.recorded.lock().unwrap().push((
            program.to_string(),
            args.iter().map(|s| (*s).to_string()).collect(),
        ));
        self.maybe_trigger(program, args);
        match program {
            "systemctl" => match args {
                ["--user", "show-environment"] => Ok(CommandOutput::ok("PATH=/usr/bin")),
                ["--user", "is-enabled", systemd::SYSTEMD_TIMER_NAME] => {
                    Ok(CommandOutput::ok("enabled\n"))
                }
                ["--user", "is-active", systemd::SYSTEMD_TIMER_NAME] => Ok(CommandOutput::ok(
                    self.systemd_active.lock().unwrap().clone(),
                )),
                ["--user", ..] => Ok(CommandOutput::ok("")),
                _ => Err(CleanerError::CommandNotFound {
                    program: program.to_string(),
                }),
            },
            "crontab" => match args {
                ["-l"] => match self.crontab.lock().unwrap().clone() {
                    Some(contents) => Ok(CommandOutput::ok(contents)),
                    None => Ok(CommandOutput {
                        status_code: 1,
                        stdout: String::new(),
                        stderr: "no crontab for alice\n".to_string(),
                    }),
                },
                ["-r"] => {
                    *self.crontab.lock().unwrap() = None;
                    Ok(CommandOutput::ok(""))
                }
                [tmp_path] => {
                    let installed =
                        fs::read_to_string(tmp_path).map_err(|e| CleanerError::io(tmp_path, e))?;
                    *self.crontab.lock().unwrap() = Some(installed);
                    Ok(CommandOutput::ok(""))
                }
                _ => Err(CleanerError::InvalidConfig(format!(
                    "unexpected crontab args: {args:?}"
                ))),
            },
            "launchctl" => match args {
                ["bootout", ..] | ["bootstrap", ..] | ["print", ..] => Ok(CommandOutput::ok("")),
                _ => Err(CleanerError::CommandNotFound {
                    program: program.to_string(),
                }),
            },
            _ => Err(CleanerError::CommandNotFound {
                program: program.to_string(),
            }),
        }
    }

    fn run_privileged_tasks(
        &self,
        _tasks: &[PrivilegedTask],
    ) -> Result<Vec<PrivilegedTaskOutcome>> {
        Ok(Vec::new())
    }

    fn command_exists(&self, program: &str) -> bool {
        match program {
            "systemctl" => self.has_systemctl,
            "crontab" => self.has_crontab,
            "launchctl" => self.has_launchctl,
            _ => false,
        }
    }
}

#[test]
fn save_and_apply_rolls_back_systemd_when_save_config_fails() {
    let now = local_dt(2026, 12, 29, 14, 0);

    // 1. Fresh install: save_config failure disables and removes newly written unit files
    let tmp_fresh = tempfile::tempdir().unwrap();
    let host_fresh = HostPaths::for_home(HostPlatform::Linux, tmp_fresh.path().to_path_buf());
    let rt_fresh = ScheduleRuntime::for_test(
        HostCapabilities::linux(LinuxDistro::Other),
        host_fresh,
        PathBuf::from("/usr/bin/bit-janitor"),
    )
    .unwrap()
    .with_systemd_runtime(true)
    .with_now(now);

    let unit_dir = rt_fresh.paths.systemd_user_dir.as_ref().unwrap();
    let service_path = unit_dir.join(systemd::SYSTEMD_SERVICE_NAME);
    let timer_path = unit_dir.join(systemd::SYSTEMD_TIMER_NAME);
    let wants_link = unit_dir
        .join("timers.target.wants")
        .join(systemd::SYSTEMD_TIMER_NAME);

    let fresh_runner = TransactionalMockRunner::systemd_only();
    fresh_runner.fail_save_config_on(rt_fresh.paths.config_file.clone(), |prog, args| {
        prog == "systemctl" && args == ["--user", "enable", "--now", systemd::SYSTEMD_TIMER_NAME]
    });

    let mut cfg = ScheduleConfig::default_at(now);
    cfg.enabled = true;
    cfg.frequency = ScheduleFrequency::Weekly;
    cfg.weekday = Weekday::Mon;
    let err = save_and_apply(&rt_fresh, &fresh_runner, cfg)
        .expect_err("save_config failure must return an error");
    assert!(matches!(err, CleanerError::Io { .. }));
    assert!(!service_path.exists());
    assert!(!timer_path.exists());
    assert!(fs::symlink_metadata(&wants_link).is_err());
    let cmds = fresh_runner.recorded_commands();
    let disable_idx = cmds
        .iter()
        .position(|(p, a)| {
            p == "systemctl" && a == &["--user", "disable", "--now", systemd::SYSTEMD_TIMER_NAME]
        })
        .expect("rollback must call systemctl --user disable --now");
    let reload_idx = cmds
        .iter()
        .rposition(|(p, a)| p == "systemctl" && a == &["--user", "daemon-reload"])
        .expect("rollback must call systemctl --user daemon-reload");
    assert!(disable_idx < reload_idx);

    // 2. Existing enabled Daily schedule: save_config failure restores unit files, symlink, and
    //    re-enables the prior timer
    let tmp_upd = tempfile::tempdir().unwrap();
    let host_upd = HostPaths::for_home(HostPlatform::Linux, tmp_upd.path().to_path_buf());
    let rt_upd = ScheduleRuntime::for_test(
        HostCapabilities::linux(LinuxDistro::Other),
        host_upd,
        PathBuf::from("/usr/bin/bit-janitor"),
    )
    .unwrap()
    .with_systemd_runtime(true)
    .with_now(now);

    let upd_unit_dir = rt_upd.paths.systemd_user_dir.as_ref().unwrap();
    let upd_service = upd_unit_dir.join(systemd::SYSTEMD_SERVICE_NAME);
    let upd_timer = upd_unit_dir.join(systemd::SYSTEMD_TIMER_NAME);
    let upd_wants_dir = upd_unit_dir.join("timers.target.wants");
    let upd_wants_link = upd_wants_dir.join(systemd::SYSTEMD_TIMER_NAME);

    let upd_runner = TransactionalMockRunner::systemd_only();
    let mut daily = ScheduleConfig::default_at(now);
    daily.enabled = true;
    daily.frequency = ScheduleFrequency::Daily;
    daily.time = TimeOfDay::new(3, 0).unwrap();
    save_and_apply(&rt_upd, &upd_runner, daily.clone()).unwrap();
    fs::create_dir_all(&upd_wants_dir).unwrap();
    symlink(&upd_timer, &upd_wants_link).unwrap();
    let prior_service = fs::read_to_string(&upd_service).unwrap();
    let prior_timer = fs::read_to_string(&upd_timer).unwrap();

    upd_runner.clear_recorded();
    upd_runner.fail_save_config_on(rt_upd.paths.config_file.clone(), |prog, args| {
        prog == "systemctl" && args == ["--user", "enable", "--now", systemd::SYSTEMD_TIMER_NAME]
    });

    let mut weekly = daily;
    weekly.frequency = ScheduleFrequency::Weekly;
    weekly.weekday = Weekday::Fri;
    weekly.time = TimeOfDay::new(6, 0).unwrap();
    let err_upd = save_and_apply(&rt_upd, &upd_runner, weekly)
        .expect_err("save_config failure on update must return an error");
    assert!(matches!(err_upd, CleanerError::Io { .. }));
    assert_eq!(fs::read_to_string(&upd_service).unwrap(), prior_service);
    assert_eq!(fs::read_to_string(&upd_timer).unwrap(), prior_timer);
    assert_eq!(fs::read_link(&upd_wants_link).unwrap(), upd_timer);

    let upd_cmds = upd_runner.recorded_commands();
    let first_enable = upd_cmds
        .iter()
        .position(|(p, a)| {
            p == "systemctl" && a == &["--user", "enable", "--now", systemd::SYSTEMD_TIMER_NAME]
        })
        .expect("initial enable --now");
    let rollback_cmds = &upd_cmds[(first_enable + 1)..];
    let rb_reload = rollback_cmds
        .iter()
        .position(|(p, a)| p == "systemctl" && a == &["--user", "daemon-reload"])
        .expect("rollback daemon-reload");
    let rb_enable = rollback_cmds
        .iter()
        .position(|(p, a)| {
            p == "systemctl" && a == &["--user", "enable", "--now", systemd::SYSTEMD_TIMER_NAME]
        })
        .expect("rollback enable --now");
    assert!(rb_reload < rb_enable);
}

#[test]
fn save_and_apply_rolls_back_cron_and_stale_systemd_when_save_config_fails() {
    let now = local_dt(2026, 12, 29, 14, 0);

    // 1. Fresh cron install with no prior crontab: save_config failure runs `crontab -r`
    let tmp_fresh = tempfile::tempdir().unwrap();
    let host_fresh = HostPaths::for_home(HostPlatform::Linux, tmp_fresh.path().to_path_buf());
    let rt_fresh = ScheduleRuntime::for_test(
        HostCapabilities::linux(LinuxDistro::Other),
        host_fresh,
        PathBuf::from("/usr/bin/bit-janitor"),
    )
    .unwrap()
    .with_now(now);

    let fresh_runner = TransactionalMockRunner::cron_only(None);
    fresh_runner.fail_save_config_on(rt_fresh.paths.config_file.clone(), |prog, args| {
        prog == "crontab" && args.len() == 1 && args[0] != "-l" && args[0] != "-r"
    });

    let mut cfg = ScheduleConfig::default_at(now);
    cfg.enabled = true;
    cfg.frequency = ScheduleFrequency::Daily;
    let err = save_and_apply(&rt_fresh, &fresh_runner, cfg.clone())
        .expect_err("save_config failure must return an error");
    assert!(matches!(err, CleanerError::Io { .. }));
    assert_eq!(fresh_runner.current_crontab(), None);
    assert!(
        fresh_runner
            .recorded_commands()
            .iter()
            .any(|(p, a)| p == "crontab" && a == &["-r"])
    );

    // 2. Existing user crontab + stale systemd unit files & symlink: save_config failure restores
    //    both the stale systemd files/symlink and the original user crontab
    let tmp_switch = tempfile::tempdir().unwrap();
    let host_switch = HostPaths::for_home(HostPlatform::Linux, tmp_switch.path().to_path_buf());
    let rt_switch = ScheduleRuntime::for_test(
        HostCapabilities::linux(LinuxDistro::Other),
        host_switch,
        PathBuf::from("/usr/bin/bit-janitor"),
    )
    .unwrap()
    .with_now(now);

    let unit_dir = rt_switch.paths.systemd_user_dir.as_ref().unwrap();
    let service_path = unit_dir.join(systemd::SYSTEMD_SERVICE_NAME);
    let timer_path = unit_dir.join(systemd::SYSTEMD_TIMER_NAME);
    let wants_dir = unit_dir.join("timers.target.wants");
    fs::create_dir_all(&wants_dir).unwrap();
    fs::write(&service_path, "stale-service-body").unwrap();
    fs::write(&timer_path, "stale-timer-body").unwrap();
    let wants_link = wants_dir.join(systemd::SYSTEMD_TIMER_NAME);
    if wants_link.symlink_metadata().is_ok() {
        fs::remove_file(&wants_link).unwrap();
    }
    symlink(&timer_path, &wants_link).unwrap();

    let existing_job = "0 1 * * * /usr/local/bin/backup.sh\n";
    let switch_runner = TransactionalMockRunner::cron_only(Some(existing_job));
    switch_runner.fail_save_config_on(rt_switch.paths.config_file.clone(), |prog, args| {
        prog == "crontab" && args.len() == 1 && args[0] != "-l" && args[0] != "-r"
    });

    let err_switch = save_and_apply(&rt_switch, &switch_runner, cfg)
        .expect_err("save_config failure must return an error");
    assert!(matches!(err_switch, CleanerError::Io { .. }));
    assert_eq!(
        switch_runner.current_crontab().as_deref(),
        Some(existing_job)
    );
    assert_eq!(
        fs::read_to_string(&service_path).unwrap(),
        "stale-service-body"
    );
    assert_eq!(fs::read_to_string(&timer_path).unwrap(), "stale-timer-body");
    assert_eq!(fs::read_link(&wants_link).unwrap(), timer_path);
}

#[test]
fn disable_rolls_back_systemd_and_cron_when_save_config_fails() {
    let now = local_dt(2026, 12, 29, 14, 0);

    // 1. Enabled systemd with wants symlink: save_config failure restores units, symlink, and
    //    re-enables timer
    let tmp_sys = tempfile::tempdir().unwrap();
    let host_sys = HostPaths::for_home(HostPlatform::Linux, tmp_sys.path().to_path_buf());
    let rt_sys = ScheduleRuntime::for_test(
        HostCapabilities::linux(LinuxDistro::Other),
        host_sys,
        PathBuf::from("/usr/bin/bit-janitor"),
    )
    .unwrap()
    .with_systemd_runtime(true)
    .with_now(now);

    let unit_dir = rt_sys.paths.systemd_user_dir.as_ref().unwrap();
    let service_path = unit_dir.join(systemd::SYSTEMD_SERVICE_NAME);
    let timer_path = unit_dir.join(systemd::SYSTEMD_TIMER_NAME);
    let wants_dir = unit_dir.join("timers.target.wants");
    let wants_link = wants_dir.join(systemd::SYSTEMD_TIMER_NAME);

    let sys_runner = TransactionalMockRunner::systemd_only();
    let mut cfg = ScheduleConfig::default_at(now);
    cfg.enabled = true;
    cfg.frequency = ScheduleFrequency::Daily;
    cfg.time = TimeOfDay::new(3, 0).unwrap();
    save_and_apply(&rt_sys, &sys_runner, cfg.clone()).unwrap();
    fs::create_dir_all(&wants_dir).unwrap();
    symlink(&timer_path, &wants_link).unwrap();
    let prior_service = fs::read_to_string(&service_path).unwrap();
    let prior_timer = fs::read_to_string(&timer_path).unwrap();

    sys_runner.clear_recorded();
    sys_runner.fail_save_config_on(rt_sys.paths.config_file.clone(), |prog, args| {
        prog == "systemctl" && args == ["--user", "daemon-reload"]
    });

    let err_sys =
        disable(&rt_sys, &sys_runner).expect_err("save_config failure on disable must fail");
    assert!(matches!(err_sys, CleanerError::Io { .. }));
    assert_eq!(fs::read_to_string(&service_path).unwrap(), prior_service);
    assert_eq!(fs::read_to_string(&timer_path).unwrap(), prior_timer);
    assert_eq!(fs::read_link(&wants_link).unwrap(), timer_path);

    let sys_cmds = sys_runner.recorded_commands();
    let first_reload = sys_cmds
        .iter()
        .position(|(p, a)| p == "systemctl" && a == &["--user", "daemon-reload"])
        .expect("disable daemon-reload");
    let rollback_cmds = &sys_cmds[(first_reload + 1)..];
    let rb_reload = rollback_cmds
        .iter()
        .position(|(p, a)| p == "systemctl" && a == &["--user", "daemon-reload"])
        .expect("rollback daemon-reload");
    let rb_enable = rollback_cmds
        .iter()
        .position(|(p, a)| {
            p == "systemctl" && a == &["--user", "enable", "--now", systemd::SYSTEMD_TIMER_NAME]
        })
        .expect("rollback enable --now");
    assert!(rb_reload < rb_enable);

    // 2. Sole managed cron block: save_config failure reinstalls the original crontab
    let tmp_cron = tempfile::tempdir().unwrap();
    let host_cron = HostPaths::for_home(HostPlatform::Linux, tmp_cron.path().to_path_buf());
    let rt_cron = ScheduleRuntime::for_test(
        HostCapabilities::linux(LinuxDistro::Other),
        host_cron,
        PathBuf::from("/usr/bin/bit-janitor"),
    )
    .unwrap()
    .with_now(now);

    let cron_runner = TransactionalMockRunner::cron_only(None);
    save_and_apply(&rt_cron, &cron_runner, cfg).unwrap();
    let installed_crontab = cron_runner
        .current_crontab()
        .expect("managed crontab should be installed");
    assert!(cron::has_managed_cron_block(&installed_crontab));

    cron_runner.fail_save_config_on(rt_cron.paths.config_file.clone(), |prog, args| {
        prog == "crontab" && args == ["-r"]
    });

    let err_cron =
        disable(&rt_cron, &cron_runner).expect_err("save_config failure on cron disable must fail");
    assert!(matches!(err_cron, CleanerError::Io { .. }));
    assert_eq!(
        cron_runner.current_crontab().as_deref(),
        Some(installed_crontab.as_str())
    );
}

#[test]
fn happy_path_save_and_disable_issue_no_extra_scheduler_commands() {
    let now = local_dt(2026, 12, 29, 14, 0);

    // Systemd
    let tmp_sys = tempfile::tempdir().unwrap();
    let rt_sys = ScheduleRuntime::for_test(
        HostCapabilities::linux(LinuxDistro::Other),
        HostPaths::for_home(HostPlatform::Linux, tmp_sys.path().to_path_buf()),
        PathBuf::from("/usr/bin/bit-janitor"),
    )
    .unwrap()
    .with_systemd_runtime(true)
    .with_now(now);
    let sys_runner = TransactionalMockRunner::systemd_only();
    let mut cfg = ScheduleConfig::default_at(now);
    cfg.enabled = true;
    save_and_apply(&rt_sys, &sys_runner, cfg.clone()).unwrap();
    assert_eq!(
        sys_runner.recorded_commands(),
        vec![
            (
                "systemctl".to_string(),
                vec!["--user".to_string(), "show-environment".to_string()],
            ),
            (
                "systemctl".to_string(),
                vec!["--user".to_string(), "daemon-reload".to_string()],
            ),
            (
                "systemctl".to_string(),
                vec![
                    "--user".to_string(),
                    "clean".to_string(),
                    "--what=state".to_string(),
                    systemd::SYSTEMD_TIMER_NAME.to_string(),
                ],
            ),
            (
                "systemctl".to_string(),
                vec![
                    "--user".to_string(),
                    "enable".to_string(),
                    "--now".to_string(),
                    systemd::SYSTEMD_TIMER_NAME.to_string(),
                ],
            ),
            (
                "systemctl".to_string(),
                vec![
                    "--user".to_string(),
                    "is-enabled".to_string(),
                    systemd::SYSTEMD_TIMER_NAME.to_string(),
                ],
            ),
            (
                "systemctl".to_string(),
                vec![
                    "--user".to_string(),
                    "is-active".to_string(),
                    systemd::SYSTEMD_TIMER_NAME.to_string(),
                ],
            ),
        ]
    );
    sys_runner.clear_recorded();
    disable(&rt_sys, &sys_runner).unwrap();
    assert_eq!(
        sys_runner.recorded_commands(),
        vec![
            (
                "systemctl".to_string(),
                vec!["--user".to_string(), "show-environment".to_string()],
            ),
            (
                "systemctl".to_string(),
                vec![
                    "--user".to_string(),
                    "is-active".to_string(),
                    systemd::SYSTEMD_TIMER_NAME.to_string(),
                ],
            ),
            (
                "systemctl".to_string(),
                vec![
                    "--user".to_string(),
                    "disable".to_string(),
                    "--now".to_string(),
                    systemd::SYSTEMD_TIMER_NAME.to_string(),
                ],
            ),
            (
                "systemctl".to_string(),
                vec![
                    "--user".to_string(),
                    "clean".to_string(),
                    "--what=state".to_string(),
                    systemd::SYSTEMD_TIMER_NAME.to_string(),
                ],
            ),
            (
                "systemctl".to_string(),
                vec!["--user".to_string(), "daemon-reload".to_string()],
            ),
        ]
    );

    // Cron
    let tmp_cron = tempfile::tempdir().unwrap();
    let rt_cron = ScheduleRuntime::for_test(
        HostCapabilities::linux(LinuxDistro::Other),
        HostPaths::for_home(HostPlatform::Linux, tmp_cron.path().to_path_buf()),
        PathBuf::from("/usr/bin/bit-janitor"),
    )
    .unwrap()
    .with_now(now);
    let cron_runner = TransactionalMockRunner::cron_only(None);
    save_and_apply(&rt_cron, &cron_runner, cfg.clone()).unwrap();
    let cron_save_cmds = cron_runner.recorded_commands();
    assert_eq!(cron_save_cmds.len(), 3);
    assert_eq!(
        cron_save_cmds[0],
        ("crontab".to_string(), vec!["-l".to_string()])
    );
    assert_eq!(cron_save_cmds[1].0, "crontab");
    assert_eq!(cron_save_cmds[1].1.len(), 1);
    assert_eq!(
        cron_save_cmds[2],
        ("crontab".to_string(), vec!["-l".to_string()])
    );
    cron_runner.clear_recorded();
    disable(&rt_cron, &cron_runner).unwrap();
    assert_eq!(
        cron_runner.recorded_commands(),
        vec![
            ("crontab".to_string(), vec!["-l".to_string()]),
            ("crontab".to_string(), vec!["-r".to_string()]),
            ("crontab".to_string(), vec!["-l".to_string()]),
        ]
    );

    // Launchd
    let tmp_mac = tempfile::tempdir().unwrap();
    let rt_mac = ScheduleRuntime::for_test(
        HostCapabilities::macos(),
        HostPaths::for_home(HostPlatform::MacOs, tmp_mac.path().to_path_buf()),
        PathBuf::from("/opt/homebrew/bin/bit-janitor"),
    )
    .unwrap()
    .with_uid(501)
    .with_now(now);
    let mac_runner = TransactionalMockRunner::launchd_only();
    let plist_str = rt_mac
        .paths
        .launch_agents_dir
        .as_ref()
        .unwrap()
        .join(launchd::LAUNCHD_PLIST_NAME)
        .to_string_lossy()
        .into_owned();
    let service = format!("gui/501/{}", launchd::LAUNCHD_LABEL);
    save_and_apply(&rt_mac, &mac_runner, cfg).unwrap();
    assert_eq!(
        mac_runner.recorded_commands(),
        vec![
            (
                "launchctl".to_string(),
                vec!["bootout".to_string(), service.clone()],
            ),
            (
                "launchctl".to_string(),
                vec!["bootstrap".to_string(), "gui/501".to_string(), plist_str],
            ),
            (
                "launchctl".to_string(),
                vec!["print".to_string(), service.clone()],
            ),
        ]
    );
    mac_runner.clear_recorded();
    disable(&rt_mac, &mac_runner).unwrap();
    assert_eq!(
        mac_runner.recorded_commands(),
        vec![(
            "launchctl".to_string(),
            vec!["bootout".to_string(), service]
        )]
    );
}

enum RollbackFault {
    NonZero { status_code: i32, stderr: String },
    Error(String),
}

struct RollbackFailureMockRunner {
    inner: TransactionalMockRunner,
    armed: Arc<AtomicBool>,
    match_cmd: CommandMatcher,
    fault: RollbackFault,
}

impl RollbackFailureMockRunner {
    fn new(
        inner: TransactionalMockRunner,
        match_cmd: impl Fn(&str, &[&str]) -> bool + Send + Sync + 'static,
        fault: RollbackFault,
    ) -> Self {
        Self {
            inner,
            armed: Arc::new(AtomicBool::new(false)),
            match_cmd: Box::new(match_cmd),
            fault,
        }
    }

    fn fail_save_config_and_arm_on(
        &self,
        config_file: PathBuf,
        matcher: impl Fn(&str, &[&str]) -> bool + Send + Sync + 'static,
    ) {
        let armed = Arc::clone(&self.armed);
        *self.inner.trigger.lock().unwrap() = Some((
            Box::new(matcher),
            Box::new(move || {
                if config_file.is_file() {
                    fs::remove_file(&config_file).unwrap();
                }
                fs::create_dir_all(&config_file).unwrap();
                armed.store(true, Ordering::SeqCst);
            }),
        ));
    }
}

impl CommandRunner for RollbackFailureMockRunner {
    fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutput> {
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

    fn run_allow_nonzero(&self, program: &str, args: &[&str]) -> Result<CommandOutput> {
        if self.armed.load(Ordering::SeqCst) && (self.match_cmd)(program, args) {
            self.inner.recorded.lock().unwrap().push((
                program.to_string(),
                args.iter().map(|s| (*s).to_string()).collect(),
            ));
            return match &self.fault {
                RollbackFault::NonZero {
                    status_code,
                    stderr,
                } => Ok(CommandOutput {
                    status_code: *status_code,
                    stdout: String::new(),
                    stderr: stderr.clone(),
                }),
                RollbackFault::Error(msg) => Err(CleanerError::CommandFailed {
                    program: program.to_string(),
                    args: args.iter().map(|s| (*s).to_string()).collect(),
                    status: None,
                    stderr: msg.clone(),
                }),
            };
        }
        self.inner.run_allow_nonzero(program, args)
    }

    fn run_privileged_tasks(&self, tasks: &[PrivilegedTask]) -> Result<Vec<PrivilegedTaskOutcome>> {
        self.inner.run_privileged_tasks(tasks)
    }

    fn command_exists(&self, program: &str) -> bool {
        self.inner.command_exists(program)
    }
}

#[test]
fn rollback_failures_are_wrapped_with_primary_config_error() {
    let now = local_dt(2026, 12, 29, 14, 0);

    // 1. save_and_apply on systemd: daemon-reload exits nonzero during rollback
    let tmp_sys = tempfile::tempdir().unwrap();
    let rt_sys = ScheduleRuntime::for_test(
        HostCapabilities::linux(LinuxDistro::Other),
        HostPaths::for_home(HostPlatform::Linux, tmp_sys.path().to_path_buf()),
        PathBuf::from("/usr/bin/bit-janitor"),
    )
    .unwrap()
    .with_systemd_runtime(true)
    .with_now(now);
    let unit_dir = rt_sys.paths.systemd_user_dir.as_ref().unwrap();
    let service_path = unit_dir.join(systemd::SYSTEMD_SERVICE_NAME);
    let timer_path = unit_dir.join(systemd::SYSTEMD_TIMER_NAME);

    let sys_runner = RollbackFailureMockRunner::new(
        TransactionalMockRunner::systemd_only(),
        |prog, args| prog == "systemctl" && args == ["--user", "daemon-reload"],
        RollbackFault::NonZero {
            status_code: 1,
            stderr: "bus disconnected".to_string(),
        },
    );
    sys_runner.fail_save_config_and_arm_on(rt_sys.paths.config_file.clone(), |prog, args| {
        prog == "systemctl" && args == ["--user", "enable", "--now", systemd::SYSTEMD_TIMER_NAME]
    });

    let mut cfg = ScheduleConfig::default_at(now);
    cfg.enabled = true;
    cfg.frequency = ScheduleFrequency::Daily;
    let err_sys = save_and_apply(&rt_sys, &sys_runner, cfg.clone())
        .expect_err("failed config save with failed rollback must return RollbackFailed");
    let rendered_sys = err_sys.to_string();
    assert!(matches!(
        err_sys,
        CleanerError::RollbackFailed {
            ref primary,
            ref rollback_errors,
        } if matches!(primary.as_ref(), CleanerError::Io { .. })
            && rollback_errors
                .iter()
                .any(|e| e.contains("daemon-reload") && e.contains("bus disconnected"))
    ));
    assert!(rendered_sys.contains(&rt_sys.paths.config_file.display().to_string()));
    assert!(rendered_sys.contains("rollback also failed:"));
    assert!(rendered_sys.contains("bus disconnected"));
    assert!(!service_path.exists());
    assert!(!timer_path.exists());

    // 2. disable on systemd: daemon-reload returns Err during rollback; enable --now still runs
    let tmp_dis = tempfile::tempdir().unwrap();
    let rt_dis = ScheduleRuntime::for_test(
        HostCapabilities::linux(LinuxDistro::Other),
        HostPaths::for_home(HostPlatform::Linux, tmp_dis.path().to_path_buf()),
        PathBuf::from("/usr/bin/bit-janitor"),
    )
    .unwrap()
    .with_systemd_runtime(true)
    .with_now(now);
    let dis_unit_dir = rt_dis.paths.systemd_user_dir.as_ref().unwrap();
    let dis_timer = dis_unit_dir.join(systemd::SYSTEMD_TIMER_NAME);
    let dis_wants_dir = dis_unit_dir.join("timers.target.wants");
    let dis_wants_link = dis_wants_dir.join(systemd::SYSTEMD_TIMER_NAME);

    let dis_runner = RollbackFailureMockRunner::new(
        TransactionalMockRunner::systemd_only(),
        |prog, args| prog == "systemctl" && args == ["--user", "daemon-reload"],
        RollbackFault::Error("systemctl crashed".to_string()),
    );
    save_and_apply(&rt_dis, &dis_runner.inner, cfg.clone()).unwrap();
    fs::create_dir_all(&dis_wants_dir).unwrap();
    symlink(&dis_timer, &dis_wants_link).unwrap();
    dis_runner.inner.clear_recorded();
    dis_runner.fail_save_config_and_arm_on(rt_dis.paths.config_file.clone(), |prog, args| {
        prog == "systemctl" && args == ["--user", "daemon-reload"]
    });

    let err_dis = disable(&rt_dis, &dis_runner)
        .expect_err("failed disable config save with failed rollback must return RollbackFailed");
    let rendered_dis = err_dis.to_string();
    assert!(matches!(
        err_dis,
        CleanerError::RollbackFailed {
            ref primary,
            ref rollback_errors,
        } if matches!(primary.as_ref(), CleanerError::Io { .. })
            && rollback_errors
                .iter()
                .any(|e| e.contains("daemon-reload") && e.contains("systemctl crashed"))
    ));
    assert!(rendered_dis.contains(&rt_dis.paths.config_file.display().to_string()));
    assert!(rendered_dis.contains("systemctl crashed"));
    let dis_cmds = dis_runner.inner.recorded_commands();
    let first_reload = dis_cmds
        .iter()
        .position(|(p, a)| p == "systemctl" && a == &["--user", "daemon-reload"])
        .expect("disable daemon-reload");
    let rb_cmds = &dis_cmds[(first_reload + 1)..];
    assert!(
        rb_cmds
            .iter()
            .any(|(p, a)| p == "systemctl" && a == &["--user", "daemon-reload"])
    );
    assert!(rb_cmds.iter().any(|(p, a)| {
        p == "systemctl" && a == &["--user", "enable", "--now", systemd::SYSTEMD_TIMER_NAME]
    }));

    // 3. save_and_apply on launchd: bootstrap exits nonzero during rollback after plist restore
    let tmp_mac = tempfile::tempdir().unwrap();
    let rt_mac = ScheduleRuntime::for_test(
        HostCapabilities::macos(),
        HostPaths::for_home(HostPlatform::MacOs, tmp_mac.path().to_path_buf()),
        PathBuf::from("/opt/homebrew/bin/bit-janitor"),
    )
    .unwrap()
    .with_uid(501)
    .with_now(now);
    let plist_path = rt_mac
        .paths
        .launch_agents_dir
        .as_ref()
        .unwrap()
        .join(launchd::LAUNCHD_PLIST_NAME);

    let mac_runner = RollbackFailureMockRunner::new(
        TransactionalMockRunner::launchd_only(),
        |prog, args| prog == "launchctl" && args.first() == Some(&"bootstrap"),
        RollbackFault::NonZero {
            status_code: 5,
            stderr: "Input/output error".to_string(),
        },
    );
    save_and_apply(&rt_mac, &mac_runner.inner, cfg.clone()).unwrap();
    let prior_plist = fs::read_to_string(&plist_path).unwrap();
    mac_runner.fail_save_config_and_arm_on(rt_mac.paths.config_file.clone(), |prog, args| {
        prog == "launchctl" && args.first() == Some(&"bootstrap")
    });

    let mut weekly = cfg.clone();
    weekly.frequency = ScheduleFrequency::Weekly;
    weekly.weekday = Weekday::Thu;
    let err_mac = save_and_apply(&rt_mac, &mac_runner, weekly)
        .expect_err("failed launchd config save with failed rollback must return RollbackFailed");
    let rendered_mac = err_mac.to_string();
    assert!(matches!(
        err_mac,
        CleanerError::RollbackFailed {
            ref primary,
            ref rollback_errors,
        } if matches!(primary.as_ref(), CleanerError::Io { .. })
            && rollback_errors
                .iter()
                .any(|e| e.contains("bootstrap") && e.contains("Input/output error"))
    ));
    assert!(rendered_mac.contains(&rt_mac.paths.config_file.display().to_string()));
    assert!(rendered_mac.contains("Input/output error"));
    assert_eq!(fs::read_to_string(&plist_path).unwrap(), prior_plist);

    // 4. launchd rollback tolerates idempotent bootout exit 3 (not loaded) on fresh install
    let tmp_mac_fresh = tempfile::tempdir().unwrap();
    let rt_mac_fresh = ScheduleRuntime::for_test(
        HostCapabilities::macos(),
        HostPaths::for_home(HostPlatform::MacOs, tmp_mac_fresh.path().to_path_buf()),
        PathBuf::from("/opt/homebrew/bin/bit-janitor"),
    )
    .unwrap()
    .with_uid(501)
    .with_now(now);
    let fresh_plist_path = rt_mac_fresh
        .paths
        .launch_agents_dir
        .as_ref()
        .unwrap()
        .join(launchd::LAUNCHD_PLIST_NAME);
    let mac_fresh_runner = RollbackFailureMockRunner::new(
        TransactionalMockRunner::launchd_only(),
        |prog, args| prog == "launchctl" && args.first() == Some(&"bootout"),
        RollbackFault::NonZero {
            status_code: 3,
            stderr: "No such process".to_string(),
        },
    );
    mac_fresh_runner
        .fail_save_config_and_arm_on(rt_mac_fresh.paths.config_file.clone(), |prog, args| {
            prog == "launchctl" && args.first() == Some(&"bootstrap")
        });
    let err_mac_fresh = save_and_apply(&rt_mac_fresh, &mac_fresh_runner, cfg)
        .expect_err("failed config save must return original Io error");
    assert!(matches!(err_mac_fresh, CleanerError::Io { .. }));
    assert!(!fresh_plist_path.exists());
}

#[test]
fn systemd_rollback_restores_enablement_and_activity_independently() {
    let now = local_dt(2026, 12, 29, 14, 0);

    // 1. Enabled-but-inactive timer: rollback on disable runs `enable` + `stop`, never
    //    `enable --now` or `start`.
    let tmp_en_inact = tempfile::tempdir().unwrap();
    let rt_en_inact = ScheduleRuntime::for_test(
        HostCapabilities::linux(LinuxDistro::Other),
        HostPaths::for_home(HostPlatform::Linux, tmp_en_inact.path().to_path_buf()),
        PathBuf::from("/usr/bin/bit-janitor"),
    )
    .unwrap()
    .with_systemd_runtime(true)
    .with_now(now);

    let unit_dir_1 = rt_en_inact.paths.systemd_user_dir.as_ref().unwrap();
    let service_1 = unit_dir_1.join(systemd::SYSTEMD_SERVICE_NAME);
    let timer_1 = unit_dir_1.join(systemd::SYSTEMD_TIMER_NAME);
    let wants_dir_1 = unit_dir_1.join("timers.target.wants");
    let wants_link_1 = wants_dir_1.join(systemd::SYSTEMD_TIMER_NAME);

    let runner_1 = TransactionalMockRunner::systemd_only();
    let mut cfg = ScheduleConfig::default_at(now);
    cfg.enabled = true;
    cfg.frequency = ScheduleFrequency::Daily;
    cfg.time = TimeOfDay::new(3, 0).unwrap();
    save_and_apply(&rt_en_inact, &runner_1, cfg.clone()).unwrap();
    fs::create_dir_all(&wants_dir_1).unwrap();
    symlink(&timer_1, &wants_link_1).unwrap();
    let prior_service_1 = fs::read_to_string(&service_1).unwrap();
    let prior_timer_1 = fs::read_to_string(&timer_1).unwrap();

    runner_1.set_systemd_active("inactive\n");
    runner_1.clear_recorded();
    runner_1.fail_save_config_on(rt_en_inact.paths.config_file.clone(), |prog, args| {
        prog == "systemctl" && args == ["--user", "daemon-reload"]
    });

    let err_1 = disable(&rt_en_inact, &runner_1)
        .expect_err("save_config failure on disable must return an error");
    assert!(matches!(err_1, CleanerError::Io { .. }));
    assert_eq!(fs::read_to_string(&service_1).unwrap(), prior_service_1);
    assert_eq!(fs::read_to_string(&timer_1).unwrap(), prior_timer_1);
    assert_eq!(fs::read_link(&wants_link_1).unwrap(), timer_1);

    let cmds_1 = runner_1.recorded_commands();
    let first_reload_1 = cmds_1
        .iter()
        .position(|(p, a)| p == "systemctl" && a == &["--user", "daemon-reload"])
        .expect("disable daemon-reload");
    let rb_cmds_1 = &cmds_1[(first_reload_1 + 1)..];
    let rb_reload_1 = rb_cmds_1
        .iter()
        .position(|(p, a)| p == "systemctl" && a == &["--user", "daemon-reload"])
        .expect("rollback daemon-reload");
    let rb_enable_1 = rb_cmds_1
        .iter()
        .position(|(p, a)| {
            p == "systemctl" && a == &["--user", "enable", systemd::SYSTEMD_TIMER_NAME]
        })
        .expect("rollback enable");
    let rb_stop_1 = rb_cmds_1
        .iter()
        .position(|(p, a)| {
            p == "systemctl" && a == &["--user", "stop", systemd::SYSTEMD_TIMER_NAME]
        })
        .expect("rollback stop");
    assert!(rb_reload_1 < rb_enable_1);
    assert!(rb_reload_1 < rb_stop_1);
    assert!(
        !rb_cmds_1.iter().any(|(p, a)| {
            p == "systemctl" && a == &["--user", "enable", "--now", systemd::SYSTEMD_TIMER_NAME]
        }),
        "rollback of enabled-but-inactive timer must never run enable --now: {rb_cmds_1:?}"
    );
    assert!(
        !rb_cmds_1.iter().any(|(p, a)| {
            p == "systemctl" && a == &["--user", "start", systemd::SYSTEMD_TIMER_NAME]
        }),
        "rollback of enabled-but-inactive timer must never run start: {rb_cmds_1:?}"
    );

    // 2. Disabled-but-active timer: rollback on non-cadence save_and_apply (reset_timer_state = false)
    //    captures activity beforehand and runs `disable` + `start`, never `enable` or `enable --now`.
    let tmp_dis_act = tempfile::tempdir().unwrap();
    let rt_dis_act = ScheduleRuntime::for_test(
        HostCapabilities::linux(LinuxDistro::Other),
        HostPaths::for_home(HostPlatform::Linux, tmp_dis_act.path().to_path_buf()),
        PathBuf::from("/usr/bin/bit-janitor"),
    )
    .unwrap()
    .with_systemd_runtime(true)
    .with_now(now);

    let unit_dir_2 = rt_dis_act.paths.systemd_user_dir.as_ref().unwrap();
    let service_2 = unit_dir_2.join(systemd::SYSTEMD_SERVICE_NAME);
    let timer_2 = unit_dir_2.join(systemd::SYSTEMD_TIMER_NAME);
    let wants_link_2 = unit_dir_2
        .join("timers.target.wants")
        .join(systemd::SYSTEMD_TIMER_NAME);

    let runner_2 = TransactionalMockRunner::systemd_only();
    save_and_apply(&rt_dis_act, &runner_2, cfg.clone()).unwrap();
    let prior_service_2 = fs::read_to_string(&service_2).unwrap();
    let prior_timer_2 = fs::read_to_string(&timer_2).unwrap();
    assert!(fs::symlink_metadata(&wants_link_2).is_err());

    runner_2.clear_recorded();
    runner_2.fail_save_config_on(rt_dis_act.paths.config_file.clone(), |prog, args| {
        prog == "systemctl" && args == ["--user", "enable", "--now", systemd::SYSTEMD_TIMER_NAME]
    });

    let mut excl_cfg = cfg.clone();
    excl_cfg.excluded_modules = vec!["trash".to_string()];
    let err_2 = save_and_apply(&rt_dis_act, &runner_2, excl_cfg)
        .expect_err("save_config failure on non-cadence update must return an error");
    assert!(matches!(err_2, CleanerError::Io { .. }));
    assert_eq!(fs::read_to_string(&service_2).unwrap(), prior_service_2);
    assert_eq!(fs::read_to_string(&timer_2).unwrap(), prior_timer_2);
    assert!(fs::symlink_metadata(&wants_link_2).is_err());

    let cmds_2 = runner_2.recorded_commands();
    let first_enable_2 = cmds_2
        .iter()
        .position(|(p, a)| {
            p == "systemctl" && a == &["--user", "enable", "--now", systemd::SYSTEMD_TIMER_NAME]
        })
        .expect("apply enable --now");
    let pre_apply_cmds_2 = &cmds_2[..first_enable_2];
    assert!(
        pre_apply_cmds_2.iter().any(|(p, a)| {
            p == "systemctl" && a == &["--user", "is-active", systemd::SYSTEMD_TIMER_NAME]
        }),
        "apply_with_rollback must query is-active even when reset_timer_state is false"
    );
    let rb_cmds_2 = &cmds_2[(first_enable_2 + 1)..];
    let rb_reload_2 = rb_cmds_2
        .iter()
        .position(|(p, a)| p == "systemctl" && a == &["--user", "daemon-reload"])
        .expect("rollback daemon-reload");
    let rb_disable_2 = rb_cmds_2
        .iter()
        .position(|(p, a)| {
            p == "systemctl" && a == &["--user", "disable", systemd::SYSTEMD_TIMER_NAME]
        })
        .expect("rollback disable");
    let rb_start_2 = rb_cmds_2
        .iter()
        .position(|(p, a)| {
            p == "systemctl" && a == &["--user", "start", systemd::SYSTEMD_TIMER_NAME]
        })
        .expect("rollback start");
    assert!(rb_reload_2 < rb_disable_2);
    assert!(rb_reload_2 < rb_start_2);
    assert!(
        !rb_cmds_2.iter().any(|(p, a)| {
            p == "systemctl"
                && (a == &["--user", "enable", systemd::SYSTEMD_TIMER_NAME]
                    || a == &["--user", "enable", "--now", systemd::SYSTEMD_TIMER_NAME])
        }),
        "rollback of disabled-but-active timer must never run enable: {rb_cmds_2:?}"
    );

    // 3. Enabled-and-active timer: rollback on disable runs `enable --now`.
    let tmp_en_act = tempfile::tempdir().unwrap();
    let rt_en_act = ScheduleRuntime::for_test(
        HostCapabilities::linux(LinuxDistro::Other),
        HostPaths::for_home(HostPlatform::Linux, tmp_en_act.path().to_path_buf()),
        PathBuf::from("/usr/bin/bit-janitor"),
    )
    .unwrap()
    .with_systemd_runtime(true)
    .with_now(now);

    let unit_dir_3 = rt_en_act.paths.systemd_user_dir.as_ref().unwrap();
    let service_3 = unit_dir_3.join(systemd::SYSTEMD_SERVICE_NAME);
    let timer_3 = unit_dir_3.join(systemd::SYSTEMD_TIMER_NAME);
    let wants_dir_3 = unit_dir_3.join("timers.target.wants");
    let wants_link_3 = wants_dir_3.join(systemd::SYSTEMD_TIMER_NAME);

    let runner_3 = TransactionalMockRunner::systemd_only();
    save_and_apply(&rt_en_act, &runner_3, cfg).unwrap();
    fs::create_dir_all(&wants_dir_3).unwrap();
    symlink(&timer_3, &wants_link_3).unwrap();
    let prior_service_3 = fs::read_to_string(&service_3).unwrap();
    let prior_timer_3 = fs::read_to_string(&timer_3).unwrap();

    runner_3.clear_recorded();
    runner_3.fail_save_config_on(rt_en_act.paths.config_file.clone(), |prog, args| {
        prog == "systemctl" && args == ["--user", "daemon-reload"]
    });

    let err_3 = disable(&rt_en_act, &runner_3)
        .expect_err("save_config failure on disable must return an error");
    assert!(matches!(err_3, CleanerError::Io { .. }));
    assert_eq!(fs::read_to_string(&service_3).unwrap(), prior_service_3);
    assert_eq!(fs::read_to_string(&timer_3).unwrap(), prior_timer_3);
    assert_eq!(fs::read_link(&wants_link_3).unwrap(), timer_3);

    let cmds_3 = runner_3.recorded_commands();
    let first_reload_3 = cmds_3
        .iter()
        .position(|(p, a)| p == "systemctl" && a == &["--user", "daemon-reload"])
        .expect("disable daemon-reload");
    let rb_cmds_3 = &cmds_3[(first_reload_3 + 1)..];
    let rb_reload_3 = rb_cmds_3
        .iter()
        .position(|(p, a)| p == "systemctl" && a == &["--user", "daemon-reload"])
        .expect("rollback daemon-reload");
    let rb_enable_now_3 = rb_cmds_3
        .iter()
        .position(|(p, a)| {
            p == "systemctl" && a == &["--user", "enable", "--now", systemd::SYSTEMD_TIMER_NAME]
        })
        .expect("rollback enable --now");
    assert!(rb_reload_3 < rb_enable_now_3);
    assert!(
        !rb_cmds_3.iter().any(|(p, a)| {
            p == "systemctl"
                && (a == &["--user", "enable", systemd::SYSTEMD_TIMER_NAME]
                    || a == &["--user", "stop", systemd::SYSTEMD_TIMER_NAME]
                    || a == &["--user", "disable", systemd::SYSTEMD_TIMER_NAME]
                    || a == &["--user", "start", systemd::SYSTEMD_TIMER_NAME])
        }),
        "rollback of enabled-and-active timer should only run enable --now: {rb_cmds_3:?}"
    );
}

struct BootedSystemdCronFallbackRunner {
    has_systemctl: bool,
    disable_result: Option<(i32, String)>,
    crontab: Mutex<String>,
    recorded: Mutex<Vec<(String, Vec<String>)>>,
    watch_paths: Vec<PathBuf>,
    files_existed_on_disable: Mutex<Option<bool>>,
}

impl BootedSystemdCronFallbackRunner {
    fn new(
        has_systemctl: bool,
        disable_result: Option<(i32, String)>,
        initial_crontab: &str,
        watch_paths: Vec<PathBuf>,
    ) -> Self {
        Self {
            has_systemctl,
            disable_result,
            crontab: Mutex::new(initial_crontab.to_string()),
            recorded: Mutex::new(Vec::new()),
            watch_paths,
            files_existed_on_disable: Mutex::new(None),
        }
    }

    fn current_crontab(&self) -> String {
        self.crontab.lock().unwrap().clone()
    }

    fn recorded_commands(&self) -> Vec<(String, Vec<String>)> {
        self.recorded.lock().unwrap().clone()
    }

    fn clear_recorded(&self) {
        self.recorded.lock().unwrap().clear();
    }

    fn files_existed_on_disable(&self) -> Option<bool> {
        *self.files_existed_on_disable.lock().unwrap()
    }
}

impl CommandRunner for BootedSystemdCronFallbackRunner {
    fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutput> {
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

    fn run_allow_nonzero(&self, program: &str, args: &[&str]) -> Result<CommandOutput> {
        self.recorded.lock().unwrap().push((
            program.to_string(),
            args.iter().map(|s| (*s).to_string()).collect(),
        ));
        match program {
            "systemctl" => match args {
                ["--user", "show-environment"] => Ok(CommandOutput {
                    status_code: 1,
                    stdout: String::new(),
                    stderr: "Failed to connect to bus: No medium found".to_string(),
                }),
                ["--user", "is-active", systemd::SYSTEMD_TIMER_NAME] => {
                    Ok(CommandOutput::ok("active\n"))
                }
                ["--user", "disable", "--now", systemd::SYSTEMD_TIMER_NAME] => {
                    let all_exist = self
                        .watch_paths
                        .iter()
                        .all(|p| p.symlink_metadata().is_ok());
                    *self.files_existed_on_disable.lock().unwrap() = Some(all_exist);
                    match &self.disable_result {
                        Some((status_code, stderr)) => Ok(CommandOutput {
                            status_code: *status_code,
                            stdout: String::new(),
                            stderr: stderr.clone(),
                        }),
                        None => Ok(CommandOutput::ok("")),
                    }
                }
                ["--user", ..] => Ok(CommandOutput::ok("")),
                _ => Err(CleanerError::CommandNotFound {
                    program: program.to_string(),
                }),
            },
            "crontab" => match args {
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
            },
            _ => Err(CleanerError::CommandNotFound {
                program: program.to_string(),
            }),
        }
    }

    fn run_privileged_tasks(
        &self,
        _tasks: &[PrivilegedTask],
    ) -> Result<Vec<PrivilegedTaskOutcome>> {
        Ok(Vec::new())
    }

    fn command_exists(&self, program: &str) -> bool {
        match program {
            "systemctl" => self.has_systemctl,
            "crontab" => true,
            _ => false,
        }
    }
}

fn seed_managed_systemd_units(runtime: &ScheduleRuntime) -> (PathBuf, PathBuf, PathBuf) {
    let unit_dir = runtime.paths.systemd_user_dir.as_ref().unwrap();
    let service_path = unit_dir.join(systemd::SYSTEMD_SERVICE_NAME);
    let timer_path = unit_dir.join(systemd::SYSTEMD_TIMER_NAME);
    let wants_dir = unit_dir.join("timers.target.wants");
    fs::create_dir_all(&wants_dir).unwrap();
    fs::write(&service_path, "managed-service-body").unwrap();
    fs::write(&timer_path, "managed-timer-body").unwrap();
    let wants_link = wants_dir.join(systemd::SYSTEMD_TIMER_NAME);
    if wants_link.symlink_metadata().is_ok() {
        fs::remove_file(&wants_link).unwrap();
    }
    symlink(&timer_path, &wants_link).unwrap();
    (service_path, timer_path, wants_link)
}

#[test]
fn switching_to_cron_on_systemd_host_fails_and_rolls_back_when_disable_fails() {
    let tmp = tempfile::tempdir().unwrap();
    let host_paths = HostPaths::for_home(HostPlatform::Linux, tmp.path().to_path_buf());
    let now = local_dt(2026, 12, 29, 14, 0);
    let runtime = ScheduleRuntime::for_test(
        HostCapabilities::linux(LinuxDistro::Other),
        host_paths,
        PathBuf::from("/usr/bin/bit-janitor"),
    )
    .unwrap()
    .with_systemd_runtime(true)
    .with_now(now);

    let (service_path, timer_path, wants_link) = seed_managed_systemd_units(&runtime);
    let existing_job = "0 1 * * * /usr/local/bin/backup.sh\n";
    let runner = BootedSystemdCronFallbackRunner::new(
        true,
        Some((
            1,
            "Failed to connect to bus: Connection refused".to_string(),
        )),
        existing_job,
        vec![service_path.clone(), timer_path.clone(), wants_link.clone()],
    );

    let mut cfg = ScheduleConfig::default_at(now);
    cfg.enabled = true;
    cfg.frequency = ScheduleFrequency::Daily;
    cfg.time = TimeOfDay::new(3, 0).unwrap();

    let err = save_and_apply(&runtime, &runner, cfg)
        .expect_err("failing systemctl --user disable --now on a booted systemd host must error");
    assert!(matches!(
        err,
        CleanerError::CommandFailed {
            ref program,
            ref args,
            status: Some(1),
            ..
        } if program == "systemctl"
            && args == &["--user", "disable", "--now", systemd::SYSTEMD_TIMER_NAME]
    ));
    assert_eq!(runner.files_existed_on_disable(), Some(true));
    assert_eq!(runner.current_crontab(), existing_job);
    assert_eq!(
        fs::read_to_string(&service_path).unwrap(),
        "managed-service-body"
    );
    assert_eq!(
        fs::read_to_string(&timer_path).unwrap(),
        "managed-timer-body"
    );
    assert_eq!(fs::read_link(&wants_link).unwrap(), timer_path);
    assert!(!runtime.paths.config_file.exists());
}

#[test]
fn switching_to_cron_and_disabling_on_systemd_host_stop_timer_before_removing_units() {
    let tmp = tempfile::tempdir().unwrap();
    let host_paths = HostPaths::for_home(HostPlatform::Linux, tmp.path().to_path_buf());
    let now = local_dt(2026, 12, 29, 14, 0);
    let runtime = ScheduleRuntime::for_test(
        HostCapabilities::linux(LinuxDistro::Other),
        host_paths,
        PathBuf::from("/usr/bin/bit-janitor"),
    )
    .unwrap()
    .with_systemd_runtime(true)
    .with_now(now);

    // 1. save_and_apply switching to cron stops/disables timer before deleting unit files
    let (service_path, timer_path, wants_link) = seed_managed_systemd_units(&runtime);
    let runner = BootedSystemdCronFallbackRunner::new(
        true,
        None,
        "",
        vec![service_path.clone(), timer_path.clone(), wants_link.clone()],
    );

    let mut cfg = ScheduleConfig::default_at(now);
    cfg.enabled = true;
    cfg.frequency = ScheduleFrequency::Daily;
    cfg.time = TimeOfDay::new(3, 0).unwrap();
    let status = save_and_apply(&runtime, &runner, cfg).unwrap();
    assert_eq!(status.backend.backend, SchedulerBackendKind::Cron);
    assert_eq!(runner.files_existed_on_disable(), Some(true));
    assert!(!service_path.exists());
    assert!(!timer_path.exists());
    assert!(cron::has_managed_cron_block(&runner.current_crontab()));

    let cmds = runner.recorded_commands();
    let disable_idx = cmds
        .iter()
        .position(|(p, a)| {
            p == "systemctl" && a == &["--user", "disable", "--now", systemd::SYSTEMD_TIMER_NAME]
        })
        .expect("must call systemctl --user disable --now before removing units");
    let reload_idx = cmds
        .iter()
        .position(|(p, a)| p == "systemctl" && a == &["--user", "daemon-reload"])
        .expect("must call systemctl --user daemon-reload after removing units");
    assert!(disable_idx < reload_idx);

    // 2. disable() from the same fallback shell also stops/disables timer before removing units
    let (service_path_2, timer_path_2, wants_link_2) = seed_managed_systemd_units(&runtime);
    let disable_runner = BootedSystemdCronFallbackRunner::new(
        true,
        None,
        &runner.current_crontab(),
        vec![service_path_2.clone(), timer_path_2.clone(), wants_link_2],
    );
    disable_runner.clear_recorded();
    let disabled = disable(&runtime, &disable_runner).unwrap();
    assert!(!disabled.config.enabled);
    assert_eq!(disable_runner.files_existed_on_disable(), Some(true));
    assert!(!service_path_2.exists());
    assert!(!timer_path_2.exists());
    assert!(!cron::has_managed_cron_block(
        &disable_runner.current_crontab()
    ));
    assert!(disable_runner.recorded_commands().iter().any(|(p, a)| {
        p == "systemctl" && a == &["--user", "disable", "--now", systemd::SYSTEMD_TIMER_NAME]
    }));
}

#[test]
fn switching_to_cron_on_systemd_host_without_systemctl_fails_and_rolls_back() {
    let tmp = tempfile::tempdir().unwrap();
    let host_paths = HostPaths::for_home(HostPlatform::Linux, tmp.path().to_path_buf());
    let now = local_dt(2026, 12, 29, 14, 0);
    let runtime = ScheduleRuntime::for_test(
        HostCapabilities::linux(LinuxDistro::Other),
        host_paths,
        PathBuf::from("/usr/bin/bit-janitor"),
    )
    .unwrap()
    .with_systemd_runtime(true)
    .with_now(now);

    let (service_path, timer_path, wants_link) = seed_managed_systemd_units(&runtime);
    let existing_job = "0 1 * * * /usr/local/bin/backup.sh\n";
    let runner = BootedSystemdCronFallbackRunner::new(
        false,
        None,
        existing_job,
        vec![service_path.clone(), timer_path.clone(), wants_link.clone()],
    );

    let mut cfg = ScheduleConfig::default_at(now);
    cfg.enabled = true;
    cfg.frequency = ScheduleFrequency::Daily;
    cfg.time = TimeOfDay::new(3, 0).unwrap();

    let err = save_and_apply(&runtime, &runner, cfg)
        .expect_err("missing systemctl on booted systemd host with managed units must fail");
    assert!(matches!(err, CleanerError::SchedulerUnavailable(_)));
    assert_eq!(runner.current_crontab(), existing_job);
    assert_eq!(
        fs::read_to_string(&service_path).unwrap(),
        "managed-service-body"
    );
    assert_eq!(
        fs::read_to_string(&timer_path).unwrap(),
        "managed-timer-body"
    );
    assert_eq!(fs::read_link(&wants_link).unwrap(), timer_path);
    assert!(!runtime.paths.config_file.exists());
}

#[test]
fn schedule_configure_and_run_reject_root_uid_0() {
    let tmp = tempfile::tempdir().unwrap();
    let host_paths = HostPaths::for_home(HostPlatform::Linux, tmp.path().to_path_buf());
    let now = local_dt(2026, 12, 29, 14, 0);
    let runtime = ScheduleRuntime::for_test(
        HostCapabilities::linux(LinuxDistro::Other),
        host_paths,
        PathBuf::from("/usr/bin/bit-janitor"),
    )
    .unwrap()
    .with_uid(0)
    .with_now(now);

    let runner = Arc::new(MockCommandRunner::new());
    let mut cfg = ScheduleConfig::default_at(now);
    cfg.enabled = true;

    let save_err = save_and_apply(&runtime, runner.as_ref(), cfg).unwrap_err();
    assert!(matches!(save_err, CleanerError::InvalidConfig(_)));
    let update_err = update_and_apply(&runtime, runner.as_ref(), |c| {
        c.enabled = true;
        Ok(())
    })
    .unwrap_err();
    assert!(matches!(update_err, CleanerError::InvalidConfig(_)));

    for trigger in [ScheduleTrigger::Scheduled, ScheduleTrigger::Manual] {
        for dry_run in [false, true] {
            let run_err =
                run_scheduled_clean(&runtime, runner.clone(), trigger, dry_run).unwrap_err();
            assert!(
                matches!(run_err, CleanerError::InvalidConfig(_)),
                "expected InvalidConfig for trigger={trigger:?} dry_run={dry_run}, got {run_err:?}"
            );
        }
    }

    assert!(!runtime.paths.config_file.exists());
    assert!(runner.recorded_commands().is_empty());
}

#[test]
fn cron_fallback_without_unit_files_still_checks_and_stops_loaded_systemd_timer() {
    struct LoadedTimerNoFilesRunner {
        disable_resp: CommandOutput,
        stop_resp: CommandOutput,
        crontab: Mutex<String>,
        recorded: Mutex<Vec<(String, Vec<String>)>>,
        has_systemctl: bool,
    }

    impl CommandRunner for LoadedTimerNoFilesRunner {
        fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutput> {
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
        fn run_allow_nonzero(&self, program: &str, args: &[&str]) -> Result<CommandOutput> {
            self.recorded.lock().unwrap().push((
                program.to_string(),
                args.iter().map(|s| (*s).to_string()).collect(),
            ));
            match program {
                "systemctl" => match args {
                    ["--user", "show-environment"] => Ok(CommandOutput {
                        status_code: 1,
                        stdout: String::new(),
                        stderr: "Failed to connect to bus: No medium found".to_string(),
                    }),
                    ["--user", "disable", "--now", systemd::SYSTEMD_TIMER_NAME] => {
                        Ok(self.disable_resp.clone())
                    }
                    ["--user", "stop", systemd::SYSTEMD_TIMER_NAME] => Ok(self.stop_resp.clone()),
                    ["--user", ..] => Ok(CommandOutput::ok("")),
                    _ => Err(CleanerError::CommandNotFound {
                        program: program.to_string(),
                    }),
                },
                "crontab" => match args {
                    ["-l"] => Ok(CommandOutput::ok(self.crontab.lock().unwrap().clone())),
                    ["-r"] => {
                        self.crontab.lock().unwrap().clear();
                        Ok(CommandOutput::ok(""))
                    }
                    [tmp_path] => {
                        let installed = fs::read_to_string(tmp_path)
                            .map_err(|e| CleanerError::io(tmp_path, e))?;
                        *self.crontab.lock().unwrap() = installed;
                        Ok(CommandOutput::ok(""))
                    }
                    _ => Err(CleanerError::InvalidConfig(format!(
                        "unexpected crontab args: {args:?}"
                    ))),
                },
                _ => Err(CleanerError::CommandNotFound {
                    program: program.to_string(),
                }),
            }
        }
        fn run_privileged_tasks(
            &self,
            _tasks: &[PrivilegedTask],
        ) -> Result<Vec<PrivilegedTaskOutcome>> {
            panic!("unexpected privileged call")
        }
        fn command_exists(&self, program: &str) -> bool {
            match program {
                "systemctl" => self.has_systemctl,
                "crontab" => true,
                _ => false,
            }
        }
    }

    let tmp = tempfile::tempdir().unwrap();
    let host_paths = HostPaths::for_home(HostPlatform::Linux, tmp.path().to_path_buf());
    let now = local_dt(2026, 12, 29, 14, 0);
    let runtime = ScheduleRuntime::for_test(
        HostCapabilities::linux(LinuxDistro::Other),
        host_paths,
        PathBuf::from("/usr/bin/bit-janitor"),
    )
    .unwrap()
    .with_systemd_runtime(true)
    .with_now(now);

    let mut cfg = ScheduleConfig::default_at(now);
    cfg.enabled = true;
    cfg.frequency = ScheduleFrequency::Daily;
    cfg.time = TimeOfDay::new(3, 0).unwrap();

    // 1. Unit files absent, timer still loaded: `disable --now` reports missing file, `stop` stops it.
    let stop_loaded_runner = LoadedTimerNoFilesRunner {
        disable_resp: CommandOutput {
            status_code: 1,
            stdout: String::new(),
            stderr: "Failed to disable unit: Unit file bit-janitor-scheduled-clean.timer does not exist.".to_string(),
        },
        stop_resp: CommandOutput::ok(""),
        crontab: Mutex::new(String::new()),
        recorded: Mutex::new(Vec::new()),
        has_systemctl: true,
    };
    let status = save_and_apply(&runtime, &stop_loaded_runner, cfg.clone()).unwrap();
    assert_eq!(status.backend.backend, SchedulerBackendKind::Cron);
    let cmds = stop_loaded_runner.recorded.lock().unwrap().clone();
    assert!(cmds.iter().any(|(p, a)| {
        p == "systemctl" && a == &["--user", "stop", systemd::SYSTEMD_TIMER_NAME]
    }));
    assert!(
        cmds.iter()
            .any(|(p, a)| { p == "systemctl" && a == &["--user", "daemon-reload"] })
    );

    // 2. Unit files absent and manager unreachable on `stop`: fails loudly and rolls back cron.
    let tmp2 = tempfile::tempdir().unwrap();
    let rt2 = ScheduleRuntime::for_test(
        HostCapabilities::linux(LinuxDistro::Other),
        HostPaths::for_home(HostPlatform::Linux, tmp2.path().to_path_buf()),
        PathBuf::from("/usr/bin/bit-janitor"),
    )
    .unwrap()
    .with_systemd_runtime(true)
    .with_now(now);
    let bus_err_runner = LoadedTimerNoFilesRunner {
        disable_resp: CommandOutput {
            status_code: 1,
            stdout: String::new(),
            stderr: "Unit file bit-janitor-scheduled-clean.timer does not exist.".to_string(),
        },
        stop_resp: CommandOutput {
            status_code: 1,
            stdout: String::new(),
            stderr: "Failed to connect to bus: Connection refused".to_string(),
        },
        crontab: Mutex::new("0 1 * * * /bin/existing\n".to_string()),
        recorded: Mutex::new(Vec::new()),
        has_systemctl: true,
    };
    let err = save_and_apply(&rt2, &bus_err_runner, cfg.clone()).unwrap_err();
    assert!(matches!(err, CleanerError::CommandFailed { .. }));
    assert_eq!(
        *bus_err_runner.crontab.lock().unwrap(),
        "0 1 * * * /bin/existing\n"
    );

    // 3. Unit files absent and no loaded timer: succeeds without calling daemon-reload.
    let tmp3 = tempfile::tempdir().unwrap();
    let rt3 = ScheduleRuntime::for_test(
        HostCapabilities::linux(LinuxDistro::Other),
        HostPaths::for_home(HostPlatform::Linux, tmp3.path().to_path_buf()),
        PathBuf::from("/usr/bin/bit-janitor"),
    )
    .unwrap()
    .with_systemd_runtime(true)
    .with_now(now);
    let absent_runner = LoadedTimerNoFilesRunner {
        disable_resp: CommandOutput {
            status_code: 1,
            stdout: String::new(),
            stderr: "Unit bit-janitor-scheduled-clean.timer not loaded.".to_string(),
        },
        stop_resp: CommandOutput {
            status_code: 5,
            stdout: String::new(),
            stderr: "Unit bit-janitor-scheduled-clean.timer not loaded.".to_string(),
        },
        crontab: Mutex::new(String::new()),
        recorded: Mutex::new(Vec::new()),
        has_systemctl: true,
    };
    save_and_apply(&rt3, &absent_runner, cfg.clone()).unwrap();
    assert!(
        !absent_runner
            .recorded
            .lock()
            .unwrap()
            .iter()
            .any(|(p, a)| p == "systemctl" && a == &["--user", "daemon-reload"])
    );

    // 4. Unit files absent and `systemctl` unavailable on booted systemd host: fails loudly.
    let tmp4 = tempfile::tempdir().unwrap();
    let rt4 = ScheduleRuntime::for_test(
        HostCapabilities::linux(LinuxDistro::Other),
        HostPaths::for_home(HostPlatform::Linux, tmp4.path().to_path_buf()),
        PathBuf::from("/usr/bin/bit-janitor"),
    )
    .unwrap()
    .with_systemd_runtime(true)
    .with_now(now);
    let no_systemctl = LoadedTimerNoFilesRunner {
        disable_resp: CommandOutput::ok(""),
        stop_resp: CommandOutput::ok(""),
        crontab: Mutex::new("0 1 * * * /bin/existing\n".to_string()),
        recorded: Mutex::new(Vec::new()),
        has_systemctl: false,
    };
    let err = save_and_apply(&rt4, &no_systemctl, cfg).unwrap_err();
    assert!(matches!(err, CleanerError::SchedulerUnavailable(_)));
    assert_eq!(
        *no_systemctl.crontab.lock().unwrap(),
        "0 1 * * * /bin/existing\n"
    );
}

#[test]
fn stale_completion_preserves_reenabled_same_cadence_reset_but_allows_profile_edit() {
    struct OnCommandHookRunner {
        hook: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    }

    impl CommandRunner for OnCommandHookRunner {
        fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutput> {
            self.run_allow_nonzero(program, args)
        }
        fn run_allow_nonzero(&self, _program: &str, _args: &[&str]) -> Result<CommandOutput> {
            if let Some(hook) = self.hook.lock().unwrap().take() {
                hook();
            }
            Ok(CommandOutput::ok(""))
        }
        fn run_privileged_tasks(
            &self,
            _tasks: &[PrivilegedTask],
        ) -> Result<Vec<PrivilegedTaskOutcome>> {
            panic!("unexpected privileged call")
        }
        fn command_exists(&self, program: &str) -> bool {
            matches!(program, "crontab" | "nix-collect-garbage")
        }
    }

    let dec29_run_time = local_dt(2026, 12, 29, 23, 58);
    let dec30_reenable_time = local_dt(2026, 12, 30, 0, 2);

    // 1. Re-enabling the same Every2Days 23:58 cadence during an in-flight run resets anchor_date
    //    and bumps cadence_generation; the stale Dec 29 completion must NOT overwrite it.
    let tmp_hook = tempfile::tempdir().unwrap();
    let hp_hook = HostPaths::for_home(HostPlatform::Linux, tmp_hook.path().to_path_buf());
    fs::create_dir_all(&hp_hook.nix_store_dir).unwrap();
    let mut nix_caps = HostCapabilities::linux(LinuxDistro::Other);
    nix_caps.has_nix = true;
    let rt_hook =
        ScheduleRuntime::for_test(nix_caps, hp_hook, PathBuf::from("/usr/bin/bit-janitor"))
            .unwrap()
            .with_now(dec29_run_time);
    let r_setup = MockCommandRunner::new().with_available("crontab");
    let mut init = ScheduleConfig::default_at(dec29_run_time);
    init.enabled = true;
    init.frequency = ScheduleFrequency::Every2Days;
    init.time = TimeOfDay::new(23, 58).unwrap();
    let mut init_saved = save_and_apply(&rt_hook, &r_setup, init).unwrap().config;
    init_saved.anchor_date = NaiveDate::from_ymd_opt(2026, 12, 29).unwrap();
    store::save_config(&rt_hook.paths.config_file, &init_saved).unwrap();

    let reenable_rt = rt_hook.clone().with_now(dec30_reenable_time);
    let fired = Arc::new(AtomicBool::new(false));
    let fired_clone = Arc::clone(&fired);
    let reenable_runner = Arc::new(OnCommandHookRunner {
        hook: Mutex::new(Some(Box::new(move || {
            fired_clone.store(true, Ordering::SeqCst);
            let r = MockCommandRunner::new().with_available("crontab");
            disable(&reenable_rt, &r).unwrap();
            update_and_apply(&reenable_rt, &r, |c| {
                c.enabled = true;
                Ok(())
            })
            .unwrap();
        }))),
    });
    run_scheduled_clean(&rt_hook, reenable_runner, ScheduleTrigger::Scheduled, false).unwrap();
    assert!(
        fired.load(Ordering::SeqCst),
        "hook must fire during scheduled run"
    );

    let persisted = store::load_config(&rt_hook.paths.config_file)
        .unwrap()
        .unwrap();
    assert_eq!(
        persisted.anchor_date,
        NaiveDate::from_ymd_opt(2026, 12, 30).unwrap()
    );
    assert!(persisted.last_scheduled_run_at.is_none());
    assert!(persisted.cadence_generation > init_saved.cadence_generation);
    assert_eq!(
        compute_next_run(&persisted, dec30_reenable_time),
        Some(local_dt(2026, 12, 30, 23, 58).with_timezone(&Utc))
    );

    // 2. Ordinary profile edit during an in-flight run still updates timestamps AND keeps the edit.
    let tmp_prof = tempfile::tempdir().unwrap();
    let hp_prof = HostPaths::for_home(HostPlatform::Linux, tmp_prof.path().to_path_buf());
    fs::create_dir_all(&hp_prof.nix_store_dir).unwrap();
    let rt_prof = ScheduleRuntime::for_test(
        rt_hook.capabilities.clone(),
        hp_prof,
        PathBuf::from("/usr/bin/bit-janitor"),
    )
    .unwrap()
    .with_now(dec29_run_time);
    let mut profile_init = ScheduleConfig::default_at(dec29_run_time);
    profile_init.enabled = true;
    profile_init.frequency = ScheduleFrequency::Every2Days;
    profile_init.time = TimeOfDay::new(23, 58).unwrap();
    profile_init.profile = ScheduleProfile::Safe;
    let mut prof_saved = save_and_apply(&rt_prof, &r_setup, profile_init)
        .unwrap()
        .config;
    prof_saved.anchor_date = NaiveDate::from_ymd_opt(2026, 12, 29).unwrap();
    store::save_config(&rt_prof.paths.config_file, &prof_saved).unwrap();

    let edit_rt = rt_prof.clone().with_now(dec30_reenable_time);
    let prof_fired = Arc::new(AtomicBool::new(false));
    let prof_fired_clone = Arc::clone(&prof_fired);
    let prof_runner = Arc::new(OnCommandHookRunner {
        hook: Mutex::new(Some(Box::new(move || {
            prof_fired_clone.store(true, Ordering::SeqCst);
            let r = MockCommandRunner::new().with_available("crontab");
            update_and_apply(&edit_rt, &r, |c| {
                c.profile = ScheduleProfile::Complete;
                Ok(())
            })
            .unwrap();
        }))),
    });
    run_scheduled_clean(&rt_prof, prof_runner, ScheduleTrigger::Scheduled, false).unwrap();
    assert!(
        prof_fired.load(Ordering::SeqCst),
        "profile edit hook must fire during scheduled run"
    );
    let prof_after = store::load_config(&rt_prof.paths.config_file)
        .unwrap()
        .unwrap();
    assert_eq!(prof_after.profile, ScheduleProfile::Complete);
    assert_eq!(
        prof_after.last_scheduled_run_at,
        Some(dec29_run_time.with_timezone(&Utc))
    );
    assert_eq!(prof_after.cadence_generation, prof_saved.cadence_generation);
    assert_eq!(prof_after.instance_id, prof_saved.instance_id);
    assert!(!prof_after.instance_id.is_empty());

    // 3. Same-day early run (23:54 for 23:58 slot) followed by disable + re-enable at 23:55:
    //    cadence, anchor_date, instance_id, and last_scheduled_run_at all remain equal, so ONLY
    //    cadence_generation distinguishes the reset.
    let dec29_early_run = local_dt(2026, 12, 29, 23, 54);
    let dec29_same_day_reenable = local_dt(2026, 12, 29, 23, 55);
    let tmp_same_day = tempfile::tempdir().unwrap();
    let hp_same_day = HostPaths::for_home(HostPlatform::Linux, tmp_same_day.path().to_path_buf());
    fs::create_dir_all(&hp_same_day.nix_store_dir).unwrap();
    let rt_same_day = ScheduleRuntime::for_test(
        rt_hook.capabilities.clone(),
        hp_same_day,
        PathBuf::from("/usr/bin/bit-janitor"),
    )
    .unwrap()
    .with_now(dec29_early_run);
    let mut same_day_init = ScheduleConfig::default_at(dec29_early_run);
    same_day_init.enabled = true;
    same_day_init.frequency = ScheduleFrequency::Every2Days;
    same_day_init.time = TimeOfDay::new(23, 58).unwrap();
    let same_day_saved = save_and_apply(&rt_same_day, &r_setup, same_day_init)
        .unwrap()
        .config;
    assert_eq!(
        same_day_saved.anchor_date,
        NaiveDate::from_ymd_opt(2026, 12, 29).unwrap()
    );
    assert!(same_day_saved.last_scheduled_run_at.is_none());

    let same_day_reenable_rt = rt_same_day.clone().with_now(dec29_same_day_reenable);
    let same_day_fired = Arc::new(AtomicBool::new(false));
    let same_day_fired_clone = Arc::clone(&same_day_fired);
    let same_day_runner = Arc::new(OnCommandHookRunner {
        hook: Mutex::new(Some(Box::new(move || {
            same_day_fired_clone.store(true, Ordering::SeqCst);
            let r = MockCommandRunner::new().with_available("crontab");
            disable(&same_day_reenable_rt, &r).unwrap();
            update_and_apply(&same_day_reenable_rt, &r, |c| {
                c.enabled = true;
                Ok(())
            })
            .unwrap();
        }))),
    });
    run_scheduled_clean(
        &rt_same_day,
        same_day_runner,
        ScheduleTrigger::Scheduled,
        false,
    )
    .unwrap();
    assert!(same_day_fired.load(Ordering::SeqCst));
    let same_day_after = store::load_config(&rt_same_day.paths.config_file)
        .unwrap()
        .unwrap();
    assert_eq!(same_day_after.anchor_date, same_day_saved.anchor_date);
    assert_eq!(same_day_after.instance_id, same_day_saved.instance_id);
    assert!(same_day_after.last_scheduled_run_at.is_none());
    assert_eq!(
        same_day_after.cadence_generation,
        same_day_saved.cadence_generation + 1
    );
}

#[test]
fn stale_completion_is_rejected_after_schedule_delete_and_recreate_with_same_cadence() {
    struct OnCommandHookRunner {
        hook: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    }

    impl CommandRunner for OnCommandHookRunner {
        fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutput> {
            self.run_allow_nonzero(program, args)
        }
        fn run_allow_nonzero(&self, _program: &str, _args: &[&str]) -> Result<CommandOutput> {
            if let Some(hook) = self.hook.lock().unwrap().take() {
                hook();
            }
            Ok(CommandOutput::ok(""))
        }
        fn run_privileged_tasks(
            &self,
            _tasks: &[PrivilegedTask],
        ) -> Result<Vec<PrivilegedTaskOutcome>> {
            panic!("unexpected privileged call")
        }
        fn command_exists(&self, program: &str) -> bool {
            matches!(program, "crontab" | "nix-collect-garbage")
        }
    }

    let early_run_time = local_dt(2026, 12, 29, 3, 56);
    let recreate_time = local_dt(2026, 12, 29, 3, 57);
    let slot_time = local_dt(2026, 12, 29, 4, 0);

    let tmp = tempfile::tempdir().unwrap();
    let hp = HostPaths::for_home(HostPlatform::Linux, tmp.path().to_path_buf());
    fs::create_dir_all(&hp.nix_store_dir).unwrap();
    let mut caps = HostCapabilities::linux(LinuxDistro::Other);
    caps.has_nix = true;
    let rt = ScheduleRuntime::for_test(caps, hp, PathBuf::from("/usr/bin/bit-janitor"))
        .unwrap()
        .with_now(early_run_time);
    let setup_runner = MockCommandRunner::new().with_available("crontab");
    let mut cfg = ScheduleConfig::default_at(early_run_time);
    cfg.enabled = true;
    cfg.frequency = ScheduleFrequency::Daily;
    cfg.time = TimeOfDay::new(4, 0).unwrap();
    let initial = save_and_apply(&rt, &setup_runner, cfg.clone())
        .unwrap()
        .config;
    assert_eq!(initial.cadence_generation, 1);
    assert!(!initial.instance_id.is_empty());

    let recreate_rt = rt.clone().with_now(recreate_time);
    let fired = Arc::new(AtomicBool::new(false));
    let fired_clone = Arc::clone(&fired);
    let hook_runner = Arc::new(OnCommandHookRunner {
        hook: Mutex::new(Some(Box::new(move || {
            fired_clone.store(true, Ordering::SeqCst);
            fs::remove_file(&recreate_rt.paths.config_file).unwrap();
            let r = MockCommandRunner::new().with_available("crontab");
            let mut recreated_cfg = ScheduleConfig::default_at(recreate_time);
            recreated_cfg.enabled = true;
            recreated_cfg.frequency = ScheduleFrequency::Daily;
            recreated_cfg.time = TimeOfDay::new(4, 0).unwrap();
            save_and_apply(&recreate_rt, &r, recreated_cfg).unwrap();
        }))),
    });

    run_scheduled_clean(&rt, hook_runner, ScheduleTrigger::Scheduled, false).unwrap();
    assert!(fired.load(Ordering::SeqCst));

    let persisted = store::load_config(&rt.paths.config_file).unwrap().unwrap();
    assert_eq!(persisted.cadence_generation, initial.cadence_generation);
    assert_eq!(persisted.anchor_date, initial.anchor_date);
    assert_ne!(persisted.instance_id, initial.instance_id);
    assert!(
        persisted.last_scheduled_run_at.is_none(),
        "stale run from deleted schedule must not stamp recreated schedule"
    );

    // The recreated schedule must still run at its first 04:00 slot.
    let slot_rt = rt.clone().with_now(slot_time);
    let slot_runner = Arc::new(
        MockCommandRunner::new()
            .with_available("crontab")
            .with_available("nix-collect-garbage"),
    );
    let res =
        run_scheduled_clean(&slot_rt, slot_runner, ScheduleTrigger::Scheduled, false).unwrap();
    assert!(matches!(res, ScheduledRunResult::Executed { .. }));
}

#[test]
fn rollback_recreates_missing_systemd_units_when_loaded_timer_stopped_and_save_fails() {
    struct LoadedTimerSaveFailRunner {
        config_path: PathBuf,
        crontab: Mutex<String>,
        recorded: Mutex<Vec<(String, Vec<String>)>>,
    }

    impl CommandRunner for LoadedTimerSaveFailRunner {
        fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutput> {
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
        fn run_allow_nonzero(&self, program: &str, args: &[&str]) -> Result<CommandOutput> {
            self.recorded.lock().unwrap().push((
                program.to_string(),
                args.iter().map(|s| (*s).to_string()).collect(),
            ));
            match program {
                "systemctl" => match args {
                    ["--user", "show-environment"] => Ok(CommandOutput {
                        status_code: 1,
                        stdout: String::new(),
                        stderr: "Failed to connect to bus: No medium found".to_string(),
                    }),
                    ["--user", "is-active", systemd::SYSTEMD_TIMER_NAME] => {
                        Ok(CommandOutput::ok("active\n"))
                    }
                    ["--user", "disable", "--now", systemd::SYSTEMD_TIMER_NAME] => {
                        Ok(CommandOutput {
                            status_code: 1,
                            stdout: String::new(),
                            stderr: "Failed to disable unit: Unit file bit-janitor-scheduled-clean.timer does not exist.".to_string(),
                        })
                    }
                    ["--user", ..] => Ok(CommandOutput::ok("")),
                    _ => Err(CleanerError::CommandNotFound {
                        program: program.to_string(),
                    }),
                },
                "crontab" => match args {
                    ["-l"] => Ok(CommandOutput::ok(self.crontab.lock().unwrap().clone())),
                    ["-r"] => {
                        self.crontab.lock().unwrap().clear();
                        Ok(CommandOutput::ok(""))
                    }
                    [tmp_path] => {
                        let installed = fs::read_to_string(tmp_path)
                            .map_err(|e| CleanerError::io(tmp_path, e))?;
                        *self.crontab.lock().unwrap() = installed;
                        // Force save_config to fail right after cron + systemd cleanup succeed.
                        if self.config_path.is_file() {
                            fs::remove_file(&self.config_path).unwrap();
                            fs::create_dir(&self.config_path).unwrap();
                            fs::write(self.config_path.join("blocker"), b"x").unwrap();
                        }
                        Ok(CommandOutput::ok(""))
                    }
                    _ => Err(CleanerError::InvalidConfig(format!(
                        "unexpected crontab args: {args:?}"
                    ))),
                },
                _ => Err(CleanerError::CommandNotFound {
                    program: program.to_string(),
                }),
            }
        }
        fn run_privileged_tasks(
            &self,
            _tasks: &[PrivilegedTask],
        ) -> Result<Vec<PrivilegedTaskOutcome>> {
            panic!("unexpected privileged call")
        }
        fn command_exists(&self, program: &str) -> bool {
            matches!(program, "systemctl" | "crontab")
        }
    }

    let tmp = tempfile::tempdir().unwrap();
    let host_paths = HostPaths::for_home(HostPlatform::Linux, tmp.path().to_path_buf());
    let now = local_dt(2026, 12, 29, 14, 0);
    let runtime = ScheduleRuntime::for_test(
        HostCapabilities::linux(LinuxDistro::Other),
        host_paths,
        PathBuf::from("/usr/bin/bit-janitor"),
    )
    .unwrap()
    .with_systemd_runtime(true)
    .with_now(now);

    let mut cfg = ScheduleConfig::default_at(now);
    cfg.enabled = true;
    cfg.frequency = ScheduleFrequency::Daily;
    cfg.time = TimeOfDay::new(3, 0).unwrap();
    store::save_config(&runtime.paths.config_file, &cfg).unwrap();

    let unit_dir = runtime.paths.systemd_user_dir.as_ref().unwrap();
    let service_path = unit_dir.join(systemd::SYSTEMD_SERVICE_NAME);
    let timer_path = unit_dir.join(systemd::SYSTEMD_TIMER_NAME);
    assert!(!service_path.exists());
    assert!(!timer_path.exists());

    let runner = LoadedTimerSaveFailRunner {
        config_path: runtime.paths.config_file.clone(),
        crontab: Mutex::new("0 1 * * * /bin/existing\n".to_string()),
        recorded: Mutex::new(Vec::new()),
    };
    let err = save_and_apply(&runtime, &runner, cfg).unwrap_err();
    assert!(matches!(err, CleanerError::Io { .. }));

    // Cron was rolled back cleanly.
    assert_eq!(*runner.crontab.lock().unwrap(), "0 1 * * * /bin/existing\n");

    // Missing systemd unit files were recreated before daemon-reload + enable --now.
    let service_body = fs::read_to_string(&service_path).expect("service unit recreated");
    let timer_body = fs::read_to_string(&timer_path).expect("timer unit recreated");
    assert!(service_body.contains("/usr/bin/bit-janitor"));
    assert!(timer_body.contains("OnCalendar=*-*-* 03:00:00"));

    let cmds = runner.recorded.lock().unwrap().clone();
    let stop_idx = cmds
        .iter()
        .position(|(p, a)| {
            p == "systemctl" && a == &["--user", "stop", systemd::SYSTEMD_TIMER_NAME]
        })
        .expect("stop called on loaded timer");
    let reload_idx = cmds
        .iter()
        .rposition(|(p, a)| p == "systemctl" && a == &["--user", "daemon-reload"])
        .expect("rollback daemon-reload called");
    let enable_idx = cmds
        .iter()
        .position(|(p, a)| {
            p == "systemctl" && a == &["--user", "enable", "--now", systemd::SYSTEMD_TIMER_NAME]
        })
        .expect("rollback enable --now called");
    assert!(stop_idx < reload_idx && reload_idx < enable_idx);
}

#[cfg(unix)]
#[test]
fn save_config_post_rename_sync_dir_failure_restores_previous_config_and_scheduler() {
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

    struct InMemoryCronRunner {
        crontab: Mutex<String>,
    }
    impl CommandRunner for InMemoryCronRunner {
        fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutput> {
            self.run_allow_nonzero(program, args)
        }
        fn run_allow_nonzero(&self, program: &str, args: &[&str]) -> Result<CommandOutput> {
            match (program, args) {
                ("crontab", ["-l"]) => {
                    let cur = self.crontab.lock().unwrap().clone();
                    if cur.is_empty() {
                        Ok(CommandOutput {
                            status_code: 1,
                            stdout: String::new(),
                            stderr: "no crontab for user".to_string(),
                        })
                    } else {
                        Ok(CommandOutput::ok(cur))
                    }
                }
                ("crontab", ["-r"]) => {
                    self.crontab.lock().unwrap().clear();
                    Ok(CommandOutput::ok(""))
                }
                ("crontab", [tmp_path]) => {
                    let body =
                        fs::read_to_string(tmp_path).map_err(|e| CleanerError::io(tmp_path, e))?;
                    *self.crontab.lock().unwrap() = body;
                    Ok(CommandOutput::ok(""))
                }
                _ => Err(CleanerError::CommandNotFound {
                    program: program.to_string(),
                }),
            }
        }
        fn run_privileged_tasks(
            &self,
            _tasks: &[PrivilegedTask],
        ) -> Result<Vec<PrivilegedTaskOutcome>> {
            panic!("unexpected privileged call")
        }
        fn command_exists(&self, program: &str) -> bool {
            program == "crontab"
        }
    }

    let now = local_dt(2026, 12, 29, 14, 0);

    // Case A: Existing enabled=false config -> enabling fails sync_dir -> restored to enabled=false.
    let tmp_a = tempfile::tempdir().unwrap();
    let rt_a = ScheduleRuntime::for_test(
        HostCapabilities::linux(LinuxDistro::Other),
        HostPaths::for_home(HostPlatform::Linux, tmp_a.path().to_path_buf()),
        PathBuf::from("/usr/bin/bit-janitor"),
    )
    .unwrap()
    .with_now(now);
    let cron_a = InMemoryCronRunner {
        crontab: Mutex::new("0 1 * * * /bin/existing\n".to_string()),
    };
    let mut cfg_disabled = ScheduleConfig::default_at(now);
    cfg_disabled.enabled = false;
    save_and_apply(&rt_a, &cron_a, cfg_disabled.clone()).unwrap();
    let cfg_dir_a = rt_a.paths.config_file.parent().unwrap().to_path_buf();
    fs::set_permissions(&cfg_dir_a, fs::Permissions::from_mode(0o300)).unwrap();
    let guard_a = ModeGuard {
        path: cfg_dir_a,
        mode: 0o700,
    };
    let mut cfg_enable = cfg_disabled;
    cfg_enable.enabled = true;
    let err_a = save_and_apply(&rt_a, &cron_a, cfg_enable).unwrap_err();
    drop(guard_a);
    assert!(matches!(err_a, CleanerError::RollbackFailed { .. }));
    assert_eq!(*cron_a.crontab.lock().unwrap(), "0 1 * * * /bin/existing\n");
    assert!(
        !store::load_config(&rt_a.paths.config_file)
            .unwrap()
            .unwrap()
            .enabled
    );

    // Case B: No prior schedule.json -> enabling fails sync_dir -> schedule.json removed again.
    let tmp_b = tempfile::tempdir().unwrap();
    let rt_b = ScheduleRuntime::for_test(
        HostCapabilities::linux(LinuxDistro::Other),
        HostPaths::for_home(HostPlatform::Linux, tmp_b.path().to_path_buf()),
        PathBuf::from("/usr/bin/bit-janitor"),
    )
    .unwrap()
    .with_now(now);
    let cron_b = InMemoryCronRunner {
        crontab: Mutex::new(String::new()),
    };
    let cfg_dir_b = rt_b.paths.config_file.parent().unwrap().to_path_buf();
    fs::create_dir_all(&cfg_dir_b).unwrap();
    fs::set_permissions(&cfg_dir_b, fs::Permissions::from_mode(0o300)).unwrap();
    let guard_b = ModeGuard {
        path: cfg_dir_b,
        mode: 0o700,
    };
    let mut cfg_new = ScheduleConfig::default_at(now);
    cfg_new.enabled = true;
    let err_b = save_and_apply(&rt_b, &cron_b, cfg_new).unwrap_err();
    drop(guard_b);
    assert!(matches!(err_b, CleanerError::RollbackFailed { .. }));
    assert!(cron_b.crontab.lock().unwrap().is_empty());
    assert!(!rt_b.paths.config_file.exists());

    // Case C: Existing enabled=true config -> disable fails sync_dir -> restored to enabled=true.
    let tmp_c = tempfile::tempdir().unwrap();
    let rt_c = ScheduleRuntime::for_test(
        HostCapabilities::linux(LinuxDistro::Other),
        HostPaths::for_home(HostPlatform::Linux, tmp_c.path().to_path_buf()),
        PathBuf::from("/usr/bin/bit-janitor"),
    )
    .unwrap()
    .with_now(now);
    let cron_c = InMemoryCronRunner {
        crontab: Mutex::new(String::new()),
    };
    let mut cfg_on = ScheduleConfig::default_at(now);
    cfg_on.enabled = true;
    save_and_apply(&rt_c, &cron_c, cfg_on).unwrap();
    let active_cron = cron_c.crontab.lock().unwrap().clone();
    assert!(active_cron.contains(cron::CRON_BEGIN_MARKER));
    let cfg_dir_c = rt_c.paths.config_file.parent().unwrap().to_path_buf();
    fs::set_permissions(&cfg_dir_c, fs::Permissions::from_mode(0o300)).unwrap();
    let guard_c = ModeGuard {
        path: cfg_dir_c,
        mode: 0o700,
    };
    let err_c = disable(&rt_c, &cron_c).unwrap_err();
    drop(guard_c);
    assert!(matches!(err_c, CleanerError::RollbackFailed { .. }));
    assert_eq!(*cron_c.crontab.lock().unwrap(), active_cron);
    assert!(
        store::load_config(&rt_c.paths.config_file)
            .unwrap()
            .unwrap()
            .enabled
    );
}

#[test]
fn systemd_disable_rollback_preserves_disabled_but_active_when_unit_files_exist() {
    struct SwapConfigOnDaemonReloadRunner {
        config_path: PathBuf,
        recorded: Mutex<Vec<(String, Vec<String>)>>,
    }

    impl CommandRunner for SwapConfigOnDaemonReloadRunner {
        fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutput> {
            self.run_allow_nonzero(program, args)
        }
        fn run_allow_nonzero(&self, program: &str, args: &[&str]) -> Result<CommandOutput> {
            self.recorded.lock().unwrap().push((
                program.to_string(),
                args.iter().map(|s| (*s).to_string()).collect(),
            ));
            match (program, args) {
                ("systemctl", ["--user", "show-environment"]) => Ok(CommandOutput::ok("")),
                ("systemctl", ["--user", "is-active", systemd::SYSTEMD_TIMER_NAME]) => {
                    Ok(CommandOutput::ok("active\n"))
                }
                ("systemctl", ["--user", "daemon-reload"]) => {
                    if self.config_path.is_file() {
                        fs::remove_file(&self.config_path).unwrap();
                        fs::create_dir(&self.config_path).unwrap();
                        fs::write(self.config_path.join("blocker"), b"x").unwrap();
                    }
                    Ok(CommandOutput::ok(""))
                }
                ("systemctl", ["--user", ..]) => Ok(CommandOutput::ok("")),
                _ => Err(CleanerError::CommandNotFound {
                    program: program.to_string(),
                }),
            }
        }
        fn run_privileged_tasks(
            &self,
            _tasks: &[PrivilegedTask],
        ) -> Result<Vec<PrivilegedTaskOutcome>> {
            panic!("unexpected privileged call")
        }
        fn command_exists(&self, program: &str) -> bool {
            program == "systemctl"
        }
    }

    let tmp = tempfile::tempdir().unwrap();
    let host_paths = HostPaths::for_home(HostPlatform::Linux, tmp.path().to_path_buf());
    let now = local_dt(2026, 12, 29, 14, 0);
    let runtime = ScheduleRuntime::for_test(
        HostCapabilities::linux(LinuxDistro::Other),
        host_paths,
        PathBuf::from("/usr/bin/bit-janitor"),
    )
    .unwrap()
    .with_systemd_runtime(true)
    .with_now(now);

    let mut cfg = ScheduleConfig::default_at(now);
    cfg.enabled = true;
    cfg.frequency = ScheduleFrequency::Daily;
    cfg.time = TimeOfDay::new(3, 0).unwrap();
    store::save_config(&runtime.paths.config_file, &cfg).unwrap();

    // Unit files exist, but timers.target.wants symlink does NOT exist (was_enabled == false).
    let unit_dir = runtime.paths.systemd_user_dir.as_ref().unwrap();
    fs::create_dir_all(unit_dir).unwrap();
    let service_body =
        systemd::render_service_unit(Path::new("/usr/bin/bit-janitor"), &runtime.paths).unwrap();
    let timer_body = systemd::render_timer_unit(&cfg);
    fs::write(unit_dir.join(systemd::SYSTEMD_SERVICE_NAME), &service_body).unwrap();
    fs::write(unit_dir.join(systemd::SYSTEMD_TIMER_NAME), &timer_body).unwrap();

    let runner = SwapConfigOnDaemonReloadRunner {
        config_path: runtime.paths.config_file.clone(),
        recorded: Mutex::new(Vec::new()),
    };
    let err = disable(&runtime, &runner).unwrap_err();
    assert!(matches!(err, CleanerError::Io { .. }));

    let cmds = runner.recorded.lock().unwrap().clone();
    assert!(
        cmds.iter()
            .any(|(p, a)| p == "systemctl"
                && a == &["--user", "disable", systemd::SYSTEMD_TIMER_NAME]),
        "rollback must restore disabled state via `systemctl --user disable`"
    );
    assert!(
        cmds.iter().any(
            |(p, a)| p == "systemctl" && a == &["--user", "start", systemd::SYSTEMD_TIMER_NAME]
        ),
        "rollback must restore active state via `systemctl --user start`"
    );
    assert!(
        !cmds.iter().any(|(p, a)| {
            p == "systemctl" && a == &["--user", "enable", "--now", systemd::SYSTEMD_TIMER_NAME]
        }),
        "rollback must NOT call `enable --now` when unit was disabled before disable()"
    );
    assert_eq!(
        fs::read_to_string(unit_dir.join(systemd::SYSTEMD_SERVICE_NAME)).unwrap(),
        service_body
    );
    assert_eq!(
        fs::read_to_string(unit_dir.join(systemd::SYSTEMD_TIMER_NAME)).unwrap(),
        timer_body
    );
}

#[test]
fn disable_and_clear_history_reject_root_before_creating_locks_or_dirs() {
    let tmp = tempfile::tempdir().unwrap();
    let host_paths = HostPaths::for_home(HostPlatform::Linux, tmp.path().to_path_buf());
    let runtime = ScheduleRuntime::for_test(
        HostCapabilities::linux(LinuxDistro::Other),
        host_paths,
        PathBuf::from("/usr/bin/bit-janitor"),
    )
    .unwrap()
    .with_uid(0);
    let runner = MockCommandRunner::new().with_available("crontab");

    let err_disable = disable(&runtime, &runner).unwrap_err();
    assert!(matches!(err_disable, CleanerError::InvalidConfig(_)));
    assert!(!runtime.paths.config_lock_file().exists());
    assert!(!runtime.paths.config_file.parent().unwrap().exists());
    assert!(runner.recorded_commands().is_empty());

    let err_clear = clear_history(&runtime).unwrap_err();
    assert!(matches!(err_clear, CleanerError::InvalidConfig(_)));
    assert!(!runtime.paths.history_lock_file().exists());
    assert!(!runtime.paths.history_file.parent().unwrap().exists());
}

#[test]
fn legacy_schedule_without_instance_id_persists_timestamps_across_profile_edit() {
    struct OnCommandHookRunner {
        hook: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    }

    impl CommandRunner for OnCommandHookRunner {
        fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutput> {
            self.run_allow_nonzero(program, args)
        }
        fn run_allow_nonzero(&self, _program: &str, _args: &[&str]) -> Result<CommandOutput> {
            if let Some(hook) = self.hook.lock().unwrap().take() {
                hook();
            }
            Ok(CommandOutput::ok(""))
        }
        fn run_privileged_tasks(
            &self,
            _tasks: &[PrivilegedTask],
        ) -> Result<Vec<PrivilegedTaskOutcome>> {
            panic!("unexpected privileged call")
        }
        fn command_exists(&self, program: &str) -> bool {
            matches!(program, "crontab" | "nix-collect-garbage")
        }
    }

    let run_time = local_dt(2026, 12, 29, 3, 0);
    let tmp = tempfile::tempdir().unwrap();
    let hp = HostPaths::for_home(HostPlatform::Linux, tmp.path().to_path_buf());
    fs::create_dir_all(&hp.nix_store_dir).unwrap();
    let mut caps = HostCapabilities::linux(LinuxDistro::Other);
    caps.has_nix = true;
    let rt = ScheduleRuntime::for_test(caps, hp, PathBuf::from("/usr/bin/bit-janitor"))
        .unwrap()
        .with_now(run_time);

    let mut legacy = ScheduleConfig::default_at(run_time);
    legacy.enabled = true;
    legacy.frequency = ScheduleFrequency::Every2Days;
    legacy.time = TimeOfDay::new(3, 0).unwrap();
    legacy.profile = ScheduleProfile::Safe;
    legacy.instance_id.clear();
    legacy.cadence_generation = 1;
    store::save_config(&rt.paths.config_file, &legacy).unwrap();

    let edit_rt = rt.clone();
    let fired = Arc::new(AtomicBool::new(false));
    let fired_clone = Arc::clone(&fired);
    let runner = Arc::new(OnCommandHookRunner {
        hook: Mutex::new(Some(Box::new(move || {
            fired_clone.store(true, Ordering::SeqCst);
            let r = MockCommandRunner::new().with_available("crontab");
            update_and_apply(&edit_rt, &r, |c| {
                c.profile = ScheduleProfile::Complete;
                Ok(())
            })
            .unwrap();
        }))),
    });

    run_scheduled_clean(&rt, runner, ScheduleTrigger::Scheduled, false).unwrap();
    assert!(fired.load(Ordering::SeqCst));

    let persisted = store::load_config(&rt.paths.config_file).unwrap().unwrap();
    assert_eq!(persisted.profile, ScheduleProfile::Complete);
    assert_eq!(persisted.instance_id, "");
    assert_eq!(
        persisted.last_scheduled_run_at,
        Some(run_time.with_timezone(&Utc))
    );
}
