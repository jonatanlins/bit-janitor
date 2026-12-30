use crate::core::command::{
    CommandOutput, CommandRunner, CommandSpec, HostPlatform, MockCommandRunner,
};
use crate::core::error::{CleanerError, Result};
use crate::core::platform::{HostCapabilities, HostPaths, LinuxDistro};
use crate::core::privilege::PrivilegedTaskOutcome;
use crate::core::schedule::backend::systemd;
use crate::core::schedule::runner::{
    HistoryBuildInput, ScanFailure, UnprivilegedOnlyRunner, build_history_entry,
};
use crate::core::schedule::*;
use crate::core::types::{ActionStatus, CleanActionResult, CleanReport, OptInKind, PrivilegedTask};
use chrono::{Local, NaiveDate, TimeZone, Utc};
use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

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
    assert_eq!(after_2.last_scheduled_run_at, Some(now.with_timezone(&Utc)));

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
