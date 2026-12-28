use super::*;
use crate::core::command::{CommandOutput, MockCommandRunner};
use chrono::Duration;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::PathBuf;
use std::sync::Arc;

fn make_gen(num: u64, days_ago: i64, is_current: bool, now: DateTime<Utc>) -> Generation {
    Generation {
        number: num,
        path: PathBuf::from(format!("/nix/var/nix/profiles/system-{num}-link")),
        target: PathBuf::from(format!("/nix/store/fake-{num}")),
        created_at: now - Duration::days(days_ago),
        is_current,
    }
}

#[test]
fn retention_never_removes_active_generation_and_respects_keep_and_days() {
    let now = Utc::now();
    let gens = vec![
        make_gen(10, 1, false, now),
        make_gen(9, 2, true, now),
        make_gen(8, 5, false, now),
        make_gen(7, 15, false, now),
        make_gen(6, 45, false, now),
    ];

    // keep last 3 -> removes 7 and 6
    let removable_keep = GenerationsModule::select_removable_generations(
        &gens,
        &RetentionPolicy {
            keep_generations: Some(3),
            older_than_days: None,
        },
        now,
    );
    let nums: Vec<u64> = removable_keep.iter().map(|g| g.number).collect();
    assert_eq!(nums, vec![7, 6]);

    // keep last 1 while #9 is active & #10 is newer -> active #9 must STILL be protected!
    let removable_keep1 = GenerationsModule::select_removable_generations(
        &gens,
        &RetentionPolicy {
            keep_generations: Some(1),
            older_than_days: None,
        },
        now,
    );
    let nums1: Vec<u64> = removable_keep1.iter().map(|g| g.number).collect();
    assert!(!nums1.contains(&9));
    assert_eq!(nums1, vec![8, 7, 6]);

    // keep last 2 AND older than 30 days -> only #6 is both outside top 2 and >30d old
    let removable_both = GenerationsModule::select_removable_generations(
        &gens,
        &RetentionPolicy {
            keep_generations: Some(2),
            older_than_days: Some(30),
        },
        now,
    );
    assert_eq!(
        removable_both.iter().map(|g| g.number).collect::<Vec<_>>(),
        vec![6]
    );
}

#[test]
fn scans_temp_profiles_and_computes_exclusive_closure_size() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sys_dir = dir.path().join("profiles");
    fs::create_dir_all(&sys_dir).unwrap();

    let link1 = sys_dir.join("system-1-link");
    let link2 = sys_dir.join("system-2-link");
    let link3 = sys_dir.join("system-3-link");
    symlink("/nix/store/aaaa-sys1", &link1).unwrap();
    symlink("/nix/store/bbbb-sys2", &link2).unwrap();
    symlink("/nix/store/cccc-sys3", &link3).unwrap();
    symlink("system-3-link", sys_dir.join("system")).unwrap();

    let runner = Arc::new(
        MockCommandRunner::new()
            .with_available("nix")
            .on_command(
                "nix",
                &[
                    "--extra-experimental-features",
                    "nix-command",
                    "path-info",
                    "-r",
                    "-s",
                    &link1.to_string_lossy(),
                ],
                Ok(CommandOutput::ok(
                    "/nix/store/shared\t1000\n/nix/store/only-old\t5000\n",
                )),
            )
            .on_command(
                "nix",
                &[
                    "--extra-experimental-features",
                    "nix-command",
                    "path-info",
                    "-r",
                    "-s",
                    &link3.to_string_lossy(),
                    &link2.to_string_lossy(),
                ],
                Ok(CommandOutput::ok(
                    "/nix/store/shared\t1000\n/nix/store/only-new\t8000\n",
                )),
            ),
    );

    let mut ctx = ScanContext::for_home(runner, dir.path().to_path_buf());
    ctx.paths.system_profiles_dir = sys_dir;
    ctx.policy.retention = RetentionPolicy {
        keep_generations: Some(2),
        older_than_days: None,
    };

    let report = GenerationsModule::new().scan(&ctx).expect("scan");
    assert!(report.available);
    assert!(report.requires_root);
    assert_eq!(report.items.len(), 1);
    assert_eq!(report.items[0].id, "generations:system:1");
    assert_eq!(report.items[0].size_bytes, 5000);
}

#[test]
fn reports_unavailable_when_no_nix_or_profiles_exist() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ctx = ScanContext::for_home(Arc::new(MockCommandRunner::new()), dir.path().to_path_buf());

    let report = GenerationsModule::new().scan(&ctx).expect("scan");
    assert!(!report.available);
    assert!(!report.requires_root);
    assert!(report.items.is_empty());
    let reason = report.unavailable_reason.expect("unavailable_reason");
    assert!(reason.contains("Nix is not installed"));

    let clean = GenerationsModule::new()
        .clean(&CleanContext::new(ctx), false)
        .expect("clean");
    assert!(clean.actions.is_empty());
    assert!(clean.errors.is_empty());
}

#[test]
fn reports_unavailable_when_standalone_nix_has_no_system_or_hm_profiles() {
    let dir = tempfile::tempdir().expect("tempdir");
    fs::create_dir_all(dir.path().join("nix_store")).unwrap();
    let runner = Arc::new(MockCommandRunner::new().with_available("nix"));
    let ctx = ScanContext::for_home(runner, dir.path().to_path_buf());

    let report = GenerationsModule::new().scan(&ctx).expect("scan");
    assert!(!report.available);
    assert!(!report.requires_root);
    assert!(report.items.is_empty());
    assert_eq!(
        report.unavailable_reason.as_deref(),
        Some("No NixOS / nix-darwin system or Home Manager profiles found on this host")
    );
}

#[test]
fn supports_standalone_home_manager_on_non_nixos_without_root() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("home");
    let custom_state = dir.path().join("custom-state");
    let hm_dir = custom_state.join("nix/profiles");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&hm_dir).unwrap();

    let hm1 = hm_dir.join("home-manager-1-link");
    let hm2 = hm_dir.join("home-manager-2-link");
    symlink("/nix/store/1111-hm1", &hm1).unwrap();
    symlink("/nix/store/2222-hm2", &hm2).unwrap();
    symlink("home-manager-2-link", hm_dir.join("home-manager")).unwrap();

    let runner = Arc::new(
        MockCommandRunner::new()
            .with_available("/nix/var/nix/profiles/default/bin/nix")
            .with_available("/nix/var/nix/profiles/default/bin/nix-env")
            .with_available("/nix/var/nix/profiles/default/bin/nix-collect-garbage")
            .on_command(
                "/nix/var/nix/profiles/default/bin/nix",
                &[
                    "--extra-experimental-features",
                    "nix-command",
                    "path-info",
                    "-r",
                    "-s",
                    &hm1.to_string_lossy(),
                ],
                Ok(CommandOutput::ok("/nix/store/hm1-only\t25000\n")),
            )
            .on_command(
                "/nix/var/nix/profiles/default/bin/nix",
                &[
                    "--extra-experimental-features",
                    "nix-command",
                    "path-info",
                    "-r",
                    "-s",
                    &hm2.to_string_lossy(),
                ],
                Ok(CommandOutput::ok("/nix/store/hm2-only\t40000\n")),
            ),
    );

    let mut ctx = ScanContext::for_home(runner.clone(), home);
    ctx.paths.xdg_state_home = custom_state;
    ctx.paths.hm_profiles_dir = hm_dir;
    ctx.policy.retention = RetentionPolicy {
        keep_generations: Some(1),
        older_than_days: None,
    };

    let module = GenerationsModule::new();
    let scan = module.scan(&ctx).expect("scan");
    assert!(scan.available);
    assert!(!scan.requires_root);
    assert_eq!(scan.items.len(), 1);
    assert_eq!(scan.items[0].id, "generations:hm:1");
    assert!(!scan.items[0].requires_root);
    assert_eq!(scan.items[0].size_bytes, 25000);

    let clean = module.clean(&CleanContext::new(ctx), false).expect("clean");
    assert!(clean.errors.is_empty());
    assert_eq!(clean.bytes_reclaimed, 25000);
    assert!(runner.recorded_privileged_batches().is_empty());
    assert!(
        runner
            .recorded_commands()
            .iter()
            .any(|(prog, _)| prog == "/nix/var/nix/profiles/default/bin/nix-env")
    );
}

#[test]
fn reports_available_with_zero_items_when_only_active_generation_exists() {
    let dir = tempfile::tempdir().expect("tempdir");
    let hm_dir = dir.path().join(".local/state/nix/profiles");
    fs::create_dir_all(&hm_dir).unwrap();
    let hm1 = hm_dir.join("home-manager-1-link");
    symlink("/nix/store/1111-hm1", &hm1).unwrap();
    symlink("home-manager-1-link", hm_dir.join("home-manager")).unwrap();

    let runner = Arc::new(MockCommandRunner::new().with_available("nix-env"));
    let ctx = ScanContext::for_home(runner, dir.path().to_path_buf());

    let report = GenerationsModule::new().scan(&ctx).expect("scan");
    assert!(report.available);
    assert!(report.unavailable_reason.is_none());
    assert!(!report.requires_root);
    assert!(report.items.is_empty());
}

#[test]
fn supports_nix_darwin_system_generations_without_switch_to_configuration() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sys_dir = dir.path().join("profiles");
    fs::create_dir_all(&sys_dir).unwrap();

    let s1 = sys_dir.join("system-1-link");
    let s2 = sys_dir.join("system-2-link");
    symlink("/nix/store/aaaa-darwin1", &s1).unwrap();
    symlink("/nix/store/bbbb-darwin2", &s2).unwrap();
    symlink("system-2-link", sys_dir.join("system")).unwrap();

    let nix_bin = "/run/current-system/sw/bin/nix";
    let nix_env_bin = "/run/current-system/sw/bin/nix-env";
    let nix_gc_bin = "/run/current-system/sw/bin/nix-collect-garbage";
    let runner = Arc::new(
        MockCommandRunner::new()
            .with_available_all([nix_bin, nix_env_bin, nix_gc_bin])
            .on_command(
                nix_bin,
                &[
                    "--extra-experimental-features",
                    "nix-command",
                    "path-info",
                    "-r",
                    "-s",
                    &s1.to_string_lossy(),
                ],
                Ok(CommandOutput::ok("/nix/store/darwin1-only\t90000\n")),
            )
            .on_command(
                nix_bin,
                &[
                    "--extra-experimental-features",
                    "nix-command",
                    "path-info",
                    "-r",
                    "-s",
                    &s2.to_string_lossy(),
                ],
                Ok(CommandOutput::ok("/nix/store/darwin2-only\t120000\n")),
            ),
    );

    let mut ctx = ScanContext::for_macos_home(runner.clone(), dir.path().to_path_buf());
    ctx.paths.system_profiles_dir = sys_dir.clone();
    ctx.policy.retention = RetentionPolicy {
        keep_generations: Some(1),
        older_than_days: None,
    };

    let module = GenerationsModule::new();
    let scan = module.scan(&ctx).expect("scan");
    assert!(scan.available);
    assert!(scan.requires_root);
    assert_eq!(scan.items.len(), 1);
    assert_eq!(scan.items[0].id, "generations:system:1");
    assert_eq!(scan.items[0].size_bytes, 90000);

    let clean = module.clean(&CleanContext::new(ctx), false).expect("clean");
    assert!(clean.errors.is_empty());
    assert_eq!(clean.bytes_reclaimed, 90000);

    let batches = runner.recorded_privileged_batches();
    assert_eq!(batches.len(), 1);
    assert_eq!(batches[0].len(), 2);
    assert_eq!(batches[0][0].program, nix_env_bin);
    assert_eq!(batches[0][1].program, nix_gc_bin);
    assert!(
        !batches[0]
            .iter()
            .any(|c| c.program.contains("switch-to-configuration"))
    );
}

#[test]
fn protects_booted_system_and_handles_extreme_days_and_failed_kept_closure() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sys_dir = dir.path().join("profiles");
    let store_dir = dir.path().join("store");
    fs::create_dir_all(&sys_dir).unwrap();
    let booted_store = store_dir.join("aaaa-sys1");
    let next_store = store_dir.join("bbbb-sys2");
    fs::create_dir_all(&booted_store).unwrap();
    fs::create_dir_all(&next_store).unwrap();

    let s1 = sys_dir.join("system-1-link");
    let s2 = sys_dir.join("system-2-link");
    symlink(&booted_store, &s1).unwrap();
    symlink(&next_store, &s2).unwrap();
    // `nixos-rebuild boot` updated `system` to #2, while host is still booted in #1
    symlink("system-2-link", sys_dir.join("system")).unwrap();
    let booted_link = dir.path().join("booted-system");
    symlink(&booted_store, &booted_link).unwrap();

    let runner = Arc::new(
        MockCommandRunner::new()
            .with_available("nix")
            .with_available("nix-env"),
    );
    let mut ctx = ScanContext::for_home(runner, dir.path().to_path_buf());
    ctx.paths.system_profiles_dir = sys_dir;
    ctx.paths.booted_system_path = booted_link;
    ctx.policy.retention = RetentionPolicy {
        keep_generations: Some(1),
        older_than_days: None,
    };

    let scan = GenerationsModule::new().scan(&ctx).expect("scan");
    assert!(scan.available);
    assert!(
        scan.items.is_empty(),
        "booted generation #1 must be protected"
    );
    assert!(
        !scan.requires_root,
        "zero removable system items must not require root"
    );

    // Extreme older_than_days must never panic or wrap negative into deleting everything
    let now = Utc::now();
    let gens = vec![make_gen(2, 1, true, now), make_gen(1, 2, false, now)];
    assert!(
        GenerationsModule::select_removable_generations(
            &gens,
            &RetentionPolicy {
                keep_generations: Some(1),
                older_than_days: Some(u64::MAX),
            },
            now,
        )
        .is_empty()
    );

    // If active symlink is missing (no is_current), keep=0 still preserves newest generation
    let no_active = vec![make_gen(2, 10, false, now), make_gen(1, 20, false, now)];
    let removable = GenerationsModule::select_removable_generations(
        &no_active,
        &RetentionPolicy {
            keep_generations: Some(0),
            older_than_days: None,
        },
        now,
    );
    assert_eq!(
        removable.iter().map(|g| g.number).collect::<Vec<_>>(),
        vec![1]
    );
}

#[test]
fn failed_kept_closure_query_does_not_overestimate_exclusive_bytes() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sys_dir = dir.path().join("profiles");
    fs::create_dir_all(&sys_dir).unwrap();
    let s1 = sys_dir.join("system-1-link");
    let s2 = sys_dir.join("system-2-link");
    symlink("/nix/store/aaaa-sys1", &s1).unwrap();
    symlink("/nix/store/bbbb-sys2", &s2).unwrap();
    symlink("system-2-link", sys_dir.join("system")).unwrap();

    let runner = Arc::new(
        MockCommandRunner::new()
            .with_available("nix")
            .on_command(
                "nix",
                &[
                    "--extra-experimental-features",
                    "nix-command",
                    "path-info",
                    "-r",
                    "-s",
                    &s1.to_string_lossy(),
                ],
                Ok(CommandOutput::ok("/nix/store/shared\t999999\n")),
            )
            .on_command(
                "nix",
                &[
                    "--extra-experimental-features",
                    "nix-command",
                    "path-info",
                    "-r",
                    "-s",
                    &s2.to_string_lossy(),
                ],
                Err("nix daemon error".to_string()),
            ),
    );
    let mut ctx = ScanContext::for_home(runner, dir.path().to_path_buf());
    ctx.paths.system_profiles_dir = sys_dir;
    ctx.policy.retention = RetentionPolicy {
        keep_generations: Some(1),
        older_than_days: None,
    };

    let scan = GenerationsModule::new().scan(&ctx).expect("scan");
    assert_eq!(scan.items.len(), 1);
    assert_eq!(scan.items[0].size_bytes, 0);
    assert!(!scan.warnings.is_empty());
}

#[test]
fn hm_exclusive_size_subtracts_store_paths_kept_by_system_generations() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sys_dir = dir.path().join("sys_profiles");
    let hm_dir = dir.path().join("hm_profiles");
    fs::create_dir_all(&sys_dir).unwrap();
    fs::create_dir_all(&hm_dir).unwrap();

    let s_keep = sys_dir.join("system-2-link");
    let h_old = hm_dir.join("home-manager-1-link");
    let h_keep = hm_dir.join("home-manager-2-link");
    symlink("/nix/store/sys-keep", &s_keep).unwrap();
    symlink("system-2-link", sys_dir.join("system")).unwrap();
    symlink("/nix/store/hm-old", &h_old).unwrap();
    symlink("/nix/store/hm-keep", &h_keep).unwrap();
    symlink("home-manager-2-link", hm_dir.join("home-manager")).unwrap();

    let runner = Arc::new(
        MockCommandRunner::new()
            .with_available("nix")
            .on_command(
                "nix",
                &[
                    "--extra-experimental-features",
                    "nix-command",
                    "path-info",
                    "-r",
                    "-s",
                    &h_old.to_string_lossy(),
                ],
                Ok(CommandOutput::ok(
                    "/nix/store/shared-with-sys\t5000\n/nix/store/hm-only\t1200\n",
                )),
            )
            .on_command(
                "nix",
                &[
                    "--extra-experimental-features",
                    "nix-command",
                    "path-info",
                    "-r",
                    "-s",
                    &s_keep.to_string_lossy(),
                    &h_keep.to_string_lossy(),
                ],
                Ok(CommandOutput::ok(
                    "/nix/store/shared-with-sys\t5000\n/nix/store/hm-keep\t3000\n",
                )),
            ),
    );
    let mut ctx = ScanContext::for_home(runner, dir.path().to_path_buf());
    ctx.paths.system_profiles_dir = sys_dir;
    ctx.paths.hm_profiles_dir = hm_dir;
    ctx.policy.retention = RetentionPolicy {
        keep_generations: Some(1),
        older_than_days: None,
    };

    let scan = GenerationsModule::new().scan(&ctx).expect("scan");
    assert_eq!(scan.items.len(), 1);
    assert_eq!(scan.items[0].id, "generations:hm:1");
    assert_eq!(scan.items[0].size_bytes, 1200);
}
