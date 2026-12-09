use chrono::Utc;
use nix_cleaner::core::Engine;
use nix_cleaner::core::command::{CommandOutput, MockCommandRunner};
use nix_cleaner::core::types::{
    ActionStatus, CleanContext, RetentionPolicy, RiskLevel, ScanContext,
};
use std::fs::{self, File};
use std::os::unix::fs::symlink;
use std::path::Path;
use std::sync::Arc;
use std::time::SystemTime;

fn write_sized_file(path: &Path, size: usize) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    fs::write(path, vec![b'x'; size]).expect("write file");
}

#[test]
fn end_to_end_scan_dry_run_and_clean_with_single_pkexec_batch() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();

    let home = root.join("home");
    let sys_profiles = root.join("sys_profiles");
    let hm_profiles = home.join(".local/state/nix/profiles");
    let tmp_dir = root.join("tmp");
    let switch_bin = root.join("switch-to-configuration");

    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&sys_profiles).unwrap();
    fs::create_dir_all(&hm_profiles).unwrap();
    fs::create_dir_all(&tmp_dir).unwrap();
    fs::write(&switch_bin, "#!/bin/sh\n").unwrap();

    // System generations: keep newest 2 (12 active, 11) -> 10 is removable
    let sys10 = sys_profiles.join("system-10-link");
    let sys11 = sys_profiles.join("system-11-link");
    let sys12 = sys_profiles.join("system-12-link");
    symlink("/nix/store/aaaa-sys10", &sys10).unwrap();
    symlink("/nix/store/bbbb-sys11", &sys11).unwrap();
    symlink("/nix/store/cccc-sys12", &sys12).unwrap();
    symlink("system-12-link", sys_profiles.join("system")).unwrap();

    // HM generations: keep newest 2 (3 active, 2) -> 1 is removable
    let hm1 = hm_profiles.join("home-manager-1-link");
    let hm2 = hm_profiles.join("home-manager-2-link");
    let hm3 = hm_profiles.join("home-manager-3-link");
    symlink("/nix/store/dddd-hm1", &hm1).unwrap();
    symlink("/nix/store/eeee-hm2", &hm2).unwrap();
    symlink("/nix/store/ffff-hm3", &hm3).unwrap();
    symlink("home-manager-3-link", hm_profiles.join("home-manager")).unwrap();

    // GC root symlinks
    let valid_gc_root = home.join("projects/myapp/result");
    fs::create_dir_all(valid_gc_root.parent().unwrap()).unwrap();
    symlink("/nix/store/1111-myapp", &valid_gc_root).unwrap();

    let too_deep_gc_root = home.join("a/b/c/d/result");
    fs::create_dir_all(too_deep_gc_root.parent().unwrap()).unwrap();
    symlink("/nix/store/2222-too-deep", &too_deep_gc_root).unwrap();

    // Dev caches + protected .cargo/bin
    let nix_cache_file = home.join(".cache/nix/eval-cache.sqlite");
    let thumb_file = home.join(".cache/thumbnails/normal/thumb.png");
    let cargo_crate = home.join(".cargo/registry/cache/serde.crate");
    let cargo_bin_keep = home.join(".cargo/bin/keep-me");
    write_sized_file(&nix_cache_file, 2048);
    write_sized_file(&thumb_file, 1024);
    write_sized_file(&cargo_crate, 4096);
    write_sized_file(&cargo_bin_keep, 128);

    // Temp files (stale, fresh, hidden)
    let stale_tmp = tmp_dir.join("stale-file.txt");
    write_sized_file(&stale_tmp, 1024);
    let old_time = SystemTime::now() - std::time::Duration::from_secs(14 * 24 * 3600);
    File::options()
        .write(true)
        .open(&stale_tmp)
        .unwrap()
        .set_modified(old_time)
        .unwrap();

    let fresh_tmp = tmp_dir.join("fresh-file.txt");
    write_sized_file(&fresh_tmp, 512);

    let hidden_x11 = tmp_dir.join(".X11-unix");
    fs::create_dir_all(&hidden_x11).unwrap();

    let docker_df = concat!(
        r#"{"Active":"1","Reclaimable":"500MB (50%)","Size":"1GB","TotalCount":"3","Type":"Images"}"#,
        "\n",
        r#"{"Active":"0","Reclaimable":"20MB (100%)","Size":"20MB","TotalCount":"2","Type":"Containers"}"#,
        "\n",
        r#"{"Active":"0","Reclaimable":"100MB (100%)","Size":"100MB","TotalCount":"1","Type":"Local Volumes"}"#,
        "\n",
        r#"{"Active":"0","Reclaimable":"250MB","Size":"250MB","TotalCount":"5","Type":"Build Cache"}"#,
        "\n"
    );

    let runner = Arc::new(
        MockCommandRunner::new()
            .with_available_all([
                "nix",
                "nix-env",
                "nix-collect-garbage",
                "docker",
                "journalctl",
            ])
            .on_command(
                "nix",
                &["path-info", "-r", "-s", &sys10.to_string_lossy()],
                Ok(CommandOutput::ok("/nix/store/sys10-exclusive\t100000\n")),
            )
            .on_command(
                "nix",
                &[
                    "path-info",
                    "-r",
                    "-s",
                    &sys12.to_string_lossy(),
                    &sys11.to_string_lossy(),
                ],
                Ok(CommandOutput::ok("/nix/store/sys-kept\t200000\n")),
            )
            .on_command(
                "nix",
                &["path-info", "-r", "-s", &hm1.to_string_lossy()],
                Ok(CommandOutput::ok("/nix/store/hm1-exclusive\t50000\n")),
            )
            .on_command(
                "nix",
                &[
                    "path-info",
                    "-r",
                    "-s",
                    &hm3.to_string_lossy(),
                    &hm2.to_string_lossy(),
                ],
                Ok(CommandOutput::ok("/nix/store/hm-kept\t80000\n")),
            )
            .on_command(
                "docker",
                &["system", "df", "--format", "{{json .}}"],
                Ok(CommandOutput::ok(docker_df)),
            )
            .on_command(
                "journalctl",
                &["--disk-usage"],
                Ok(CommandOutput::ok(
                    "Archived and active journals take up 450.0M in the file system.\n",
                )),
            )
            .on_program(
                "nix-collect-garbage",
                Ok(CommandOutput::ok("5 store paths deleted, 12.0 MiB freed\n")),
            ),
    );

    let scan_ctx = ScanContext {
        runner: runner.clone(),
        home_dir: home.clone(),
        system_profiles_dir: sys_profiles.clone(),
        hm_profiles_dir: hm_profiles.clone(),
        legacy_hm_profiles_dir: None,
        switch_to_configuration_bin: switch_bin.clone(),
        tmp_dirs: vec![tmp_dir.clone()],
        retention: RetentionPolicy {
            keep_generations: Some(2),
            older_than_days: None,
        },
        gc_root_max_depth: 4,
        journal_vacuum_size: "200M".to_string(),
        tmp_min_age_days: 7,
        now: Utc::now(),
    };

    let engine = Engine::default_modules();

    // 1. Scan all 5 modules
    let scan_reports = engine.scan_all(&scan_ctx, None).expect("scan_all");
    assert_eq!(scan_reports.len(), 5);

    let gen_report = scan_reports
        .iter()
        .find(|r| r.module_id == "generations")
        .unwrap();
    assert!(
        gen_report
            .items
            .iter()
            .any(|i| i.id == "generations:system:10")
    );
    assert!(gen_report.items.iter().any(|i| i.id == "generations:hm:1"));

    let store_report = scan_reports
        .iter()
        .find(|r| r.module_id == "nix_store")
        .unwrap();
    assert!(
        store_report
            .items
            .iter()
            .any(|i| i.path.as_deref() == Some(valid_gc_root.as_path()))
    );
    assert!(
        !store_report
            .items
            .iter()
            .any(|i| i.path.as_deref() == Some(too_deep_gc_root.as_path()))
    );

    let containers_report = scan_reports
        .iter()
        .find(|r| r.module_id == "containers")
        .unwrap();
    let volumes = containers_report
        .items
        .iter()
        .find(|i| i.id == "containers:docker:volumes")
        .unwrap();
    assert!(!volumes.selected_by_default);
    assert_eq!(volumes.risk_level, RiskLevel::Caution);

    // 2. Dry-run clean: zero mutations, zero privileged batches, zero mutating commands
    let clean_ctx = CleanContext::new(scan_ctx.clone());
    let dry_reports = engine
        .clean_all(&clean_ctx, None, true)
        .expect("clean_all dry_run");
    assert!(dry_reports.iter().all(|r| r.dry_run && r.errors.is_empty()));
    assert!(fs::symlink_metadata(&valid_gc_root).is_ok());
    assert!(nix_cache_file.exists());
    assert!(stale_tmp.exists());
    assert!(runner.recorded_privileged_batches().is_empty());
    assert!(
        !runner
            .recorded_commands()
            .iter()
            .any(|(prog, args)| prog == "docker" && args.iter().any(|a| a == "prune"))
    );

    // 3. Live clean: verifies deletions, protections, and single pkexec batch
    let live_reports = engine
        .clean_all(&clean_ctx, None, false)
        .expect("clean_all live");
    assert!(
        live_reports
            .iter()
            .all(|r| !r.dry_run && r.errors.is_empty())
    );

    // Check actions are Cleaned (not Skipped) after unified batch
    for report in &live_reports {
        for action in &report.actions {
            assert_eq!(
                action.status,
                ActionStatus::Cleaned,
                "unexpected status in {}: {:?}",
                report.module_id,
                action
            );
        }
    }

    // Verify filesystem state
    assert!(fs::symlink_metadata(&valid_gc_root).is_err());
    assert!(fs::symlink_metadata(&too_deep_gc_root).is_ok());
    assert!(!nix_cache_file.exists());
    assert!(!thumb_file.exists());
    assert!(!cargo_crate.exists());
    assert!(cargo_bin_keep.exists());
    assert!(!stale_tmp.exists());
    assert!(fresh_tmp.exists());
    assert!(hidden_x11.exists());

    // Verify Docker pruned images/containers/build_cache, NOT volumes
    let cmds = runner.recorded_commands();
    assert!(
        cmds.iter()
            .any(|(p, a)| p == "docker" && a == &["system", "prune", "-af"])
    );
    assert!(
        cmds.iter()
            .any(|(p, a)| p == "docker" && a == &["builder", "prune", "-af"])
    );
    assert!(
        !cmds
            .iter()
            .any(|(p, a)| p == "docker" && a.iter().any(|s| s == "volume"))
    );

    // Verify EXACTLY ONE privileged batch containing system generations + GC + switch-to-configuration + journalctl
    let batches = runner.recorded_privileged_batches();
    assert_eq!(batches.len(), 1, "expected exactly one pkexec batch");
    let batch = &batches[0];
    assert!(
        batch
            .iter()
            .any(|c| c.program == "nix-env" && c.args.contains(&"10".to_string()))
    );
    assert!(batch.iter().any(|c| c.program == "nix-collect-garbage"));
    assert!(
        batch
            .iter()
            .any(|c| c.program == switch_bin.to_string_lossy() && c.args == ["boot"])
    );
    assert!(
        batch
            .iter()
            .any(|c| c.program == "journalctl" && c.args == ["--vacuum-size=200M"])
    );

    // 4. Opt-in volumes test
    let mut vol_ctx = CleanContext::new(scan_ctx);
    vol_ctx.include_volumes = true;
    engine
        .clean_all(&vol_ctx, Some(&["containers".to_string()]), false)
        .expect("clean volumes opt-in");
    assert!(
        runner
            .recorded_commands()
            .iter()
            .any(|(p, a)| p == "docker" && a == &["volume", "prune", "-af"])
    );
}
