use crate::common::{days_from_now, set_modified, write_sized_file};
use bit_janitor::core::Engine;
use bit_janitor::core::command::{CommandOutput, MockCommandRunner};
use bit_janitor::core::platform::HostCapabilities;
use bit_janitor::core::types::{
    ActionStatus, CleanContext, RetentionPolicy, RiskLevel, ScanContext,
};
use std::fs;
use std::os::unix::fs::symlink;
use std::sync::Arc;

#[test]
fn end_to_end_scan_dry_run_and_clean_with_single_pkexec_batch() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();

    let home = root.join("home");
    let sys_profiles = root.join("sys_profiles");
    let hm_profiles = home.join(".local/state/nix/profiles");
    let nix_store = root.join("nix/store");
    let tmp_dir = root.join("tmp");
    let switch_bin = root.join("switch-to-configuration");

    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&sys_profiles).unwrap();
    fs::create_dir_all(&hm_profiles).unwrap();
    fs::create_dir_all(&nix_store).unwrap();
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

    // Dev caches + protected .cargo/bin & .yarn/bin
    let nix_cache_file = home.join(".cache/nix/eval-cache.sqlite");
    let thumb_file = home.join(".cache/thumbnails/normal/thumb.png");
    let yarn_classic_pkg = home.join(".cache/yarn/v6/lodash.tgz");
    let yarn_berry_pkg = home.join(".yarn/berry/cache/react.zip");
    let yarn_bin_keep = home.join(".yarn/bin/keep-yarn-bin");
    let cargo_crate = home.join(".cargo/registry/cache/serde.crate");
    let cargo_bin_keep = home.join(".cargo/bin/keep-me");
    write_sized_file(&nix_cache_file, 2048);
    write_sized_file(&thumb_file, 1024);
    write_sized_file(&yarn_classic_pkg, 1536);
    write_sized_file(&yarn_berry_pkg, 2560);
    write_sized_file(&yarn_bin_keep, 128);
    write_sized_file(&cargo_crate, 4096);
    write_sized_file(&cargo_bin_keep, 128);

    // User Trash
    let trash_file = home.join(".local/share/Trash/files/old-archive.tar");
    let trash_info = home.join(".local/share/Trash/info/old-archive.tar.trashinfo");
    let trash_dirsizes = home.join(".local/share/Trash/directorysizes");
    write_sized_file(&trash_file, 3072);
    write_sized_file(&trash_info, 96);
    write_sized_file(&trash_dirsizes, 48);

    // Temp files (stale, fresh, hidden)
    let stale_tmp = tmp_dir.join("stale-file.txt");
    write_sized_file(&stale_tmp, 1024);

    let fresh_tmp = tmp_dir.join("fresh-file.txt");
    write_sized_file(&fresh_tmp, 512);
    set_modified(&fresh_tmp, days_from_now(14));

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
                &[
                    "--extra-experimental-features",
                    "nix-command",
                    "path-info",
                    "-r",
                    "-s",
                    &sys10.to_string_lossy(),
                ],
                Ok(CommandOutput::ok("/nix/store/sys10-exclusive\t100000\n")),
            )
            .on_command(
                "nix",
                &[
                    "--extra-experimental-features",
                    "nix-command",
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
                &[
                    "--extra-experimental-features",
                    "nix-command",
                    "path-info",
                    "-r",
                    "-s",
                    &hm1.to_string_lossy(),
                ],
                Ok(CommandOutput::ok("/nix/store/hm1-exclusive\t50000\n")),
            )
            .on_command(
                "nix",
                &[
                    "--extra-experimental-features",
                    "nix-command",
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

    let mut scan_ctx = ScanContext::for_home(runner.clone(), home.clone());
    scan_ctx.paths.system_profiles_dir = sys_profiles;
    scan_ctx.paths.hm_profiles_dir = hm_profiles;
    scan_ctx.paths.nix_store_dir = nix_store;
    scan_ctx.paths.switch_to_configuration_bin = switch_bin.clone();
    scan_ctx.paths.tmp_dirs = vec![tmp_dir];
    scan_ctx.now = days_from_now(14);
    scan_ctx.policy.retention = RetentionPolicy {
        keep_generations: Some(2),
        older_than_days: None,
    };

    let engine = Engine::for_capabilities(&HostCapabilities::nixos());

    // 1. Scan all 6 modules
    let scan_reports = engine.scan_all(&scan_ctx, None).expect("scan_all");
    assert_eq!(scan_reports.len(), 6);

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

    let dev_caches_report = scan_reports
        .iter()
        .find(|r| r.module_id == "dev_caches")
        .unwrap();
    assert!(
        dev_caches_report
            .items
            .iter()
            .any(|i| i.id == "dev_caches:yarn" && i.size_bytes == 1536 + 2560)
    );

    let trash_report = scan_reports
        .iter()
        .find(|r| r.module_id == "trash")
        .unwrap();
    let trash_item = trash_report
        .items
        .iter()
        .find(|i| i.id == "trash:user")
        .unwrap();
    assert_eq!(trash_item.risk_level, RiskLevel::Moderate);
    assert!(trash_item.selected_by_default);
    assert!(!trash_item.requires_root);

    // 2. Dry-run clean: zero mutations, zero privileged batches, zero mutating commands
    let clean_ctx = CleanContext::new(scan_ctx.clone());
    let dry_reports = engine
        .clean_all(&clean_ctx, None, true)
        .expect("clean_all dry_run");
    assert!(dry_reports.iter().all(|r| r.dry_run && r.errors.is_empty()));
    assert!(fs::symlink_metadata(&valid_gc_root).is_ok());
    assert!(nix_cache_file.exists());
    assert!(yarn_classic_pkg.exists());
    assert!(yarn_berry_pkg.exists());
    assert!(trash_file.exists());
    assert!(trash_info.exists());
    assert!(trash_dirsizes.exists());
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
    assert!(!yarn_classic_pkg.exists());
    assert!(!yarn_berry_pkg.exists());
    assert!(yarn_bin_keep.exists());
    assert!(!cargo_crate.exists());
    assert!(cargo_bin_keep.exists());
    assert!(!trash_file.exists());
    assert!(!trash_info.exists());
    assert!(!trash_dirsizes.exists());
    assert!(home.join(".local/share/Trash/files").is_dir());
    assert!(home.join(".local/share/Trash/info").is_dir());
    assert!(!stale_tmp.exists());
    assert!(fresh_tmp.exists());
    assert!(hidden_x11.exists());

    // Verify Docker pruned containers/images/build_cache selectively (never `system prune` or volumes)
    let cmds = runner.recorded_commands();
    let container_prune_idx = cmds
        .iter()
        .position(|(p, a)| p == "docker" && a == &["container", "prune", "-f"])
        .expect("docker container prune -f");
    let image_prune_idx = cmds
        .iter()
        .position(|(p, a)| p == "docker" && a == &["image", "prune", "-af"])
        .expect("docker image prune -af");
    assert!(
        container_prune_idx < image_prune_idx,
        "stopped containers must be pruned before images"
    );
    assert!(!cmds.iter().any(|(p, a)| p == "docker"
        && a.first().map(String::as_str) == Some("system")
        && a.get(1).map(String::as_str) == Some("prune")));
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
    let vol_ctx = CleanContext::new(scan_ctx)
        .with_opt_in(bit_janitor::core::types::OptInKind::ContainerVolumes);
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
