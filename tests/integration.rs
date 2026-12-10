use bit_janitor::core::Engine;
use bit_janitor::core::command::{CommandOutput, MockCommandRunner};
use bit_janitor::core::error::CleanerError;
use bit_janitor::core::types::{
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
    scan_ctx.system_profiles_dir = sys_profiles;
    scan_ctx.hm_profiles_dir = hm_profiles;
    scan_ctx.nix_store_dir = nix_store;
    scan_ctx.switch_to_configuration_bin = switch_bin.clone();
    scan_ctx.tmp_dirs = vec![tmp_dir];
    scan_ctx.retention = RetentionPolicy {
        keep_generations: Some(2),
        older_than_days: None,
    };

    let engine = Engine::default_modules();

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

#[test]
fn non_nixos_host_without_nix_gracefully_cleans_generic_modules() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();

    let home = root.join("home");
    let custom_cache = root.join("xdg-cache");
    let custom_data = root.join("xdg-data");
    let custom_cargo = root.join("cargo-home");
    let custom_gopath = root.join("go-path");
    let custom_gocache = root.join("go-cache");
    let custom_npm = root.join("npm-cache");
    let tmp_dir = root.join("tmp");

    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&tmp_dir).unwrap();

    // Custom XDG and toolchain caches + protected cargo binary
    let uv_pkg = custom_cache.join("uv/archive.whl");
    let cargo_crate = custom_cargo.join("registry/cache/clap.crate");
    let cargo_bin = custom_cargo.join("bin/cargo-watch");
    let go_mod = custom_gopath.join("pkg/mod/cache/download/foo.zip");
    let go_build = custom_gocache.join("00/build-obj");
    let npm_pkg = custom_npm.join("_cacache/pkg.tgz");
    let trash_file = custom_data.join("Trash/files/old.iso");
    let trash_info = custom_data.join("Trash/info/old.iso.trashinfo");

    write_sized_file(&uv_pkg, 1024);
    write_sized_file(&cargo_crate, 2048);
    write_sized_file(&cargo_bin, 256);
    write_sized_file(&go_mod, 1500);
    write_sized_file(&go_build, 500);
    write_sized_file(&npm_pkg, 1200);
    write_sized_file(&trash_file, 4096);
    write_sized_file(&trash_info, 128);

    // Stale tmp file
    let stale_tmp = tmp_dir.join("stale-build.log");
    write_sized_file(&stale_tmp, 1024);
    let old_time = SystemTime::now() - std::time::Duration::from_secs(14 * 24 * 3600);
    File::options()
        .write(true)
        .open(&stale_tmp)
        .unwrap()
        .set_modified(old_time)
        .unwrap();

    let docker_df = concat!(
        r#"{"Active":"0","Reclaimable":"200MB (100%)","Size":"200MB","TotalCount":"2","Type":"Images"}"#,
        "\n"
    );
    let runner = Arc::new(
        MockCommandRunner::new()
            .with_available_all(["docker", "journalctl"])
            .on_command(
                "docker",
                &["system", "df", "--format", "{{json .}}"],
                Ok(CommandOutput::ok(docker_df)),
            )
            .on_command(
                "journalctl",
                &["--disk-usage"],
                Ok(CommandOutput::ok(
                    "Archived and active journals take up 350.0M in the file system.\n",
                )),
            ),
    );

    let mut scan_ctx = ScanContext::for_home(runner.clone(), home);
    scan_ctx.xdg_cache_home = custom_cache;
    scan_ctx.xdg_data_home = custom_data;
    scan_ctx.cargo_home = custom_cargo;
    scan_ctx.go_path = custom_gopath;
    scan_ctx.go_cache = custom_gocache;
    scan_ctx.npm_cache = Some(custom_npm);
    scan_ctx.tmp_dirs = vec![tmp_dir];

    let engine = Engine::default_modules();
    let scans = engine.scan_all(&scan_ctx, None).expect("scan_all");

    let gen_report = scans.iter().find(|r| r.module_id == "generations").unwrap();
    assert!(!gen_report.available);
    assert!(gen_report.items.is_empty());
    assert!(
        gen_report
            .unavailable_reason
            .as_deref()
            .unwrap()
            .contains("Nix is not installed")
    );

    let store_report = scans.iter().find(|r| r.module_id == "nix_store").unwrap();
    assert!(!store_report.available);
    assert!(store_report.items.is_empty());
    assert!(
        store_report
            .unavailable_reason
            .as_deref()
            .unwrap()
            .contains("Nix is not installed")
    );

    for id in ["containers", "dev_caches", "system_temp", "trash"] {
        let rep = scans.iter().find(|r| r.module_id == id).unwrap();
        assert!(
            rep.available,
            "module {id} should be available on generic Linux"
        );
    }

    let clean_reports = engine
        .clean_all(&CleanContext::new(scan_ctx), None, false)
        .expect("clean_all");

    assert!(clean_reports.iter().all(|r| r.errors.is_empty()));
    assert!(!uv_pkg.exists());
    assert!(!cargo_crate.exists());
    assert!(cargo_bin.exists());
    assert!(!go_mod.exists());
    assert!(!go_build.exists());
    assert!(!npm_pkg.exists());
    assert!(!trash_file.exists());
    assert!(!trash_info.exists());
    assert!(!stale_tmp.exists());

    // Only journalctl should run in a single privileged batch
    let batches = runner.recorded_privileged_batches();
    assert_eq!(batches.len(), 1);
    assert_eq!(batches[0].len(), 1);
    assert_eq!(batches[0][0].program, "journalctl");
}

#[test]
fn non_nixos_host_with_standalone_nix_and_home_manager() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();

    let home = root.join("home");
    let custom_state = root.join("xdg-state");
    let hm_dir = custom_state.join("nix/profiles");
    let nix_store = root.join("nix/store");
    let daemon_dir = root.join("nix/var/nix/daemon-socket");
    let daemon_socket = daemon_dir.join("socket");

    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&hm_dir).unwrap();
    fs::create_dir_all(&nix_store).unwrap();
    fs::create_dir_all(&daemon_dir).unwrap();
    fs::write(&daemon_socket, b"").unwrap();

    let hm1 = hm_dir.join("home-manager-1-link");
    let hm2 = hm_dir.join("home-manager-2-link");
    symlink("/nix/store/aaaa-hm1", &hm1).unwrap();
    symlink("/nix/store/bbbb-hm2", &hm2).unwrap();
    symlink("home-manager-2-link", hm_dir.join("home-manager")).unwrap();

    let orphan_root = home.join("dev/result");
    fs::create_dir_all(orphan_root.parent().unwrap()).unwrap();
    symlink("/nix/store/cccc-pkg", &orphan_root).unwrap();

    let nix_bin = "/nix/var/nix/profiles/default/bin/nix";
    let nix_env_bin = "/nix/var/nix/profiles/default/bin/nix-env";
    let nix_gc_bin = "/nix/var/nix/profiles/default/bin/nix-collect-garbage";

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
                    &hm1.to_string_lossy(),
                ],
                Ok(CommandOutput::ok("/nix/store/hm1-only\t30000\n")),
            )
            .on_command(
                nix_bin,
                &[
                    "--extra-experimental-features",
                    "nix-command",
                    "path-info",
                    "-r",
                    "-s",
                    &hm2.to_string_lossy(),
                ],
                Ok(CommandOutput::ok("/nix/store/hm2-only\t70000\n")),
            )
            .on_command(
                nix_bin,
                &[
                    "--extra-experimental-features",
                    "nix-command",
                    "path-info",
                    "--closure-size",
                    "/nix/store/cccc-pkg",
                ],
                Ok(CommandOutput::ok("/nix/store/cccc-pkg\t12000\n")),
            )
            .on_program(
                nix_gc_bin,
                Ok(CommandOutput::ok("4 store paths deleted, 8.0 MiB freed\n")),
            ),
    );

    let mut scan_ctx = ScanContext::for_home(runner.clone(), home);
    scan_ctx.xdg_state_home = custom_state;
    scan_ctx.hm_profiles_dir = hm_dir;
    scan_ctx.nix_store_dir = nix_store;
    scan_ctx.nix_daemon_socket = daemon_socket;
    scan_ctx.retention = RetentionPolicy {
        keep_generations: Some(1),
        older_than_days: None,
    };

    let engine = Engine::default_modules();
    let filter = vec!["generations".to_string(), "nix_store".to_string()];
    let scans = engine.scan_all(&scan_ctx, Some(&filter)).expect("scan_all");

    let gen_rep = scans.iter().find(|r| r.module_id == "generations").unwrap();
    assert!(gen_rep.available);
    assert!(!gen_rep.requires_root);
    assert!(gen_rep.items.iter().any(|i| i.id == "generations:hm:1"));

    let store_rep = scans.iter().find(|r| r.module_id == "nix_store").unwrap();
    assert!(store_rep.available);
    assert!(store_rep.warnings.is_empty());

    let cleans = engine
        .clean_all(&CleanContext::new(scan_ctx), Some(&filter), false)
        .expect("clean_all");
    assert!(cleans.iter().all(|r| r.errors.is_empty()));
    assert!(runner.recorded_privileged_batches().is_empty());
    assert!(fs::symlink_metadata(&orphan_root).is_err());
}

#[test]
fn missing_pkexec_produces_clear_diagnostic_and_preserves_unprivileged_results() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();

    let home = root.join("home");
    let tmp_dir = root.join("tmp");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&tmp_dir).unwrap();

    let nix_eval_cache = home.join(".cache/nix/eval-cache");
    write_sized_file(&nix_eval_cache, 2048);

    let stale_tmp = tmp_dir.join("old-temp.txt");
    write_sized_file(&stale_tmp, 512);
    let old_time = SystemTime::now() - std::time::Duration::from_secs(10 * 24 * 3600);
    File::options()
        .write(true)
        .open(&stale_tmp)
        .unwrap()
        .set_modified(old_time)
        .unwrap();

    let runner = Arc::new(
        MockCommandRunner::new()
            .with_available("journalctl")
            .on_command(
                "journalctl",
                &["--disk-usage"],
                Ok(CommandOutput::ok(
                    "Archived and active journals take up 400.0M in the file system.\n",
                )),
            )
            .on_privileged_batch(|_| {
                Err(CleanerError::PrivilegeEscalationFailed {
                    backend: "pkexec".to_string(),
                    reason: "pkexec is not installed".to_string(),
                    hint: Some(
                        "Install polkit or run from a terminal with `bit-janitor clean --elevator sudo`."
                            .to_string(),
                    ),
                })
            }),
    );

    let mut scan_ctx = ScanContext::for_home(runner, home);
    scan_ctx.tmp_dirs = vec![tmp_dir];

    let engine = Engine::default_modules();
    let filter = vec!["dev_caches".to_string(), "system_temp".to_string()];
    let reports = engine
        .clean_all(&CleanContext::new(scan_ctx), Some(&filter), false)
        .expect("clean_all");

    let dev_rep = reports
        .iter()
        .find(|r| r.module_id == "dev_caches")
        .unwrap();
    assert!(dev_rep.errors.is_empty());
    assert_eq!(dev_rep.bytes_reclaimed, 2048);
    assert!(!nix_eval_cache.exists());

    let sys_rep = reports
        .iter()
        .find(|r| r.module_id == "system_temp")
        .unwrap();
    assert_eq!(sys_rep.bytes_reclaimed, 512);
    assert!(!stale_tmp.exists());
    assert_eq!(sys_rep.errors.len(), 1);
    assert!(sys_rep.errors[0].contains("pkexec is not installed"));
    assert!(sys_rep.errors[0].contains("--elevator sudo"));

    let journal_action = sys_rep
        .actions
        .iter()
        .find(|a| a.item_id == "system_temp:journal")
        .unwrap();
    assert_eq!(journal_action.bytes_reclaimed, 0);
    assert!(matches!(journal_action.status, ActionStatus::Failed(_)));
}

#[test]
fn macos_nix_darwin_end_to_end_scan_dry_run_and_clean() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();

    let home = root.join("Users/alice");
    let sys_profiles = root.join("nix/var/nix/profiles");
    let hm_profiles = home.join(".local/state/nix/profiles");
    let nix_store = root.join("nix/store");
    let tmpdir = root.join("private/var/folders/ab/cdef/T");

    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&sys_profiles).unwrap();
    fs::create_dir_all(&hm_profiles).unwrap();
    fs::create_dir_all(&nix_store).unwrap();
    fs::create_dir_all(&tmpdir).unwrap();

    // nix-darwin system generations: keep newest 2 (12 active, 11) -> 10 removable
    let sys10 = sys_profiles.join("system-10-link");
    let sys11 = sys_profiles.join("system-11-link");
    let sys12 = sys_profiles.join("system-12-link");
    symlink("/nix/store/aaaa-darwin10", &sys10).unwrap();
    symlink("/nix/store/bbbb-darwin11", &sys11).unwrap();
    symlink("/nix/store/cccc-darwin12", &sys12).unwrap();
    symlink("system-12-link", sys_profiles.join("system")).unwrap();

    // HM generations: keep newest 2 (3 active, 2) -> 1 removable
    let hm1 = hm_profiles.join("home-manager-1-link");
    let hm2 = hm_profiles.join("home-manager-2-link");
    let hm3 = hm_profiles.join("home-manager-3-link");
    symlink("/nix/store/dddd-hm1", &hm1).unwrap();
    symlink("/nix/store/eeee-hm2", &hm2).unwrap();
    symlink("/nix/store/ffff-hm3", &hm3).unwrap();
    symlink("home-manager-3-link", hm_profiles.join("home-manager")).unwrap();

    // GC roots: project result should be discovered; TCC-pruned & .app roots must be skipped
    let valid_gc_root = home.join("Projects/myapp/result");
    let tcc_lib_root = home.join("Library/result");
    let tcc_docs_root = home.join("Documents/result");
    let bundle_root = home.join("MyApp.app/result");
    for p in [&valid_gc_root, &tcc_lib_root, &tcc_docs_root, &bundle_root] {
        fs::create_dir_all(p.parent().unwrap()).unwrap();
    }
    symlink("/nix/store/1111-myapp", &valid_gc_root).unwrap();
    symlink("/nix/store/2222-lib", &tcc_lib_root).unwrap();
    symlink("/nix/store/3333-docs", &tcc_docs_root).unwrap();
    symlink("/nix/store/4444-app", &bundle_root).unwrap();

    // macOS developer caches + Homebrew download cache + protected bin + Linux-only thumbnails
    let pip_cache = home.join("Library/Caches/pip/wheels/pkg.whl");
    let uv_cache = home.join("Library/Caches/uv/archive/wheel.whl");
    let go_cache = home.join("Library/Caches/go-build/00/01");
    let yarn_cache = home.join("Library/Caches/Yarn/v6/pkg.tgz");
    let pnpm_store = home.join("Library/pnpm/store/v3/files/00/obj");
    let brew_cache = home.join("Library/Caches/Homebrew/downloads/bottle.tar.gz");
    let cargo_crate = home.join(".cargo/registry/cache/serde.crate");
    let cargo_bin_keep = home.join(".cargo/bin/keep-me");
    let linux_thumb_keep = home.join(".cache/thumbnails/normal/thumb.png");

    write_sized_file(&pip_cache, 256);
    write_sized_file(&uv_cache, 512);
    write_sized_file(&go_cache, 1024);
    write_sized_file(&yarn_cache, 1536);
    write_sized_file(&pnpm_store, 2048);
    write_sized_file(&brew_cache, 4096);
    write_sized_file(&cargo_crate, 1024);
    write_sized_file(&cargo_bin_keep, 128);
    write_sized_file(&linux_thumb_keep, 777);

    // macOS flat ~/.Trash
    let trash_dir = home.join(".Trash");
    let trash_file = trash_dir.join("old-installer.dmg");
    let trash_localized = trash_dir.join(".localized");
    write_sized_file(&trash_file, 3072);
    write_sized_file(&trash_localized, 0);

    // macOS $TMPDIR items (stale, fresh, protected Apple runtime entries)
    let stale_tmp = tmpdir.join("stale-build.log");
    write_sized_file(&stale_tmp, 1024);
    let old_time = SystemTime::now() - std::time::Duration::from_secs(14 * 24 * 3600);
    File::options()
        .write(true)
        .open(&stale_tmp)
        .unwrap()
        .set_modified(old_time)
        .unwrap();

    let fresh_tmp = tmpdir.join("fresh.log");
    write_sized_file(&fresh_tmp, 256);
    let apple_launchd = tmpdir.join("com.apple.launchd.abc");
    let apple_temp_items = tmpdir.join("TemporaryItems");
    fs::create_dir_all(&apple_launchd).unwrap();
    fs::create_dir_all(&apple_temp_items).unwrap();

    let docker_df = concat!(
        r#"{"Active":"0","Reclaimable":"300MB (100%)","Size":"300MB","TotalCount":"2","Type":"Images"}"#,
        "\n"
    );

    let nix_bin = "/run/current-system/sw/bin/nix";
    let nix_env_bin = "/run/current-system/sw/bin/nix-env";
    let nix_gc_bin = "/run/current-system/sw/bin/nix-collect-garbage";
    let runner = Arc::new(
        MockCommandRunner::new()
            .with_available_all([nix_bin, nix_env_bin, nix_gc_bin, "docker"])
            .on_command(
                nix_bin,
                &[
                    "--extra-experimental-features",
                    "nix-command",
                    "path-info",
                    "-r",
                    "-s",
                    &sys10.to_string_lossy(),
                ],
                Ok(CommandOutput::ok("/nix/store/darwin10-only\t100000\n")),
            )
            .on_command(
                nix_bin,
                &[
                    "--extra-experimental-features",
                    "nix-command",
                    "path-info",
                    "-r",
                    "-s",
                    &sys12.to_string_lossy(),
                    &sys11.to_string_lossy(),
                ],
                Ok(CommandOutput::ok("/nix/store/darwin-kept\t200000\n")),
            )
            .on_command(
                nix_bin,
                &[
                    "--extra-experimental-features",
                    "nix-command",
                    "path-info",
                    "-r",
                    "-s",
                    &hm1.to_string_lossy(),
                ],
                Ok(CommandOutput::ok("/nix/store/hm1-only\t50000\n")),
            )
            .on_command(
                nix_bin,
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
            .on_program(
                nix_gc_bin,
                Ok(CommandOutput::ok("5 store paths deleted, 10.0 MiB freed\n")),
            ),
    );

    let mut scan_ctx = ScanContext::for_macos_home(runner.clone(), home.clone());
    scan_ctx.system_profiles_dir = sys_profiles;
    scan_ctx.hm_profiles_dir = hm_profiles;
    scan_ctx.nix_store_dir = nix_store;
    scan_ctx.tmp_dirs = vec![tmpdir];
    scan_ctx.retention = RetentionPolicy {
        keep_generations: Some(2),
        older_than_days: None,
    };

    let engine = Engine::default_modules();
    let scans = engine.scan_all(&scan_ctx, None).expect("scan_all");
    assert_eq!(scans.len(), 6);

    let store_report = scans.iter().find(|r| r.module_id == "nix_store").unwrap();
    assert!(
        store_report
            .items
            .iter()
            .any(|i| i.path.as_deref() == Some(valid_gc_root.as_path()))
    );
    for skipped in [&tcc_lib_root, &tcc_docs_root, &bundle_root] {
        assert!(
            !store_report
                .items
                .iter()
                .any(|i| i.path.as_deref() == Some(skipped.as_path())),
            "TCC/bundle root {} should be pruned on macOS",
            skipped.display()
        );
    }

    let dev_rep = scans.iter().find(|r| r.module_id == "dev_caches").unwrap();
    assert!(
        !dev_rep
            .items
            .iter()
            .any(|i| i.id == "dev_caches:thumbnails")
    );
    assert!(dev_rep.items.iter().any(|i| i.id == "dev_caches:homebrew"));
    assert!(dev_rep.items.iter().any(|i| i.id == "dev_caches:pip"));

    let temp_rep = scans.iter().find(|r| r.module_id == "system_temp").unwrap();
    assert!(!temp_rep.requires_root);
    assert!(temp_rep.warnings.is_empty());

    // Dry-run leaves disk and privileged batches untouched
    let clean_ctx = CleanContext::new(scan_ctx);
    let dry_reports = engine
        .clean_all(&clean_ctx, None, true)
        .expect("clean_all dry_run");
    assert!(dry_reports.iter().all(|r| r.dry_run && r.errors.is_empty()));
    assert!(runner.recorded_privileged_batches().is_empty());
    assert!(brew_cache.exists());
    assert!(trash_file.exists());
    assert!(stale_tmp.exists());

    // Live clean
    let live_reports = engine
        .clean_all(&clean_ctx, None, false)
        .expect("clean_all live");
    assert!(
        live_reports
            .iter()
            .all(|r| !r.dry_run && r.errors.is_empty())
    );

    assert!(fs::symlink_metadata(&valid_gc_root).is_err());
    assert!(fs::symlink_metadata(&tcc_lib_root).is_ok());
    assert!(fs::symlink_metadata(&tcc_docs_root).is_ok());
    assert!(fs::symlink_metadata(&bundle_root).is_ok());

    assert!(!pip_cache.exists());
    assert!(!uv_cache.exists());
    assert!(!go_cache.exists());
    assert!(!yarn_cache.exists());
    assert!(!pnpm_store.exists());
    assert!(!brew_cache.exists());
    assert!(!cargo_crate.exists());
    assert!(cargo_bin_keep.exists());
    assert!(linux_thumb_keep.exists());

    assert!(trash_dir.is_dir());
    assert!(trash_localized.exists());
    assert!(!trash_file.exists());

    assert!(!stale_tmp.exists());
    assert!(fresh_tmp.exists());
    assert!(apple_launchd.exists());
    assert!(apple_temp_items.exists());

    // Exactly one privileged batch containing nix-env + nix-collect-garbage, NO switch-to-configuration or journalctl
    let batches = runner.recorded_privileged_batches();
    assert_eq!(batches.len(), 1);
    assert!(
        batches[0]
            .iter()
            .any(|c| c.program == nix_env_bin && c.args.contains(&"10".to_string()))
    );
    assert!(batches[0].iter().any(|c| c.program == nix_gc_bin));
    assert!(
        !batches[0]
            .iter()
            .any(|c| c.program.contains("switch-to-configuration") || c.program == "journalctl")
    );
}

#[test]
fn macos_standalone_nix_without_nix_darwin_requires_zero_root() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();

    let home = root.join("Users/alice");
    let hm_dir = home.join(".local/state/nix/profiles");
    let nix_store = root.join("nix/store");
    let daemon_dir = root.join("nix/var/nix/daemon-socket");
    let daemon_socket = daemon_dir.join("socket");

    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&hm_dir).unwrap();
    fs::create_dir_all(&nix_store).unwrap();
    fs::create_dir_all(&daemon_dir).unwrap();
    fs::write(&daemon_socket, b"").unwrap();

    let hm1 = hm_dir.join("home-manager-1-link");
    let hm2 = hm_dir.join("home-manager-2-link");
    symlink("/nix/store/aaaa-hm1", &hm1).unwrap();
    symlink("/nix/store/bbbb-hm2", &hm2).unwrap();
    symlink("home-manager-2-link", hm_dir.join("home-manager")).unwrap();

    let nix_bin = "/nix/var/nix/profiles/default/bin/nix";
    let nix_env_bin = "/nix/var/nix/profiles/default/bin/nix-env";
    let nix_gc_bin = "/nix/var/nix/profiles/default/bin/nix-collect-garbage";
    let runner = Arc::new(
        MockCommandRunner::new()
            .with_available_all([nix_bin, nix_env_bin, nix_gc_bin])
            .on_program(
                nix_gc_bin,
                Ok(CommandOutput::ok("2 store paths deleted, 3.0 MiB freed\n")),
            ),
    );

    let mut scan_ctx = ScanContext::for_macos_home(runner.clone(), home);
    scan_ctx.hm_profiles_dir = hm_dir;
    scan_ctx.nix_store_dir = nix_store;
    scan_ctx.nix_daemon_socket = daemon_socket;
    scan_ctx.retention = RetentionPolicy {
        keep_generations: Some(1),
        older_than_days: None,
    };

    let engine = Engine::default_modules();
    let filter = vec!["generations".to_string(), "nix_store".to_string()];
    let scans = engine.scan_all(&scan_ctx, Some(&filter)).expect("scan_all");
    let gen_rep = scans.iter().find(|r| r.module_id == "generations").unwrap();
    assert!(gen_rep.available);
    assert!(!gen_rep.requires_root);

    let cleans = engine
        .clean_all(&CleanContext::new(scan_ctx), Some(&filter), false)
        .expect("clean_all");
    assert!(cleans.iter().all(|r| r.errors.is_empty()));
    assert!(runner.recorded_privileged_batches().is_empty());
}
