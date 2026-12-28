use bit_janitor::core::Engine;
use bit_janitor::core::command::{CommandOutput, MockCommandRunner};
use bit_janitor::core::error::CleanerError;
use bit_janitor::core::platform::{HostCapabilities, LinuxDistro};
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
    scan_ctx.paths.system_profiles_dir = sys_profiles;
    scan_ctx.paths.hm_profiles_dir = hm_profiles;
    scan_ctx.paths.nix_store_dir = nix_store;
    scan_ctx.paths.switch_to_configuration_bin = switch_bin.clone();
    scan_ctx.paths.tmp_dirs = vec![tmp_dir];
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
    scan_ctx.paths.xdg_cache_home = custom_cache;
    scan_ctx.paths.xdg_data_home = custom_data;
    scan_ctx.paths.cargo_home = custom_cargo;
    scan_ctx.paths.go_path = custom_gopath;
    scan_ctx.paths.go_cache = custom_gocache;
    scan_ctx.paths.npm_cache = Some(custom_npm);
    scan_ctx.paths.tmp_dirs = vec![tmp_dir];

    let engine = Engine::for_capabilities(&HostCapabilities::nixos());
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
    scan_ctx.paths.xdg_state_home = custom_state;
    scan_ctx.paths.hm_profiles_dir = hm_dir;
    scan_ctx.paths.nix_store_dir = nix_store;
    scan_ctx.paths.nix_daemon_socket = daemon_socket;
    scan_ctx.policy.retention = RetentionPolicy {
        keep_generations: Some(1),
        older_than_days: None,
    };

    let mut caps = HostCapabilities::linux(LinuxDistro::Fedora);
    caps.has_nix = true;
    let engine = Engine::for_capabilities(&caps);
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
            .on_privileged_tasks(|_| {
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
    scan_ctx.paths.tmp_dirs = vec![tmp_dir];

    let engine = Engine::for_capabilities(&HostCapabilities::linux(LinuxDistro::Other));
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
    scan_ctx.paths.system_profiles_dir = sys_profiles;
    scan_ctx.paths.hm_profiles_dir = hm_profiles;
    scan_ctx.paths.nix_store_dir = nix_store;
    scan_ctx.paths.tmp_dirs = vec![tmpdir];
    scan_ctx.policy.retention = RetentionPolicy {
        keep_generations: Some(2),
        older_than_days: None,
    };

    let mut caps = HostCapabilities::macos();
    caps.has_nix = true;
    caps.has_homebrew = true;
    let engine = Engine::for_capabilities(&caps);
    let scans = engine.scan_all(&scan_ctx, None).expect("scan_all");
    assert_eq!(scans.len(), 8);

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
    assert!(!dev_rep.items.iter().any(|i| i.id == "dev_caches:homebrew"));
    assert!(dev_rep.items.iter().any(|i| i.id == "dev_caches:pip"));

    let brew_rep = scans.iter().find(|r| r.module_id == "homebrew").unwrap();
    assert!(brew_rep.available);
    assert!(!brew_rep.requires_root);
    assert!(brew_rep.items.iter().any(|i| i.id == "homebrew:cache_dir"));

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
    scan_ctx.paths.hm_profiles_dir = hm_dir;
    scan_ctx.paths.nix_store_dir = nix_store;
    scan_ctx.paths.nix_daemon_socket = daemon_socket;
    scan_ctx.policy.retention = RetentionPolicy {
        keep_generations: Some(1),
        older_than_days: None,
    };

    let mut caps = HostCapabilities::macos();
    caps.has_nix = true;
    let engine = Engine::for_capabilities(&caps);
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

#[test]
fn cross_distro_linux_cleans_flatpak_and_coredumps_in_single_privileged_batch() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let home = root.join("home");
    let coredump_dir = home.join("var_lib_systemd_coredump");
    fs::create_dir_all(&coredump_dir).unwrap();
    write_sized_file(&coredump_dir.join("core.app.1000.zst"), 8192);

    let runner = Arc::new(
        MockCommandRunner::new()
            .with_available("flatpak")
            .on_command_status(
                "flatpak",
                &["uninstall", "--user", "--unused"],
                CommandOutput {
                    status_code: 1,
                    stdout: " 1. org.freedesktop.Platform 23.08 r\nProceed? [Y/n]: n\n".to_string(),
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
                    "org.freedesktop.Platform\t23.08\t400 MB\n",
                )),
            )
            .on_command_status(
                "flatpak",
                &["uninstall", "--system", "--unused"],
                CommandOutput {
                    status_code: 1,
                    stdout: " 1. org.kde.Platform 6.7 r\nProceed? [Y/n]: n\n".to_string(),
                    stderr: String::new(),
                },
            )
            .on_command(
                "flatpak",
                &[
                    "list",
                    "--system",
                    "--runtime",
                    "--columns=application,branch,size",
                ],
                Ok(CommandOutput::ok("org.kde.Platform\t6.7\t750 MB\n")),
            ),
    );

    let mut caps = HostCapabilities::linux(LinuxDistro::DebianUbuntu);
    caps.has_flatpak = true;
    caps.has_systemd_coredump = true;

    let scan_ctx = ScanContext::for_home(runner.clone(), home);
    let engine = Engine::for_capabilities(&caps);
    let scans = engine.scan_all(&scan_ctx, None).expect("scan_all");
    assert!(!scans.iter().any(|r| r.module_id == "generations"));
    assert!(
        scans
            .iter()
            .any(|r| r.module_id == "flatpak" && r.available)
    );
    assert!(
        scans
            .iter()
            .any(|r| r.module_id == "coredumps" && r.available)
    );

    let clean_ctx = CleanContext::new(scan_ctx);
    let dry = engine.clean_all(&clean_ctx, None, true).expect("dry_run");
    assert!(dry.iter().all(|r| r.errors.is_empty()));
    assert!(runner.recorded_privileged_batches().is_empty());

    let live = engine
        .clean_all(&clean_ctx, None, false)
        .expect("clean_all");
    assert!(live.iter().all(|r| r.errors.is_empty()));

    let batches = runner.recorded_privileged_batches();
    assert_eq!(batches.len(), 1);
    assert!(
        batches[0]
            .iter()
            .any(|c| c.program == "flatpak" && c.args.contains(&"--system".to_string()))
    );
    assert!(batches[0].iter().any(|c| c.program == "find"));
}

#[test]
fn fedora_workstation_and_silverblue_end_to_end_cleanup() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();

    // 1. Fedora 41 Workstation (DNF5 + Flatpak + Coredumps)
    let ws_home = root.join("workstation");
    write_sized_file(&ws_home.join("var_cache_libdnf5/updates/pkg.rpm"), 16_384);
    write_sized_file(
        &ws_home.join("var_lib_systemd_coredump/core.gnome.1000.zst"),
        4096,
    );

    let ws_runner = Arc::new(
        MockCommandRunner::new()
            .with_available_all(["dnf5", "flatpak"])
            .on_command(
                "dnf5",
                &[
                    "--cacheonly",
                    "repoquery",
                    "--unneeded",
                    "--queryformat",
                    "%{name}\\t%{installsize}\\n",
                ],
                Ok(CommandOutput::ok("orphan-dep\t102400\n")),
            )
            .on_command_status(
                "flatpak",
                &["uninstall", "--system", "--unused"],
                CommandOutput {
                    status_code: 1,
                    stdout: " 1. org.fedoraproject.Platform 41 r\nProceed? [Y/n]: n\n".to_string(),
                    stderr: String::new(),
                },
            )
            .on_command(
                "flatpak",
                &[
                    "list",
                    "--system",
                    "--runtime",
                    "--columns=application,branch,size",
                ],
                Ok(CommandOutput::ok(
                    "org.fedoraproject.Platform\t41\t600 MB\n",
                )),
            ),
    );

    let mut ws_caps = HostCapabilities::linux(LinuxDistro::Fedora);
    ws_caps.has_dnf = true;
    ws_caps.has_flatpak = true;
    ws_caps.has_systemd_coredump = true;
    let ws_engine = Engine::for_capabilities(&ws_caps);

    let ws_ctx = ScanContext::for_home(ws_runner.clone(), ws_home);
    let ws_live = ws_engine
        .clean_all(&CleanContext::new(ws_ctx), None, false)
        .expect("fedora ws clean");
    assert!(ws_live.iter().all(|r| r.errors.is_empty()));
    let ws_batches = ws_runner.recorded_privileged_batches();
    assert_eq!(ws_batches.len(), 1);
    assert!(
        ws_batches[0]
            .iter()
            .any(|c| c.program == "dnf5" && c.args == ["clean", "all"])
    );
    assert!(
        !ws_batches[0]
            .iter()
            .any(|c| c.args.contains(&"autoremove".to_string()))
    );
    assert!(
        ws_batches[0]
            .iter()
            .any(|c| c.program == "flatpak" && c.args.contains(&"--system".to_string()))
    );
    assert!(ws_batches[0].iter().any(|c| c.program == "find"));

    // 2. Fedora Silverblue (rpm-ostree + Flatpak)
    let sb_home = root.join("silverblue");
    write_sized_file(&sb_home.join("var_cache_rpm_ostree/repo/summary"), 8192);
    let sb_runner = Arc::new(MockCommandRunner::new().with_available("rpm-ostree").on_command(
        "rpm-ostree",
        &["status", "--json"],
        Ok(CommandOutput::ok(
            r#"{"deployments":[{"booted":true,"pinned":false,"staged":false,"version":"41.1"}]}"#,
        )),
    ));
    let mut sb_caps = HostCapabilities::linux(LinuxDistro::Fedora);
    sb_caps.is_ostree = true;
    sb_caps.has_rpm_ostree = true;
    let sb_engine = Engine::for_capabilities(&sb_caps);
    let mut sb_ctx = ScanContext::for_home(sb_runner.clone(), sb_home);
    sb_ctx.capabilities = sb_caps;
    let sb_live = sb_engine
        .clean_all(&CleanContext::new(sb_ctx), None, false)
        .expect("silverblue clean");
    assert!(sb_live.iter().all(|r| r.errors.is_empty()));
    let sb_batches = sb_runner.recorded_privileged_batches();
    assert_eq!(sb_batches.len(), 1);
    assert!(
        sb_batches[0]
            .iter()
            .any(|c| c.program == "rpm-ostree" && c.args == ["cleanup", "--base", "--repomd"])
    );
}

#[test]
fn arch_linux_end_to_end_paccache_aur_coredumps_and_opt_in_orphans() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("arch-home");
    write_sized_file(&home.join(".cache/yay/pkg-git/src.tar.gz"), 4096);
    write_sized_file(&home.join(".cache/yay/vcs.json"), 64);
    write_sized_file(&home.join(".cache/paru/clone/pkg.tar.zst"), 2048);
    write_sized_file(&home.join(".cache/paru/devel.toml"), 32);
    write_sized_file(
        &home.join("var_lib_systemd_coredump/core.zsh.1000.zst"),
        1024,
    );

    let runner = Arc::new(
        MockCommandRunner::new()
            .with_available("pacman")
            .on_command(
                "paccache",
                &["-d", "-k", "3"],
                Ok(CommandOutput::ok(
                    "==> finished dry run: 8 candidates (disk space saved: 250.0 MiB)\n",
                )),
            )
            .on_command(
                "paccache",
                &["-d", "-u", "-k", "0"],
                Ok(CommandOutput::ok(
                    "==> finished dry run: 2 candidates (disk space saved: 30.0 MiB)\n",
                )),
            )
            .on_command(
                "pacman",
                &["-Qtdq"],
                Ok(CommandOutput::ok("orphan-helper\n")),
            )
            .on_command(
                "pacman",
                &["-Qi", "orphan-helper"],
                Ok(CommandOutput::ok("Installed Size : 12.00 MiB\n")),
            ),
    );

    let mut caps = HostCapabilities::linux(LinuxDistro::Arch);
    caps.has_pacman = true;
    caps.has_paccache = true;
    caps.has_systemd_coredump = true;
    let engine = Engine::for_capabilities(&caps);

    let mut scan_ctx = ScanContext::for_home(runner.clone(), home.clone());
    scan_ctx.policy.retention = RetentionPolicy {
        keep_generations: Some(3),
        older_than_days: None,
    };

    let live = engine
        .clean_all(&CleanContext::new(scan_ctx.clone()), None, false)
        .expect("arch clean");
    assert!(live.iter().all(|r| r.errors.is_empty()));
    assert!(home.join(".cache/yay/vcs.json").exists());
    assert!(!home.join(".cache/yay/pkg-git").exists());
    assert!(home.join(".cache/paru/devel.toml").exists());
    assert!(!home.join(".cache/paru/clone").exists());

    let batches = runner.recorded_privileged_batches();
    assert_eq!(batches.len(), 1);
    assert!(
        batches[0]
            .iter()
            .any(|c| c.program == "paccache" && c.args == ["-r", "-k", "3"])
    );
    assert!(
        batches[0]
            .iter()
            .any(|c| c.program == "paccache" && c.args == ["-r", "-u", "-k", "0"])
    );
    assert!(batches[0].iter().any(|c| c.program == "find"));
    assert!(
        !batches[0]
            .iter()
            .any(|c| c.program == "pacman" && c.args.contains(&"-Rns".to_string()))
    );

    // Opt-in orphans
    let opt_ctx =
        CleanContext::new(scan_ctx).with_opt_in(bit_janitor::core::types::OptInKind::PacmanOrphans);
    engine
        .clean_all(&opt_ctx, Some(&["arch_pacman".to_string()]), false)
        .expect("arch orphans opt-in");
    let batches2 = runner.recorded_privileged_batches();
    assert_eq!(batches2.len(), 2);
    assert!(
        batches2[1]
            .iter()
            .any(|c| c.program == "pacman" && c.args == ["-Rns", "--noconfirm", "orphan-helper"])
    );
}

#[test]
fn opensuse_tumbleweed_end_to_end_zypper_snapper_and_linux_cleanup() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("opensuse-home");
    write_sized_file(&home.join("var_cache_zypp/packages/pkg.rpm"), 16_384);
    write_sized_file(
        &home.join("var_lib_systemd_coredump/core.app.1000.zst"),
        4096,
    );

    let configs_csv = "config,subvolume\nroot,/\n";
    let root_csv = "\
config,subvolume,number,default,active,type,pre-number,date,user,used-space,cleanup,description,userdata
root,/,0,no,no,single,,,root,0,,current,
root,/,10,no,no,pre,,2026-10-01 12:00:00,root,1048576,number,zypp pre,
root,/,11,no,no,post,10,2026-10-01 12:05:00,root,2097152,number,zypp post,
root,/,42,no,no,single,,2026-12-01 12:00:00,root,4194304,number,btrfs default,
root,/,50*,yes,yes,single,,2026-12-08 12:00:00,root,8388608,number,active booted,
";
    let zypper_dry = "\
Reading installed packages...
The following 2 packages are going to be REMOVED:
  kernel-default-6.11.0-1.1  kernel-default-6.11.1-1.1

2 packages to remove.
After the operation, 250.0 MiB will be freed.
";

    let runner = Arc::new(
        MockCommandRunner::new()
            .with_available_all(["zypper", "snapper", "btrfs", "flatpak"])
            .on_command(
                "zypper",
                &[
                    "--non-interactive",
                    "--no-refresh",
                    "purge-kernels",
                    "--dry-run",
                ],
                Ok(CommandOutput::ok(zypper_dry)),
            )
            .on_command(
                "snapper",
                &["--csvout", "list-configs"],
                Ok(CommandOutput::ok(configs_csv)),
            )
            .on_command(
                "btrfs",
                &["subvolume", "get-default", "/"],
                Ok(CommandOutput::ok(
                    "ID 300 gen 123 top level 256 path @/.snapshots/42/snapshot\n",
                )),
            )
            .on_command(
                "snapper",
                &["--utc", "--csvout", "-c", "root", "list"],
                Ok(CommandOutput::ok(root_csv)),
            )
            .on_command_status(
                "flatpak",
                &["uninstall", "--system", "--unused"],
                CommandOutput {
                    status_code: 1,
                    stdout: " 1. org.gnome.Platform 47 r\nProceed? [Y/n]: n\n".to_string(),
                    stderr: String::new(),
                },
            )
            .on_command(
                "flatpak",
                &[
                    "list",
                    "--system",
                    "--runtime",
                    "--columns=application,branch,size",
                ],
                Ok(CommandOutput::ok("org.gnome.Platform\t47\t500 MB\n")),
            ),
    );

    let mut caps = HostCapabilities::linux(LinuxDistro::OpenSuse);
    caps.has_zypper = true;
    caps.has_snapper = true;
    caps.has_flatpak = true;
    caps.has_systemd_coredump = true;
    let engine = Engine::for_capabilities(&caps);

    let mut scan_ctx = ScanContext::for_home(runner.clone(), home);
    scan_ctx.policy.retention = RetentionPolicy {
        keep_generations: Some(1),
        older_than_days: None,
    };

    let scans = engine.scan_all(&scan_ctx, None).expect("scan_all");
    assert!(!scans.iter().any(|r| r.module_id == "generations"));
    assert!(!scans.iter().any(|r| r.module_id == "fedora_dnf"));
    assert!(!scans.iter().any(|r| r.module_id == "arch_pacman"));

    let zypper_rep = scans
        .iter()
        .find(|r| r.module_id == "opensuse_zypper")
        .unwrap();
    assert!(zypper_rep.available);
    assert!(
        zypper_rep
            .items
            .iter()
            .any(|i| i.id == "opensuse_zypper:cache")
    );
    assert!(
        zypper_rep
            .items
            .iter()
            .any(|i| i.id == "opensuse_zypper:purge_kernels")
    );

    let snapper_rep = scans.iter().find(|r| r.module_id == "snapper").unwrap();
    assert!(snapper_rep.available);
    assert_eq!(snapper_rep.items.len(), 1);
    assert_eq!(snapper_rep.items[0].id, "snapper:root:pair:10:11");
    assert!(!snapper_rep.items.iter().any(|i| i.id.contains(":0")));
    assert!(!snapper_rep.items.iter().any(|i| i.id.contains(":42")));
    assert!(!snapper_rep.items.iter().any(|i| i.id.contains(":50")));

    // Dry-run executes no privileged batches
    let clean_ctx = CleanContext::new(scan_ctx);
    let dry = engine.clean_all(&clean_ctx, None, true).expect("dry_run");
    assert!(dry.iter().all(|r| r.errors.is_empty()));
    assert!(runner.recorded_privileged_batches().is_empty());

    // Live clean runs all privileged operations in a single batch
    let live = engine
        .clean_all(&clean_ctx, None, false)
        .expect("clean_all");
    assert!(live.iter().all(|r| r.errors.is_empty()));

    let batches = runner.recorded_privileged_batches();
    assert_eq!(batches.len(), 1);
    assert!(
        batches[0]
            .iter()
            .any(|c| c.program == "zypper" && c.args == ["--non-interactive", "clean", "--all"])
    );
    assert!(batches[0].iter().any(|c| {
        c.program == "zypper" && c.args == ["--non-interactive", "--no-refresh", "purge-kernels"]
    }));
    assert!(batches[0].iter().any(
        |c| c.program == "snapper" && c.args == ["-c", "root", "delete", "--sync", "10", "11"]
    ));
    assert!(
        batches[0]
            .iter()
            .filter(|c| c.program == "snapper")
            .all(|c| !c.args.iter().any(|a| a == "0"
                || a == "42"
                || a == "50"
                || a.contains("..")
                || a == "10-11"))
    );
    assert!(
        batches[0]
            .iter()
            .any(|c| c.program == "flatpak" && c.args.contains(&"--system".to_string()))
    );
    assert!(batches[0].iter().any(|c| c.program == "find"));
}

#[test]
fn macos_native_non_nix_end_to_end_homebrew_xcode_apfs_and_caches() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let home = root.join("Users/bob");

    let brew_bottle = home.join("Library/Caches/Homebrew/downloads/jq.bottle.tar.gz");
    let derived_file = home.join("Library/Developer/Xcode/DerivedData/App-xyz/Build.o");
    let archive_file =
        home.join("Library/Developer/Xcode/Archives/2026-12-01/App.xcarchive/Info.plist");
    let sim_data = home.join("Library/Developer/CoreSimulator/Devices/UNAVAIL-1/data");
    let chrome_cache = home.join("Library/Caches/Google/Chrome/Default/Cache/cache_entry");
    let safari_cache = home.join("Library/Caches/com.apple.Safari/Cache.db");
    let unlisted_cache = home.join("Library/Caches/OtherApp/state.bin");

    for (p, sz) in [
        (&brew_bottle, 4096usize),
        (&derived_file, 8192),
        (&archive_file, 16_384),
        (&chrome_cache, 2048),
        (&safari_cache, 4096),
        (&unlisted_cache, 4096),
    ] {
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        write_sized_file(p, sz);
    }
    fs::create_dir_all(&sim_data).unwrap();
    write_sized_file(&sim_data.join("device.plist"), 1024);

    let simctl_json = format!(
        r#"{{"devices":{{"com.apple.CoreSimulator.SimRuntime.iOS-16-4":[{{"name":"iPhone 14","dataPath":"{}"}}]}}}}"#,
        sim_data.display()
    );
    let tm_out = "\
Snapshots for disk /:
com.apple.os.update-AAAABBBB
com.apple.TimeMachine.2026-12-01-093000.local
";

    let runner = Arc::new(
        MockCommandRunner::new()
            .with_available_all(["brew", "xcrun", "tmutil"])
            .on_command(
                "brew",
                &["cleanup", "-s", "-n"],
                Ok(CommandOutput::ok(
                    "Would remove: /Users/bob/Library/Caches/Homebrew/downloads/jq.bottle.tar.gz\n==> This operation would free approximately 4.1KB of disk space.\n",
                )),
            )
            .on_command("brew", &["cleanup", "-s"], Ok(CommandOutput::ok("")))
            .on_command(
                "xcrun",
                &["simctl", "list", "devices", "unavailable", "-j"],
                Ok(CommandOutput::ok(&simctl_json)),
            )
            .on_command(
                "xcrun",
                &["simctl", "delete", "unavailable"],
                Ok(CommandOutput::ok("")),
            )
            .on_command(
                "tmutil",
                &["listlocalsnapshots", "/"],
                Ok(CommandOutput::ok(tm_out)),
            ),
    );

    let mut caps = HostCapabilities::macos();
    caps.has_nix = false;
    caps.has_homebrew = true;
    caps.has_xcode = true;
    caps.has_tmutil = true;
    let engine = Engine::for_capabilities(&caps);

    let scan_ctx = ScanContext::for_macos_home(runner.clone(), home);
    let scans = engine.scan_all(&scan_ctx, None).expect("scan_all");
    assert!(!scans.iter().any(|r| r.module_id == "generations"));
    assert!(!scans.iter().any(|r| r.module_id == "nix_store"));
    assert!(!scans.iter().any(|r| r.module_id == "fedora_dnf"));
    assert!(
        scans
            .iter()
            .any(|r| r.module_id == "homebrew" && r.available)
    );
    assert!(scans.iter().any(|r| r.module_id == "xcode" && r.available));
    assert!(
        scans
            .iter()
            .any(|r| r.module_id == "apfs_snapshots" && r.available)
    );
    assert!(
        scans
            .iter()
            .any(|r| r.module_id == "macos_caches" && r.available)
    );

    // Default clean requires zero root: cleans Homebrew, DerivedData, simctl unavailable, Chrome cache,
    // while leaving Archives, APFS snapshots, Safari, and unlisted caches intact.
    let default_clean = engine
        .clean_all(&CleanContext::new(scan_ctx.clone()), None, false)
        .expect("default clean");
    assert!(default_clean.iter().all(|r| r.errors.is_empty()));
    assert!(runner.recorded_privileged_batches().is_empty());
    assert!(!derived_file.exists());
    assert!(!chrome_cache.exists());
    assert!(archive_file.exists());
    assert!(safari_cache.exists());
    assert!(unlisted_cache.exists());
    assert!(
        runner
            .recorded_commands()
            .iter()
            .any(|(prog, args)| prog == "brew" && args == &["cleanup", "-s"])
    );
    assert!(
        runner
            .recorded_commands()
            .iter()
            .any(|(prog, args)| prog == "xcrun" && args == &["simctl", "delete", "unavailable"])
    );

    // Opt-in clean removes Xcode Archives and deletes APFS Time Machine snapshot in one privileged batch
    let opt_ctx = CleanContext::new(scan_ctx)
        .with_opt_in(bit_janitor::core::types::OptInKind::XcodeArchives)
        .with_opt_in(bit_janitor::core::types::OptInKind::ApfsSnapshots);
    let opt_clean = engine.clean_all(&opt_ctx, None, false).expect("opt clean");
    assert!(opt_clean.iter().all(|r| r.errors.is_empty()));
    assert!(!archive_file.exists());
    assert!(safari_cache.exists());
    assert!(unlisted_cache.exists());
    assert!(
        runner
            .recorded_commands()
            .iter()
            .any(|(prog, args)| prog == "brew" && args == &["cleanup", "-s"])
    );
    assert!(
        runner
            .recorded_commands()
            .iter()
            .any(|(prog, args)| prog == "xcrun" && args == &["simctl", "delete", "unavailable"])
    );

    let batches = runner.recorded_privileged_batches();
    assert_eq!(batches.len(), 1);
    assert!(
        batches[0]
            .iter()
            .any(|c| c.program == "tmutil"
                && c.args == ["deletelocalsnapshots", "2026-12-01-093000"])
    );
    assert!(
        !batches[0]
            .iter()
            .any(|c| c.args.iter().any(|a| a.contains("os.update")))
    );
}
