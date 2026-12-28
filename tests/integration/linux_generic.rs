use crate::common::{set_file_age_days, write_sized_file};
use bit_janitor::core::Engine;
use bit_janitor::core::command::{CommandOutput, MockCommandRunner};
use bit_janitor::core::error::CleanerError;
use bit_janitor::core::platform::{HostCapabilities, LinuxDistro};
use bit_janitor::core::types::{ActionStatus, CleanContext, RetentionPolicy, ScanContext};
use std::fs;
use std::os::unix::fs::symlink;
use std::sync::Arc;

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
    set_file_age_days(&stale_tmp, 14);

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
    set_file_age_days(&stale_tmp, 10);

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
