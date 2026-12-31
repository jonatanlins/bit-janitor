use crate::common::{days_from_now, set_modified, write_sized_file};
use bit_janitor::core::Engine;
use bit_janitor::core::command::{CommandOutput, MockCommandRunner};
use bit_janitor::core::platform::HostCapabilities;
use bit_janitor::core::types::{CleanContext, RetentionPolicy, ScanContext};
use std::fs;
use std::os::unix::fs::symlink;
use std::sync::Arc;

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

    let fresh_tmp = tmpdir.join("fresh.log");
    write_sized_file(&fresh_tmp, 256);
    set_modified(&fresh_tmp, days_from_now(14));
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
    scan_ctx.now = days_from_now(14);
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
