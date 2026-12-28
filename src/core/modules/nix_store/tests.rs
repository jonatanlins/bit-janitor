use super::*;
use crate::core::command::{CommandOutput, MockCommandRunner};
use crate::core::error::CleanerError;
use std::collections::HashSet;
use std::os::unix::fs::symlink;
use std::sync::Arc;

#[test]
fn finds_result_symlinks_respecting_max_depth_and_ignoring_non_nix_links() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path();

    let p1 = home.join("proj1");
    fs::create_dir_all(&p1).unwrap();
    let r1 = p1.join("result");
    let r2 = p1.join("result-man");
    let non_nix = p1.join("result-other");
    symlink("/nix/store/1111-app", &r1).unwrap();
    symlink("/nix/store/2222-doc", &r2).unwrap();
    symlink("/tmp/something", &non_nix).unwrap();

    // Depth 5 (walkdir depth relative to home: a(1)/b(2)/c(3)/d(4)/result(5)) -> excluded at depth 4
    let deep = home.join("a/b/c/d");
    fs::create_dir_all(&deep).unwrap();
    let deep_link = deep.join("result");
    symlink("/nix/store/3333-deep", &deep_link).unwrap();

    // Ignored dir (.git)
    let git_dir = home.join("repo/.git");
    fs::create_dir_all(&git_dir).unwrap();
    symlink("/nix/store/4444-git", git_dir.join("result")).unwrap();

    let (found, _) = NixStoreModule::find_result_symlinks_cancellable(
        home,
        4,
        HostPlatform::Linux,
        &CancelToken::new(),
    )
    .expect("scan");
    let paths: Vec<PathBuf> = found.into_iter().map(|(p, _, _)| p).collect();
    assert_eq!(paths, vec![r1, r2]);
}

#[test]
fn parses_nix_freed_bytes_output() {
    assert_eq!(
        NixStoreModule::parse_nix_freed_bytes("42 store paths deleted, 150.5 MiB freed"),
        (150.5 * 1024.0 * 1024.0_f64).round() as u64
    );
    assert_eq!(
        NixStoreModule::parse_nix_freed_bytes("1.5 GiB freed by hard-linking 120 files"),
        (1.5 * 1024.0 * 1024.0 * 1024.0_f64).round() as u64
    );
}

#[test]
fn reports_unavailable_on_non_nixos_host_without_nix() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("home");
    fs::create_dir_all(&home).unwrap();
    // Even if a stray symlink existed, scan skips walking when Nix isn't installed
    symlink("/nix/store/1111-app", home.join("result")).unwrap();

    let ctx = ScanContext::for_home(Arc::new(MockCommandRunner::new()), home);
    let module = NixStoreModule::new();
    let report = module.scan(&ctx).expect("scan");
    assert!(!report.available);
    assert!(report.items.is_empty());
    assert!(
        report
            .unavailable_reason
            .as_deref()
            .unwrap()
            .contains("Nix is not installed")
    );

    let clean = module.clean(&CleanContext::new(ctx), false).expect("clean");
    assert!(clean.actions.is_empty());
    assert!(clean.errors.is_empty());
}

#[test]
fn reports_unavailable_on_partial_nix_installation() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home1 = dir.path().join("home1");
    let home2 = dir.path().join("home2");
    fs::create_dir_all(&home1).unwrap();
    fs::create_dir_all(&home2).unwrap();

    // Case 1: /nix/store exists, but no Nix CLI in PATH
    let ctx_store_only = ScanContext::for_home(Arc::new(MockCommandRunner::new()), home1);
    fs::create_dir_all(&ctx_store_only.paths.nix_store_dir).unwrap();
    let rep1 = NixStoreModule::new().scan(&ctx_store_only).expect("scan");
    assert!(!rep1.available);
    assert!(
        rep1.unavailable_reason
            .as_deref()
            .unwrap()
            .contains("Nix CLI tools")
    );

    // Case 2: CLI exists, but /nix/store directory does not
    let ctx_cli_only = ScanContext::for_home(
        Arc::new(MockCommandRunner::new().with_available("nix")),
        home2,
    );
    let rep2 = NixStoreModule::new().scan(&ctx_cli_only).expect("scan");
    assert!(!rep2.available);
    assert!(
        rep2.unavailable_reason
            .as_deref()
            .unwrap()
            .contains("does not exist")
    );
}

#[test]
fn discovers_standalone_nix_from_default_profile_bin_and_uses_extra_experimental_features() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("home");
    fs::create_dir_all(&home).unwrap();
    let link = home.join("result");
    symlink("/nix/store/1111-app", &link).unwrap();

    let nix_bin = "/nix/var/nix/profiles/default/bin/nix";
    let gc_bin = "/nix/var/nix/profiles/default/bin/nix-collect-garbage";
    let runner = Arc::new(
        MockCommandRunner::new()
            .with_available(nix_bin)
            .with_available(gc_bin)
            .on_command(
                nix_bin,
                &[
                    "--extra-experimental-features",
                    "nix-command",
                    "path-info",
                    "--closure-size",
                    "/nix/store/1111-app",
                ],
                Ok(CommandOutput::ok("")),
            )
            .on_command(
                nix_bin,
                &[
                    "--extra-experimental-features",
                    "nix-command",
                    "store",
                    "optimise",
                ],
                Ok(CommandOutput::ok(
                    "2.0 MiB freed by hard-linking 10 files\n",
                )),
            )
            .on_program(
                gc_bin,
                Ok(CommandOutput::ok("3 store paths deleted, 4.0 MiB freed\n")),
            ),
    );

    let ctx = ScanContext::for_home(runner.clone(), home);
    fs::create_dir_all(&ctx.paths.nix_store_dir).unwrap();

    let module = NixStoreModule::new();
    let scan = module.scan(&ctx).expect("scan");
    assert!(scan.available);
    assert!(scan.items.iter().any(|i| i.id == "nix_store:gc"));
    assert!(scan.items.iter().any(|i| i.id == "nix_store:optimise"));

    let clean_ctx = CleanContext::new(ctx).with_opt_in(OptInKind::NixStoreOptimise);
    let clean = module.clean(&clean_ctx, false).expect("clean");
    assert!(clean.errors.is_empty());
    assert!(clean.bytes_reclaimed >= 6 * 1024 * 1024);

    let recorded = runner.recorded_commands();
    assert!(recorded.iter().any(|(prog, args)| prog == nix_bin
        && args
            == &[
                "--extra-experimental-features",
                "nix-command",
                "store",
                "optimise"
            ]));
}

#[test]
fn warns_when_multi_user_nix_daemon_socket_is_missing_and_hints_on_gc_failure() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("home");
    fs::create_dir_all(&home).unwrap();

    let runner = Arc::new(
        MockCommandRunner::new().on_program(
            "nix-collect-garbage",
            Err("error: cannot connect to socket at '/nix/var/nix/daemon-socket/socket': Connection refused".to_string()),
        ),
    );
    let mut ctx = ScanContext::for_home(runner, home);
    fs::create_dir_all(&ctx.paths.nix_store_dir).unwrap();
    let socket_dir = dir.path().join("daemon-socket");
    fs::create_dir_all(&socket_dir).unwrap();
    ctx.paths.nix_daemon_socket = socket_dir.join("socket");

    let module = NixStoreModule::new();
    let scan = module.scan(&ctx).expect("scan");
    assert!(scan.available);
    assert!(
        scan.warnings
            .iter()
            .any(|w| w.contains("nix-daemon socket"))
    );

    let clean = module.clean(&CleanContext::new(ctx), false).expect("clean");
    assert_eq!(clean.errors.len(), 1);
    assert!(clean.errors[0].contains("systemctl status nix-daemon.socket"));
}

#[test]
fn macos_prunes_tcc_top_level_dirs_and_app_bundles_without_hiding_nested_project_dirs() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path();

    for tcc in [
        "Library",
        "Documents",
        "Desktop",
        "Downloads",
        "Pictures",
        "Music",
        "Movies",
        "Public",
        "Applications",
        ".Trash",
    ] {
        let p = home.join(tcc);
        fs::create_dir_all(&p).unwrap();
        symlink("/nix/store/1111-tcc", p.join("result")).unwrap();
    }

    // Opaque .app bundle at depth 2 should also be pruned
    let app_bundle = home.join("Tools/MyApp.app");
    fs::create_dir_all(&app_bundle).unwrap();
    symlink("/nix/store/2222-bundle", app_bundle.join("result")).unwrap();

    // Legitimate project dirs, including a nested `Library/` inside a project, MUST be found
    let proj_link = home.join("Projects/flake/result");
    let nested_lib_link = home.join("Projects/app/Library/result");
    fs::create_dir_all(proj_link.parent().unwrap()).unwrap();
    fs::create_dir_all(nested_lib_link.parent().unwrap()).unwrap();
    symlink("/nix/store/3333-proj", &proj_link).unwrap();
    symlink("/nix/store/4444-nested-lib", &nested_lib_link).unwrap();

    let (found_mac, denied) = NixStoreModule::find_result_symlinks_cancellable(
        home,
        4,
        HostPlatform::MacOs,
        &CancelToken::new(),
    )
    .expect("mac scan");
    assert_eq!(denied, 0);
    let paths: Vec<PathBuf> = found_mac.into_iter().map(|(p, _, _)| p).collect();
    assert_eq!(paths, vec![nested_lib_link, proj_link]);

    // Contrast: Linux does NOT prune `Documents` or `Library`
    let (found_linux, _) = NixStoreModule::find_result_symlinks_cancellable(
        home,
        4,
        HostPlatform::Linux,
        &CancelToken::new(),
    )
    .expect("linux scan");
    assert!(
        found_linux
            .iter()
            .any(|(p, _, _)| p == &home.join("Documents/result"))
    );
    assert!(
        !found_linux
            .iter()
            .any(|(p, _, _)| p == &home.join(".Trash/result"))
    );
}

#[test]
fn handles_permission_denied_directories_gracefully_with_single_warning() {
    use crate::core::sys::is_running_as_root;
    use std::os::unix::fs::PermissionsExt;

    if is_running_as_root() {
        return;
    }

    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("home");
    let locked = home.join("Projects/secret");
    let visible = home.join("Projects/visible/result");
    fs::create_dir_all(&locked).unwrap();
    fs::create_dir_all(visible.parent().unwrap()).unwrap();
    symlink("/nix/store/1111-vis", &visible).unwrap();

    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();

    let runner = Arc::new(MockCommandRunner::new().with_available("nix-collect-garbage"));
    let mut ctx = ScanContext::for_macos_home(runner, home.clone());
    fs::create_dir_all(&ctx.paths.nix_store_dir).unwrap();
    ctx.policy.gc_root_max_depth = 4;

    let report = NixStoreModule::new()
        .scan(&ctx)
        .expect("scan should not fail on EPERM");
    // Restore permissions before assertions/cleanup so tempfile drops cleanly
    let _ = fs::set_permissions(&locked, fs::Permissions::from_mode(0o755));

    assert!(report.available);
    assert!(
        report
            .items
            .iter()
            .any(|i| i.path.as_deref() == Some(visible.as_path()))
    );
    assert_eq!(
        report
            .warnings
            .iter()
            .filter(|w| w.contains("permission denied"))
            .count(),
        1
    );
}

#[test]
fn emits_launchctl_daemon_hint_on_macos() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("home");
    fs::create_dir_all(&home).unwrap();

    let runner = Arc::new(
        MockCommandRunner::new().on_program(
            "nix-collect-garbage",
            Err("error: cannot connect to socket at '/nix/var/nix/daemon-socket/socket': Connection refused".to_string()),
        ),
    );
    let mut ctx = ScanContext::for_macos_home(runner, home);
    fs::create_dir_all(&ctx.paths.nix_store_dir).unwrap();
    let socket_dir = dir.path().join("daemon-socket");
    fs::create_dir_all(&socket_dir).unwrap();
    ctx.paths.nix_daemon_socket = socket_dir.join("socket");

    let module = NixStoreModule::new();
    let scan = module.scan(&ctx).expect("scan");
    assert!(
        scan.warnings
            .iter()
            .any(|w| w.contains("launchctl kickstart -k system/org.nixos.nix-daemon"))
    );

    let clean = module.clean(&CleanContext::new(ctx), false).expect("clean");
    assert_eq!(clean.errors.len(), 1);
    assert!(clean.errors[0].contains("launchctl print system/org.nixos.nix-daemon"));
}

#[test]
fn find_result_symlinks_cancellable_returns_cancelled_error() {
    let dir = tempfile::tempdir().expect("tempdir");
    let token = CancelToken::new();
    token.cancel();

    let res = NixStoreModule::find_result_symlinks_cancellable(
        dir.path(),
        4,
        HostPlatform::Linux,
        &token,
    );
    assert!(matches!(res, Err(CleanerError::Cancelled)));
}

#[test]
fn explicit_selection_of_gc_root_only_does_not_force_nix_collect_garbage() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("home");
    fs::create_dir_all(&home).unwrap();
    let link = home.join("result");
    symlink("/nix/store/1111-app", &link).unwrap();

    let runner = Arc::new(
        MockCommandRunner::new()
            .with_available("nix")
            .with_available("nix-collect-garbage"),
    );
    let ctx = ScanContext::for_home(runner.clone(), home);
    fs::create_dir_all(&ctx.paths.nix_store_dir).unwrap();

    let module = NixStoreModule::new();
    let explicit_id = format!("nix_store:gc_root:{}", link.display());
    let clean_ctx = CleanContext::new(ctx).with_explicit_ids(HashSet::from([explicit_id]));
    let report = module.clean(&clean_ctx, false).expect("clean");
    assert!(report.errors.is_empty());
    assert!(fs::symlink_metadata(&link).is_err());
    assert!(
        !runner
            .recorded_commands()
            .iter()
            .any(|(prog, _)| prog == "nix-collect-garbage"),
        "explicitly deselected nix_store:gc must not run"
    );
}
