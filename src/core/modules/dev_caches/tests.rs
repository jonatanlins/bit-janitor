use super::*;
use crate::core::command::MockCommandRunner;
use crate::core::types::ActionStatus;
use std::fs;
use std::path::Path;
use std::sync::Arc;

fn test_scan_ctx(home: &Path, xdg_cache: PathBuf, xdg_data: PathBuf) -> ScanContext {
    let mut ctx = ScanContext::for_home(Arc::new(MockCommandRunner::new()), home.to_path_buf());
    ctx.paths.xdg_cache_home = xdg_cache.clone();
    ctx.paths.xdg_data_home = xdg_data;
    ctx.paths.go_cache = xdg_cache.join("go-build");
    ctx
}

#[test]
fn cleans_cargo_cache_without_touching_cargo_bin() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path();

    let cargo_cache = home.join(".cargo/registry/cache");
    let cargo_bin = home.join(".cargo/bin");
    fs::create_dir_all(&cargo_cache).unwrap();
    fs::create_dir_all(&cargo_bin).unwrap();
    fs::write(cargo_cache.join("serde-1.0.crate"), vec![0u8; 4096]).unwrap();
    fs::write(cargo_bin.join("keep-me"), b"binary").unwrap();

    let scan_ctx = test_scan_ctx(home, home.join(".cache"), home.join(".local/share"));
    let clean_ctx = CleanContext::new(scan_ctx);
    let report = DevCachesModule::new()
        .clean(&clean_ctx, false)
        .expect("clean");
    assert_eq!(report.bytes_reclaimed, 4096);
    assert!(cargo_bin.join("keep-me").exists());
    assert!(!cargo_cache.join("serde-1.0.crate").exists());
}

#[test]
fn scans_and_cleans_yarn_classic_and_berry_caches_without_touching_yarn_bin() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path();

    let yarn_v1_dir = home.join(".cache/yarn/v6");
    let yarn_berry_home = home.join(".yarn/berry/cache");
    let yarn_berry_xdg = home.join(".local/share/yarn/berry/cache");
    let yarn_bin = home.join(".yarn/bin");

    fs::create_dir_all(&yarn_v1_dir).unwrap();
    fs::create_dir_all(&yarn_berry_home).unwrap();
    fs::create_dir_all(&yarn_berry_xdg).unwrap();
    fs::create_dir_all(&yarn_bin).unwrap();

    let v1_pkg = yarn_v1_dir.join("pkg.tgz");
    let berry_pkg1 = yarn_berry_home.join("pkg.zip");
    let berry_pkg2 = yarn_berry_xdg.join("pkg2.zip");
    let bin_keep = yarn_bin.join("keep-me");

    fs::write(&v1_pkg, vec![0u8; 1024]).unwrap();
    fs::write(&berry_pkg1, vec![0u8; 2048]).unwrap();
    fs::write(&berry_pkg2, vec![0u8; 512]).unwrap();
    fs::write(&bin_keep, b"#!/bin/sh\n").unwrap();

    let runner = Arc::new(MockCommandRunner::new());
    let mut scan_ctx = test_scan_ctx(home, home.join(".cache"), home.join(".local/share"));
    scan_ctx.runner = runner.clone();

    let module = DevCachesModule::new();
    let scan = module.scan(&scan_ctx).expect("scan");
    let yarn_item = scan
        .items
        .iter()
        .find(|i| i.id == "dev_caches:yarn")
        .expect("yarn item should be detected");
    assert_eq!(yarn_item.risk_level, RiskLevel::Safe);
    assert!(yarn_item.selected_by_default);
    assert_eq!(yarn_item.size_bytes, 1024 + 2048 + 512);

    let clean_ctx = CleanContext::new(scan_ctx);

    // Dry-run must leave everything intact
    let dry_report = module.clean(&clean_ctx, true).expect("dry-run clean");
    assert_eq!(dry_report.bytes_reclaimed, 1024 + 2048 + 512);
    assert!(
        dry_report
            .actions
            .iter()
            .any(|a| a.item_id == "dev_caches:yarn" && a.status == ActionStatus::DryRun)
    );
    assert!(v1_pkg.exists());
    assert!(berry_pkg1.exists());
    assert!(berry_pkg2.exists());

    // Live clean removes cache contents while preserving cache dirs & ~/.yarn/bin
    let live_report = module.clean(&clean_ctx, false).expect("live clean");
    assert!(live_report.errors.is_empty());
    assert_eq!(live_report.bytes_reclaimed, 1024 + 2048 + 512);
    assert!(
        live_report
            .actions
            .iter()
            .any(|a| a.item_id == "dev_caches:yarn" && a.status == ActionStatus::Cleaned)
    );
    assert!(!v1_pkg.exists());
    assert!(!berry_pkg1.exists());
    assert!(!berry_pkg2.exists());
    assert!(home.join(".cache/yarn").is_dir());
    assert!(yarn_berry_home.is_dir());
    assert!(yarn_berry_xdg.is_dir());
    assert!(bin_keep.exists());
    assert!(runner.recorded_commands().is_empty());
}

#[test]
fn honors_custom_xdg_cache_and_data_dirs() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let home = root.join("home");
    let custom_cache = root.join("custom-cache");
    let custom_data = root.join("custom-data");

    let custom_v1 = custom_cache.join("yarn/v6/pkg.tgz");
    let custom_berry = custom_data.join("yarn/berry/cache/pkg.zip");
    let fallback_ignored = home.join(".cache/yarn/ignored.tgz");

    fs::create_dir_all(custom_v1.parent().unwrap()).unwrap();
    fs::create_dir_all(custom_berry.parent().unwrap()).unwrap();
    fs::create_dir_all(fallback_ignored.parent().unwrap()).unwrap();

    fs::write(&custom_v1, vec![0u8; 300]).unwrap();
    fs::write(&custom_berry, vec![0u8; 700]).unwrap();
    fs::write(&fallback_ignored, vec![0u8; 999]).unwrap();

    let scan_ctx = test_scan_ctx(&home, custom_cache, custom_data);
    let module = DevCachesModule::new();
    let scan = module.scan(&scan_ctx).expect("scan");
    let yarn_item = scan
        .items
        .iter()
        .find(|i| i.id == "dev_caches:yarn")
        .expect("yarn item");
    assert_eq!(yarn_item.size_bytes, 1000);

    let clean_ctx = CleanContext::new(scan_ctx);
    let report = module.clean(&clean_ctx, false).expect("clean");
    assert_eq!(report.bytes_reclaimed, 1000);
    assert!(!custom_v1.exists());
    assert!(!custom_berry.exists());
    assert!(fallback_ignored.exists());
}

#[test]
fn honors_custom_cargo_home_without_touching_bin() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let home = root.join("home");
    let custom_cargo = root.join("custom-cargo");

    let cache_file = custom_cargo.join("registry/cache/tokio.crate");
    let bin_file = custom_cargo.join("bin/cargo-tool");
    let fallback_file = home.join(".cargo/registry/cache/ignored.crate");

    fs::create_dir_all(cache_file.parent().unwrap()).unwrap();
    fs::create_dir_all(bin_file.parent().unwrap()).unwrap();
    fs::create_dir_all(fallback_file.parent().unwrap()).unwrap();
    fs::write(&cache_file, vec![0u8; 2048]).unwrap();
    fs::write(&bin_file, b"keep-bin").unwrap();
    fs::write(&fallback_file, vec![0u8; 512]).unwrap();

    let mut scan_ctx = test_scan_ctx(&home, home.join(".cache"), home.join(".local/share"));
    scan_ctx.paths.cargo_home = custom_cargo;

    let module = DevCachesModule::new();
    let scan = module.scan(&scan_ctx).expect("scan");
    let cargo_item = scan
        .items
        .iter()
        .find(|i| i.id == "dev_caches:cargo")
        .expect("cargo item");
    assert_eq!(cargo_item.size_bytes, 2048);

    let report = module
        .clean(&CleanContext::new(scan_ctx), false)
        .expect("clean");
    assert_eq!(report.bytes_reclaimed, 2048);
    assert!(!cache_file.exists());
    assert!(bin_file.exists());
    assert!(fallback_file.exists());
}

#[test]
fn honors_custom_gopath_and_gocache() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let home = root.join("home");
    let custom_gopath = root.join("gopath");
    let custom_gocache = root.join("gocache");

    let mod_file = custom_gopath.join("pkg/mod/cache/download/mod.zip");
    let build_file = custom_gocache.join("00/0001");
    let fallback_mod = home.join("go/pkg/mod/cache/ignored.zip");

    fs::create_dir_all(mod_file.parent().unwrap()).unwrap();
    fs::create_dir_all(build_file.parent().unwrap()).unwrap();
    fs::create_dir_all(fallback_mod.parent().unwrap()).unwrap();
    fs::write(&mod_file, vec![0u8; 1500]).unwrap();
    fs::write(&build_file, vec![0u8; 500]).unwrap();
    fs::write(&fallback_mod, vec![0u8; 999]).unwrap();

    let mut scan_ctx = test_scan_ctx(&home, home.join(".cache"), home.join(".local/share"));
    scan_ctx.paths.go_path = custom_gopath;
    scan_ctx.paths.go_cache = custom_gocache;

    let module = DevCachesModule::new();
    let scan = module.scan(&scan_ctx).expect("scan");
    let go_item = scan
        .items
        .iter()
        .find(|i| i.id == "dev_caches:go")
        .expect("go item");
    assert_eq!(go_item.size_bytes, 2000);

    let report = module
        .clean(&CleanContext::new(scan_ctx), false)
        .expect("clean");
    assert_eq!(report.bytes_reclaimed, 2000);
    assert!(!mod_file.exists());
    assert!(!build_file.exists());
    assert!(fallback_mod.exists());
}

#[test]
fn honors_custom_npm_config_cache() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let home = root.join("home");
    let custom_npm = root.join("custom-npm");

    let npm_file = custom_npm.join("_cacache/index.json");
    let fallback_npm = home.join(".npm/_cacache/ignored.json");
    fs::create_dir_all(npm_file.parent().unwrap()).unwrap();
    fs::create_dir_all(fallback_npm.parent().unwrap()).unwrap();
    fs::write(&npm_file, vec![0u8; 1200]).unwrap();
    fs::write(&fallback_npm, vec![0u8; 999]).unwrap();

    let mut scan_ctx = test_scan_ctx(&home, home.join(".cache"), home.join(".local/share"));
    scan_ctx.paths.npm_cache = Some(custom_npm);

    let module = DevCachesModule::new();
    let scan = module.scan(&scan_ctx).expect("scan");
    let npm_item = scan
        .items
        .iter()
        .find(|i| i.id == "dev_caches:npm")
        .expect("npm item");
    assert_eq!(npm_item.size_bytes, 1200);

    let report = module
        .clean(&CleanContext::new(scan_ctx), false)
        .expect("clean");
    assert_eq!(report.bytes_reclaimed, 1200);
    assert!(!npm_file.exists());
    assert!(fallback_npm.exists());
}

#[test]
fn skips_unsafe_env_cache_paths_with_warning_and_never_deletes_them() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("home");
    let precious_file = home.join("precious.txt");
    fs::create_dir_all(&home).unwrap();
    fs::write(&precious_file, b"do-not-delete").unwrap();

    let mut scan_ctx = test_scan_ctx(&home, home.join(".cache"), home.join(".local/share"));
    // Misconfigured NPM_CONFIG_CACHE pointing directly to $HOME
    scan_ctx.paths.npm_cache = Some(home.clone());
    // Misconfigured GOCACHE using `..` traversal
    scan_ctx.paths.go_cache = home.join("../home");

    let module = DevCachesModule::new();
    let scan = module.scan(&scan_ctx).expect("scan");
    assert!(!scan.items.iter().any(|i| i.id == "dev_caches:npm"));
    assert!(!scan.items.iter().any(|i| i.id == "dev_caches:go"));
    assert!(
        scan.warnings
            .iter()
            .any(|w| w.contains("Skipped unsafe npm cache path"))
    );

    let report = module
        .clean(&CleanContext::new(scan_ctx), false)
        .expect("clean");
    assert!(report.actions.is_empty());
    assert!(precious_file.exists());
}

#[test]
fn macos_discovers_library_caches_without_homebrew_or_linux_thumbnails() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("home");

    let pip_file = home.join("Library/Caches/pip/wheels/foo.whl");
    let uv_file = home.join("Library/Caches/uv/archive/bar.tar.gz");
    let go_file = home.join("Library/Caches/go-build/00/001");
    let yarn_file = home.join("Library/Caches/Yarn/v6/pkg.tgz");
    let pnpm_file = home.join("Library/pnpm/store/v3/files/00/123");
    let brew_file = home.join("Library/Caches/Homebrew/downloads/bottle.tar.gz");
    let linux_thumb = home.join(".cache/thumbnails/normal/keep.png");

    for (p, sz) in [
        (&pip_file, 100usize),
        (&uv_file, 200),
        (&go_file, 300),
        (&yarn_file, 400),
        (&pnpm_file, 500),
        (&brew_file, 600),
        (&linux_thumb, 777),
    ] {
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, vec![0u8; sz]).unwrap();
    }

    let scan_ctx = ScanContext::for_macos_home(Arc::new(MockCommandRunner::new()), home.clone());
    let module = DevCachesModule::new();
    let scan = module.scan(&scan_ctx).expect("scan");

    assert!(!scan.items.iter().any(|i| i.id == "dev_caches:thumbnails"));
    assert!(!scan.items.iter().any(|i| i.id == "dev_caches:homebrew"));
    for (id, expected) in [
        ("dev_caches:pip", 100u64),
        ("dev_caches:uv", 200),
        ("dev_caches:go", 300),
        ("dev_caches:yarn", 400),
        ("dev_caches:pnpm", 500),
    ] {
        let item = scan
            .items
            .iter()
            .find(|i| i.id == id)
            .unwrap_or_else(|| panic!("missing macOS cache item {id}"));
        assert_eq!(item.size_bytes, expected, "unexpected size for {id}");
    }

    let report = module
        .clean(&CleanContext::new(scan_ctx), false)
        .expect("clean");
    assert!(report.errors.is_empty());
    assert_eq!(report.bytes_reclaimed, 100 + 200 + 300 + 400 + 500);
    assert!(!pip_file.exists());
    assert!(!uv_file.exists());
    assert!(!go_file.exists());
    assert!(!yarn_file.exists());
    assert!(!pnpm_file.exists());
    // Homebrew graduated into dedicated `homebrew` module
    assert!(brew_file.exists());
    assert!(linux_thumb.exists());
}

#[test]
fn skips_symlinked_cache_dir_during_scan_with_warning() {
    use std::os::unix::fs::symlink;

    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let home = root.join("home");
    let outside = root.join("outside-data");
    fs::create_dir_all(home.join(".cache")).unwrap();
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("secret.txt"), vec![0u8; 2048]).unwrap();
    symlink(&outside, home.join(".cache/pip")).unwrap();

    let scan_ctx = test_scan_ctx(&home, home.join(".cache"), home.join(".local/share"));
    let scan = DevCachesModule::new().scan(&scan_ctx).expect("scan");
    assert!(!scan.items.iter().any(|i| i.id == "dev_caches:pip"));
    assert!(
        scan.warnings
            .iter()
            .any(|w| w.contains("pip") && w.contains("symlink"))
    );
}

#[test]
fn native_command_reports_actual_zero_reclaimed_when_store_did_not_shrink() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("home");
    let pnpm_obj = home.join(".local/share/pnpm/store/v3/files/00/obj");
    fs::create_dir_all(pnpm_obj.parent().unwrap()).unwrap();
    fs::write(&pnpm_obj, vec![0u8; 4096]).unwrap();

    let runner = Arc::new(MockCommandRunner::new().with_available("pnpm"));
    let mut scan_ctx = test_scan_ctx(&home, home.join(".cache"), home.join(".local/share"));
    scan_ctx.runner = runner;

    let report = DevCachesModule::new()
        .clean(&CleanContext::new(scan_ctx), false)
        .expect("clean");
    assert!(report.errors.is_empty());
    assert_eq!(
        report.bytes_reclaimed, 0,
        "must not over-report reclaimed bytes when native prune left files intact"
    );
}
