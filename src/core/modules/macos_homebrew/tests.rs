use super::*;
use crate::core::command::{CommandOutput, MockCommandRunner};
use crate::core::types::ActionStatus;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::PathBuf;
use std::sync::Arc;

#[test]
fn parses_brew_cleanup_dry_run_output() {
    let sample = "\
Would remove: /Users/alice/Library/Caches/Homebrew/downloads/foo.tar.gz (2 files, 120MB)
Would remove: /Users/alice/Library/Caches/Homebrew/Cask/bar.dmg (292.5MB)
==> This operation would free approximately 412.5MB of disk space.
";
    assert_eq!(
        HomebrewModule::parse_brew_cleanup_dry_run(sample),
        (2, 412_500_000)
    );

    let spaced =
        "Would remove: /tmp/a\nThis operation would free approximately 1.2 GiB of disk space.\n";
    assert_eq!(
        HomebrewModule::parse_brew_cleanup_dry_run(spaced),
        (1, (1.2 * 1024.0 * 1024.0 * 1024.0_f64).round() as u64)
    );
}

#[test]
fn scans_and_cleans_homebrew_unprivileged_with_brew_cli() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("Users/alice");
    let brew_cache = home.join("Library/Caches/Homebrew/downloads");
    fs::create_dir_all(&brew_cache).unwrap();
    fs::write(brew_cache.join("pkg.tar.gz"), vec![0u8; 4096]).unwrap();

    let runner = Arc::new(
        MockCommandRunner::new()
            .with_available("brew")
            .on_command(
                "brew",
                &["cleanup", "-s", "-n"],
                Ok(CommandOutput::ok(
                    "Would remove: /Users/alice/Library/Caches/Homebrew/downloads/pkg.tar.gz\n==> This operation would free approximately 50MB of disk space.\n",
                )),
            )
            .on_command(
                "brew",
                &["cleanup", "-s"],
                Ok(CommandOutput::ok(
                    "Pruned\n==> This operation has freed approximately 48MB of disk space.\n",
                )),
            ),
    );

    let ctx = ScanContext::for_macos_home(runner.clone(), home);
    let module = HomebrewModule::new();
    let scan = module.scan(&ctx).expect("scan");
    assert!(scan.available);
    assert!(!scan.requires_root);
    assert_eq!(scan.items.len(), 1);
    assert_eq!(scan.items[0].id, "homebrew:cleanup");
    assert_eq!(scan.items[0].size_bytes, 50_000_000);
    assert!(scan.items[0].size_estimated);
    assert_eq!(scan.items[0].risk_level, RiskLevel::Safe);
    assert!(!scan.items[0].requires_root);

    let dry = module
        .clean(&CleanContext::new(ctx.clone()), true)
        .expect("dry");
    assert_eq!(dry.actions[0].status, ActionStatus::DryRun);
    assert!(
        runner
            .recorded_commands()
            .iter()
            .all(|(_, args)| args != &["cleanup", "-s"])
    );

    let live = module.clean(&CleanContext::new(ctx), false).expect("live");
    assert!(live.errors.is_empty());
    assert_eq!(live.actions[0].status, ActionStatus::Cleaned);
    assert_eq!(live.bytes_reclaimed, 48_000_000);
    assert!(runner.recorded_privileged_batches().is_empty());
    assert!(
        runner
            .recorded_commands()
            .iter()
            .any(|(prog, args)| prog == "brew" && args == &["cleanup", "-s"])
    );
}

#[test]
fn falls_back_to_cache_dir_when_brew_missing_and_refuses_symlinks() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("Users/alice");
    let brew_file = home.join("Library/Caches/Homebrew/downloads/bottle.tar.gz");
    fs::create_dir_all(brew_file.parent().unwrap()).unwrap();
    fs::write(&brew_file, vec![0u8; 2048]).unwrap();

    let ctx = ScanContext::for_macos_home(Arc::new(MockCommandRunner::new()), home.clone());
    let module = HomebrewModule::new();
    let scan = module.scan(&ctx).expect("scan");
    assert_eq!(scan.items.len(), 1);
    assert_eq!(scan.items[0].id, "homebrew:cache_dir");
    assert_eq!(scan.items[0].size_bytes, 2048);

    let clean = module.clean(&CleanContext::new(ctx), false).expect("clean");
    assert_eq!(clean.bytes_reclaimed, 2048);
    assert!(!brew_file.exists());
    assert!(home.join("Library/Caches/Homebrew").is_dir());

    // Symlinked cache dir is refused
    let sym_home = dir.path().join("Users/sym");
    let outside = dir.path().join("outside");
    let outside_file = outside.join("keep.tar.gz");
    fs::create_dir_all(&outside).unwrap();
    fs::write(&outside_file, b"keep").unwrap();
    fs::create_dir_all(sym_home.join("Library/Caches")).unwrap();
    symlink(&outside, sym_home.join("Library/Caches/Homebrew")).unwrap();

    let sym_ctx = ScanContext::for_macos_home(Arc::new(MockCommandRunner::new()), sym_home);
    let sym_scan = module.scan(&sym_ctx).expect("sym scan");
    assert!(sym_scan.items.is_empty());
    assert!(sym_scan.warnings.iter().any(|w| w.contains("symlink")));
    let _ = module
        .clean(&CleanContext::new(sym_ctx), false)
        .expect("clean");
    assert!(outside_file.exists());
}

#[test]
fn reports_unavailable_on_linux_and_when_absent_on_macos() {
    let linux_ctx = ScanContext::for_home(
        Arc::new(MockCommandRunner::new().with_available("brew")),
        PathBuf::from("/tmp"),
    );
    assert!(!HomebrewModule::new().scan(&linux_ctx).unwrap().available);

    let dir = tempfile::tempdir().expect("tempdir");
    let mac_ctx =
        ScanContext::for_macos_home(Arc::new(MockCommandRunner::new()), dir.path().to_path_buf());
    assert!(!HomebrewModule::new().scan(&mac_ctx).unwrap().available);
}

#[test]
fn brew_cleanup_reports_zero_when_nothing_is_freed() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("Users/alice");
    fs::create_dir_all(&home).unwrap();

    let runner = Arc::new(
        MockCommandRunner::new()
            .with_available("brew")
            .on_command(
                "brew",
                &["cleanup", "-s", "-n"],
                Ok(CommandOutput::ok(
                    "Would remove: /opt/homebrew/foo\n==> This operation would free approximately 500MB of disk space.\n",
                )),
            )
            .on_command("brew", &["cleanup", "-s"], Ok(CommandOutput::ok(""))),
    );
    let ctx = ScanContext::for_macos_home(runner, home);
    let module = HomebrewModule::new();
    let scan = module.scan(&ctx).expect("scan");
    assert_eq!(scan.items.len(), 1);
    assert!(scan.items[0].size_bytes > 0);

    let clean = module.clean(&CleanContext::new(ctx), false).expect("clean");
    assert!(clean.errors.is_empty());
    assert_eq!(clean.bytes_reclaimed, 0);
}
