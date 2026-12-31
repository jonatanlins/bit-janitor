use super::*;
use crate::core::command::{CommandOutput, MockCommandRunner};
use std::fs;
use std::sync::Arc;

#[test]
fn parses_journal_disk_usage_line() {
    let out = "Archived and active journals take up 307.6M in the file system.\n";
    let bytes = SystemTempModule::parse_journal_disk_usage(out).expect("parse journal");
    assert_eq!(bytes, (307.6_f64 * 1024.0 * 1024.0).round() as u64);
}

#[test]
fn filters_hidden_and_runtime_tmp_names() {
    assert!(SystemTempModule::is_skipped_tmp_name(".X11-unix"));
    assert!(SystemTempModule::is_skipped_tmp_name("systemd-private-abc"));
    assert!(SystemTempModule::is_skipped_tmp_name("ssh-123"));
    assert!(SystemTempModule::is_skipped_tmp_name("tmux-1000"));
    assert!(SystemTempModule::is_skipped_tmp_name(
        "com.apple.launchd.abc"
    ));
    assert!(SystemTempModule::is_skipped_tmp_name("launch-123"));
    assert!(SystemTempModule::is_skipped_tmp_name("launchd-456"));
    assert!(SystemTempModule::is_skipped_tmp_name("TemporaryItems"));
    assert!(SystemTempModule::is_skipped_tmp_name("Cleanup At Startup"));
    assert!(!SystemTempModule::is_skipped_tmp_name("old-build-dir"));
}

#[test]
fn cleans_macos_tmpdir_without_journalctl_or_root() {
    use crate::core::command::MockCommandRunner;
    use std::fs::File;
    use std::sync::Arc;
    use std::time::SystemTime;

    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("home");
    let tmpdir = dir.path().join("var_folders/ab/cdef/T");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&tmpdir).unwrap();

    let stale = tmpdir.join("stale-artifact.log");
    let fresh = tmpdir.join("active-session.log");
    let apple_tmp = tmpdir.join("TemporaryItems");
    let launchd_sock = tmpdir.join("com.apple.launchd.xyz");
    fs::write(&stale, vec![0u8; 1024]).unwrap();
    fs::write(&fresh, vec![0u8; 256]).unwrap();
    fs::create_dir_all(&apple_tmp).unwrap();
    fs::create_dir_all(&launchd_sock).unwrap();

    // ctime cannot be backdated, so scan from 10 days ahead and keep only `fresh` recent.
    let future = SystemTime::now() + std::time::Duration::from_secs(10 * 24 * 3600);
    File::options()
        .write(true)
        .open(&fresh)
        .unwrap()
        .set_modified(future)
        .unwrap();

    let runner = Arc::new(MockCommandRunner::new());
    let mut ctx = ScanContext::for_macos_home(runner.clone(), home);
    ctx.paths.tmp_dirs = vec![tmpdir];
    ctx.now = future.into();

    let module = SystemTempModule::new();
    let scan = module.scan(&ctx).expect("scan");
    assert!(scan.available);
    assert_eq!(scan.module_name, "Temporary Files");
    assert!(scan.module_description.contains("$TMPDIR"));
    assert!(!scan.requires_root);
    assert!(scan.warnings.is_empty());
    assert_eq!(scan.items.len(), 1);
    assert_eq!(scan.items[0].path.as_deref(), Some(stale.as_path()));

    let clean = module.clean(&CleanContext::new(ctx), false).expect("clean");
    assert!(clean.errors.is_empty());
    assert_eq!(clean.bytes_reclaimed, 1024);
    assert!(!stale.exists());
    assert!(fresh.exists());
    assert!(apple_tmp.exists());
    assert!(launchd_sock.exists());
    assert!(runner.recorded_privileged_batches().is_empty());
}

#[test]
fn skips_tmp_dir_with_recent_nested_file_or_socket_and_handles_extreme_tmp_days() {
    use crate::core::command::MockCommandRunner;
    use std::fs::File;
    use std::os::unix::net::UnixListener;
    use std::sync::Arc;
    use std::time::SystemTime;

    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("home");
    let tmpdir = dir.path().join("tmp");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&tmpdir).unwrap();

    // ctime cannot be backdated, so scan from 14 days ahead and mark only active files recent.
    let future = SystemTime::now() + std::time::Duration::from_secs(14 * 24 * 3600);

    // Directory with an old top-level mtime, but a recently modified nested file
    let nested_sub = tmpdir.join("active-session/sub");
    fs::create_dir_all(&nested_sub).unwrap();
    let nested_fresh = nested_sub.join("state.db");
    fs::write(&nested_fresh, vec![0u8; 512]).unwrap();
    File::options()
        .write(true)
        .open(&nested_fresh)
        .unwrap()
        .set_modified(future)
        .unwrap();

    // Old directory containing a live Unix socket
    let sock_dir = tmpdir.join("sock-dir");
    fs::create_dir_all(&sock_dir).unwrap();
    let _listener = UnixListener::bind(sock_dir.join("app.sock")).unwrap();

    // Truly stale directory (both dir and nested file are old)
    let stale_dir = tmpdir.join("old-cache");
    fs::create_dir_all(&stale_dir).unwrap();
    fs::write(stale_dir.join("blob.bin"), vec![0u8; 256]).unwrap();

    let mut ctx = ScanContext::for_home(Arc::new(MockCommandRunner::new()), home);
    ctx.paths.tmp_dirs = vec![tmpdir];
    ctx.now = future.into();

    let scan = SystemTempModule::new().scan(&ctx).expect("scan");
    assert_eq!(scan.items.len(), 1);
    assert_eq!(scan.items[0].path.as_deref(), Some(stale_dir.as_path()));
    assert!(!scan.requires_root);

    // Extreme tmp_min_age_days must never panic or wrap negative
    ctx.policy.tmp_min_age_days = u64::MAX;
    let overflow_scan = SystemTempModule::new().scan(&ctx).expect("overflow scan");
    assert!(overflow_scan.items.is_empty());
}

#[test]
fn invalid_journal_vacuum_size_warns_and_does_not_fall_back_or_pass_raw_arg() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("home");
    fs::create_dir_all(&home).unwrap();
    let runner = Arc::new(
        MockCommandRunner::new()
            .with_available("journalctl")
            .on_command(
                "journalctl",
                &["--disk-usage"],
                Ok(CommandOutput::ok(
                    "Archived and active journals take up 500.0M in the file system.\n",
                )),
            ),
    );
    let mut ctx = ScanContext::for_home(runner.clone(), home);
    ctx.policy.journal_vacuum_size = "--bad-flag".to_string();

    let module = SystemTempModule::new();
    let scan = module.scan(&ctx).expect("scan");
    assert!(!scan.items.iter().any(|i| i.id == "system_temp:journal"));
    assert!(
        scan.warnings
            .iter()
            .any(|w| w.contains("invalid journal_vacuum_size"))
    );

    // If a cached journal item is supplied with invalid policy size, clean fails loudly without invoking journalctl.
    let cached = ScanReport::for_module(
        &module,
        true,
        None,
        vec![
            ScanItem::new("system_temp:journal", "Journal", "Journal", 1024)
                .with_estimated(true)
                .with_requires_root(true),
        ],
        Vec::new(),
    );
    let clean_ctx = CleanContext::new(ctx).with_cached_scans(vec![cached]);
    let report = module.clean(&clean_ctx, false).expect("clean");
    assert_eq!(report.errors.len(), 1);
    assert!(report.errors[0].contains("invalid journal_vacuum_size"));
    assert!(runner.recorded_privileged_batches().is_empty());
}

#[test]
fn keeps_recently_created_files_that_carry_an_old_mtime() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("home");
    let tmpdir = dir.path().join("tmp");
    let extracted = tmpdir.join("extracted-project");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&extracted).unwrap();

    // Same metadata `tar -x` and `cp -a` leave behind: created now, modified years ago.
    let old_time = std::time::SystemTime::now() - std::time::Duration::from_secs(900 * 24 * 3600);
    let source = extracted.join("main.rs");
    fs::write(&source, b"fn main() {}").unwrap();
    for path in [&source, &extracted] {
        fs::File::open(path)
            .unwrap()
            .set_modified(old_time)
            .unwrap();
    }

    let mut ctx = ScanContext::for_home(Arc::new(MockCommandRunner::new()), home);
    ctx.paths.tmp_dirs = vec![tmpdir];
    let scan = SystemTempModule::new().scan(&ctx).expect("scan");
    assert!(scan.items.is_empty());
}

#[test]
fn skips_cached_temp_item_that_became_active_after_the_scan() {
    use crate::core::types::ActionStatus;

    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("home");
    let tmpdir = dir.path().join("tmp");
    let build = tmpdir.join("build");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&build).unwrap();
    let artifact = build.join("artifact.o");
    fs::write(&artifact, vec![0u8; 128]).unwrap();

    let future = std::time::SystemTime::now() + std::time::Duration::from_secs(14 * 24 * 3600);
    let mut ctx = ScanContext::for_home(Arc::new(MockCommandRunner::new()), home);
    ctx.paths.tmp_dirs = vec![tmpdir];
    ctx.now = future.into();

    let module = SystemTempModule::new();
    let scan = module.scan(&ctx).expect("scan");
    assert_eq!(scan.items.len(), 1);

    fs::File::open(&artifact)
        .unwrap()
        .set_modified(future)
        .unwrap();
    let clean_ctx = CleanContext::new(ctx).with_cached_scans(vec![scan]);
    let report = module.clean(&clean_ctx, false).expect("clean");
    assert_eq!(report.actions.len(), 1);
    assert_eq!(report.actions[0].status, ActionStatus::Skipped);
    assert_eq!(report.bytes_reclaimed, 0);
    assert!(report.errors.is_empty());
    assert!(report.logs.iter().any(|l| l.contains("no longer stale")));
    assert!(artifact.exists());
}
