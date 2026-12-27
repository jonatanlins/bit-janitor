use super::*;
use crate::core::command::{CommandOutput, MockCommandRunner};
use std::os::unix::fs::symlink;
use std::sync::Arc;

#[test]
fn scans_only_regular_core_files_and_batches_safe_find_command() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("home");
    let coredump_dir = home.join("var_lib_systemd_coredump");
    fs::create_dir_all(&coredump_dir).unwrap();

    fs::write(coredump_dir.join("core.foo.1000.zst"), vec![0u8; 4096]).unwrap();
    fs::write(coredump_dir.join("core.bar.1000.lz4"), vec![0u8; 2048]).unwrap();
    fs::write(coredump_dir.join("readme.txt"), vec![0u8; 999]).unwrap();
    symlink(
        coredump_dir.join("readme.txt"),
        coredump_dir.join("core.symlink"),
    )
    .unwrap();

    let runner = Arc::new(MockCommandRunner::new());
    let ctx = ScanContext::for_home(runner.clone(), home);
    let module = CoredumpsModule::new();

    let scan = module.scan(&ctx).expect("scan");
    assert!(scan.available);
    assert!(scan.requires_root);
    assert_eq!(scan.items.len(), 1);
    assert_eq!(scan.items[0].id, "coredumps:systemd");
    assert_eq!(scan.items[0].size_bytes, 6144);
    assert!(!scan.items[0].size_estimated);

    let clean_ctx = CleanContext::new(ctx);
    let dry = module.clean(&clean_ctx, true).expect("dry-run");
    assert_eq!(dry.bytes_reclaimed, 6144);
    assert!(runner.recorded_privileged_batches().is_empty());

    let live = module.clean(&clean_ctx, false).expect("clean");
    assert!(live.errors.is_empty());
    let batches = runner.recorded_privileged_batches();
    assert_eq!(batches.len(), 1);
    assert_eq!(batches[0][0].program, "find");
    assert!(batches[0][0].args.contains(&"core.*".to_string()));
    assert!(batches[0][0].args.contains(&"-delete".to_string()));
}

#[test]
fn refuses_symlinked_coredump_directory() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("home");
    let real = dir.path().join("real");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&real).unwrap();
    fs::write(real.join("core.fake"), b"data").unwrap();
    symlink(&real, home.join("var_lib_systemd_coredump")).unwrap();

    let ctx = ScanContext::for_home(Arc::new(MockCommandRunner::new()), home);
    let scan = CoredumpsModule::new().scan(&ctx).expect("scan");
    assert!(scan.items.is_empty());
    assert!(!scan.warnings.is_empty());
}

#[test]
fn parses_coredumpctl_list_fallback_on_permission_denied() {
    assert_eq!(
        CoredumpsModule::parse_coredumpctl_list_count("No coredumps found.\n"),
        0
    );
    let list_out = "\
Mon 2026-12-09 10:00:00 UTC 1234 1000 1000 SIGSEGV present /usr/bin/foo 1.2M
Mon 2026-12-09 11:00:00 UTC 5678 1000 1000 SIGABRT present /usr/bin/bar 2.3M
Mon 2026-12-09 12:00:00 UTC 9012 1000 1000 SIGSEGV missing /usr/bin/gone n/a
Mon 2026-12-09 13:00:00 UTC 9013 1000 1000 SIGSEGV none /usr/bin/none -
Mon 2026-12-09 14:00:00 UTC 9014 1000 1000 SIGSEGV journal /usr/bin/jrn 512K
";
    let expected_bytes =
        ((1.2 * 1024.0 * 1024.0_f64).round() as u64) + ((2.3 * 1024.0 * 1024.0_f64).round() as u64);
    assert_eq!(CoredumpsModule::parse_coredumpctl_list_count(list_out), 2);
    assert_eq!(
        CoredumpsModule::parse_coredumpctl_list_summary(list_out),
        (2, expected_bytes)
    );

    use crate::core::sys::is_running_as_root;
    use std::os::unix::fs::PermissionsExt;
    if is_running_as_root() {
        return;
    }
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("home");
    let coredump_dir = home.join("var_lib_systemd_coredump");
    fs::create_dir_all(&coredump_dir).unwrap();
    fs::set_permissions(&coredump_dir, fs::Permissions::from_mode(0o000)).unwrap();

    let runner = Arc::new(MockCommandRunner::new().on_command(
        "coredumpctl",
        &["list", "--no-pager", "--no-legend"],
        Ok(CommandOutput::ok(list_out)),
    ));
    let ctx = ScanContext::for_home(runner, home);
    let scan = CoredumpsModule::new().scan(&ctx).expect("scan");
    let _ = fs::set_permissions(&coredump_dir, fs::Permissions::from_mode(0o755));

    assert!(scan.available);
    assert_eq!(scan.items.len(), 1);
    assert!(scan.items[0].title.contains("2 file(s)"));
    assert_eq!(scan.items[0].size_bytes, expected_bytes);
    assert!(scan.items[0].size_estimated);
}
