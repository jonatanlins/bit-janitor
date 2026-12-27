use super::*;
use crate::core::cancel::CancelToken;
use crate::core::error::CleanerError;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::time::Duration;

#[test]
fn system_runner_run_allow_nonzero_preserves_stdout_and_status() {
    let runner = SystemCommandRunner::new();
    let out = runner
        .run_allow_nonzero("/bin/sh", &["-c", "echo hello; echo err >&2; exit 7"])
        .expect("run_allow_nonzero should not Err on exit 7");
    assert!(!out.success());
    assert_eq!(out.status_code, 7);
    assert_eq!(out.stdout.trim(), "hello");
    assert_eq!(out.stderr.trim(), "err");
}

#[test]
fn system_runner_with_cancel_terminates_running_process_promptly() {
    let token = CancelToken::new();
    let runner = SystemCommandRunner::new().with_cancel(token.clone());

    let cancel_handle = token.clone();
    let canceller = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(80));
        cancel_handle.cancel();
    });

    let start = std::time::Instant::now();
    let res = runner.run("/bin/sh", &["-c", "sleep 30"]);
    let elapsed = start.elapsed();
    canceller.join().expect("canceller thread");

    assert!(
        matches!(res, Err(CleanerError::Cancelled)),
        "expected Cancelled error, got: {res:?}"
    );
    assert!(
        elapsed < Duration::from_secs(2),
        "expected prompt termination, took {elapsed:?}"
    );
}

#[test]
fn system_runner_with_precancelled_token_skips_spawning() {
    let token = CancelToken::new();
    token.cancel();
    let runner = SystemCommandRunner::new().with_cancel(token);

    let res = runner.run("/nonexistent-binary-should-not-spawn", &[]);
    assert!(
        matches!(res, Err(CleanerError::Cancelled)),
        "expected Cancelled before spawn, got: {res:?}"
    );
}

#[test]
fn resolve_pkexec_in_dirs_distinguishes_missing_and_non_setuid_binaries() {
    let empty = tempfile::tempdir().expect("empty tempdir");
    assert_eq!(
        process::resolve_pkexec_in_dirs([empty.path().to_path_buf()], false),
        (PkexecStatus::Missing, None)
    );

    let bin_dir = tempfile::tempdir().expect("bin tempdir");
    let fake_pkexec = bin_dir.path().join("pkexec");
    fs::write(&fake_pkexec, "#!/bin/sh\n").expect("write fake pkexec");
    let mut perms = fs::metadata(&fake_pkexec).expect("metadata").permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&fake_pkexec, perms).expect("chmod 0755");

    assert_eq!(
        process::resolve_pkexec_in_dirs([bin_dir.path().to_path_buf()], false),
        (PkexecStatus::NotSetuidRoot, None)
    );
    assert_eq!(
        process::resolve_pkexec_in_dirs([bin_dir.path().to_path_buf()], true),
        (PkexecStatus::Usable, Some(fake_pkexec))
    );
}
