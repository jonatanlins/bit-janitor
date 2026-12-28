use super::CommandOutput;
use crate::core::cancel::CancelToken;
use crate::core::error::{CleanerError, Result};
use crate::core::privilege::PkexecStatus;
use crate::core::sys::is_running_as_root;
use std::env;
use std::fs;
use std::io::Read;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt};
#[cfg(unix)]
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

#[cfg(target_os = "macos")]
pub(super) const MACOS_UNPRIVILEGED_FALLBACK_PATHS: &[&str] = &[
    "/run/current-system/sw/bin",
    "/nix/var/nix/profiles/default/bin",
    "/opt/homebrew/bin",
    "/usr/local/bin",
    "/opt/podman/bin",
    "/Applications/Docker.app/Contents/Resources/bin",
];

#[cfg(target_os = "macos")]
fn augmented_macos_path() -> std::ffi::OsString {
    let mut dirs: Vec<PathBuf> = env::var_os("PATH")
        .map(|p| env::split_paths(&p).collect())
        .unwrap_or_default();
    for extra in MACOS_UNPRIVILEGED_FALLBACK_PATHS {
        let p = PathBuf::from(extra);
        if !dirs.contains(&p) {
            dirs.push(p);
        }
    }
    env::join_paths(dirs)
        .unwrap_or_else(|_| std::ffi::OsString::from("/usr/bin:/bin:/usr/sbin:/sbin"))
}

pub(super) fn run_capture(
    program: &str,
    args: &[&str],
    cancel: Option<&CancelToken>,
    opts: CaptureOptions,
) -> Result<CommandOutput> {
    let mut cmd = Command::new(program);
    cmd.args(args).env("LC_ALL", "C").stdin(Stdio::null());
    #[cfg(target_os = "macos")]
    {
        cmd.env("PATH", augmented_macos_path());
    }

    let cancel_token = opts.allow_cancel.then_some(cancel).flatten();
    let (status_code, status_opt, stdout, stderr) = if let Some(token) = cancel_token {
        run_cancellable_command(cmd, program, token)?
    } else {
        let output = cmd.output().map_err(|e| map_spawn_error(program, e))?;
        (
            output.status.code().unwrap_or(-1),
            output.status.code(),
            String::from_utf8_lossy(&output.stdout).into_owned(),
            String::from_utf8_lossy(&output.stderr).into_owned(),
        )
    };

    if !opts.allow_nonzero && status_code != 0 {
        return Err(CleanerError::CommandFailed {
            program: program.to_string(),
            args: args.iter().map(|s| (*s).to_string()).collect(),
            status: status_opt,
            stderr: if stderr.trim().is_empty() {
                stdout.trim().to_string()
            } else {
                stderr.trim().to_string()
            },
        });
    }

    Ok(CommandOutput {
        status_code,
        stdout,
        stderr,
    })
}

#[derive(Clone, Copy)]
pub(super) struct CaptureOptions {
    pub(super) allow_nonzero: bool,
    pub(super) allow_cancel: bool,
}

pub(super) fn map_spawn_error(program: &str, err: std::io::Error) -> CleanerError {
    if err.kind() == std::io::ErrorKind::NotFound {
        CleanerError::CommandNotFound {
            program: program.to_string(),
        }
    } else {
        CleanerError::io(program, err)
    }
}

fn read_child_pipes(
    stdout_pipe: Option<std::process::ChildStdout>,
    stderr_pipe: Option<std::process::ChildStderr>,
) -> (Vec<u8>, Vec<u8>) {
    std::thread::scope(|scope| {
        let out_handle = scope.spawn(|| {
            let mut buf = Vec::new();
            if let Some(mut pipe) = stdout_pipe {
                let _ = pipe.read_to_end(&mut buf);
            }
            buf
        });
        let err_handle = scope.spawn(|| {
            let mut buf = Vec::new();
            if let Some(mut pipe) = stderr_pipe {
                let _ = pipe.read_to_end(&mut buf);
            }
            buf
        });
        (
            out_handle.join().unwrap_or_default(),
            err_handle.join().unwrap_or_default(),
        )
    })
}

pub(super) fn run_cancellable_command(
    mut cmd: Command,
    program: &str,
    token: &CancelToken,
) -> Result<(i32, Option<i32>, String, String)> {
    token.check()?;
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    #[cfg(unix)]
    cmd.process_group(0);

    let mut child = cmd.spawn().map_err(|e| map_spawn_error(program, e))?;
    let pid = child.id();
    if !token.register_pgid(pid) {
        CancelToken::kill_process_group(pid);
        let _ = child.wait();
        return Err(CleanerError::Cancelled);
    }

    let (stdout_buf, stderr_buf) = read_child_pipes(child.stdout.take(), child.stderr.take());
    // Hold the cancel mutex across `try_wait` and unregistering the pgid so a late
    // cancellation cannot send SIGKILL to a recycled PID after the child exits if it
    // closed stdout/stderr before terminating.
    let status = loop {
        if let Some(status) = token.try_wait_and_unregister(&mut child, program)? {
            break status;
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    token.check()?;

    Ok((
        status.code().unwrap_or(-1),
        status.code(),
        String::from_utf8_lossy(&stdout_buf).into_owned(),
        String::from_utf8_lossy(&stderr_buf).into_owned(),
    ))
}

pub(super) fn run_interactive_sudo_batch(script: &str, gui_alt: &str) -> Result<CommandOutput> {
    let child = Command::new("sudo")
        .args(["--", "sh", "-u", "-c", script])
        .env("LC_ALL", "C")
        .stdin(Stdio::inherit())
        .stderr(Stdio::inherit())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                CleanerError::PrivilegeEscalationFailed {
                    backend: "sudo".to_string(),
                    reason: "sudo is not installed".to_string(),
                    hint: Some(format!("Install `sudo` or run with {gui_alt}.")),
                }
            } else {
                CleanerError::io("sudo", e)
            }
        })?;

    let output = child
        .wait_with_output()
        .map_err(|e| CleanerError::io("sudo", e))?;
    let status_code = output.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();

    if !output.status.success() {
        return Err(CleanerError::PrivilegeEscalationFailed {
            backend: "sudo".to_string(),
            reason: format!(
                "sudo authentication cancelled or failed (exit {status_code}; see terminal output)"
            ),
            hint: Some(format!(
                "Verify your password/sudoers permissions or run with {gui_alt}."
            )),
        });
    }

    Ok(CommandOutput::ok(stdout))
}

#[cfg(unix)]
pub(super) fn can_execute(path: &Path) -> bool {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: `c_path` is a valid NUL-terminated C string and `access(X_OK)` is read-only.
    unsafe { libc::access(c_path.as_ptr(), libc::X_OK) == 0 }
}

#[cfg(unix)]
pub(super) fn is_executable_file(path: &Path) -> bool {
    fs::metadata(path)
        .map(|m| m.is_file() && (m.permissions().mode() & 0o111 != 0) && can_execute(path))
        .unwrap_or(false)
}

#[cfg(not(unix))]
pub(super) fn is_executable_file(path: &Path) -> bool {
    fs::metadata(path).map(|m| m.is_file()).unwrap_or(false)
}

#[cfg(unix)]
pub(super) fn is_setuid_root_executable(path: &Path) -> bool {
    fs::metadata(path)
        .map(|m| {
            m.is_file()
                && (m.permissions().mode() & 0o111 != 0)
                && m.uid() == 0
                && (m.permissions().mode() & 0o4000 != 0)
                && can_execute(path)
        })
        .unwrap_or(false)
}

#[cfg(not(unix))]
pub(super) fn is_setuid_root_executable(_path: &Path) -> bool {
    false
}

pub(super) fn resolve_pkexec_in_dirs<I: IntoIterator<Item = PathBuf>>(
    dirs: I,
    is_root: bool,
) -> (PkexecStatus, Option<PathBuf>) {
    let mut first_exec: Option<PathBuf> = None;
    for dir in dirs {
        let candidate = dir.join("pkexec");
        if is_setuid_root_executable(&candidate) {
            return (PkexecStatus::Usable, Some(candidate));
        }
        if first_exec.is_none() && is_executable_file(&candidate) {
            first_exec = Some(candidate);
        }
    }
    if first_exec.is_some() {
        if is_root {
            (PkexecStatus::Usable, first_exec)
        } else {
            (PkexecStatus::NotSetuidRoot, None)
        }
    } else {
        (PkexecStatus::Missing, None)
    }
}

pub(super) fn resolve_pkexec_binary() -> (PkexecStatus, Option<PathBuf>) {
    let dirs: Vec<PathBuf> = env::var_os("PATH")
        .map(|p| env::split_paths(&p).collect())
        .unwrap_or_default();
    resolve_pkexec_in_dirs(dirs, is_running_as_root())
}
