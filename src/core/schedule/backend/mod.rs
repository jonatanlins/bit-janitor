pub mod cron;
pub mod launchd;
pub mod systemd;

use super::model::{BackendStatus, ScheduleConfig, SchedulerBackendKind};
use super::store::{SchedulePaths, write_atomic};
use crate::core::command::{CommandRunner, HostPlatform};
use crate::core::error::{CleanerError, Result};
use crate::core::platform::HostPaths;
use std::env;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

/// Rejects empty, relative, non-UTF-8, or control-character paths that could inject syntax into
/// unit files, crontabs, or plists.
pub(crate) fn validate_scheduler_path(path: &Path, label: &str) -> Result<String> {
    let text = path.to_str().ok_or_else(|| {
        CleanerError::InvalidConfig(format!(
            "{label} path is not valid UTF-8: {}",
            path.display()
        ))
    })?;
    if text.trim().is_empty() {
        return Err(CleanerError::InvalidConfig(format!(
            "{label} path must not be empty"
        )));
    }
    if !path.is_absolute() {
        return Err(CleanerError::InvalidConfig(format!(
            "{label} path must be absolute: {}",
            path.display()
        )));
    }
    if text.chars().any(char::is_control) {
        return Err(CleanerError::InvalidConfig(format!(
            "{label} path contains forbidden control characters: {}",
            path.display()
        )));
    }
    Ok(text.to_string())
}

/// Prefers the first existing stable symlink from `candidates` when `current_exe` resides inside
/// `/nix/store/`, avoiding stale store paths after rebuilds and garbage collection.
pub fn resolve_nix_stable_executable(current_exe: &Path, candidates: &[PathBuf]) -> PathBuf {
    if current_exe.starts_with("/nix/store")
        && let Some(stable) = candidates.iter().find(|cand| cand.exists())
    {
        return stable.clone();
    }
    current_exe.to_path_buf()
}

/// Resolves the `bit-janitor` executable path to embed in OS scheduler entries.
pub fn resolve_executable_path(
    host_paths: &HostPaths,
    override_exe: Option<&Path>,
) -> Result<PathBuf> {
    let resolved = if let Some(explicit) = override_exe {
        explicit.to_path_buf()
    } else {
        let current = env::current_exe().map_err(|e| CleanerError::io("current_exe", e))?;
        let candidates = nix_stable_candidates(host_paths);
        resolve_nix_stable_executable(&current, &candidates)
    };
    validate_scheduler_path(&resolved, "executable")?;
    Ok(resolved)
}

pub(crate) fn nix_stable_candidates(host_paths: &HostPaths) -> Vec<PathBuf> {
    let mut candidates = vec![PathBuf::from("/run/current-system/sw/bin/bit-janitor")];
    if !host_paths.home_dir.as_os_str().is_empty() {
        candidates.push(host_paths.home_dir.join(".nix-profile/bin/bit-janitor"));
    }
    if let Some(user) = HostPaths::resolve_safe_username(env::var("USER").ok().as_deref()) {
        candidates.push(
            PathBuf::from("/etc/profiles/per-user")
                .join(user)
                .join("bin/bit-janitor"),
        );
    }
    if !host_paths.xdg_state_home.as_os_str().is_empty() {
        candidates.push(
            host_paths
                .xdg_state_home
                .join("nix/profile/bin/bit-janitor"),
        );
    }
    candidates.push(PathBuf::from(
        "/nix/var/nix/profiles/default/bin/bit-janitor",
    ));
    candidates
}

/// Deterministically detects the native user-level OS scheduler backend.
pub fn detect_backend(
    platform: HostPlatform,
    runner: &dyn CommandRunner,
    has_systemd_runtime: bool,
) -> SchedulerBackendKind {
    match platform {
        HostPlatform::MacOs => {
            if runner.command_exists("launchctl") {
                SchedulerBackendKind::Launchd
            } else {
                SchedulerBackendKind::Unavailable
            }
        }
        HostPlatform::Linux => {
            if has_systemd_runtime
                && runner.command_exists("systemctl")
                && runner
                    .run_allow_nonzero("systemctl", &["--user", "show-environment"])
                    .is_ok_and(|out| out.success())
            {
                SchedulerBackendKind::SystemdUser
            } else if runner.command_exists("crontab") {
                SchedulerBackendKind::Cron
            } else {
                SchedulerBackendKind::Unavailable
            }
        }
    }
}

/// Inspects installation and active status for the detected OS scheduler backend.
pub fn inspect_backend(
    kind: SchedulerBackendKind,
    paths: &SchedulePaths,
    uid: u32,
    runner: &dyn CommandRunner,
) -> BackendStatus {
    match kind {
        SchedulerBackendKind::SystemdUser => systemd::inspect(paths, runner),
        SchedulerBackendKind::Cron => cron::inspect(runner),
        SchedulerBackendKind::Launchd => launchd::inspect(paths, uid, runner),
        SchedulerBackendKind::Unavailable => BackendStatus {
            backend: SchedulerBackendKind::Unavailable,
            installed: false,
            active: false,
            detail: unavailable_detail(paths),
        },
    }
}

/// Installs or updates the scheduled-clean trigger on the detected OS scheduler backend.
///
/// When `reset_timer_state` is `true`, backends with persistent catch-up state (such as
/// `systemd --user` timers with `Persistent=true`) clear stale timer state before activating.
pub fn apply_backend(
    kind: SchedulerBackendKind,
    paths: &SchedulePaths,
    config: &ScheduleConfig,
    executable: &Path,
    uid: u32,
    reset_timer_state: bool,
    runner: &dyn CommandRunner,
) -> Result<()> {
    match kind {
        SchedulerBackendKind::SystemdUser => {
            systemd::apply(paths, config, executable, reset_timer_state, runner)
        }
        SchedulerBackendKind::Cron => cron::apply(paths, config, executable, runner),
        SchedulerBackendKind::Launchd => launchd::apply(paths, config, executable, uid, runner),
        SchedulerBackendKind::Unavailable => Err(CleanerError::SchedulerUnavailable(
            unavailable_detail(paths),
        )),
    }
}

/// Disables and removes any BitJanitor-managed trigger on the detected OS scheduler backend.
pub fn disable_backend(
    kind: SchedulerBackendKind,
    paths: &SchedulePaths,
    uid: u32,
    runner: &dyn CommandRunner,
) -> Result<()> {
    match kind {
        SchedulerBackendKind::SystemdUser => systemd::disable(paths, runner),
        SchedulerBackendKind::Cron => cron::disable(paths, runner),
        SchedulerBackendKind::Launchd => launchd::disable(paths, uid, runner),
        SchedulerBackendKind::Unavailable => Ok(()),
    }
}

fn unavailable_detail(paths: &SchedulePaths) -> String {
    if paths.launch_agents_dir.is_some() {
        "macOS `launchctl` was not found in PATH".to_string()
    } else {
        "neither `systemd --user` nor `crontab` is available on this host".to_string()
    }
}

pub(super) fn read_optional_file(path: &Path) -> Result<Option<Vec<u8>>> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(err) => Err(CleanerError::io(path, err)),
    }
}

pub(super) fn restore_or_remove(path: &Path, previous: Option<&[u8]>) {
    match previous {
        Some(bytes) => {
            let _ = write_atomic(path, bytes);
        }
        None => {
            let _ = fs::remove_file(path);
        }
    }
}
