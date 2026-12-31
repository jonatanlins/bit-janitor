pub mod cron;
pub mod launchd;
pub mod systemd;

use super::model::{BackendStatus, ScheduleConfig, SchedulerBackendKind};
use super::store::{SchedulePaths, write_atomic};
use crate::core::command::{CommandOutput, CommandRunner, HostPlatform};
use crate::core::error::{CleanerError, Result};
use crate::core::platform::HostPaths;
use std::env;
use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

/// Captured prior OS scheduler state used to roll back a completed backend mutation if a
/// subsequent step (alternate-backend cleanup or `save_config`) fails.
#[derive(Debug)]
pub(crate) enum BackendRollback {
    Systemd {
        service_path: PathBuf,
        timer_path: PathBuf,
        wants_symlink_path: PathBuf,
        prev_service: Option<Vec<u8>>,
        prev_timer: Option<Vec<u8>>,
        prev_wants_target: Option<PathBuf>,
        was_enabled: bool,
        was_active: bool,
    },
    Cron {
        paths: SchedulePaths,
        prev_crontab: String,
        had_crontab: bool,
    },
    Launchd {
        plist_path: PathBuf,
        prev_plist: Option<Vec<u8>>,
        uid: u32,
        was_loaded: bool,
    },
    StaleSystemdFiles {
        service_path: PathBuf,
        timer_path: PathBuf,
        wants_symlink_path: PathBuf,
        prev_service: Option<Vec<u8>>,
        prev_timer: Option<Vec<u8>>,
        prev_wants_target: Option<PathBuf>,
    },
    NoOp,
}

impl BackendRollback {
    /// Best-effort restoration of the previously active OS scheduler state.
    ///
    /// Runs every restoration step without aborting early and returns all encountered errors so
    /// callers can surface rollback failures alongside the original error.
    pub(crate) fn restore(
        &self,
        runner: &dyn CommandRunner,
    ) -> std::result::Result<(), Vec<String>> {
        let mut errors = Vec::new();
        match self {
            Self::Systemd {
                service_path,
                timer_path,
                wants_symlink_path,
                prev_service,
                prev_timer,
                prev_wants_target,
                was_enabled,
                was_active,
            } => {
                if prev_timer.is_some() {
                    if let Err(err) = restore_or_remove(service_path, prev_service.as_deref()) {
                        errors.push(err);
                    }
                    if let Err(err) = restore_or_remove(timer_path, prev_timer.as_deref()) {
                        errors.push(err);
                    }
                    if let Err(err) =
                        restore_or_remove_symlink(wants_symlink_path, prev_wants_target.as_deref())
                    {
                        errors.push(err);
                    }
                    if let Err(err) =
                        run_rollback_cmd(runner, "systemctl", &["--user", "daemon-reload"], |_| {
                            false
                        })
                    {
                        errors.push(err);
                    }
                    match (*was_enabled, *was_active) {
                        (true, true) => {
                            if let Err(err) = run_rollback_cmd(
                                runner,
                                "systemctl",
                                &["--user", "enable", "--now", systemd::SYSTEMD_TIMER_NAME],
                                |_| false,
                            ) {
                                errors.push(err);
                            }
                        }
                        (true, false) => {
                            if let Err(err) = run_rollback_cmd(
                                runner,
                                "systemctl",
                                &["--user", "enable", systemd::SYSTEMD_TIMER_NAME],
                                |_| false,
                            ) {
                                errors.push(err);
                            }
                            if let Err(err) = run_rollback_cmd(
                                runner,
                                "systemctl",
                                &["--user", "stop", systemd::SYSTEMD_TIMER_NAME],
                                |_| false,
                            ) {
                                errors.push(err);
                            }
                        }
                        (false, true) => {
                            if let Err(err) = run_rollback_cmd(
                                runner,
                                "systemctl",
                                &["--user", "disable", systemd::SYSTEMD_TIMER_NAME],
                                |_| false,
                            ) {
                                errors.push(err);
                            }
                            if let Err(err) = run_rollback_cmd(
                                runner,
                                "systemctl",
                                &["--user", "start", systemd::SYSTEMD_TIMER_NAME],
                                |_| false,
                            ) {
                                errors.push(err);
                            }
                        }
                        (false, false) => {
                            if let Err(err) = run_rollback_cmd(
                                runner,
                                "systemctl",
                                &["--user", "disable", "--now", systemd::SYSTEMD_TIMER_NAME],
                                |_| false,
                            ) {
                                errors.push(err);
                            }
                        }
                    }
                } else {
                    if let Err(err) = run_rollback_cmd(
                        runner,
                        "systemctl",
                        &["--user", "disable", "--now", systemd::SYSTEMD_TIMER_NAME],
                        |out| systemd::is_missing_unit_message(&out.combined()),
                    ) {
                        errors.push(err);
                    }
                    if let Err(err) = restore_or_remove(service_path, prev_service.as_deref()) {
                        errors.push(err);
                    }
                    if let Err(err) = restore_or_remove(timer_path, prev_timer.as_deref()) {
                        errors.push(err);
                    }
                    if let Err(err) =
                        restore_or_remove_symlink(wants_symlink_path, prev_wants_target.as_deref())
                    {
                        errors.push(err);
                    }
                    if let Err(err) =
                        run_rollback_cmd(runner, "systemctl", &["--user", "daemon-reload"], |_| {
                            false
                        })
                    {
                        errors.push(err);
                    }
                }
            }
            Self::Cron {
                paths,
                prev_crontab,
                had_crontab,
            } => {
                if !had_crontab && prev_crontab.trim().is_empty() {
                    if let Err(err) =
                        run_rollback_cmd(runner, "crontab", &["-r"], is_missing_crontab_output)
                    {
                        errors.push(err);
                    }
                } else if let Err(err) = cron::install_user_crontab(paths, prev_crontab, runner) {
                    errors.push(format!("failed to restore crontab: {err}"));
                }
            }
            Self::Launchd {
                plist_path,
                prev_plist,
                uid,
                was_loaded,
            } => {
                let domain = format!("gui/{uid}");
                let service = format!("{domain}/{}", launchd::LAUNCHD_LABEL);
                let plist_str = plist_path.to_string_lossy().into_owned();
                if let Err(err) = run_rollback_cmd(
                    runner,
                    "launchctl",
                    &["bootout", service.as_str()],
                    launchd::is_launchd_not_loaded,
                ) {
                    errors.push(err);
                }
                if let Err(err) = restore_or_remove(plist_path, prev_plist.as_deref()) {
                    errors.push(err);
                }
                if prev_plist.is_some()
                    && *was_loaded
                    && let Err(err) = run_rollback_cmd(
                        runner,
                        "launchctl",
                        &["bootstrap", domain.as_str(), plist_str.as_str()],
                        |_| false,
                    )
                {
                    errors.push(err);
                }
            }
            Self::StaleSystemdFiles {
                service_path,
                timer_path,
                wants_symlink_path,
                prev_service,
                prev_timer,
                prev_wants_target,
            } => {
                if let Err(err) = restore_or_remove(service_path, prev_service.as_deref()) {
                    errors.push(err);
                }
                if let Err(err) = restore_or_remove(timer_path, prev_timer.as_deref()) {
                    errors.push(err);
                }
                if let Some(target) = prev_wants_target.as_deref()
                    && let Err(err) = restore_symlink(wants_symlink_path, target)
                {
                    errors.push(err);
                }
            }
            Self::NoOp => {}
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }
}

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
    apply_backend_with_rollback(
        kind,
        paths,
        config,
        executable,
        uid,
        reset_timer_state,
        runner,
    )
    .map(|_| ())
}

pub(crate) fn apply_backend_with_rollback(
    kind: SchedulerBackendKind,
    paths: &SchedulePaths,
    config: &ScheduleConfig,
    executable: &Path,
    uid: u32,
    reset_timer_state: bool,
    runner: &dyn CommandRunner,
) -> Result<BackendRollback> {
    match kind {
        SchedulerBackendKind::SystemdUser => {
            systemd::apply_with_rollback(paths, config, executable, reset_timer_state, runner)
        }
        SchedulerBackendKind::Cron => cron::apply_with_rollback(paths, config, executable, runner),
        SchedulerBackendKind::Launchd => {
            launchd::apply_with_rollback(paths, config, executable, uid, runner)
        }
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
    disable_backend_with_rollback(kind, paths, uid, None, runner).map(|_| ())
}

pub(crate) fn disable_backend_with_rollback(
    kind: SchedulerBackendKind,
    paths: &SchedulePaths,
    uid: u32,
    systemd_fallback: Option<&systemd::SystemdFallbackRegistration>,
    runner: &dyn CommandRunner,
) -> Result<BackendRollback> {
    match kind {
        SchedulerBackendKind::SystemdUser => {
            systemd::disable_with_rollback_with_fallback(paths, systemd_fallback, runner)
        }
        SchedulerBackendKind::Cron => cron::disable_with_rollback(paths, runner),
        SchedulerBackendKind::Launchd => launchd::disable_with_rollback(paths, uid, runner),
        SchedulerBackendKind::Unavailable => Ok(BackendRollback::NoOp),
    }
}

/// Removes any stale BitJanitor-managed trigger left on the alternate Linux scheduler backend.
///
/// When `systemd --user` is active, removes any leftover managed cron block (if `crontab` is
/// installed). When `cron` is active, this assumes no live systemd runtime
/// (`systemd_runtime_available = false`) and deletes leftover systemd unit files and the
/// `timers.target.wants` symlink without invoking `systemctl`.
pub fn cleanup_alternate_backend(
    active: SchedulerBackendKind,
    paths: &SchedulePaths,
    runner: &dyn CommandRunner,
) -> Result<()> {
    cleanup_alternate_backend_with_rollback(active, paths, false, None, runner).map(|_| ())
}

pub(crate) fn cleanup_alternate_backend_with_rollback(
    active: SchedulerBackendKind,
    paths: &SchedulePaths,
    systemd_runtime_available: bool,
    systemd_fallback: Option<&systemd::SystemdFallbackRegistration>,
    runner: &dyn CommandRunner,
) -> Result<BackendRollback> {
    match active {
        SchedulerBackendKind::SystemdUser => {
            if runner.command_exists("crontab") {
                cron::disable_with_rollback(paths, runner)
            } else {
                Ok(BackendRollback::NoOp)
            }
        }
        SchedulerBackendKind::Cron => {
            if !systemd_runtime_available {
                return if systemd::has_managed_unit_files(paths)? {
                    systemd::cleanup_stale_unit_files_with_rollback(paths)
                } else {
                    Ok(BackendRollback::NoOp)
                };
            }
            if runner.command_exists("systemctl") {
                systemd::disable_with_rollback_with_fallback(paths, systemd_fallback, runner)
            } else {
                Err(CleanerError::SchedulerUnavailable(
                    "cannot switch to cron or disable on a booted systemd host while `systemctl` is unavailable to verify or stop any active systemd user timer".to_string(),
                ))
            }
        }
        SchedulerBackendKind::Launchd | SchedulerBackendKind::Unavailable => {
            Ok(BackendRollback::NoOp)
        }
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

pub(super) fn run_rollback_cmd(
    runner: &dyn CommandRunner,
    program: &str,
    args: &[&str],
    tolerate: impl FnOnce(&CommandOutput) -> bool,
) -> std::result::Result<(), String> {
    match runner.run_allow_nonzero(program, args) {
        Ok(out) if out.success() || tolerate(&out) => Ok(()),
        Ok(out) => {
            let combined = out.combined();
            let detail = combined.trim();
            if detail.is_empty() {
                Err(format!(
                    "`{program} {}` exited with status {}",
                    args.join(" "),
                    out.status_code
                ))
            } else {
                Err(format!(
                    "`{program} {}` exited with status {}: {detail}",
                    args.join(" "),
                    out.status_code
                ))
            }
        }
        Err(err) => Err(format!("`{program} {}` failed: {err}", args.join(" "))),
    }
}

fn is_missing_crontab_output(out: &CommandOutput) -> bool {
    let lower = out.combined().to_ascii_lowercase();
    lower.contains("no crontab for")
        || (lower.contains("can't open") && lower.contains("no such file"))
}

pub(super) fn restore_or_remove(
    path: &Path,
    previous: Option<&[u8]>,
) -> std::result::Result<(), String> {
    match previous {
        Some(bytes) => write_atomic(path, bytes)
            .map_err(|err| format!("failed to restore {}: {err}", path.display())),
        None => match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
            Err(err) => Err(format!("failed to remove {}: {err}", path.display())),
        },
    }
}

pub(super) fn restore_symlink(path: &Path, target: &Path) -> std::result::Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|err| format!("failed to create {}: {err}", parent.display()))?;
    }
    match fs::remove_file(path) {
        Ok(()) => {}
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => return Err(format!("failed to remove {}: {err}", path.display())),
    }
    symlink(target, path).map_err(|err| {
        format!(
            "failed to restore symlink {} -> {}: {err}",
            path.display(),
            target.display()
        )
    })
}

pub(super) fn restore_or_remove_symlink(
    path: &Path,
    target: Option<&Path>,
) -> std::result::Result<(), String> {
    match target {
        Some(t) => restore_symlink(path, t),
        None => match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
            Err(err) => Err(format!("failed to remove {}: {err}", path.display())),
        },
    }
}
