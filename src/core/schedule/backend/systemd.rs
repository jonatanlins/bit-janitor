use super::{
    BackendRollback, read_optional_file, restore_or_remove, restore_or_remove_symlink,
    restore_symlink, run_rollback_cmd, validate_scheduler_path,
};
use crate::core::command::CommandRunner;
use crate::core::error::{CleanerError, Result};
use crate::core::schedule::model::{
    BackendStatus, ScheduleConfig, ScheduleFrequency, SchedulerBackendKind,
};
use crate::core::schedule::store::{SchedulePaths, write_atomic_replacing};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

/// Managed `systemd --user` service unit filename.
pub const SYSTEMD_SERVICE_NAME: &str = "bit-janitor-scheduled-clean.service";

/// Managed `systemd --user` timer unit filename.
pub const SYSTEMD_TIMER_NAME: &str = "bit-janitor-scheduled-clean.timer";

/// Escapes a value for embedding inside a double-quoted `ExecStart="..."` or `Environment="..."`
/// setting according to `systemd.syntax(7)` (including `%` specifier escaping).
pub fn escape_systemd_exec_arg(raw: &str) -> Result<String> {
    if raw.chars().any(char::is_control) {
        return Err(CleanerError::InvalidConfig(
            "systemd ExecStart argument contains forbidden control characters".to_string(),
        ));
    }
    let mut out = String::with_capacity(raw.len() + 8);
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '%' => out.push_str("%%"),
            other => out.push(other),
        }
    }
    Ok(out)
}

/// Renders the `systemd.time(7)` `OnCalendar=` expression for `config`.
pub fn render_on_calendar(config: &ScheduleConfig) -> String {
    let hh = config.time.hour;
    let mm = config.time.minute;
    match config.frequency {
        ScheduleFrequency::Daily
        | ScheduleFrequency::Every2Days
        | ScheduleFrequency::Every3Days => format!("*-*-* {hh:02}:{mm:02}:00"),
        ScheduleFrequency::Weekly => {
            format!("{} *-*-* {hh:02}:{mm:02}:00", config.weekday.systemd_name())
        }
        ScheduleFrequency::Monthly => {
            format!("*-*-{:02} {hh:02}:{mm:02}:00", config.day_of_month)
        }
    }
}

/// Renders `bit-janitor-scheduled-clean.service` unit contents.
pub fn render_service_unit(executable: &Path, paths: &SchedulePaths) -> Result<String> {
    let raw_exe = validate_scheduler_path(executable, "executable")?;
    let config_home = paths
        .config_file
        .parent()
        .and_then(Path::parent)
        .ok_or_else(|| {
            CleanerError::InvalidConfig(format!(
                "cannot resolve XDG_CONFIG_HOME from {}",
                paths.config_file.display()
            ))
        })?;
    let state_home = paths
        .history_file
        .parent()
        .and_then(Path::parent)
        .ok_or_else(|| {
            CleanerError::InvalidConfig(format!(
                "cannot resolve XDG_STATE_HOME from {}",
                paths.history_file.display()
            ))
        })?;
    let raw_cfg_home = validate_scheduler_path(config_home, "config_home")?;
    let raw_state_home = validate_scheduler_path(state_home, "state_home")?;
    let escaped_exe = escape_systemd_exec_arg(&raw_exe)?;
    let escaped_cfg_home = escape_systemd_exec_arg(&raw_cfg_home)?;
    let escaped_state_home = escape_systemd_exec_arg(&raw_state_home)?;
    Ok(format!(
        "# Managed by BitJanitor — edits will be overwritten when schedule settings change.\n\
         [Unit]\n\
         Description=BitJanitor Scheduled Clean\n\
         \n\
         [Service]\n\
         Type=oneshot\n\
         Environment=\"XDG_CONFIG_HOME={escaped_cfg_home}\"\n\
         Environment=\"XDG_STATE_HOME={escaped_state_home}\"\n\
         ExecStart=\"{escaped_exe}\" schedule run --scheduled\n\
         Nice=10\n\
         IOSchedulingClass=idle\n"
    ))
}

/// Renders `bit-janitor-scheduled-clean.timer` unit contents.
pub fn render_timer_unit(config: &ScheduleConfig) -> String {
    let on_calendar = render_on_calendar(config);
    format!(
        "# Managed by BitJanitor — edits will be overwritten when schedule settings change.\n\
         [Unit]\n\
         Description=BitJanitor Scheduled Clean Timer\n\
         \n\
         [Timer]\n\
         OnCalendar={on_calendar}\n\
         Persistent=true\n\
         RandomizedDelaySec=5m\n\
         Unit={SYSTEMD_SERVICE_NAME}\n\
         \n\
         [Install]\n\
         WantedBy=timers.target\n"
    )
}

/// Writes both systemd user units and enables/starts the timer.
///
/// Snapshots prior unit files before overwriting and rolls back on failed `systemctl` activation.
/// When `reset_timer_state` is `true`, clears persistent timer stamp state before `enable --now`
/// so a stale `Persistent=true` timestamp cannot fire an unintended catch-up run on re-enable or
/// cadence change.
pub fn apply(
    paths: &SchedulePaths,
    config: &ScheduleConfig,
    executable: &Path,
    reset_timer_state: bool,
    runner: &dyn CommandRunner,
) -> Result<()> {
    apply_with_rollback(paths, config, executable, reset_timer_state, runner).map(|_| ())
}

pub(crate) fn apply_with_rollback(
    paths: &SchedulePaths,
    config: &ScheduleConfig,
    executable: &Path,
    reset_timer_state: bool,
    runner: &dyn CommandRunner,
) -> Result<BackendRollback> {
    let (service_path, timer_path, wants_symlink_path) = unit_and_wants_paths(paths)?;
    let service_body = render_service_unit(executable, paths)?;
    let timer_body = render_timer_unit(config);

    let prev_service = read_optional_file(&service_path)?;
    let prev_timer = read_optional_file(&timer_path)?;
    let prev_wants_target = fs::read_link(&wants_symlink_path).ok();
    let was_enabled = wants_symlink_path.symlink_metadata().is_ok();
    let had_previous_timer = prev_timer.is_some();
    let was_active = if had_previous_timer {
        query_timer_active_state(runner).0
    } else {
        false
    };

    if let Err(write_err) = write_atomic_replacing(&service_path, service_body.as_bytes()) {
        let mut rollback_errors = Vec::new();
        if write_err.replaced_target
            && let Err(rb_err) = restore_or_remove(&service_path, prev_service.as_deref())
        {
            rollback_errors.push(rb_err);
        }
        return Err(write_err.error.with_rollback_errors(rollback_errors));
    }
    if let Err(write_err) = write_atomic_replacing(&timer_path, timer_body.as_bytes()) {
        let mut rollback_errors = Vec::new();
        if let Err(rb_err) = restore_or_remove(&service_path, prev_service.as_deref()) {
            rollback_errors.push(rb_err);
        }
        if write_err.replaced_target
            && let Err(rb_err) = restore_or_remove(&timer_path, prev_timer.as_deref())
        {
            rollback_errors.push(rb_err);
        }
        return Err(write_err.error.with_rollback_errors(rollback_errors));
    }

    let activate = (|| -> Result<()> {
        if reset_timer_state && had_previous_timer {
            run_systemctl_tolerating_missing(runner, &["--user", "stop", SYSTEMD_TIMER_NAME])?;
        }
        runner.run("systemctl", &["--user", "daemon-reload"])?;
        if reset_timer_state {
            run_systemctl_tolerating_missing(
                runner,
                &["--user", "clean", "--what=state", SYSTEMD_TIMER_NAME],
            )?;
        }
        runner.run(
            "systemctl",
            &["--user", "enable", "--now", SYSTEMD_TIMER_NAME],
        )?;
        Ok(())
    })();

    if let Err(err) = activate {
        let mut rollback_errors = Vec::new();
        if let Err(rb_err) = restore_or_remove(&service_path, prev_service.as_deref()) {
            rollback_errors.push(rb_err);
        }
        if let Err(rb_err) = restore_or_remove(&timer_path, prev_timer.as_deref()) {
            rollback_errors.push(rb_err);
        }
        if let Err(rb_err) =
            restore_or_remove_symlink(&wants_symlink_path, prev_wants_target.as_deref())
        {
            rollback_errors.push(rb_err);
        }
        if let Err(rb_err) =
            run_rollback_cmd(runner, "systemctl", &["--user", "daemon-reload"], |_| false)
        {
            rollback_errors.push(rb_err);
        }
        if was_active
            && let Err(rb_err) = run_rollback_cmd(
                runner,
                "systemctl",
                &["--user", "start", SYSTEMD_TIMER_NAME],
                |_| false,
            )
        {
            rollback_errors.push(rb_err);
        }
        return Err(err.with_rollback_errors(rollback_errors));
    }
    Ok(BackendRollback::Systemd {
        service_path,
        timer_path,
        wants_symlink_path,
        prev_service,
        prev_timer,
        prev_wants_target,
        was_enabled,
        was_active,
    })
}

/// Disables the systemd user timer, cleans persistent timer state, deletes managed unit files,
/// and reloads systemd.
pub fn disable(paths: &SchedulePaths, runner: &dyn CommandRunner) -> Result<()> {
    disable_with_rollback(paths, runner).map(|_| ())
}

/// Rendered systemd unit bodies used to recreate a loaded timer during rollback when its unit
/// files were already missing on disk before stopping it.
#[derive(Debug, Clone)]
pub(crate) struct SystemdFallbackRegistration {
    pub service_body: Vec<u8>,
    pub timer_body: Vec<u8>,
    pub was_enabled: bool,
}

pub(crate) fn disable_with_rollback(
    paths: &SchedulePaths,
    runner: &dyn CommandRunner,
) -> Result<BackendRollback> {
    disable_with_rollback_with_fallback(paths, None, runner)
}

pub(crate) fn disable_with_rollback_with_fallback(
    paths: &SchedulePaths,
    fallback: Option<&SystemdFallbackRegistration>,
    runner: &dyn CommandRunner,
) -> Result<BackendRollback> {
    let (service_path, timer_path, wants_symlink_path) = unit_and_wants_paths(paths)?;
    let prev_service = read_optional_file(&service_path)?;
    let prev_timer = read_optional_file(&timer_path)?;
    let prev_wants_target = fs::read_link(&wants_symlink_path).ok();
    let was_enabled = wants_symlink_path.symlink_metadata().is_ok();
    let had_files = prev_service.is_some() || prev_timer.is_some();
    let was_active = query_timer_active_state(runner).0;

    let disabled_ok = run_systemctl_tolerating_missing(
        runner,
        &["--user", "disable", "--now", SYSTEMD_TIMER_NAME],
    )?;
    // When unit files were already deleted, `disable --now` can report a missing unit file even if
    // the timer remains loaded in the user manager; explicitly stop it in that case.
    let stopped_loaded_unit = if !disabled_ok {
        run_systemctl_tolerating_missing(runner, &["--user", "stop", SYSTEMD_TIMER_NAME])?
    } else {
        false
    };

    let loaded_unit_touched = disabled_ok || stopped_loaded_unit;
    let synthesized_missing_timer = prev_timer.is_none() && loaded_unit_touched;
    let restore_service = prev_service.or_else(|| {
        loaded_unit_touched
            .then(|| fallback.map(|fb| fb.service_body.clone()))
            .flatten()
    });
    let restore_timer = prev_timer.or_else(|| {
        loaded_unit_touched
            .then(|| fallback.map(|fb| fb.timer_body.clone()))
            .flatten()
    });
    let restore_enabled = if synthesized_missing_timer {
        was_enabled || fallback.is_some_and(|fb| fb.was_enabled)
    } else {
        was_enabled
    };
    let has_restorable_registration = had_files
        || (loaded_unit_touched && (restore_service.is_some() || restore_timer.is_some()));

    let rollback = if has_restorable_registration {
        BackendRollback::Systemd {
            service_path: service_path.clone(),
            timer_path: timer_path.clone(),
            wants_symlink_path: wants_symlink_path.clone(),
            prev_service: restore_service,
            prev_timer: restore_timer,
            prev_wants_target,
            was_enabled: restore_enabled,
            was_active,
        }
    } else {
        BackendRollback::NoOp
    };

    let post_disable = (|| -> Result<()> {
        // Clear Persistent=true stamp file before uninstalling the timer unit (per systemd.timer(5)).
        run_systemctl_tolerating_missing(
            runner,
            &["--user", "clean", "--what=state", SYSTEMD_TIMER_NAME],
        )?;

        remove_if_present(&wants_symlink_path)?;
        remove_if_present(&timer_path)?;
        remove_if_present(&service_path)?;
        if had_files || disabled_ok || stopped_loaded_unit {
            runner.run("systemctl", &["--user", "daemon-reload"])?;
        }
        Ok(())
    })();

    if let Err(err) = post_disable {
        let rollback_errors = rollback.restore(runner).err().unwrap_or_default();
        return Err(err.with_rollback_errors(rollback_errors));
    }

    Ok(rollback)
}

/// Returns `true` if any managed systemd user unit file or its `timers.target.wants` symlink
/// exists (using `symlink_metadata` so dangling symlinks are detected).
pub(crate) fn has_managed_unit_files(paths: &SchedulePaths) -> Result<bool> {
    let (service_path, timer_path, wants_symlink_path) = unit_and_wants_paths(paths)?;
    Ok(path_entry_exists(&service_path)?
        || path_entry_exists(&timer_path)?
        || path_entry_exists(&wants_symlink_path)?)
}

/// Removes stale managed unit files and the `timers.target.wants` enablement symlink without
/// invoking `systemctl`.
///
/// Used when `detect_backend` selects `cron` because `systemd --user` is unavailable.
pub(crate) fn cleanup_stale_unit_files_with_rollback(
    paths: &SchedulePaths,
) -> Result<BackendRollback> {
    let (service_path, timer_path, wants_symlink_path) = unit_and_wants_paths(paths)?;
    let prev_service = read_optional_file(&service_path)?;
    let prev_timer = read_optional_file(&timer_path)?;
    let prev_wants_target = fs::read_link(&wants_symlink_path).ok();
    if prev_service.is_none() && prev_timer.is_none() && prev_wants_target.is_none() {
        return Ok(BackendRollback::NoOp);
    }
    if let Err(err) = remove_if_present(&wants_symlink_path)
        .and_then(|()| remove_if_present(&timer_path))
        .and_then(|()| remove_if_present(&service_path))
    {
        let mut rollback_errors = Vec::new();
        if let Err(rb_err) = restore_or_remove(&service_path, prev_service.as_deref()) {
            rollback_errors.push(rb_err);
        }
        if let Err(rb_err) = restore_or_remove(&timer_path, prev_timer.as_deref()) {
            rollback_errors.push(rb_err);
        }
        if let Some(target) = prev_wants_target.as_deref()
            && let Err(rb_err) = restore_symlink(&wants_symlink_path, target)
        {
            rollback_errors.push(rb_err);
        }
        return Err(err.with_rollback_errors(rollback_errors));
    }
    Ok(BackendRollback::StaleSystemdFiles {
        service_path,
        timer_path,
        wants_symlink_path,
        prev_service,
        prev_timer,
        prev_wants_target,
    })
}

/// Inspects unit installation plus `systemctl --user is-enabled` and `is-active` status.
pub fn inspect(paths: &SchedulePaths, runner: &dyn CommandRunner) -> BackendStatus {
    let Ok((service_path, timer_path, _)) = unit_and_wants_paths(paths) else {
        return BackendStatus {
            backend: SchedulerBackendKind::SystemdUser,
            installed: false,
            active: false,
            detail: "systemd user unit directory unavailable".to_string(),
        };
    };

    let installed = service_path.is_file() && timer_path.is_file();
    if !installed {
        return BackendStatus {
            backend: SchedulerBackendKind::SystemdUser,
            installed: false,
            active: false,
            detail: format!(
                "Not installed ({})",
                timer_path.parent().unwrap_or(&timer_path).display()
            ),
        };
    }

    let enabled = runner
        .run_allow_nonzero("systemctl", &["--user", "is-enabled", SYSTEMD_TIMER_NAME])
        .is_ok_and(|out| {
            out.success() && matches!(out.stdout.trim(), "enabled" | "enabled-runtime")
        });
    let (is_active, inactive_state) = query_timer_active_state(runner);
    let active = enabled && is_active;
    let detail = format_inspect_detail(&timer_path, enabled, active, &inactive_state);

    BackendStatus {
        backend: SchedulerBackendKind::SystemdUser,
        installed,
        active,
        detail,
    }
}

fn query_timer_active_state(runner: &dyn CommandRunner) -> (bool, String) {
    let Ok(out) =
        runner.run_allow_nonzero("systemctl", &["--user", "is-active", SYSTEMD_TIMER_NAME])
    else {
        return (false, "inactive".to_string());
    };
    let trimmed = out.stdout.trim();
    if out.success() && matches!(trimmed, "active" | "reloading" | "refreshing" | "") {
        return (true, "active".to_string());
    }
    let state = if !trimmed.is_empty() {
        trimmed
    } else {
        let stderr = out.stderr.trim();
        if stderr.is_empty() {
            "inactive"
        } else {
            stderr
        }
    };
    (false, state.to_string())
}

fn format_inspect_detail(
    timer_path: &Path,
    enabled: bool,
    active: bool,
    inactive_state: &str,
) -> String {
    if active {
        timer_path.display().to_string()
    } else if enabled {
        format!(
            "enabled but timer is inactive ({inactive_state}; {})",
            timer_path.display()
        )
    } else {
        format!("installed but timer is disabled ({})", timer_path.display())
    }
}

fn unit_and_wants_paths(paths: &SchedulePaths) -> Result<(PathBuf, PathBuf, PathBuf)> {
    let dir = paths.systemd_user_dir.as_deref().ok_or_else(|| {
        CleanerError::InvalidConfig(
            "systemd user unit directory is not configured for this platform".to_string(),
        )
    })?;
    Ok((
        dir.join(SYSTEMD_SERVICE_NAME),
        dir.join(SYSTEMD_TIMER_NAME),
        dir.join("timers.target.wants").join(SYSTEMD_TIMER_NAME),
    ))
}

fn run_systemctl_tolerating_missing(runner: &dyn CommandRunner, args: &[&str]) -> Result<bool> {
    let out = runner.run_allow_nonzero("systemctl", args)?;
    if out.success() {
        return Ok(true);
    }
    let combined = out.combined();
    if is_missing_unit_message(&combined) {
        return Ok(false);
    }
    Err(CleanerError::CommandFailed {
        program: "systemctl".to_string(),
        args: args.iter().map(|s| (*s).to_string()).collect(),
        status: Some(out.status_code),
        stderr: combined.trim().to_string(),
    })
}

pub(super) fn is_missing_unit_message(combined: &str) -> bool {
    let lower = combined.to_ascii_lowercase();
    lower.contains("does not exist")
        || lower.contains("not found")
        || lower.contains("no such file")
        || lower.contains("not loaded")
}

fn path_entry_exists(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
        Err(err) => Err(CleanerError::io(path, err)),
    }
}

fn remove_if_present(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(CleanerError::io(path, err)),
    }
}
