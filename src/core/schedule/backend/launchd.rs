use super::{
    BackendRollback, read_optional_file, restore_or_remove, run_rollback_cmd,
    validate_scheduler_path,
};
use crate::core::command::{CommandOutput, CommandRunner};
use crate::core::error::{CleanerError, Result};
use crate::core::schedule::model::{
    BackendStatus, ScheduleConfig, ScheduleFrequency, SchedulerBackendKind,
};
use crate::core::schedule::store::{SchedulePaths, acquire_run_lock, write_atomic_replacing};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

/// macOS `launchd` LaunchAgent label.
pub const LAUNCHD_LABEL: &str = "io.github.jonatanlins.bit-janitor.scheduled-clean";

/// macOS `launchd` LaunchAgent plist filename.
pub const LAUNCHD_PLIST_NAME: &str = "io.github.jonatanlins.bit-janitor.scheduled-clean.plist";

/// Escapes XML special characters for embedding inside plist `<string>` elements.
pub fn escape_xml(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}

/// Renders the `launchd` LaunchAgent XML plist for `config`.
pub fn render_plist(config: &ScheduleConfig, executable: &Path, log_file: &Path) -> Result<String> {
    let exe_str = escape_xml(&validate_scheduler_path(executable, "executable")?);
    let log_str = escape_xml(&validate_scheduler_path(log_file, "log_file")?);
    let extra_calendar_key = render_calendar_extra_key(config);

    Ok(format!(
        concat!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n",
            "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n",
            "<plist version=\"1.0\">\n",
            "<dict>\n",
            "    <key>Label</key>\n",
            "    <string>{label}</string>\n",
            "    <key>ProgramArguments</key>\n",
            "    <array>\n",
            "        <string>{exe}</string>\n",
            "        <string>schedule</string>\n",
            "        <string>run</string>\n",
            "        <string>--scheduled</string>\n",
            "    </array>\n",
            "    <key>StartCalendarInterval</key>\n",
            "    <dict>\n",
            "        <key>Hour</key>\n",
            "        <integer>{hour}</integer>\n",
            "        <key>Minute</key>\n",
            "        <integer>{minute}</integer>\n",
            "{extra}",
            "    </dict>\n",
            "    <key>StandardOutPath</key>\n",
            "    <string>{log}</string>\n",
            "    <key>StandardErrorPath</key>\n",
            "    <string>{log}</string>\n",
            "    <key>ProcessType</key>\n",
            "    <string>Background</string>\n",
            "    <key>LowPriorityIO</key>\n",
            "    <true/>\n",
            "    <key>RunAtLoad</key>\n",
            "    <false/>\n",
            "</dict>\n",
            "</plist>\n",
        ),
        label = LAUNCHD_LABEL,
        exe = exe_str,
        hour = config.time.hour,
        minute = config.time.minute,
        extra = extra_calendar_key,
        log = log_str,
    ))
}

fn render_calendar_extra_key(config: &ScheduleConfig) -> String {
    match config.frequency {
        ScheduleFrequency::Weekly => format!(
            "        <key>Weekday</key>\n        <integer>{}</integer>\n",
            config.weekday.launchd_number()
        ),
        ScheduleFrequency::Monthly => format!(
            "        <key>Day</key>\n        <integer>{}</integer>\n",
            config.day_of_month
        ),
        ScheduleFrequency::Daily
        | ScheduleFrequency::Every2Days
        | ScheduleFrequency::Every3Days => String::new(),
    }
}

/// Writes the LaunchAgent plist, unloads any previous registration, and bootstraps into `gui/<uid>`.
///
/// Snapshots any existing plist before overwriting and rolls back (attempting to re-bootstrap the
/// prior plist if it was booted out) when `launchctl bootstrap` fails.
pub fn apply(
    paths: &SchedulePaths,
    config: &ScheduleConfig,
    executable: &Path,
    uid: u32,
    runner: &dyn CommandRunner,
) -> Result<()> {
    apply_with_rollback(paths, config, executable, uid, runner).map(|_| ())
}

fn acquire_launchd_reload_lock(
    paths: &SchedulePaths,
    action: &str,
) -> Result<crate::core::schedule::store::ScheduleRunLock> {
    acquire_run_lock(&paths.lock_file).map_err(|err| match err {
        CleanerError::ScheduleLocked(_) => CleanerError::ScheduleLocked(format!(
            "Cannot {action} macOS LaunchAgent while a scheduled clean is running; try again after the current run completes"
        )),
        other => other,
    })
}

pub(crate) fn apply_with_rollback(
    paths: &SchedulePaths,
    config: &ScheduleConfig,
    executable: &Path,
    uid: u32,
    runner: &dyn CommandRunner,
) -> Result<BackendRollback> {
    let plist_path = plist_path(paths)?;
    let plist_xml = render_plist(config, executable, &paths.log_file)?;
    if let Some(log_parent) = paths.log_file.parent() {
        fs::create_dir_all(log_parent).map_err(|e| CleanerError::io(log_parent, e))?;
    }

    let domain = format!("gui/{uid}");
    let service = format!("{domain}/{LAUNCHD_LABEL}");
    let plist_str = plist_path.to_string_lossy().into_owned();
    let prev_plist = read_optional_file(&plist_path)?;
    if prev_plist.as_deref() == Some(plist_xml.as_bytes())
        && runner
            .run_allow_nonzero("launchctl", &["print", service.as_str()])
            .is_ok_and(|out| out.success())
    {
        return Ok(BackendRollback::NoOp);
    }

    let _run_lock = acquire_launchd_reload_lock(paths, "reload")?;
    if let Err(write_err) = write_atomic_replacing(&plist_path, plist_xml.as_bytes()) {
        let mut rollback_errors = Vec::new();
        if write_err.replaced_target
            && let Err(rb_err) = restore_or_remove(&plist_path, prev_plist.as_deref())
        {
            rollback_errors.push(rb_err);
        }
        return Err(write_err.error.with_rollback_errors(rollback_errors));
    }

    // Unload any previously registered instance first (ignore exit error when not yet loaded).
    let bootout_out = match runner.run_allow_nonzero("launchctl", &["bootout", service.as_str()]) {
        Ok(out) => out,
        Err(err) => {
            let mut rollback_errors = Vec::new();
            if let Err(rb_err) = restore_or_remove(&plist_path, prev_plist.as_deref()) {
                rollback_errors.push(rb_err);
            }
            return Err(err.with_rollback_errors(rollback_errors));
        }
    };
    let booted_out = bootout_out.success();

    if let Err(err) = runner.run(
        "launchctl",
        &["bootstrap", domain.as_str(), plist_str.as_str()],
    ) {
        let mut rollback_errors = Vec::new();
        if let Err(rb_err) = restore_or_remove(&plist_path, prev_plist.as_deref()) {
            rollback_errors.push(rb_err);
        }
        if prev_plist.is_some()
            && booted_out
            && let Err(rb_err) = run_rollback_cmd(
                runner,
                "launchctl",
                &["bootstrap", domain.as_str(), plist_str.as_str()],
                |_| false,
            )
        {
            rollback_errors.push(rb_err);
        }
        return Err(err.with_rollback_errors(rollback_errors));
    }
    Ok(BackendRollback::Launchd {
        plist_path,
        prev_plist,
        uid,
        was_loaded: booted_out,
    })
}

/// Unloads the LaunchAgent from `gui/<uid>` and removes the plist file if present.
///
/// Propagates real `launchctl bootout` failures instead of deleting the plist while the agent
/// remains loaded; only tolerates exit codes/messages indicating the agent is not loaded.
/// Attempts to re-bootstrap the retained plist if removal fails after a successful `bootout`.
pub fn disable(paths: &SchedulePaths, uid: u32, runner: &dyn CommandRunner) -> Result<()> {
    disable_with_rollback(paths, uid, runner).map(|_| ())
}

pub(crate) fn disable_with_rollback(
    paths: &SchedulePaths,
    uid: u32,
    runner: &dyn CommandRunner,
) -> Result<BackendRollback> {
    let plist_path = plist_path(paths)?;
    let _run_lock = acquire_launchd_reload_lock(paths, "unload")?;
    let prev_plist = read_optional_file(&plist_path)?;
    let service = format!("gui/{uid}/{LAUNCHD_LABEL}");

    let out = runner.run_allow_nonzero("launchctl", &["bootout", service.as_str()])?;
    if !out.success() && !is_launchd_not_loaded(&out) {
        return Err(CleanerError::CommandFailed {
            program: "launchctl".to_string(),
            args: vec!["bootout".to_string(), service],
            status: Some(out.status_code),
            stderr: out.combined().trim().to_string(),
        });
    }
    let was_loaded = out.success();
    match fs::remove_file(&plist_path) {
        Ok(()) => {}
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => {
            let mut rollback_errors = Vec::new();
            if was_loaded && prev_plist.is_some() {
                let domain = format!("gui/{uid}");
                let plist_str = plist_path.to_string_lossy().into_owned();
                if let Err(rb_err) = run_rollback_cmd(
                    runner,
                    "launchctl",
                    &["bootstrap", domain.as_str(), plist_str.as_str()],
                    |_| false,
                ) {
                    rollback_errors.push(rb_err);
                }
            }
            return Err(CleanerError::io(&plist_path, err).with_rollback_errors(rollback_errors));
        }
    }
    if prev_plist.is_none() && !was_loaded {
        return Ok(BackendRollback::NoOp);
    }
    Ok(BackendRollback::Launchd {
        plist_path,
        prev_plist,
        uid,
        was_loaded,
    })
}

pub(super) fn is_launchd_not_loaded(out: &CommandOutput) -> bool {
    if matches!(out.status_code, 3 | 113) {
        return true;
    }
    let lower = out.combined().to_ascii_lowercase();
    lower.contains("no such process")
        || lower.contains("could not find")
        || lower.contains("not found")
}

/// Inspects LaunchAgent plist presence and live `launchctl print gui/<uid>/<label>` status.
pub fn inspect(paths: &SchedulePaths, uid: u32, runner: &dyn CommandRunner) -> BackendStatus {
    let Ok(plist_path) = plist_path(paths) else {
        return BackendStatus {
            backend: SchedulerBackendKind::Launchd,
            installed: false,
            active: false,
            detail: "macOS LaunchAgents directory unavailable".to_string(),
        };
    };

    let installed = plist_path.is_file();
    let service = format!("gui/{uid}/{LAUNCHD_LABEL}");
    let active = installed
        && runner
            .run_allow_nonzero("launchctl", &["print", service.as_str()])
            .is_ok_and(|out| out.success());
    let detail = if installed {
        plist_path.display().to_string()
    } else {
        format!(
            "Not installed ({})",
            plist_path.parent().unwrap_or(&plist_path).display()
        )
    };

    BackendStatus {
        backend: SchedulerBackendKind::Launchd,
        installed,
        active,
        detail,
    }
}

fn plist_path(paths: &SchedulePaths) -> Result<PathBuf> {
    let dir = paths.launch_agents_dir.as_deref().ok_or_else(|| {
        CleanerError::InvalidConfig(
            "macOS LaunchAgents directory is not configured for this platform".to_string(),
        )
    })?;
    Ok(dir.join(LAUNCHD_PLIST_NAME))
}
