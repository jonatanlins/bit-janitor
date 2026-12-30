use super::validate_scheduler_path;
use crate::core::command::CommandRunner;
use crate::core::error::{CleanerError, Result};
use crate::core::schedule::model::{
    BackendStatus, ScheduleConfig, ScheduleFrequency, SchedulerBackendKind,
};
use crate::core::schedule::store::{SchedulePaths, write_private_temp_file};
use std::fs;
use std::path::Path;

/// Opening marker delimiting BitJanitor's managed block in user crontab.
pub const CRON_BEGIN_MARKER: &str = "# BEGIN bit-janitor scheduled-clean";

/// Closing marker delimiting BitJanitor's managed block in user crontab.
pub const CRON_END_MARKER: &str = "# END bit-janitor scheduled-clean";

const CRON_SAFE_PATH: &str =
    "/run/current-system/sw/bin:/usr/local/bin:/usr/bin:/bin:${PATH:-/usr/bin:/bin}";

/// Renders the 5-field cron schedule expression for `config`.
pub fn render_cron_expression(config: &ScheduleConfig) -> String {
    let m = config.time.minute;
    let h = config.time.hour;
    match config.frequency {
        ScheduleFrequency::Daily
        | ScheduleFrequency::Every2Days
        | ScheduleFrequency::Every3Days => format!("{m} {h} * * *"),
        ScheduleFrequency::Weekly => {
            format!("{m} {h} * * {}", config.weekday.cron_number())
        }
        ScheduleFrequency::Monthly => format!("{m} {h} {} * *", config.day_of_month),
    }
}

/// Renders the single cron entry line with safe system `PATH` and log redirection.
pub fn render_cron_command_line(
    config: &ScheduleConfig,
    executable: &Path,
    log_file: &Path,
) -> Result<String> {
    let raw_exe = validate_scheduler_path(executable, "executable")?;
    let raw_log = validate_scheduler_path(log_file, "log_file")?;
    let quoted_exe = cron_shell_quote(&raw_exe);
    let quoted_log = cron_shell_quote(&raw_log);
    let expr = render_cron_expression(config);
    Ok(format!(
        "{expr} PATH=\"{CRON_SAFE_PATH}\" {quoted_exe} schedule run --scheduled >> {quoted_log} 2>&1"
    ))
}

fn cron_shell_quote(raw: &str) -> String {
    let escaped = raw.replace('\'', "'\\''").replace('%', "\\%");
    format!("'{escaped}'")
}

/// Returns `true` when `crontab` already contains BitJanitor's managed block.
pub fn has_managed_cron_block(crontab: &str) -> bool {
    let mut saw_begin = false;
    for line in crontab.lines() {
        let trimmed = line.trim();
        if trimmed == CRON_BEGIN_MARKER {
            saw_begin = true;
        } else if saw_begin && trimmed == CRON_END_MARKER {
            return true;
        }
    }
    false
}

/// Inserts or idempotently replaces the managed cron block while preserving all other lines.
///
/// Fails loudly with [`CleanerError::ParseError`] if an existing `# BEGIN` marker is missing its
/// closing `# END` marker.
pub fn upsert_managed_cron_block(existing: &str, entry_line: &str) -> Result<String> {
    let (mut out, _) = remove_managed_cron_block(existing)?;
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    out.push_str(CRON_BEGIN_MARKER);
    out.push('\n');
    out.push_str(entry_line);
    out.push('\n');
    out.push_str(CRON_END_MARKER);
    out.push('\n');
    Ok(out)
}

/// Removes BitJanitor's managed block from `existing`, returning `(updated_text, was_present)`.
///
/// Fails loudly with [`CleanerError::ParseError`] if a `# BEGIN` marker is unterminated at EOF so
/// subsequent user cron jobs are never silently dropped.
pub fn remove_managed_cron_block(existing: &str) -> Result<(String, bool)> {
    let mut kept = Vec::new();
    let mut in_block = false;
    let mut removed = false;

    for line in existing.lines() {
        let trimmed = line.trim();
        if !in_block && trimmed == CRON_BEGIN_MARKER {
            in_block = true;
            removed = true;
            continue;
        }
        if in_block {
            if trimmed == CRON_END_MARKER {
                in_block = false;
            }
            continue;
        }
        kept.push(line);
    }

    if in_block {
        return Err(CleanerError::ParseError(format!(
            "unterminated `{CRON_BEGIN_MARKER}` block in user crontab (missing `{CRON_END_MARKER}`)"
        )));
    }

    if kept.is_empty() {
        Ok((String::new(), removed))
    } else {
        let mut joined = kept.join("\n");
        joined.push('\n');
        Ok((joined, removed))
    }
}

/// Installs or updates BitJanitor's managed block in the user crontab.
pub fn apply(
    paths: &SchedulePaths,
    config: &ScheduleConfig,
    executable: &Path,
    runner: &dyn CommandRunner,
) -> Result<()> {
    let entry_line = render_cron_command_line(config, executable, &paths.log_file)?;
    if let Some(log_parent) = paths.log_file.parent() {
        fs::create_dir_all(log_parent).map_err(|e| CleanerError::io(log_parent, e))?;
    }
    let existing = read_user_crontab(runner)?;
    let updated = upsert_managed_cron_block(&existing, &entry_line)?;
    install_user_crontab(paths, &updated, runner)
}

/// Removes BitJanitor's managed block from the user crontab if present.
///
/// When removing the managed block leaves no remaining crontab entries, removes the empty crontab
/// cleanly via `crontab -r` instead of installing an empty file.
pub fn disable(paths: &SchedulePaths, runner: &dyn CommandRunner) -> Result<()> {
    let existing = read_user_crontab(runner)?;
    let (updated, was_present) = remove_managed_cron_block(&existing)?;
    if !was_present {
        return Ok(());
    }
    if updated.trim().is_empty() {
        let out = runner.run_allow_nonzero("crontab", &["-r"])?;
        if !out.success() && !is_missing_crontab_message(&out.combined()) {
            return Err(CleanerError::CommandFailed {
                program: "crontab".to_string(),
                args: vec!["-r".to_string()],
                status: Some(out.status_code),
                stderr: out.combined().trim().to_string(),
            });
        }
        return Ok(());
    }
    install_user_crontab(paths, &updated, runner)
}

/// Inspects whether BitJanitor's managed block is currently registered in user crontab.
pub fn inspect(runner: &dyn CommandRunner) -> BackendStatus {
    match read_user_crontab(runner) {
        Ok(contents) => {
            let present = has_managed_cron_block(&contents);
            BackendStatus {
                backend: SchedulerBackendKind::Cron,
                installed: present,
                active: present,
                detail: if present {
                    "Managed entry present in user crontab".to_string()
                } else {
                    "Not installed in user crontab".to_string()
                },
            }
        }
        Err(err) => BackendStatus {
            backend: SchedulerBackendKind::Cron,
            installed: false,
            active: false,
            detail: format!("Could not read user crontab: {err}"),
        },
    }
}

fn read_user_crontab(runner: &dyn CommandRunner) -> Result<String> {
    let out = runner.run_allow_nonzero("crontab", &["-l"])?;
    if out.success() {
        return Ok(out.stdout);
    }
    let combined = out.combined();
    if is_missing_crontab_message(&combined) {
        return Ok(String::new());
    }
    Err(CleanerError::CommandFailed {
        program: "crontab".to_string(),
        args: vec!["-l".to_string()],
        status: Some(out.status_code),
        stderr: combined.trim().to_string(),
    })
}

fn is_missing_crontab_message(combined: &str) -> bool {
    let lower = combined.to_ascii_lowercase();
    lower.contains("no crontab for")
        || (lower.contains("can't open") && lower.contains("no such file"))
}

fn install_user_crontab(
    paths: &SchedulePaths,
    contents: &str,
    runner: &dyn CommandRunner,
) -> Result<()> {
    let temp_dir = paths.config_file.parent().ok_or_else(|| {
        CleanerError::InvalidConfig(format!(
            "cannot resolve crontab temp directory from {}",
            paths.config_file.display()
        ))
    })?;
    let tmp_path = write_private_temp_file(temp_dir, ".crontab", contents.as_bytes())?;
    let tmp_str = tmp_path.to_string_lossy().into_owned();
    let res = runner.run("crontab", &[tmp_str.as_str()]);
    let _ = fs::remove_file(&tmp_path);
    res.map(|_| ())
}
