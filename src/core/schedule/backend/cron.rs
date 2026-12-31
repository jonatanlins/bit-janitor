use super::{BackendRollback, validate_scheduler_path};
use crate::core::command::CommandRunner;
use crate::core::error::{CleanerError, Result};
use crate::core::schedule::model::{
    BackendStatus, ScheduleConfig, ScheduleFrequency, SchedulerBackendKind,
};
use crate::core::schedule::store::{SchedulePaths, write_private_temp_file};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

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

/// Renders the single cron entry line with safe system `PATH`, XDG directories, and log redirection.
pub fn render_cron_command_line(
    config: &ScheduleConfig,
    executable: &Path,
    paths: &SchedulePaths,
) -> Result<String> {
    let raw_exe = validate_scheduler_path(executable, "executable")?;
    let raw_log = validate_scheduler_path(&paths.log_file, "log_file")?;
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
    let quoted_exe = cron_shell_quote(&raw_exe);
    let quoted_log = cron_shell_quote(&raw_log);
    let quoted_cfg_home = cron_shell_quote(&raw_cfg_home);
    let quoted_state_home = cron_shell_quote(&raw_state_home);
    let expr = render_cron_expression(config);
    Ok(format!(
        "{expr} PATH=\"{CRON_SAFE_PATH}\" XDG_CONFIG_HOME={quoted_cfg_home} XDG_STATE_HOME={quoted_state_home} {quoted_exe} schedule run --scheduled >> {quoted_log} 2>&1"
    ))
}

/// Quotes a string for POSIX `/bin/sh` inside a crontab line.
///
/// Places `\%` outside single quotes so both BusyBox cron (which passes `\%` directly to
/// `/bin/sh`) and Cronie/Vixie cron (which unescape `\%` to `%` first) yield the original value.
pub(crate) fn cron_shell_quote(raw: &str) -> String {
    let escaped = raw.replace('\'', "'\\''").replace('%', "'\\%'");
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

/// Returns the raw right-hand side of the last non-empty Cronie `CRON_TZ` assignment in `crontab`.
///
/// Returns `None` when no `CRON_TZ` assignment is present or when the last assignment clears it
/// (empty, unquoted whitespace-only, `""`, or `''`). Quoted whitespace such as `"  "` or `'  '`
/// is preserved by Cronie's `load_env` and treated as non-empty.
fn active_cron_tz_assignment(crontab: &str) -> Option<&str> {
    let mut active = None;
    for line in crontab.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((lhs, after_eq)) = trimmed.split_once('=') else {
            continue;
        };
        let is_cron_tz = matches!(lhs.trim_end(), "CRON_TZ" | "'CRON_TZ'" | "\"CRON_TZ\"");
        if !is_cron_tz {
            continue;
        }
        let raw_rhs = after_eq.trim();
        let effective = raw_rhs
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .or_else(|| {
                raw_rhs
                    .strip_prefix('\'')
                    .and_then(|s| s.strip_suffix('\''))
            })
            .unwrap_or(raw_rhs);
        active = if effective.is_empty() {
            None
        } else {
            Some(raw_rhs)
        };
    }
    active
}

/// Returns the raw right-hand side of the last `SHELL` assignment in `crontab`.
///
/// Unlike `CRON_TZ`, Cronie does not treat an empty `SHELL=` assignment as unset, so even an empty
/// right-hand side is returned verbatim for restoration after the managed entry.
fn active_shell_assignment(crontab: &str) -> Option<&str> {
    let mut active = None;
    for line in crontab.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((lhs, after_eq)) = trimmed.split_once('=') else {
            continue;
        };
        let is_shell = matches!(lhs.trim_end(), "SHELL" | "'SHELL'" | "\"SHELL\"");
        if !is_shell {
            continue;
        }
        active = Some(after_eq.trim());
    }
    active
}

/// Inserts or idempotently replaces the managed cron block while preserving all other lines.
///
/// Always pins `SHELL=/bin/sh` immediately before BitJanitor's POSIX entry line and restores any
/// prior `SHELL` assignment afterward (even if empty, since Cronie does not treat `SHELL=` as
/// unset). When the preceding crontab leaves a non-empty Cronie `CRON_TZ` assignment active,
/// resets `CRON_TZ=` for BitJanitor's entry and restores the previous value afterward so
/// BitJanitor always schedules in the host's local timezone without altering later user jobs.
///
/// Fails loudly with [`CleanerError::ParseError`] if an existing `# BEGIN` marker is missing its
/// closing `# END` marker.
pub fn upsert_managed_cron_block(existing: &str, entry_line: &str) -> Result<String> {
    let (mut out, _) = remove_managed_cron_block(existing)?;
    let prev_tz = active_cron_tz_assignment(&out).map(str::to_owned);
    let prev_shell = active_shell_assignment(&out).map(str::to_owned);
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    out.push_str(CRON_BEGIN_MARKER);
    out.push('\n');
    if prev_tz.is_some() {
        out.push_str("CRON_TZ=\n");
    }
    out.push_str("SHELL=/bin/sh\n");
    out.push_str(entry_line);
    out.push('\n');
    if let Some(prev_shell_rhs) = prev_shell {
        out.push_str("SHELL=");
        out.push_str(&prev_shell_rhs);
        out.push('\n');
    }
    if let Some(prev_tz_rhs) = prev_tz {
        out.push_str("CRON_TZ=");
        out.push_str(&prev_tz_rhs);
        out.push('\n');
    }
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
    apply_with_rollback(paths, config, executable, runner).map(|_| ())
}

pub(crate) fn apply_with_rollback(
    paths: &SchedulePaths,
    config: &ScheduleConfig,
    executable: &Path,
    runner: &dyn CommandRunner,
) -> Result<BackendRollback> {
    let entry_line = render_cron_command_line(config, executable, paths)?;
    if let Some(log_parent) = paths.log_file.parent() {
        fs::create_dir_all(log_parent).map_err(|e| CleanerError::io(log_parent, e))?;
    }
    let (prev_crontab, had_crontab) = read_user_crontab_with_presence(runner)?;
    let updated = upsert_managed_cron_block(&prev_crontab, &entry_line)?;
    install_user_crontab(paths, &updated, runner)?;
    Ok(BackendRollback::Cron {
        paths: paths.clone(),
        prev_crontab,
        had_crontab,
    })
}

/// Removes BitJanitor's managed block from the user crontab if present.
///
/// When removing the managed block leaves no remaining crontab entries, removes the empty crontab
/// cleanly via `crontab -r` instead of installing an empty file.
pub fn disable(paths: &SchedulePaths, runner: &dyn CommandRunner) -> Result<()> {
    disable_with_rollback(paths, runner).map(|_| ())
}

pub(crate) fn disable_with_rollback(
    paths: &SchedulePaths,
    runner: &dyn CommandRunner,
) -> Result<BackendRollback> {
    let (prev_crontab, had_crontab) = read_user_crontab_with_presence(runner)?;
    let (updated, was_present) = remove_managed_cron_block(&prev_crontab)?;
    if !was_present {
        return Ok(BackendRollback::NoOp);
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
        return Ok(BackendRollback::Cron {
            paths: paths.clone(),
            prev_crontab,
            had_crontab,
        });
    }
    install_user_crontab(paths, &updated, runner)?;
    Ok(BackendRollback::Cron {
        paths: paths.clone(),
        prev_crontab,
        had_crontab,
    })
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
    read_user_crontab_with_presence(runner).map(|(contents, _)| contents)
}

fn read_user_crontab_with_presence(runner: &dyn CommandRunner) -> Result<(String, bool)> {
    let out = runner.run_allow_nonzero("crontab", &["-l"])?;
    if out.success() {
        return Ok((out.stdout, true));
    }
    let combined = out.combined();
    if is_missing_crontab_message(&combined) {
        return Ok((String::new(), false));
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

fn crontab_temp_dir_candidates(paths: &SchedulePaths) -> Vec<PathBuf> {
    let mut candidates = Vec::with_capacity(3);
    for candidate in [
        paths.config_file.parent().map(Path::to_path_buf),
        paths.lock_file.parent().map(Path::to_path_buf),
        Some(env::temp_dir()),
    ]
    .into_iter()
    .flatten()
    {
        if !candidate.as_os_str().is_empty() && !candidates.contains(&candidate) {
            candidates.push(candidate);
        }
    }
    candidates
}

fn create_crontab_temp_file(paths: &SchedulePaths, contents: &[u8]) -> Result<PathBuf> {
    let candidates = crontab_temp_dir_candidates(paths);
    let mut attempted = Vec::with_capacity(candidates.len());
    let mut last_err = None;

    for dir in &candidates {
        match write_private_temp_file(dir, ".crontab", contents) {
            Ok(path) => return Ok(path),
            Err(err) => {
                attempted.push(dir.display().to_string());
                last_err = Some(err);
            }
        }
    }

    match last_err {
        Some(err) => Err(CleanerError::InvalidConfig(format!(
            "cannot create temporary crontab file in any candidate directory ({}): {err}",
            attempted.join(", ")
        ))),
        None => Err(CleanerError::InvalidConfig(format!(
            "cannot resolve crontab temp directory from {}",
            paths.config_file.display()
        ))),
    }
}

pub(crate) fn install_user_crontab(
    paths: &SchedulePaths,
    contents: &str,
    runner: &dyn CommandRunner,
) -> Result<()> {
    let tmp_path = create_crontab_temp_file(paths, contents.as_bytes())?;
    let tmp_str = tmp_path.to_string_lossy().into_owned();
    let res = runner.run("crontab", &[tmp_str.as_str()]);
    let _ = fs::remove_file(&tmp_path);
    res.map(|_| ())
}
