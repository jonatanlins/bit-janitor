use super::PrivilegedTaskOutcome;
use crate::core::error::{CleanerError, Result};
use crate::core::types::PrivilegedTask;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// POSIX single-quote escaping safe for `sh -c`.
pub fn shell_quote(arg: &str) -> String {
    if arg.is_empty() {
        return "''".to_string();
    }
    if arg.bytes().all(|b| {
        b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.' | b':' | b'=' | b'+')
    }) {
        return arg.to_string();
    }
    let escaped = arg.replace('\'', "'\\''");
    format!("'{escaped}'")
}

/// Escapes a string literal for embedding inside AppleScript double quotes (`"..."`).
///
/// Rejects NUL bytes and unsafe ASCII control characters (`< 0x20` other than `\n`, `\r`, `\t`).
pub fn escape_applescript_string(input: &str) -> Result<String> {
    let mut out = String::with_capacity(input.len() + 16);
    for ch in input.chars() {
        match ch {
            '\0' => {
                return Err(CleanerError::InvalidConfig(
                    "interior NUL byte in AppleScript string".to_string(),
                ));
            }
            c if c.is_ascii() && (c as u8) < 0x20 && !matches!(c, '\n' | '\r' | '\t') => {
                return Err(CleanerError::InvalidConfig(format!(
                    "unsafe control character (0x{:02x}) in AppleScript string",
                    c as u8
                )));
            }
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other => out.push(other),
        }
    }
    Ok(out)
}

static BATCH_NONCE_COUNTER: AtomicU64 = AtomicU64::new(1);

pub(crate) fn generate_batch_nonce() -> String {
    let pid = std::process::id();
    let seq = BATCH_NONCE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    format!("{pid}_{seq}_{nanos}")
}

fn validate_batch_nonce(nonce: &str) {
    assert!(
        !nonce.is_empty()
            && nonce
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_'),
        "privileged batch nonce must be non-empty ASCII alphanumeric/underscore"
    );
}

/// Builds a `sh -u` script executing independent [`PrivilegedTask`]s sequentially in one
/// elevated invocation with nonce-delimited per-task output and exit status reporting.
///
/// Within a single task, commands remain strictly fail-fast (`if [ "$__bj_rc" -eq 0 ]`);
/// across separate tasks, failures are isolated so unaffected modules still complete.
pub fn build_resilient_privileged_batch_script(tasks: &[PrivilegedTask], nonce: &str) -> String {
    validate_batch_nonce(nonce);
    let mut lines = Vec::new();
    lines.push("set -u".to_string());
    lines.push("export LC_ALL=C".to_string());
    lines.push(
        "export PATH=\"${PATH:-/usr/bin:/bin:/usr/sbin:/sbin}:/run/current-system/sw/bin:/nix/var/nix/profiles/default/bin\""
            .to_string(),
    );

    for (idx, task) in tasks.iter().enumerate() {
        lines.push(format!("printf '__BJ_{nonce}_{idx}_START__\\n'"));
        lines.push("__bj_rc=0".to_string());
        for cmd in &task.commands {
            let quoted_cmd = cmd.display_command();
            lines.push("if [ \"$__bj_rc\" -eq 0 ]; then".to_string());
            lines.push(format!("  ( {quoted_cmd} ) 2>&1 || __bj_rc=$?"));
            lines.push("fi".to_string());
        }
        lines.push(format!(
            "printf '\\n__BJ_{nonce}_{idx}_END__:%d\\n' \"$__bj_rc\""
        ));
    }

    lines.push("exit 0".to_string());
    lines.join("\n")
}

/// Builds a single AppleScript `do shell script ... with administrator privileges` invocation
/// wrapping [`build_resilient_privileged_batch_script`] inside `/bin/sh -u -c ...`.
pub fn build_osascript_resilient_script(tasks: &[PrivilegedTask], nonce: &str) -> Result<String> {
    let batch = build_resilient_privileged_batch_script(tasks, nonce);
    let shell_cmd = format!("/bin/sh -u -c {}", shell_quote(&batch));
    let escaped = escape_applescript_string(&shell_cmd)?;
    Ok(format!(
        "do shell script \"{escaped}\" with prompt \"BitJanitor requires administrator privileges to complete the selected cleanup tasks.\" with administrator privileges without altering line endings"
    ))
}

fn parse_start_marker(rest: &str, task_count: usize) -> Option<usize> {
    rest.strip_suffix("_START__")?
        .parse::<usize>()
        .ok()
        .filter(|&idx| idx < task_count)
}

fn parse_end_marker(
    rest: &str,
    current_idx: Option<usize>,
    task_count: usize,
) -> Option<(usize, &str)> {
    let (idx_str, rc_str) = rest.split_once("_END__:")?;
    let idx = idx_str.parse::<usize>().ok()?;
    (current_idx == Some(idx) && idx < task_count).then_some((idx, rc_str))
}

fn finalize_task_record(lines: &mut Vec<String>, rc_str: &str) -> (i32, String) {
    if lines.last().is_some_and(String::is_empty) {
        lines.pop();
    }
    let output = lines.join("\n").trim().to_string();
    match rc_str.trim().parse::<i32>() {
        Ok(exit_code) => (exit_code, output),
        Err(_) => {
            let msg = if output.is_empty() {
                "privileged task emitted malformed exit status marker".to_string()
            } else {
                format!("{output}\n(malformed exit status marker)")
            };
            (-1, msg)
        }
    }
}

/// Parses stdout from [`build_resilient_privileged_batch_script`] into per-task outcomes.
///
/// Missing or malformed task markers always produce `exit_code = -1` (fail loudly).
pub fn parse_resilient_privileged_batch_output(
    stdout: &str,
    task_count: usize,
    nonce: &str,
) -> Vec<PrivilegedTaskOutcome> {
    validate_batch_nonce(nonce);
    let mut parsed: Vec<Option<(i32, String)>> = vec![None; task_count];
    let mut current_idx: Option<usize> = None;
    let mut current_lines: Vec<String> = Vec::new();
    let prefix = format!("__BJ_{nonce}_");

    for raw_line in stdout.lines() {
        let line = raw_line.trim_end_matches('\r');
        if let Some(rest) = line.strip_prefix(&prefix) {
            if let Some(idx) = parse_start_marker(rest, task_count) {
                current_idx = Some(idx);
                current_lines.clear();
                continue;
            }
            if let Some((idx, rc_str)) = parse_end_marker(rest, current_idx, task_count) {
                parsed[idx] = Some(finalize_task_record(&mut current_lines, rc_str));
                current_idx = None;
                current_lines.clear();
                continue;
            }
        }
        if current_idx.is_some() {
            current_lines.push(line.to_string());
        }
    }

    (0..task_count)
        .map(|task_index| match parsed[task_index].take() {
            Some((exit_code, output)) => PrivilegedTaskOutcome {
                task_index,
                exit_code,
                output,
            },
            None => PrivilegedTaskOutcome {
                task_index,
                exit_code: -1,
                output:
                    "privileged task did not complete (batch interrupted or missing status marker)"
                        .to_string(),
            },
        })
        .collect()
}
