use super::escalation_error;
use crate::core::command::HostPlatform;
use crate::core::error::CleanerError;
use std::path::Path;

fn is_program_name(program: &str, expected: &str) -> bool {
    program == expected || Path::new(program).file_name().and_then(|s| s.to_str()) == Some(expected)
}

fn contains_any(haystack: &str, needles: &[&str]) -> bool {
    needles.iter().any(|needle| haystack.contains(needle))
}

fn classify_pkexec_failed(err: CleanerError, status: Option<i32>, stderr: &str) -> CleanerError {
    let lower = stderr.to_ascii_lowercase();
    if contains_any(&lower, &["setuid root", "must be setuid"]) {
        return escalation_error(
            "pkexec",
            "pkexec must be setuid root",
            Some(
                "On NixOS, set `security.polkit.enablePkexecWrapper = true`, or use `--elevator run0` / `bit-janitor clean --elevator sudo`.",
            ),
        );
    }
    if status == Some(126) || lower.contains("dismissed") {
        return escalation_error("pkexec", "authentication was cancelled by the user", None);
    }
    let polkit_agent_err = status == Some(127)
        || contains_any(
            &lower,
            &[
                "no authentication agent",
                "not authorized",
                "error executing command as another user",
                "polkit",
            ],
        );
    if polkit_agent_err {
        return escalation_error(
            "pkexec",
            "Polkit authentication failed or no Polkit authentication agent is running",
            Some(
                "On tiling WMs (Hyprland, Sway, i3), start a Polkit agent (e.g. hyprpolkitagent, polkit-gnome, lxpolkit), or run from a terminal with `bit-janitor clean --elevator sudo`.",
            ),
        );
    }
    err
}

/// Converts Polkit / `pkexec` elevation failures into actionable [`CleanerError::PrivilegeEscalationFailed`] errors.
pub fn classify_pkexec_failure(err: CleanerError) -> CleanerError {
    match &err {
        CleanerError::CommandNotFound { program } if is_program_name(program, "pkexec") => {
            escalation_error(
                "pkexec",
                "pkexec is not installed",
                Some(
                    "Install polkit (e.g. `sudo pacman -S polkit`, `sudo dnf install polkit`, `sudo apt install polkitd`), use `--elevator run0`, or run from a terminal with `bit-janitor clean --elevator sudo`.",
                ),
            )
        }
        CleanerError::CommandFailed {
            program,
            status,
            stderr,
            ..
        } if is_program_name(program, "pkexec") => {
            let status = *status;
            let stderr = stderr.clone();
            classify_pkexec_failed(err, status, &stderr)
        }
        _ => err,
    }
}

fn classify_run0_failed(err: CleanerError, stderr: &str) -> CleanerError {
    let lower = stderr.to_ascii_lowercase();
    if contains_any(
        &lower,
        &[
            "dismissed",
            "authentication cancelled",
            "authentication canceled",
            "cancelled by user",
            "canceled by user",
        ],
    ) {
        return escalation_error("run0", "authentication was cancelled by the user", None);
    }
    if contains_any(
        &lower,
        &[
            "interactive authentication",
            "access denied",
            "authentication failed",
            "not authorized",
            "authorization",
            "polkit",
            "no authentication agent",
            "operation not permitted",
            "failed to connect to bus",
            "system has not been booted with systemd",
            "failed to start transient service unit",
        ],
    ) {
        let reason = if stderr.trim().is_empty() {
            "Polkit authentication failed or systemd session bus is unavailable".to_string()
        } else {
            stderr.trim().to_string()
        };
        return escalation_error(
            "run0",
            reason,
            Some(
                "Ensure Polkit (`security.polkit.enable = true` on NixOS) and a Polkit authentication agent (e.g. polkit-kde-authentication-agent-1, hyprpolkitagent, polkit-gnome) are running, or run from a terminal with `bit-janitor clean --elevator sudo`.",
            ),
        );
    }
    err
}

/// Converts systemd `run0` (Polkit) elevation failures into actionable [`CleanerError::PrivilegeEscalationFailed`] errors.
pub fn classify_run0_failure(err: CleanerError) -> CleanerError {
    match &err {
        CleanerError::CommandNotFound { program } if is_program_name(program, "run0") => {
            escalation_error(
                "run0",
                "run0 is not installed",
                Some(
                    "Install systemd >= 256 (`run0`), or run with `--elevator pkexec` or `--elevator sudo`.",
                ),
            )
        }
        CleanerError::CommandFailed {
            program, stderr, ..
        } if is_program_name(program, "run0") => {
            let stderr = stderr.clone();
            classify_run0_failed(err, &stderr)
        }
        _ => err,
    }
}

fn classify_sudo_failed(err: CleanerError, stderr: &str, gui_alt: &str) -> CleanerError {
    let lower = stderr.to_ascii_lowercase();
    if contains_any(
        &lower,
        &[
            "a password is required",
            "a terminal is required",
            "no tty present",
            "askpass",
        ],
    ) {
        let hint = format!(
            "Run interactively in a terminal without `--json`, configure NOPASSWD sudoers, or use {gui_alt}."
        );
        return escalation_error("sudo", stderr.trim(), Some(&hint));
    }
    if contains_any(
        &lower,
        &[
            "not in the sudoers",
            "not allowed to execute",
            "not allowed to run",
        ],
    ) {
        let hint = format!("Grant sudo privileges to your user account or run with {gui_alt}.");
        return escalation_error("sudo", stderr.trim(), Some(&hint));
    }
    if contains_any(
        &lower,
        &[
            "incorrect password",
            "authentication failure",
            "sorry, try again",
        ],
    ) {
        return escalation_error(
            "sudo",
            "sudo authentication failed",
            Some("Verify your password and try again."),
        );
    }
    err
}

/// Converts `sudo` elevation failures into actionable [`CleanerError::PrivilegeEscalationFailed`] errors.
pub fn classify_sudo_failure(err: CleanerError, platform: HostPlatform) -> CleanerError {
    let gui_alt = match platform {
        HostPlatform::Linux => "`--elevator run0` or `--elevator pkexec` in a desktop session",
        HostPlatform::MacOs => "`--elevator osascript` in a desktop session",
    };

    match &err {
        CleanerError::CommandNotFound { program } if is_program_name(program, "sudo") => {
            let hint = format!("Install `sudo` or run with {gui_alt}.");
            escalation_error("sudo", "sudo is not installed", Some(&hint))
        }
        CleanerError::CommandFailed {
            program, stderr, ..
        } if is_program_name(program, "sudo") => {
            let stderr = stderr.clone();
            classify_sudo_failed(err, &stderr, gui_alt)
        }
        _ => err,
    }
}

fn classify_osascript_failed(err: CleanerError, stderr: &str) -> CleanerError {
    let lower = stderr.to_ascii_lowercase();
    if contains_any(&lower, &["(-128)", "user canceled", "user cancelled"]) {
        return escalation_error(
            "osascript",
            "authentication was cancelled by the user",
            None,
        );
    }
    if contains_any(
        &lower,
        &[
            "(-1713)",
            "no user interaction allowed",
            "user interaction is not allowed",
            "(-60005)",
            "(-60006)",
            "(-60007)",
            "authorization",
        ],
    ) {
        return escalation_error(
            "osascript",
            "macOS administrator authentication failed or no interactive GUI session is available",
            Some("Run from a terminal with `bit-janitor clean --elevator sudo`."),
        );
    }
    err
}

/// Converts macOS `osascript` SecurityAgent failures into actionable [`CleanerError::PrivilegeEscalationFailed`] errors.
pub fn classify_osascript_failure(err: CleanerError) -> CleanerError {
    let is_osascript = |prog: &str| prog == "osascript" || prog == "/usr/bin/osascript";
    match &err {
        CleanerError::CommandNotFound { program } if is_osascript(program) => escalation_error(
            "osascript",
            "osascript is not available",
            Some("Run from a terminal with `bit-janitor clean --elevator sudo`."),
        ),
        CleanerError::CommandFailed {
            program, stderr, ..
        } if is_osascript(program) => {
            let stderr = stderr.clone();
            classify_osascript_failed(err, &stderr)
        }
        _ => err,
    }
}
