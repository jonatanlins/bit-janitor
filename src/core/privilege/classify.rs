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

fn classify_backend_error(
    err: CleanerError,
    expected_program: &str,
    not_found_reason: &str,
    not_found_hint: &str,
    classify_failed: impl FnOnce(Option<i32>, &str) -> Option<CleanerError>,
) -> CleanerError {
    match &err {
        CleanerError::CommandNotFound { program } if is_program_name(program, expected_program) => {
            escalation_error(expected_program, not_found_reason, Some(not_found_hint))
        }
        CleanerError::CommandFailed {
            program,
            status,
            stderr,
            ..
        } if is_program_name(program, expected_program) => {
            classify_failed(*status, stderr).unwrap_or(err)
        }
        _ => err,
    }
}

fn classify_pkexec_failed(status: Option<i32>, stderr: &str) -> Option<CleanerError> {
    let lower = stderr.to_ascii_lowercase();
    if contains_any(&lower, &["setuid root", "must be setuid"]) {
        return Some(escalation_error(
            "pkexec",
            "pkexec must be setuid root",
            Some(
                "On NixOS, set `security.polkit.enablePkexecWrapper = true`, or use `--elevator run0` / `bit-janitor clean --elevator sudo`.",
            ),
        ));
    }
    if status == Some(126) || lower.contains("request dismissed") || lower.contains("dismissed") {
        return Some(escalation_error(
            "pkexec",
            "authentication was cancelled by the user",
            None,
        ));
    }
    let polkit_agent_err = (status == Some(127) && stderr.trim().is_empty())
        || contains_any(
            &lower,
            &[
                "no authentication agent",
                "authentication agent",
                "not authorized",
                "error executing command as another user",
                "polkitd",
                "polkit agent",
                "polkit authentication",
                "org.freedesktop.policykit",
            ],
        );
    if polkit_agent_err {
        let reason = if stderr.trim().is_empty() {
            "Polkit authentication failed or no Polkit authentication agent is running".to_string()
        } else {
            stderr.trim().to_string()
        };
        return Some(escalation_error(
            "pkexec",
            reason,
            Some(
                "On tiling WMs (Hyprland, Sway, i3), start a Polkit agent (e.g. hyprpolkitagent, polkit-gnome, lxpolkit), or run from a terminal with `bit-janitor clean --elevator sudo`.",
            ),
        ));
    }
    None
}

/// Converts Polkit / `pkexec` elevation failures into actionable [`CleanerError::PrivilegeEscalationFailed`] errors.
pub fn classify_pkexec_failure(err: CleanerError) -> CleanerError {
    classify_backend_error(
        err,
        "pkexec",
        "pkexec is not installed",
        "Install polkit (e.g. `sudo pacman -S polkit`, `sudo dnf install polkit`, `sudo apt install polkitd`), use `--elevator run0`, or run from a terminal with `bit-janitor clean --elevator sudo`.",
        classify_pkexec_failed,
    )
}

fn classify_run0_failed(_status: Option<i32>, stderr: &str) -> Option<CleanerError> {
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
        return Some(escalation_error(
            "run0",
            "authentication was cancelled by the user",
            None,
        ));
    }
    if contains_any(
        &lower,
        &[
            "interactive authentication",
            "access denied",
            "authentication failed",
            "not authorized",
            "authorization failed",
            "failed to authorize",
            "polkitd",
            "polkit agent",
            "polkit authentication",
            "org.freedesktop.policykit",
            "no authentication agent",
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
        return Some(escalation_error(
            "run0",
            reason,
            Some(
                "Ensure Polkit (`security.polkit.enable = true` on NixOS) and a Polkit authentication agent (e.g. polkit-kde-authentication-agent-1, hyprpolkitagent, polkit-gnome) are running, or run from a terminal with `bit-janitor clean --elevator sudo`.",
            ),
        ));
    }
    None
}

/// Converts systemd `run0` (Polkit) elevation failures into actionable [`CleanerError::PrivilegeEscalationFailed`] errors.
pub fn classify_run0_failure(err: CleanerError) -> CleanerError {
    classify_backend_error(
        err,
        "run0",
        "run0 is not installed",
        "Install systemd >= 256 (`run0`), or run with `--elevator pkexec` or `--elevator sudo`.",
        classify_run0_failed,
    )
}

fn classify_sudo_failed(stderr: &str, gui_alt: &str) -> Option<CleanerError> {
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
        return Some(escalation_error("sudo", stderr.trim(), Some(&hint)));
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
        return Some(escalation_error("sudo", stderr.trim(), Some(&hint)));
    }
    if contains_any(
        &lower,
        &[
            "incorrect password",
            "authentication failure",
            "sorry, try again",
        ],
    ) {
        return Some(escalation_error(
            "sudo",
            "sudo authentication failed",
            Some("Verify your password and try again."),
        ));
    }
    None
}

/// Converts `sudo` elevation failures into actionable [`CleanerError::PrivilegeEscalationFailed`] errors.
pub fn classify_sudo_failure(err: CleanerError, platform: HostPlatform) -> CleanerError {
    let gui_alt = match platform {
        HostPlatform::Linux => "`--elevator run0` or `--elevator pkexec` in a desktop session",
        HostPlatform::MacOs => "`--elevator osascript` in a desktop session",
    };
    let not_found_hint = format!("Install `sudo` or run with {gui_alt}.");
    classify_backend_error(
        err,
        "sudo",
        "sudo is not installed",
        &not_found_hint,
        |_status, stderr| classify_sudo_failed(stderr, gui_alt),
    )
}

fn classify_osascript_failed(_status: Option<i32>, stderr: &str) -> Option<CleanerError> {
    let lower = stderr.to_ascii_lowercase();
    if contains_any(&lower, &["(-128)", "user canceled", "user cancelled"]) {
        return Some(escalation_error(
            "osascript",
            "authentication was cancelled by the user",
            None,
        ));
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
            "authorization was denied",
            "authorization failed",
            "failed to obtain authorization",
        ],
    ) {
        return Some(escalation_error(
            "osascript",
            "macOS administrator authentication failed or no interactive GUI session is available",
            Some("Run from a terminal with `bit-janitor clean --elevator sudo`."),
        ));
    }
    None
}

/// Converts macOS `osascript` SecurityAgent failures into actionable [`CleanerError::PrivilegeEscalationFailed`] errors.
pub fn classify_osascript_failure(err: CleanerError) -> CleanerError {
    classify_backend_error(
        err,
        "osascript",
        "osascript is not available",
        "Run from a terminal with `bit-janitor clean --elevator sudo`.",
        classify_osascript_failed,
    )
}
