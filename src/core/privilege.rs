use crate::core::command::HostPlatform;
use crate::core::error::{CleanerError, Result};
use crate::core::types::PrivilegedTask;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Availability state of `pkexec` on the host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PkexecStatus {
    /// No `pkexec` binary found in `PATH`.
    Missing,
    /// A `pkexec` binary exists in `PATH`, but none is setuid root (`uid == 0 && mode & 0o4000 != 0`).
    NotSetuidRoot,
    /// A usable setuid-root `pkexec` binary is available (or the caller is already root).
    Usable,
}

/// Strategy for elevating privileged operations in [`crate::core::command::SystemCommandRunner`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivilegeEscalator {
    /// Use Polkit on Linux: deterministically prefers systemd `run0` when available with systemd
    /// PID 1, otherwise setuid-root `pkexec`.
    Polkit,
    /// Strictly use systemd `run0` (Polkit-backed, SUID-free) on Linux.
    Run0,
    /// Strictly use Polkit (`pkexec`) on Linux.
    Pkexec,
    /// Strictly use macOS SecurityAgent via `osascript ... with administrator privileges`.
    Osascript,
    /// Strictly use `sudo` (CLI only).
    Sudo,
    /// CLI automatic selection: direct `sh` if already root; on Linux graphical sessions prefer
    /// `run0` -> setuid-root `pkexec` -> `sudo` (headless prefers `sudo` -> `run0` -> `pkexec`);
    /// on macOS `sudo` (falling back to `osascript` if `sudo` is unavailable).
    Auto,
}

impl PrivilegeEscalator {
    /// Returns the graphical escalation policy required by the GUI on the current platform.
    pub const fn platform_gui() -> Self {
        match HostPlatform::current() {
            HostPlatform::Linux => Self::Polkit,
            HostPlatform::MacOs => Self::Osascript,
        }
    }
}

impl Default for PrivilegeEscalator {
    fn default() -> Self {
        Self::platform_gui()
    }
}

/// Concrete elevation mechanism selected for a privileged batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EffectiveEscalator {
    DirectRoot,
    Run0,
    Pkexec,
    Osascript,
    Sudo,
}

/// Result of executing one [`PrivilegedTask`] inside a resilient single-prompt batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivilegedTaskOutcome {
    pub task_index: usize,
    pub exit_code: i32,
    pub output: String,
}

impl PrivilegedTaskOutcome {
    /// Returns `true` when the task exited with code `0`.
    pub fn success(&self) -> bool {
        self.exit_code == 0
    }
}

/// Host environment inputs used to resolve the concrete privilege escalation backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EscalationEnvironment {
    pub platform: HostPlatform,
    pub policy: PrivilegeEscalator,
    pub is_root: bool,
    pub has_graphical_session: bool,
    pub has_run0: bool,
    pub pkexec_status: PkexecStatus,
    pub has_osascript: bool,
    pub has_sudo: bool,
}

/// Determines which privilege escalation backend should execute a privileged batch.
pub fn resolve_effective_escalator(env: &EscalationEnvironment) -> Result<EffectiveEscalator> {
    match env.policy {
        PrivilegeEscalator::Polkit => {
            if env.platform == HostPlatform::MacOs {
                Err(CleanerError::PrivilegeEscalationFailed {
                    backend: "polkit".to_string(),
                    reason: "Polkit (run0/pkexec) is only available on Linux".to_string(),
                    hint: Some(
                        "Use `--elevator sudo` in a terminal or `--elevator osascript` for a graphical macOS administrator prompt."
                            .to_string(),
                    ),
                })
            } else if env.has_run0 {
                Ok(EffectiveEscalator::Run0)
            } else if env.pkexec_status == PkexecStatus::Usable {
                Ok(EffectiveEscalator::Pkexec)
            } else if env.pkexec_status == PkexecStatus::NotSetuidRoot {
                Err(CleanerError::PrivilegeEscalationFailed {
                    backend: "polkit".to_string(),
                    reason: "`run0` is unavailable and `pkexec` is not setuid root (`pkexec must be setuid root`)"
                        .to_string(),
                    hint: Some(
                        "On NixOS, use systemd `run0` (enabled with `security.polkit.enable = true`) or set `security.polkit.enablePkexecWrapper = true`. On other distros, install systemd >= 256 (`run0`) or setuid `polkit`, or run from a terminal with `bit-janitor clean --elevator sudo`."
                            .to_string(),
                    ),
                })
            } else {
                Err(CleanerError::PrivilegeEscalationFailed {
                    backend: "polkit".to_string(),
                    reason: "neither `run0` (systemd) nor setuid `pkexec` (Polkit) is available"
                        .to_string(),
                    hint: Some(
                        "Install systemd >= 256 (`run0`) or `polkit` (`pkexec`), or run from a terminal with `bit-janitor clean --elevator sudo`."
                            .to_string(),
                    ),
                })
            }
        }
        PrivilegeEscalator::Run0 => {
            if env.platform == HostPlatform::MacOs {
                Err(CleanerError::PrivilegeEscalationFailed {
                    backend: "run0".to_string(),
                    reason: "run0 (systemd/Polkit) is only available on Linux".to_string(),
                    hint: Some(
                        "Use `--elevator sudo` in a terminal or `--elevator osascript` for a graphical macOS administrator prompt."
                            .to_string(),
                    ),
                })
            } else if env.has_run0 {
                Ok(EffectiveEscalator::Run0)
            } else {
                Err(CleanerError::PrivilegeEscalationFailed {
                    backend: "run0".to_string(),
                    reason: "`run0` is not available or systemd is not running as PID 1"
                        .to_string(),
                    hint: Some(
                        "Ensure systemd >= 256 is running with `run0`, or run with `--elevator pkexec` or `--elevator sudo`."
                            .to_string(),
                    ),
                })
            }
        }
        PrivilegeEscalator::Pkexec => {
            if env.platform == HostPlatform::MacOs {
                Err(CleanerError::PrivilegeEscalationFailed {
                    backend: "pkexec".to_string(),
                    reason: "pkexec (Polkit) is only available on Linux".to_string(),
                    hint: Some(
                        "Use `--elevator sudo` in a terminal or `--elevator osascript` for a graphical macOS administrator prompt."
                            .to_string(),
                    ),
                })
            } else {
                match env.pkexec_status {
                    PkexecStatus::Usable => Ok(EffectiveEscalator::Pkexec),
                    PkexecStatus::NotSetuidRoot => Err(CleanerError::PrivilegeEscalationFailed {
                        backend: "pkexec".to_string(),
                        reason:
                            "pkexec is installed without the setuid root bit (`pkexec must be setuid root`)"
                                .to_string(),
                        hint: Some(
                            "On NixOS, set `security.polkit.enablePkexecWrapper = true`, or use `--elevator run0` / `bit-janitor clean --elevator sudo`."
                                .to_string(),
                        ),
                    }),
                    PkexecStatus::Missing => Err(CleanerError::PrivilegeEscalationFailed {
                        backend: "pkexec".to_string(),
                        reason: "pkexec is not installed".to_string(),
                        hint: Some(
                            "Install polkit (e.g. `sudo pacman -S polkit`, `sudo dnf install polkit`, `sudo apt install polkitd`), use `--elevator run0`, or run from a terminal with `bit-janitor clean --elevator sudo`."
                                .to_string(),
                        ),
                    }),
                }
            }
        }
        PrivilegeEscalator::Osascript => {
            if env.platform != HostPlatform::MacOs {
                Err(CleanerError::PrivilegeEscalationFailed {
                    backend: "osascript".to_string(),
                    reason: "osascript administrator prompts are only available on macOS"
                        .to_string(),
                    hint: Some(
                        "Use `--elevator run0` or `--elevator pkexec` in a Linux desktop session, or `--elevator sudo` in a terminal."
                            .to_string(),
                    ),
                })
            } else if env.has_osascript {
                Ok(EffectiveEscalator::Osascript)
            } else {
                Err(CleanerError::PrivilegeEscalationFailed {
                    backend: "osascript".to_string(),
                    reason: "osascript is not available".to_string(),
                    hint: Some(
                        "Run from a terminal with `bit-janitor clean --elevator sudo`.".to_string(),
                    ),
                })
            }
        }
        PrivilegeEscalator::Sudo => {
            if env.is_root {
                Ok(EffectiveEscalator::DirectRoot)
            } else if env.has_sudo {
                Ok(EffectiveEscalator::Sudo)
            } else {
                let hint = match env.platform {
                    HostPlatform::Linux => {
                        "Install `sudo` or run with `--elevator run0` / `--elevator pkexec` in a desktop session with Polkit."
                    }
                    HostPlatform::MacOs => {
                        "Ensure `sudo` is installed or run with `--elevator osascript` for a graphical administrator prompt."
                    }
                };
                Err(CleanerError::PrivilegeEscalationFailed {
                    backend: "sudo".to_string(),
                    reason: "sudo is not installed".to_string(),
                    hint: Some(hint.to_string()),
                })
            }
        }
        PrivilegeEscalator::Auto => {
            if env.is_root {
                return Ok(EffectiveEscalator::DirectRoot);
            }
            match env.platform {
                HostPlatform::Linux => {
                    if env.has_graphical_session {
                        if env.has_run0 {
                            return Ok(EffectiveEscalator::Run0);
                        }
                        if env.pkexec_status == PkexecStatus::Usable {
                            return Ok(EffectiveEscalator::Pkexec);
                        }
                        if env.has_sudo {
                            return Ok(EffectiveEscalator::Sudo);
                        }
                    } else {
                        if env.has_sudo {
                            return Ok(EffectiveEscalator::Sudo);
                        }
                        if env.has_run0 {
                            return Ok(EffectiveEscalator::Run0);
                        }
                        if env.pkexec_status == PkexecStatus::Usable {
                            return Ok(EffectiveEscalator::Pkexec);
                        }
                    }

                    if env.pkexec_status == PkexecStatus::NotSetuidRoot {
                        Err(CleanerError::PrivilegeEscalationFailed {
                            backend: "auto".to_string(),
                            reason:
                                "`run0` and `sudo` are unavailable, and `pkexec` is not setuid root (`pkexec must be setuid root`)"
                                    .to_string(),
                            hint: Some(
                                "On NixOS, enable systemd `run0` (`security.polkit.enable = true`) or set `security.polkit.enablePkexecWrapper = true`, or install `sudo`."
                                    .to_string(),
                            ),
                        })
                    } else {
                        Err(CleanerError::PrivilegeEscalationFailed {
                            backend: "auto".to_string(),
                            reason: "neither `run0`, `pkexec`, nor `sudo` is installed".to_string(),
                            hint: Some(
                                "Install systemd >= 256 (`run0`), `polkit` (`pkexec`), or `sudo`, or run the CLI as root for privileged system actions."
                                    .to_string(),
                            ),
                        })
                    }
                }
                HostPlatform::MacOs => {
                    if env.has_sudo {
                        Ok(EffectiveEscalator::Sudo)
                    } else if env.has_osascript {
                        Ok(EffectiveEscalator::Osascript)
                    } else {
                        Err(CleanerError::PrivilegeEscalationFailed {
                            backend: "auto".to_string(),
                            reason: "neither `sudo` nor `osascript` is available".to_string(),
                            hint: Some(
                                "Run the CLI via `sudo` or as root for privileged system actions."
                                    .to_string(),
                            ),
                        })
                    }
                }
            }
        }
    }
}

fn is_program_name(program: &str, expected: &str) -> bool {
    program == expected || Path::new(program).file_name().and_then(|s| s.to_str()) == Some(expected)
}

/// Converts Polkit / `pkexec` elevation failures into actionable [`CleanerError::PrivilegeEscalationFailed`] errors.
pub fn classify_pkexec_failure(err: CleanerError) -> CleanerError {
    match err {
        CleanerError::CommandNotFound { ref program } if is_program_name(program, "pkexec") => {
            CleanerError::PrivilegeEscalationFailed {
                backend: "pkexec".to_string(),
                reason: "pkexec is not installed".to_string(),
                hint: Some(
                    "Install polkit (e.g. `sudo pacman -S polkit`, `sudo dnf install polkit`, `sudo apt install polkitd`), use `--elevator run0`, or run from a terminal with `bit-janitor clean --elevator sudo`."
                        .to_string(),
                ),
            }
        }
        CleanerError::CommandFailed {
            ref program,
            status,
            ref stderr,
            ..
        } if is_program_name(program, "pkexec") => {
            let lower = stderr.to_ascii_lowercase();
            if lower.contains("setuid root") || lower.contains("must be setuid") {
                CleanerError::PrivilegeEscalationFailed {
                    backend: "pkexec".to_string(),
                    reason: "pkexec must be setuid root".to_string(),
                    hint: Some(
                        "On NixOS, set `security.polkit.enablePkexecWrapper = true`, or use `--elevator run0` / `bit-janitor clean --elevator sudo`."
                            .to_string(),
                    ),
                }
            } else if status == Some(126) || lower.contains("dismissed") {
                CleanerError::PrivilegeEscalationFailed {
                    backend: "pkexec".to_string(),
                    reason: "authentication was cancelled by the user".to_string(),
                    hint: None,
                }
            } else if status == Some(127)
                || lower.contains("no authentication agent")
                || lower.contains("not authorized")
                || lower.contains("error executing command as another user")
                || lower.contains("polkit")
            {
                CleanerError::PrivilegeEscalationFailed {
                    backend: "pkexec".to_string(),
                    reason:
                        "Polkit authentication failed or no Polkit authentication agent is running"
                            .to_string(),
                    hint: Some(
                        "On tiling WMs (Hyprland, Sway, i3), start a Polkit agent (e.g. hyprpolkitagent, polkit-gnome, lxpolkit), or run from a terminal with `bit-janitor clean --elevator sudo`."
                            .to_string(),
                    ),
                }
            } else {
                err
            }
        }
        other => other,
    }
}

/// Converts systemd `run0` (Polkit) elevation failures into actionable [`CleanerError::PrivilegeEscalationFailed`] errors.
pub fn classify_run0_failure(err: CleanerError) -> CleanerError {
    match err {
        CleanerError::CommandNotFound { ref program } if is_program_name(program, "run0") => {
            CleanerError::PrivilegeEscalationFailed {
                backend: "run0".to_string(),
                reason: "run0 is not installed".to_string(),
                hint: Some(
                    "Install systemd >= 256 (`run0`), or run with `--elevator pkexec` or `--elevator sudo`."
                        .to_string(),
                ),
            }
        }
        CleanerError::CommandFailed {
            ref program,
            ref stderr,
            ..
        } if is_program_name(program, "run0") => {
            let lower = stderr.to_ascii_lowercase();
            if lower.contains("dismissed")
                || lower.contains("authentication cancelled")
                || lower.contains("authentication canceled")
                || lower.contains("cancelled by user")
                || lower.contains("canceled by user")
            {
                CleanerError::PrivilegeEscalationFailed {
                    backend: "run0".to_string(),
                    reason: "authentication was cancelled by the user".to_string(),
                    hint: None,
                }
            } else if lower.contains("interactive authentication")
                || lower.contains("access denied")
                || lower.contains("authentication failed")
                || lower.contains("not authorized")
                || lower.contains("authorization")
                || lower.contains("polkit")
                || lower.contains("no authentication agent")
                || lower.contains("operation not permitted")
                || lower.contains("failed to connect to bus")
                || lower.contains("system has not been booted with systemd")
                || lower.contains("failed to start transient service unit")
            {
                CleanerError::PrivilegeEscalationFailed {
                    backend: "run0".to_string(),
                    reason: if stderr.trim().is_empty() {
                        "Polkit authentication failed or systemd session bus is unavailable"
                            .to_string()
                    } else {
                        stderr.trim().to_string()
                    },
                    hint: Some(
                        "Ensure Polkit (`security.polkit.enable = true` on NixOS) and a Polkit authentication agent (e.g. polkit-kde-authentication-agent-1, hyprpolkitagent, polkit-gnome) are running, or run from a terminal with `bit-janitor clean --elevator sudo`."
                            .to_string(),
                    ),
                }
            } else {
                err
            }
        }
        other => other,
    }
}

/// Converts `sudo` elevation failures into actionable [`CleanerError::PrivilegeEscalationFailed`] errors.
pub fn classify_sudo_failure(err: CleanerError, platform: HostPlatform) -> CleanerError {
    let gui_alt = match platform {
        HostPlatform::Linux => "`--elevator run0` or `--elevator pkexec` in a desktop session",
        HostPlatform::MacOs => "`--elevator osascript` in a desktop session",
    };

    match err {
        CleanerError::CommandNotFound { ref program } if is_program_name(program, "sudo") => {
            CleanerError::PrivilegeEscalationFailed {
                backend: "sudo".to_string(),
                reason: "sudo is not installed".to_string(),
                hint: Some(format!("Install `sudo` or run with {gui_alt}.")),
            }
        }
        CleanerError::CommandFailed {
            ref program,
            ref stderr,
            ..
        } if is_program_name(program, "sudo") => {
            let lower = stderr.to_ascii_lowercase();
            if lower.contains("a password is required")
                || lower.contains("a terminal is required")
                || lower.contains("no tty present")
                || lower.contains("askpass")
            {
                CleanerError::PrivilegeEscalationFailed {
                    backend: "sudo".to_string(),
                    reason: stderr.trim().to_string(),
                    hint: Some(format!(
                        "Run interactively in a terminal without `--json`, configure NOPASSWD sudoers, or use {gui_alt}."
                    )),
                }
            } else if lower.contains("not in the sudoers")
                || lower.contains("not allowed to execute")
                || lower.contains("not allowed to run")
            {
                CleanerError::PrivilegeEscalationFailed {
                    backend: "sudo".to_string(),
                    reason: stderr.trim().to_string(),
                    hint: Some(format!(
                        "Grant sudo privileges to your user account or run with {gui_alt}."
                    )),
                }
            } else if lower.contains("incorrect password")
                || lower.contains("authentication failure")
                || lower.contains("sorry, try again")
            {
                CleanerError::PrivilegeEscalationFailed {
                    backend: "sudo".to_string(),
                    reason: "sudo authentication failed".to_string(),
                    hint: Some("Verify your password and try again.".to_string()),
                }
            } else {
                err
            }
        }
        other => other,
    }
}

/// Converts macOS `osascript` SecurityAgent failures into actionable [`CleanerError::PrivilegeEscalationFailed`] errors.
pub fn classify_osascript_failure(err: CleanerError) -> CleanerError {
    let is_osascript = |prog: &str| prog == "osascript" || prog == "/usr/bin/osascript";
    match err {
        CleanerError::CommandNotFound { ref program } if is_osascript(program) => {
            CleanerError::PrivilegeEscalationFailed {
                backend: "osascript".to_string(),
                reason: "osascript is not available".to_string(),
                hint: Some(
                    "Run from a terminal with `bit-janitor clean --elevator sudo`.".to_string(),
                ),
            }
        }
        CleanerError::CommandFailed {
            ref program,
            ref stderr,
            ..
        } if is_osascript(program) => {
            let lower = stderr.to_ascii_lowercase();
            if lower.contains("(-128)")
                || lower.contains("user canceled")
                || lower.contains("user cancelled")
            {
                CleanerError::PrivilegeEscalationFailed {
                    backend: "osascript".to_string(),
                    reason: "authentication was cancelled by the user".to_string(),
                    hint: None,
                }
            } else if lower.contains("(-1713)")
                || lower.contains("no user interaction allowed")
                || lower.contains("user interaction is not allowed")
                || lower.contains("(-60005)")
                || lower.contains("(-60006)")
                || lower.contains("(-60007)")
                || lower.contains("authorization")
            {
                CleanerError::PrivilegeEscalationFailed {
                    backend: "osascript".to_string(),
                    reason:
                        "macOS administrator authentication failed or no interactive GUI session is available"
                            .to_string(),
                    hint: Some(
                        "Run from a terminal with `bit-janitor clean --elevator sudo`.".to_string(),
                    ),
                }
            } else {
                err
            }
        }
        other => other,
    }
}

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
            if let Some(idx_str) = rest.strip_suffix("_START__")
                && let Ok(idx) = idx_str.parse::<usize>()
                && idx < task_count
            {
                current_idx = Some(idx);
                current_lines.clear();
                continue;
            }

            if let Some((idx_str, rc_str)) = rest.split_once("_END__:")
                && let Ok(idx) = idx_str.parse::<usize>()
                && current_idx == Some(idx)
                && idx < task_count
            {
                if current_lines.last().is_some_and(String::is_empty) {
                    current_lines.pop();
                }
                let output = current_lines.join("\n").trim().to_string();
                match rc_str.trim().parse::<i32>() {
                    Ok(exit_code) => {
                        parsed[idx] = Some((exit_code, output));
                    }
                    Err(_) => {
                        let msg = if output.is_empty() {
                            "privileged task emitted malformed exit status marker".to_string()
                        } else {
                            format!("{output}\n(malformed exit status marker)")
                        };
                        parsed[idx] = Some((-1, msg));
                    }
                }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::command::{CommandRunner, CommandSpec, SystemCommandRunner};

    #[test]
    fn shell_quoting_and_batch_script_escape_special_chars() {
        assert_eq!(
            shell_quote("/nix/var/nix/profiles"),
            "/nix/var/nix/profiles"
        );
        assert_eq!(shell_quote("hello world"), "'hello world'");
        assert_eq!(shell_quote("it's"), "'it'\\''s'");
        assert_eq!(shell_quote(""), "''");

        let tasks = vec![PrivilegedTask {
            module_id: "generations".to_string(),
            item_id: "generations:system:batch".to_string(),
            item_ids: vec!["generations:system:180".to_string()],
            description: "Delete generation".to_string(),
            estimated_bytes: 0,
            commands: vec![
                CommandSpec::new(
                    "nix-env",
                    [
                        "--profile",
                        "/nix/var/nix/profiles/system",
                        "--delete-generations",
                        "180",
                    ],
                    true,
                ),
                CommandSpec::new("journalctl", ["--vacuum-size=200M"], true),
            ],
        }];

        let script = build_resilient_privileged_batch_script(&tasks, "n1");
        assert!(script.starts_with("set -u\nexport LC_ALL=C\n"));
        assert!(
            script.contains(
                "nix-env --profile /nix/var/nix/profiles/system --delete-generations 180"
            )
        );
        assert!(script.contains("journalctl --vacuum-size=200M"));
    }

    #[test]
    fn resolves_effective_privilege_escalator_for_all_host_environments() {
        let env = |platform,
                   policy,
                   is_root,
                   has_graphical_session,
                   has_run0,
                   pkexec_status,
                   has_osascript,
                   has_sudo| EscalationEnvironment {
            platform,
            policy,
            is_root,
            has_graphical_session,
            has_run0,
            pkexec_status,
            has_osascript,
            has_sudo,
        };

        // Linux: Polkit policy (GUI default) prefers run0, falls back to setuid pkexec
        assert_eq!(
            resolve_effective_escalator(&env(
                HostPlatform::Linux,
                PrivilegeEscalator::Polkit,
                false,
                true,
                true,
                PkexecStatus::NotSetuidRoot,
                false,
                true
            ))
            .unwrap(),
            EffectiveEscalator::Run0
        );
        assert_eq!(
            resolve_effective_escalator(&env(
                HostPlatform::Linux,
                PrivilegeEscalator::Polkit,
                false,
                true,
                false,
                PkexecStatus::Usable,
                false,
                true
            ))
            .unwrap(),
            EffectiveEscalator::Pkexec
        );
        let polkit_not_setuid = resolve_effective_escalator(&env(
            HostPlatform::Linux,
            PrivilegeEscalator::Polkit,
            false,
            true,
            false,
            PkexecStatus::NotSetuidRoot,
            false,
            true,
        ))
        .unwrap_err();
        assert!(matches!(
            polkit_not_setuid,
            CleanerError::PrivilegeEscalationFailed {
                ref backend,
                ref reason,
                hint: Some(ref h),
            } if backend == "polkit"
                && reason.contains("setuid root")
                && h.contains("enablePkexecWrapper")
                && h.contains("--elevator sudo")
        ));
        assert!(matches!(
            resolve_effective_escalator(&env(
                HostPlatform::Linux,
                PrivilegeEscalator::Polkit,
                false,
                true,
                false,
                PkexecStatus::Missing,
                false,
                true
            )),
            Err(CleanerError::PrivilegeEscalationFailed { ref backend, .. }) if backend == "polkit"
        ));
        assert!(matches!(
            resolve_effective_escalator(&env(
                HostPlatform::MacOs,
                PrivilegeEscalator::Polkit,
                false,
                true,
                false,
                PkexecStatus::Missing,
                true,
                true
            )),
            Err(CleanerError::PrivilegeEscalationFailed { ref backend, .. }) if backend == "polkit"
        ));

        // Linux: strict run0
        assert_eq!(
            resolve_effective_escalator(&env(
                HostPlatform::Linux,
                PrivilegeEscalator::Run0,
                false,
                true,
                true,
                PkexecStatus::Missing,
                false,
                true
            ))
            .unwrap(),
            EffectiveEscalator::Run0
        );
        assert!(matches!(
            resolve_effective_escalator(&env(
                HostPlatform::Linux,
                PrivilegeEscalator::Run0,
                false,
                true,
                false,
                PkexecStatus::Usable,
                false,
                true
            )),
            Err(CleanerError::PrivilegeEscalationFailed { ref backend, .. }) if backend == "run0"
        ));
        assert!(matches!(
            resolve_effective_escalator(&env(
                HostPlatform::MacOs,
                PrivilegeEscalator::Run0,
                false,
                true,
                true,
                PkexecStatus::Missing,
                true,
                true
            )),
            Err(CleanerError::PrivilegeEscalationFailed { ref backend, .. }) if backend == "run0"
        ));

        // Linux: strict pkexec
        assert_eq!(
            resolve_effective_escalator(&env(
                HostPlatform::Linux,
                PrivilegeEscalator::Pkexec,
                false,
                true,
                false,
                PkexecStatus::Usable,
                false,
                true
            ))
            .unwrap(),
            EffectiveEscalator::Pkexec
        );
        let non_setuid_pkexec = resolve_effective_escalator(&env(
            HostPlatform::Linux,
            PrivilegeEscalator::Pkexec,
            false,
            true,
            true,
            PkexecStatus::NotSetuidRoot,
            false,
            true,
        ))
        .unwrap_err();
        assert!(matches!(
            non_setuid_pkexec,
            CleanerError::PrivilegeEscalationFailed {
                ref backend,
                ref reason,
                hint: Some(ref h),
            } if backend == "pkexec"
                && reason.contains("setuid root")
                && h.contains("enablePkexecWrapper")
                && h.contains("--elevator run0")
        ));
        let missing_pkexec = resolve_effective_escalator(&env(
            HostPlatform::Linux,
            PrivilegeEscalator::Pkexec,
            false,
            true,
            false,
            PkexecStatus::Missing,
            false,
            true,
        ))
        .unwrap_err();
        assert!(matches!(
            missing_pkexec,
            CleanerError::PrivilegeEscalationFailed { ref backend, .. } if backend == "pkexec"
        ));
        assert!(matches!(
            resolve_effective_escalator(&env(
                HostPlatform::Linux,
                PrivilegeEscalator::Osascript,
                false,
                true,
                true,
                PkexecStatus::Usable,
                false,
                true
            )),
            Err(CleanerError::PrivilegeEscalationFailed { ref backend, .. }) if backend == "osascript"
        ));

        // Linux: explicit sudo
        assert_eq!(
            resolve_effective_escalator(&env(
                HostPlatform::Linux,
                PrivilegeEscalator::Sudo,
                false,
                true,
                true,
                PkexecStatus::Usable,
                false,
                true
            ))
            .unwrap(),
            EffectiveEscalator::Sudo
        );
        assert_eq!(
            resolve_effective_escalator(&env(
                HostPlatform::Linux,
                PrivilegeEscalator::Sudo,
                true,
                false,
                false,
                PkexecStatus::Missing,
                false,
                false
            ))
            .unwrap(),
            EffectiveEscalator::DirectRoot
        );
        assert!(matches!(
            resolve_effective_escalator(&env(
                HostPlatform::Linux,
                PrivilegeEscalator::Sudo,
                false,
                true,
                true,
                PkexecStatus::Usable,
                false,
                false
            )),
            Err(CleanerError::PrivilegeEscalationFailed { ref backend, .. }) if backend == "sudo"
        ));

        // Linux: Auto mode
        assert_eq!(
            resolve_effective_escalator(&env(
                HostPlatform::Linux,
                PrivilegeEscalator::Auto,
                true,
                false,
                false,
                PkexecStatus::Missing,
                false,
                false
            ))
            .unwrap(),
            EffectiveEscalator::DirectRoot
        );
        // Graphical NixOS 27.05: run0 available, pkexec non-setuid -> run0
        assert_eq!(
            resolve_effective_escalator(&env(
                HostPlatform::Linux,
                PrivilegeEscalator::Auto,
                false,
                true,
                true,
                PkexecStatus::NotSetuidRoot,
                false,
                true
            ))
            .unwrap(),
            EffectiveEscalator::Run0
        );
        // Graphical with usable pkexec and no run0 -> pkexec
        assert_eq!(
            resolve_effective_escalator(&env(
                HostPlatform::Linux,
                PrivilegeEscalator::Auto,
                false,
                true,
                false,
                PkexecStatus::Usable,
                false,
                true
            ))
            .unwrap(),
            EffectiveEscalator::Pkexec
        );
        // Graphical with no run0 and non-setuid pkexec -> sudo
        assert_eq!(
            resolve_effective_escalator(&env(
                HostPlatform::Linux,
                PrivilegeEscalator::Auto,
                false,
                true,
                false,
                PkexecStatus::NotSetuidRoot,
                false,
                true
            ))
            .unwrap(),
            EffectiveEscalator::Sudo
        );
        // Graphical with no run0, missing pkexec -> sudo
        assert_eq!(
            resolve_effective_escalator(&env(
                HostPlatform::Linux,
                PrivilegeEscalator::Auto,
                false,
                true,
                false,
                PkexecStatus::Missing,
                false,
                true
            ))
            .unwrap(),
            EffectiveEscalator::Sudo
        );
        // Headless prefers sudo, then run0, then usable pkexec
        assert_eq!(
            resolve_effective_escalator(&env(
                HostPlatform::Linux,
                PrivilegeEscalator::Auto,
                false,
                false,
                true,
                PkexecStatus::Usable,
                false,
                true
            ))
            .unwrap(),
            EffectiveEscalator::Sudo
        );
        assert_eq!(
            resolve_effective_escalator(&env(
                HostPlatform::Linux,
                PrivilegeEscalator::Auto,
                false,
                false,
                true,
                PkexecStatus::Usable,
                false,
                false
            ))
            .unwrap(),
            EffectiveEscalator::Run0
        );
        assert_eq!(
            resolve_effective_escalator(&env(
                HostPlatform::Linux,
                PrivilegeEscalator::Auto,
                false,
                false,
                false,
                PkexecStatus::Usable,
                false,
                false
            ))
            .unwrap(),
            EffectiveEscalator::Pkexec
        );
        let auto_not_setuid = resolve_effective_escalator(&env(
            HostPlatform::Linux,
            PrivilegeEscalator::Auto,
            false,
            true,
            false,
            PkexecStatus::NotSetuidRoot,
            false,
            false,
        ))
        .unwrap_err();
        assert!(matches!(
            auto_not_setuid,
            CleanerError::PrivilegeEscalationFailed {
                ref backend,
                ref reason,
                ..
            } if backend == "auto" && reason.contains("setuid root")
        ));
        assert!(matches!(
            resolve_effective_escalator(&env(
                HostPlatform::Linux,
                PrivilegeEscalator::Auto,
                false,
                false,
                false,
                PkexecStatus::Missing,
                false,
                false
            )),
            Err(CleanerError::PrivilegeEscalationFailed { ref backend, .. }) if backend == "auto"
        ));

        // macOS: strict osascript (GUI default), auto prefers sudo, pkexec rejected
        assert_eq!(
            resolve_effective_escalator(&env(
                HostPlatform::MacOs,
                PrivilegeEscalator::Osascript,
                false,
                true,
                false,
                PkexecStatus::Missing,
                true,
                true
            ))
            .unwrap(),
            EffectiveEscalator::Osascript
        );
        assert!(matches!(
            resolve_effective_escalator(&env(
                HostPlatform::MacOs,
                PrivilegeEscalator::Osascript,
                false,
                true,
                false,
                PkexecStatus::Missing,
                false,
                true
            )),
            Err(CleanerError::PrivilegeEscalationFailed { ref backend, .. }) if backend == "osascript"
        ));
        assert!(matches!(
            resolve_effective_escalator(&env(
                HostPlatform::MacOs,
                PrivilegeEscalator::Pkexec,
                false,
                true,
                false,
                PkexecStatus::Usable,
                true,
                true
            )),
            Err(CleanerError::PrivilegeEscalationFailed { ref backend, .. }) if backend == "pkexec"
        ));
        assert_eq!(
            resolve_effective_escalator(&env(
                HostPlatform::MacOs,
                PrivilegeEscalator::Auto,
                true,
                true,
                false,
                PkexecStatus::Missing,
                true,
                true
            ))
            .unwrap(),
            EffectiveEscalator::DirectRoot
        );
        assert_eq!(
            resolve_effective_escalator(&env(
                HostPlatform::MacOs,
                PrivilegeEscalator::Auto,
                false,
                true,
                false,
                PkexecStatus::Missing,
                true,
                true
            ))
            .unwrap(),
            EffectiveEscalator::Sudo
        );
        assert_eq!(
            resolve_effective_escalator(&env(
                HostPlatform::MacOs,
                PrivilegeEscalator::Auto,
                false,
                true,
                false,
                PkexecStatus::Missing,
                true,
                false
            ))
            .unwrap(),
            EffectiveEscalator::Osascript
        );
        assert!(matches!(
            resolve_effective_escalator(&env(
                HostPlatform::MacOs,
                PrivilegeEscalator::Auto,
                false,
                true,
                false,
                PkexecStatus::Missing,
                false,
                false
            )),
            Err(CleanerError::PrivilegeEscalationFailed { ref backend, .. }) if backend == "auto"
        ));
    }

    #[test]
    fn escapes_applescript_strings_and_builds_safe_osascript_batch() {
        let escaped =
            escape_applescript_string("a\"b\\c\nd\te\rf$(whoami)`id` 'quoted' ü").unwrap();
        assert_eq!(escaped, "a\\\"b\\\\c\\nd\\te\\rf$(whoami)`id` 'quoted' ü");

        assert!(matches!(
            escape_applescript_string("bad\0nul"),
            Err(CleanerError::InvalidConfig(_))
        ));
        assert!(matches!(
            escape_applescript_string("bad\x07bell"),
            Err(CleanerError::InvalidConfig(_))
        ));

        let tasks = vec![PrivilegedTask {
            module_id: "generations".to_string(),
            item_id: "generations:system:12".to_string(),
            item_ids: vec!["generations:system:12".to_string()],
            description: "Delete generation".to_string(),
            estimated_bytes: 0,
            commands: vec![CommandSpec::new(
                "/run/current-system/sw/bin/nix-env",
                [
                    "--profile",
                    "/nix/var/nix/profiles/system",
                    "--delete-generations",
                    "12",
                    "path with \"quotes\" and 'single' and $(echo nope) and \\slash",
                ],
                true,
            )],
        }];

        let batch = build_resilient_privileged_batch_script(&tasks, "osa_1");
        assert!(batch.contains("/run/current-system/sw/bin:/nix/var/nix/profiles/default/bin"));
        assert!(!batch.contains("/opt/homebrew"));

        let script = build_osascript_resilient_script(&tasks, "osa_1").unwrap();
        assert!(script.starts_with("do shell script \"/bin/sh -u -c 'set -u\\n"));
        assert!(script.ends_with("with administrator privileges without altering line endings"));
        assert!(script.contains("\\\"quotes\\\""));
        assert!(script.contains("\\\\slash"));
    }

    #[test]
    fn classifies_osascript_failures_with_actionable_diagnostics() {
        let not_found = classify_osascript_failure(CleanerError::CommandNotFound {
            program: "/usr/bin/osascript".to_string(),
        });
        assert!(matches!(
            not_found,
            CleanerError::PrivilegeEscalationFailed {
                ref backend,
                hint: Some(ref h),
                ..
            } if backend == "osascript" && h.contains("--elevator sudo")
        ));

        let canceled = classify_osascript_failure(CleanerError::CommandFailed {
            program: "/usr/bin/osascript".to_string(),
            args: vec![],
            status: Some(1),
            stderr: "execution error: User canceled. (-128)".to_string(),
        });
        assert!(matches!(
            canceled,
            CleanerError::PrivilegeEscalationFailed {
                ref backend,
                ref reason,
                hint: None,
            } if backend == "osascript" && reason.contains("cancelled")
        ));

        let no_gui = classify_osascript_failure(CleanerError::CommandFailed {
            program: "/usr/bin/osascript".to_string(),
            args: vec![],
            status: Some(1),
            stderr: "execution error: No user interaction allowed. (-1713)".to_string(),
        });
        assert!(matches!(
            no_gui,
            CleanerError::PrivilegeEscalationFailed {
                ref backend,
                hint: Some(ref h),
                ..
            } if backend == "osascript" && h.contains("--elevator sudo")
        ));

        let inner_failure = classify_osascript_failure(CleanerError::CommandFailed {
            program: "/usr/bin/osascript".to_string(),
            args: vec![],
            status: Some(1),
            stderr: "nix-collect-garbage: unexpected store error (1)".to_string(),
        });
        assert!(matches!(inner_failure, CleanerError::CommandFailed { .. }));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn live_osascript_round_trips_escaped_shell_arguments_without_privileges() {
        let payload = "hello \"world\" 'single' \\back $(safe) `safe`";
        let shell_cmd = format!("printf '%s' {}", shell_quote(payload));
        let escaped = escape_applescript_string(&shell_cmd).unwrap();
        let script = format!("do shell script \"{escaped}\" without altering line endings");
        let runner = SystemCommandRunner::new();
        let out = runner
            .run("/usr/bin/osascript", &["-e", &script])
            .expect("osascript unprivileged round-trip");
        assert_eq!(out.stdout.trim_end_matches('\n'), payload);
    }

    #[test]
    fn classifies_pkexec_failures_with_actionable_diagnostics() {
        let not_found = classify_pkexec_failure(CleanerError::CommandNotFound {
            program: "pkexec".to_string(),
        });
        assert!(matches!(
            not_found,
            CleanerError::PrivilegeEscalationFailed {
                ref backend,
                hint: Some(ref h),
                ..
            } if backend == "pkexec" && h.contains("--elevator sudo")
        ));

        let not_setuid = classify_pkexec_failure(CleanerError::CommandFailed {
            program: "/run/current-system/sw/bin/pkexec".to_string(),
            args: vec![],
            status: Some(127),
            stderr: "pkexec must be setuid root".to_string(),
        });
        assert!(matches!(
            not_setuid,
            CleanerError::PrivilegeEscalationFailed {
                ref backend,
                ref reason,
                hint: Some(ref h),
            } if backend == "pkexec"
                && reason.contains("setuid root")
                && !reason.contains("authentication agent")
                && h.contains("enablePkexecWrapper")
                && h.contains("--elevator run0")
        ));

        let dismissed = classify_pkexec_failure(CleanerError::CommandFailed {
            program: "pkexec".to_string(),
            args: vec![],
            status: Some(126),
            stderr: "Request dismissed".to_string(),
        });
        assert!(matches!(
            dismissed,
            CleanerError::PrivilegeEscalationFailed {
                ref backend,
                ref reason,
                hint: None,
            } if backend == "pkexec" && reason.contains("cancelled")
        ));

        let no_agent = classify_pkexec_failure(CleanerError::CommandFailed {
            program: "pkexec".to_string(),
            args: vec![],
            status: Some(127),
            stderr: "Error executing command as another user: No authentication agent found"
                .to_string(),
        });
        assert!(matches!(
            no_agent,
            CleanerError::PrivilegeEscalationFailed {
                ref backend,
                hint: Some(ref h),
                ..
            } if backend == "pkexec" && h.contains("Polkit agent") && h.contains("--elevator sudo")
        ));

        let inner_failure = classify_pkexec_failure(CleanerError::CommandFailed {
            program: "pkexec".to_string(),
            args: vec![],
            status: Some(1),
            stderr: "nix-collect-garbage: unexpected failure".to_string(),
        });
        assert!(matches!(inner_failure, CleanerError::CommandFailed { .. }));
    }

    #[test]
    fn classifies_run0_failures_with_actionable_diagnostics() {
        let not_found = classify_run0_failure(CleanerError::CommandNotFound {
            program: "run0".to_string(),
        });
        assert!(matches!(
            not_found,
            CleanerError::PrivilegeEscalationFailed {
                ref backend,
                hint: Some(ref h),
                ..
            } if backend == "run0" && h.contains("--elevator pkexec") && h.contains("--elevator sudo")
        ));

        let dismissed = classify_run0_failure(CleanerError::CommandFailed {
            program: "run0".to_string(),
            args: vec![],
            status: Some(1),
            stderr: "Failed to start transient service unit: Authentication dismissed".to_string(),
        });
        assert!(matches!(
            dismissed,
            CleanerError::PrivilegeEscalationFailed {
                ref backend,
                ref reason,
                hint: None,
            } if backend == "run0" && reason.contains("cancelled")
        ));

        let access_denied = classify_run0_failure(CleanerError::CommandFailed {
            program: "run0".to_string(),
            args: vec![],
            status: Some(1),
            stderr: "Failed to start transient service unit: Access denied as the requested operation requires interactive authentication."
                .to_string(),
        });
        assert!(matches!(
            access_denied,
            CleanerError::PrivilegeEscalationFailed {
                ref backend,
                ref reason,
                hint: Some(ref h),
            } if backend == "run0"
                && reason.contains("Access denied")
                && h.contains("Polkit")
                && h.contains("--elevator sudo")
        ));

        let interactive_req = classify_run0_failure(CleanerError::CommandFailed {
            program: "/run/current-system/sw/bin/run0".to_string(),
            args: vec![],
            status: Some(1),
            stderr: "Interactive authentication required.".to_string(),
        });
        assert!(matches!(
            interactive_req,
            CleanerError::PrivilegeEscalationFailed {
                ref backend,
                ref reason,
                hint: Some(ref h),
            } if backend == "run0"
                && reason.contains("Interactive authentication required")
                && h.contains("--elevator sudo")
        ));

        let inner_failure = classify_run0_failure(CleanerError::CommandFailed {
            program: "run0".to_string(),
            args: vec![],
            status: Some(1),
            stderr: "nix-collect-garbage: unexpected failure".to_string(),
        });
        assert!(matches!(inner_failure, CleanerError::CommandFailed { .. }));
    }

    #[test]
    fn resilient_batch_script_and_parser_isolate_task_failures_and_fail_loudly_on_missing_markers()
    {
        let tasks = vec![
            PrivilegedTask {
                module_id: "mod_a".to_string(),
                item_id: "a".to_string(),
                item_ids: vec!["a".to_string()],
                description: "task a".to_string(),
                estimated_bytes: 100,
                commands: vec![
                    CommandSpec::new("/bin/sh", ["-c", "echo step1"], true),
                    CommandSpec::new("/bin/sh", ["-c", "echo step2"], true),
                ],
            },
            PrivilegedTask {
                module_id: "mod_b".to_string(),
                item_id: "b".to_string(),
                item_ids: vec!["b".to_string()],
                description: "task b".to_string(),
                estimated_bytes: 200,
                commands: vec![
                    CommandSpec::new("/bin/sh", ["-c", "echo failing >&2; exit 42"], true),
                    CommandSpec::new("/bin/sh", ["-c", "echo should_not_run"], true),
                ],
            },
            PrivilegedTask {
                module_id: "mod_c".to_string(),
                item_id: "c".to_string(),
                item_ids: vec!["c".to_string()],
                description: "task c".to_string(),
                estimated_bytes: 300,
                commands: vec![CommandSpec::new("/bin/sh", ["-c", "printf 'no_nl'"], true)],
            },
        ];

        let nonce = "test_nonce_1";
        let script = build_resilient_privileged_batch_script(&tasks, nonce);
        assert!(script.starts_with("set -u\nexport LC_ALL=C\n"));
        assert!(!script.contains("set -eu"));

        let runner = SystemCommandRunner::new();
        let out = runner
            .run("/bin/sh", &["-u", "-c", &script])
            .expect("resilient batch should exit 0 after isolating task failures");
        let outcomes = parse_resilient_privileged_batch_output(&out.stdout, tasks.len(), nonce);
        assert_eq!(outcomes.len(), 3);

        assert!(outcomes[0].success());
        assert_eq!(outcomes[0].exit_code, 0);
        assert_eq!(outcomes[0].output, "step1\nstep2");

        assert!(!outcomes[1].success());
        assert_eq!(outcomes[1].exit_code, 42);
        assert_eq!(outcomes[1].output, "failing");
        assert!(!outcomes[1].output.contains("should_not_run"));

        assert!(outcomes[2].success());
        assert_eq!(outcomes[2].exit_code, 0);
        assert_eq!(outcomes[2].output, "no_nl");

        let truncated = "__BJ_test_nonce_1_0_START__\npartial\n";
        let missing_outcomes = parse_resilient_privileged_batch_output(truncated, 2, nonce);
        assert_eq!(missing_outcomes[0].exit_code, -1);
        assert!(missing_outcomes[0].output.contains("missing status marker"));
        assert_eq!(missing_outcomes[1].exit_code, -1);
    }

    #[test]
    fn subshell_isolation_prevents_shell_builtin_exit_from_aborting_subsequent_tasks() {
        let tasks = vec![
            PrivilegedTask {
                module_id: "mod_a".to_string(),
                item_id: "a".to_string(),
                item_ids: vec!["a".to_string()],
                description: "task calling exit builtin".to_string(),
                estimated_bytes: 0,
                commands: vec![CommandSpec::new("exit", ["9"], true)],
            },
            PrivilegedTask {
                module_id: "mod_b".to_string(),
                item_id: "b".to_string(),
                item_ids: vec!["b".to_string()],
                description: "subsequent task".to_string(),
                estimated_bytes: 0,
                commands: vec![CommandSpec::new("/bin/sh", ["-c", "echo survived"], true)],
            },
        ];

        let nonce = "test_subshell_1";
        let script = build_resilient_privileged_batch_script(&tasks, nonce);
        let runner = SystemCommandRunner::new();
        let out = runner
            .run("/bin/sh", &["-u", "-c", &script])
            .expect("batch wrapper should still exit 0");
        let outcomes = parse_resilient_privileged_batch_output(&out.stdout, tasks.len(), nonce);
        assert_eq!(outcomes[0].exit_code, 9);
        assert_eq!(outcomes[1].exit_code, 0);
        assert_eq!(outcomes[1].output, "survived");
    }

    #[test]
    fn classifies_sudo_failures_with_actionable_diagnostics() {
        let no_tty = classify_sudo_failure(
            CleanerError::CommandFailed {
                program: "sudo".to_string(),
                args: vec![],
                status: Some(1),
                stderr: "sudo: a password is required".to_string(),
            },
            HostPlatform::Linux,
        );
        assert!(matches!(
            no_tty,
            CleanerError::PrivilegeEscalationFailed {
                ref backend,
                hint: Some(ref h),
                ..
            } if backend == "sudo" && h.contains("--elevator run0")
        ));

        let not_sudoer = classify_sudo_failure(
            CleanerError::CommandFailed {
                program: "sudo".to_string(),
                args: vec![],
                status: Some(1),
                stderr: "alice is not in the sudoers file.".to_string(),
            },
            HostPlatform::MacOs,
        );
        assert!(matches!(
            not_sudoer,
            CleanerError::PrivilegeEscalationFailed {
                ref backend,
                hint: Some(ref h),
                ..
            } if backend == "sudo" && h.contains("--elevator osascript")
        ));
    }
}
