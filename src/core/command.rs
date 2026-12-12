use crate::core::error::{CleanerError, Result};
use crate::core::sys::{is_running_as_root, stdin_is_tty};
use crate::core::types::PrivilegedTask;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::env;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

/// Specification of an external command invocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandSpec {
    pub program: String,
    pub args: Vec<String>,
    pub privileged: bool,
}

impl CommandSpec {
    /// Creates a new [`CommandSpec`].
    pub fn new(
        program: impl Into<String>,
        args: impl IntoIterator<Item = impl Into<String>>,
        privileged: bool,
    ) -> Self {
        Self {
            program: program.into(),
            args: args.into_iter().map(Into::into).collect(),
            privileged,
        }
    }

    /// Formats the command in human-readable form for logs and dry-run reports.
    pub fn display_command(&self) -> String {
        let mut parts = Vec::with_capacity(self.args.len() + 1);
        parts.push(shell_quote(&self.program));
        for arg in &self.args {
            parts.push(shell_quote(arg));
        }
        parts.join(" ")
    }
}

/// Captured output of a command execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    pub status_code: i32,
    pub stdout: String,
    pub stderr: String,
}

impl CommandOutput {
    /// Creates a successful [`CommandOutput`] with exit code `0`.
    pub fn ok(stdout: impl Into<String>) -> Self {
        Self {
            status_code: 0,
            stdout: stdout.into(),
            stderr: String::new(),
        }
    }

    /// Returns `true` when the command exited with code `0`.
    pub fn success(&self) -> bool {
        self.status_code == 0
    }
}

/// Host operating system category used to select platform conventions across core, CLI, and GUI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostPlatform {
    Linux,
    MacOs,
}

impl HostPlatform {
    /// Returns the compile-time target [`HostPlatform`].
    pub const fn current() -> Self {
        #[cfg(target_os = "macos")]
        {
            Self::MacOs
        }
        #[cfg(not(target_os = "macos"))]
        {
            Self::Linux
        }
    }

    /// Short GUI badge label for items requiring root privilege escalation.
    pub const fn gui_privilege_badge(self) -> &'static str {
        match self {
            Self::Linux => "pkexec",
            Self::MacOs => "Admin",
        }
    }

    /// Overview summary suffix shown when selected items require elevation.
    pub const fn gui_privilege_required_suffix(self) -> &'static str {
        match self {
            Self::Linux => " · pkexec required",
            Self::MacOs => " · admin authentication required",
        }
    }

    /// Confirmation modal notice explaining how privileged tasks escalate.
    pub const fn gui_privilege_modal_notice(self) -> &'static str {
        match self {
            Self::Linux => {
                "Privilege Escalation: Root authentication via Polkit (pkexec) will be requested once for root-required actions."
            }
            Self::MacOs => {
                "Privilege Escalation: macOS administrator authentication will be requested once for root-required actions."
            }
        }
    }

    /// Status banner shown while running a privileged clean from the GUI.
    pub const fn gui_cleaning_prompt_status(self) -> &'static str {
        match self {
            Self::Linux => "Cleaning selected items (Polkit pkexec prompt may appear)...",
            Self::MacOs => "Cleaning selected items (macOS administrator prompt may appear)...",
        }
    }

    /// Error message printed when someone attempts to launch the GUI as UID 0.
    pub const fn root_gui_refusal_message(self) -> &'static str {
        match self {
            Self::Linux => {
                "Error: Refusing to launch the BitJanitor GUI as root. Run as your regular user; privileged actions use Polkit (pkexec) on demand."
            }
            Self::MacOs => {
                "Error: Refusing to launch the BitJanitor GUI as root. Run as your regular user; privileged actions request macOS administrator authorization on demand."
            }
        }
    }

    /// Sidebar subtitle shown in the Iced GUI.
    pub const fn sidebar_subtitle(self) -> &'static str {
        match self {
            Self::Linux => "Linux & Nix Maintenance",
            Self::MacOs => "macOS & Nix Maintenance",
        }
    }
}

/// Strategy for elevating privileged operations in [`SystemCommandRunner`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivilegeEscalator {
    /// Strictly use Polkit (`pkexec`) on Linux.
    Pkexec,
    /// Strictly use macOS SecurityAgent via `osascript ... with administrator privileges`.
    Osascript,
    /// Strictly use `sudo` (CLI only).
    Sudo,
    /// CLI automatic selection: direct `sh` if already root; on Linux `pkexec` when graphical
    /// session and `pkexec` are available (otherwise `sudo`); on macOS `sudo` (falling back to
    /// `osascript` if `sudo` is unavailable).
    Auto,
}

impl PrivilegeEscalator {
    /// Returns the graphical escalation policy required by the GUI on the current platform.
    pub const fn platform_gui() -> Self {
        match HostPlatform::current() {
            HostPlatform::Linux => Self::Pkexec,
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

/// Abstraction over external process execution so core modules are 100% testable.
pub trait CommandRunner: Send + Sync {
    /// Runs an unprivileged command and returns its output, failing on non-zero exit status.
    fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutput>;

    /// Runs an unprivileged command and returns its [`CommandOutput`] even on non-zero exit status.
    ///
    /// Only spawn / missing-binary / I/O errors return `Err`.
    fn run_allow_nonzero(&self, program: &str, args: &[&str]) -> Result<CommandOutput> {
        match self.run(program, args) {
            Ok(out) => Ok(out),
            Err(CleanerError::CommandFailed { status, stderr, .. }) => Ok(CommandOutput {
                status_code: status.unwrap_or(1),
                stdout: String::new(),
                stderr,
            }),
            Err(err) => Err(err),
        }
    }

    /// Executes a batch of privileged commands in a single elevation prompt (`pkexec`, `osascript`, or `sudo`).
    fn run_privileged_batch(&self, commands: &[CommandSpec]) -> Result<CommandOutput>;

    /// Executes privileged [`PrivilegedTask`]s in one elevation prompt, isolating failures per task.
    fn run_privileged_tasks(&self, tasks: &[PrivilegedTask]) -> Result<Vec<PrivilegedTaskOutcome>> {
        if tasks.is_empty() {
            return Ok(Vec::new());
        }
        let commands: Vec<CommandSpec> = tasks
            .iter()
            .flat_map(|t| t.commands.iter().cloned())
            .collect();
        let out = self.run_privileged_batch(&commands)?;
        Ok((0..tasks.len())
            .map(|task_index| PrivilegedTaskOutcome {
                task_index,
                exit_code: 0,
                output: out.stdout.clone(),
            })
            .collect())
    }

    /// Returns `true` if `program` is available in `PATH` or as an executable path.
    fn command_exists(&self, program: &str) -> bool;

    /// Human-readable name of the privilege escalation backend used by this runner.
    fn privilege_backend_label(&self) -> &'static str {
        if cfg!(target_os = "macos") {
            "osascript"
        } else {
            "pkexec"
        }
    }
}

/// Determines which privilege escalation backend should execute a privileged batch.
pub fn resolve_effective_escalator(
    platform: HostPlatform,
    requested: PrivilegeEscalator,
    is_root: bool,
    has_display: bool,
    has_pkexec: bool,
    has_osascript: bool,
    has_sudo: bool,
) -> Result<EffectiveEscalator> {
    match requested {
        PrivilegeEscalator::Pkexec => {
            if platform == HostPlatform::MacOs {
                Err(CleanerError::PrivilegeEscalationFailed {
                    backend: "pkexec".to_string(),
                    reason: "pkexec (Polkit) is only available on Linux".to_string(),
                    hint: Some(
                        "Use `--elevator sudo` in a terminal or `--elevator osascript` for a graphical macOS administrator prompt."
                            .to_string(),
                    ),
                })
            } else if has_pkexec {
                Ok(EffectiveEscalator::Pkexec)
            } else {
                Err(CleanerError::PrivilegeEscalationFailed {
                    backend: "pkexec".to_string(),
                    reason: "pkexec is not installed".to_string(),
                    hint: Some(
                        "Install polkit (e.g. `sudo pacman -S polkit`, `sudo dnf install polkit`, `sudo apt install polkitd`), or run from a terminal with `bit-janitor clean --elevator sudo`."
                            .to_string(),
                    ),
                })
            }
        }
        PrivilegeEscalator::Osascript => {
            if platform != HostPlatform::MacOs {
                Err(CleanerError::PrivilegeEscalationFailed {
                    backend: "osascript".to_string(),
                    reason: "osascript administrator prompts are only available on macOS".to_string(),
                    hint: Some(
                        "Use `--elevator pkexec` in a Linux desktop session or `--elevator sudo` in a terminal."
                            .to_string(),
                    ),
                })
            } else if has_osascript {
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
            if is_root {
                Ok(EffectiveEscalator::DirectRoot)
            } else if has_sudo {
                Ok(EffectiveEscalator::Sudo)
            } else {
                let hint = match platform {
                    HostPlatform::Linux => {
                        "Install `sudo` or run with `--elevator pkexec` in a desktop session with Polkit."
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
            if is_root {
                return Ok(EffectiveEscalator::DirectRoot);
            }
            match platform {
                HostPlatform::Linux => {
                    if has_display && has_pkexec {
                        Ok(EffectiveEscalator::Pkexec)
                    } else if has_sudo {
                        Ok(EffectiveEscalator::Sudo)
                    } else if has_pkexec {
                        Ok(EffectiveEscalator::Pkexec)
                    } else {
                        Err(CleanerError::PrivilegeEscalationFailed {
                            backend: "auto".to_string(),
                            reason: "neither `pkexec` nor `sudo` is installed".to_string(),
                            hint: Some(
                                "Install `polkit` (`pkexec`) or `sudo`, or run the CLI as root for privileged system actions."
                                    .to_string(),
                            ),
                        })
                    }
                }
                HostPlatform::MacOs => {
                    if has_sudo {
                        Ok(EffectiveEscalator::Sudo)
                    } else if has_osascript {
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

/// Converts Polkit / `pkexec` elevation failures into actionable [`CleanerError::PrivilegeEscalationFailed`] errors.
pub fn classify_pkexec_failure(err: CleanerError) -> CleanerError {
    match err {
        CleanerError::CommandNotFound { ref program } if program == "pkexec" => {
            CleanerError::PrivilegeEscalationFailed {
                backend: "pkexec".to_string(),
                reason: "pkexec is not installed".to_string(),
                hint: Some(
                    "Install polkit (e.g. `sudo pacman -S polkit`, `sudo dnf install polkit`, `sudo apt install polkitd`), or run from a terminal with `bit-janitor clean --elevator sudo`."
                        .to_string(),
                ),
            }
        }
        CleanerError::CommandFailed {
            ref program,
            status,
            ref stderr,
            ..
        } if program == "pkexec" => {
            let lower = stderr.to_ascii_lowercase();
            if status == Some(126) || lower.contains("dismissed") {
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

/// Resolves a Nix CLI executable (`nix`, `nix-env`, `nix-collect-garbage`, etc.) by checking
/// `PATH` first via [`CommandRunner::command_exists`], then standard system/standalone Nix profile locations.
pub fn resolve_nix_bin(
    runner: &dyn CommandRunner,
    home_dir: &Path,
    xdg_state_home: &Path,
    program: &str,
) -> Option<String> {
    if runner.command_exists(program) {
        return Some(program.to_string());
    }

    let candidates = [
        PathBuf::from("/run/current-system/sw/bin").join(program),
        PathBuf::from("/nix/var/nix/profiles/default/bin").join(program),
        home_dir.join(".nix-profile/bin").join(program),
        xdg_state_home.join("nix/profile/bin").join(program),
    ];
    for candidate in candidates {
        let s = candidate.to_string_lossy();
        if runner.command_exists(&s) {
            return Some(s.into_owned());
        }
    }

    None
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

/// Builds a strict `sh -eu` script executing `commands` sequentially with `LC_ALL=C`
/// and a safe root-owned Nix `PATH` fallback (never including user-writable Homebrew directories).
pub fn build_privileged_batch_script(commands: &[CommandSpec]) -> String {
    let mut lines = Vec::with_capacity(commands.len() + 3);
    lines.push("set -eu".to_string());
    lines.push("export LC_ALL=C".to_string());
    lines.push(
        "export PATH=\"${PATH:-/usr/bin:/bin:/usr/sbin:/sbin}:/run/current-system/sw/bin:/nix/var/nix/profiles/default/bin\""
            .to_string(),
    );
    for cmd in commands {
        lines.push(cmd.display_command());
    }
    lines.join("\n")
}

/// Builds a single AppleScript `do shell script ... with administrator privileges` invocation
/// wrapping the POSIX-quoted privileged batch inside `/bin/sh -eu -c ...`.
pub fn build_osascript_privileged_script(commands: &[CommandSpec]) -> Result<String> {
    let batch = build_privileged_batch_script(commands);
    let shell_cmd = format!("/bin/sh -eu -c {}", shell_quote(&batch));
    let escaped = escape_applescript_string(&shell_cmd)?;
    Ok(format!(
        "do shell script \"{escaped}\" with prompt \"BitJanitor requires administrator privileges to complete the selected cleanup tasks.\" with administrator privileges without altering line endings"
    ))
}

static BATCH_NONCE_COUNTER: AtomicU64 = AtomicU64::new(1);

fn generate_batch_nonce() -> String {
    let seq = BATCH_NONCE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    format!("{seq}_{nanos}")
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
            lines.push(format!("  {{ {quoted_cmd}; }} 2>&1 || __bj_rc=$?"));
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

#[cfg(target_os = "macos")]
const MACOS_UNPRIVILEGED_FALLBACK_PATHS: &[&str] = &[
    "/run/current-system/sw/bin",
    "/nix/var/nix/profiles/default/bin",
    "/opt/homebrew/bin",
    "/usr/local/bin",
    "/opt/podman/bin",
    "/Applications/Docker.app/Contents/Resources/bin",
];

/// Production [`CommandRunner`] executing real host binaries and privileged batches.
#[derive(Debug, Clone)]
pub struct SystemCommandRunner {
    escalator: PrivilegeEscalator,
    non_interactive: bool,
}

impl Default for SystemCommandRunner {
    fn default() -> Self {
        Self::new()
    }
}

impl SystemCommandRunner {
    /// Creates a [`SystemCommandRunner`] configured for GUI privilege escalation (`pkexec` on Linux, `osascript` on macOS).
    pub fn new() -> Self {
        Self {
            escalator: PrivilegeEscalator::platform_gui(),
            non_interactive: false,
        }
    }

    /// Creates a [`SystemCommandRunner`] configured with a specific escalation policy.
    pub fn with_escalator(escalator: PrivilegeEscalator, non_interactive: bool) -> Self {
        Self {
            escalator,
            non_interactive,
        }
    }

    fn has_graphical_display() -> bool {
        #[cfg(target_os = "macos")]
        {
            true
        }
        #[cfg(not(target_os = "macos"))]
        {
            env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty())
                || env::var_os("DISPLAY").is_some_and(|v| !v.is_empty())
        }
    }

    fn has_osascript(&self) -> bool {
        Self::is_executable_file(Path::new("/usr/bin/osascript"))
            || self.command_exists("osascript")
    }

    #[cfg(target_os = "macos")]
    fn augmented_macos_path() -> std::ffi::OsString {
        let mut dirs: Vec<PathBuf> = env::var_os("PATH")
            .map(|p| env::split_paths(&p).collect())
            .unwrap_or_default();
        for extra in MACOS_UNPRIVILEGED_FALLBACK_PATHS {
            let p = PathBuf::from(extra);
            if !dirs.contains(&p) {
                dirs.push(p);
            }
        }
        env::join_paths(dirs)
            .unwrap_or_else(|_| std::ffi::OsString::from("/usr/bin:/bin:/usr/sbin:/sbin"))
    }

    /// Resolves the concrete elevation backend for the current host environment.
    pub fn effective_escalator(&self) -> Result<EffectiveEscalator> {
        resolve_effective_escalator(
            HostPlatform::current(),
            self.escalator,
            is_running_as_root(),
            Self::has_graphical_display(),
            self.command_exists("pkexec"),
            self.has_osascript(),
            self.command_exists("sudo"),
        )
    }

    fn is_executable_file(path: &Path) -> bool {
        fs::metadata(path)
            .map(|m| m.is_file() && (m.permissions().mode() & 0o111 != 0))
            .unwrap_or(false)
    }

    fn run_sudo_batch(&self, script: &str, errexit: bool) -> Result<CommandOutput> {
        let gui_alt = match HostPlatform::current() {
            HostPlatform::Linux => "`--elevator pkexec` in a desktop session",
            HostPlatform::MacOs => "`--elevator osascript` in a desktop session",
        };
        let sh_flag = if errexit { "-eu" } else { "-u" };

        if !self.non_interactive && stdin_is_tty() {
            let child = Command::new("sudo")
                .args(["--", "sh", sh_flag, "-c", script])
                .env("LC_ALL", "C")
                .stdin(Stdio::inherit())
                .stderr(Stdio::inherit())
                .stdout(Stdio::piped())
                .spawn()
                .map_err(|e| {
                    if e.kind() == std::io::ErrorKind::NotFound {
                        CleanerError::PrivilegeEscalationFailed {
                            backend: "sudo".to_string(),
                            reason: "sudo is not installed".to_string(),
                            hint: Some(format!("Install `sudo` or run with {gui_alt}.")),
                        }
                    } else {
                        CleanerError::io("sudo", e)
                    }
                })?;

            let output = child
                .wait_with_output()
                .map_err(|e| CleanerError::io("sudo", e))?;
            let status_code = output.status.code().unwrap_or(-1);
            let stdout = String::from_utf8_lossy(&output.stdout).into_owned();

            if !output.status.success() {
                return Err(CleanerError::CommandFailed {
                    program: "sudo".to_string(),
                    args: vec![
                        "--".to_string(),
                        "sh".to_string(),
                        sh_flag.to_string(),
                        "-c".to_string(),
                        "<batch>".to_string(),
                    ],
                    status: output.status.code(),
                    stderr:
                        "sudo authentication cancelled or privileged command failed (see terminal output)"
                            .to_string(),
                });
            }

            return Ok(CommandOutput {
                status_code,
                stdout,
                stderr: String::new(),
            });
        }

        match self.run("sudo", &["-n", "--", "sh", sh_flag, "-c", script]) {
            Ok(out) => Ok(out),
            Err(CleanerError::CommandFailed { ref stderr, .. })
                if stderr
                    .to_ascii_lowercase()
                    .contains("a password is required")
                    || stderr
                        .to_ascii_lowercase()
                        .contains("a terminal is required") =>
            {
                Err(CleanerError::PrivilegeEscalationFailed {
                    backend: "sudo".to_string(),
                    reason: stderr.clone(),
                    hint: Some(format!(
                        "Run interactively in a terminal without `--json`, configure NOPASSWD sudoers, or use {gui_alt}."
                    )),
                })
            }
            Err(err) => Err(err),
        }
    }

    fn run_capture(
        &self,
        program: &str,
        args: &[&str],
        allow_nonzero: bool,
    ) -> Result<CommandOutput> {
        let mut cmd = Command::new(program);
        cmd.args(args).env("LC_ALL", "C").stdin(Stdio::null());
        #[cfg(target_os = "macos")]
        {
            cmd.env("PATH", Self::augmented_macos_path());
        }
        let output = cmd.output().map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                CleanerError::CommandNotFound {
                    program: program.to_string(),
                }
            } else {
                CleanerError::io(program, e)
            }
        })?;

        let status_code = output.status.code().unwrap_or(-1);
        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();

        if !allow_nonzero && !output.status.success() {
            return Err(CleanerError::CommandFailed {
                program: program.to_string(),
                args: args.iter().map(|s| (*s).to_string()).collect(),
                status: output.status.code(),
                stderr: if stderr.trim().is_empty() {
                    stdout.trim().to_string()
                } else {
                    stderr.trim().to_string()
                },
            });
        }

        Ok(CommandOutput {
            status_code,
            stdout,
            stderr,
        })
    }
}

impl CommandRunner for SystemCommandRunner {
    fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutput> {
        self.run_capture(program, args, false)
    }

    fn run_allow_nonzero(&self, program: &str, args: &[&str]) -> Result<CommandOutput> {
        self.run_capture(program, args, true)
    }

    fn run_privileged_batch(&self, commands: &[CommandSpec]) -> Result<CommandOutput> {
        if commands.is_empty() {
            return Ok(CommandOutput::ok(""));
        }

        match self.effective_escalator()? {
            EffectiveEscalator::DirectRoot => {
                let script = build_privileged_batch_script(commands);
                self.run("sh", &["-eu", "-c", &script])
            }
            EffectiveEscalator::Pkexec => {
                let script = build_privileged_batch_script(commands);
                self.run("pkexec", &["sh", "-eu", "-c", &script])
                    .map_err(classify_pkexec_failure)
            }
            EffectiveEscalator::Osascript => {
                let applescript = build_osascript_privileged_script(commands)?;
                let osascript_bin = if Self::is_executable_file(Path::new("/usr/bin/osascript")) {
                    "/usr/bin/osascript"
                } else {
                    "osascript"
                };
                self.run(osascript_bin, &["-e", &applescript])
                    .map_err(classify_osascript_failure)
            }
            EffectiveEscalator::Sudo => {
                let script = build_privileged_batch_script(commands);
                self.run_sudo_batch(&script, true)
            }
        }
    }

    fn run_privileged_tasks(&self, tasks: &[PrivilegedTask]) -> Result<Vec<PrivilegedTaskOutcome>> {
        if tasks.is_empty() {
            return Ok(Vec::new());
        }

        let nonce = generate_batch_nonce();
        let output = match self.effective_escalator()? {
            EffectiveEscalator::DirectRoot => {
                let script = build_resilient_privileged_batch_script(tasks, &nonce);
                self.run("sh", &["-u", "-c", &script])?
            }
            EffectiveEscalator::Pkexec => {
                let script = build_resilient_privileged_batch_script(tasks, &nonce);
                self.run("pkexec", &["sh", "-u", "-c", &script])
                    .map_err(classify_pkexec_failure)?
            }
            EffectiveEscalator::Osascript => {
                let applescript = build_osascript_resilient_script(tasks, &nonce)?;
                let osascript_bin = if Self::is_executable_file(Path::new("/usr/bin/osascript")) {
                    "/usr/bin/osascript"
                } else {
                    "osascript"
                };
                self.run(osascript_bin, &["-e", &applescript])
                    .map_err(classify_osascript_failure)?
            }
            EffectiveEscalator::Sudo => {
                let script = build_resilient_privileged_batch_script(tasks, &nonce);
                self.run_sudo_batch(&script, false)?
            }
        };

        Ok(parse_resilient_privileged_batch_output(
            &output.stdout,
            tasks.len(),
            &nonce,
        ))
    }

    fn command_exists(&self, program: &str) -> bool {
        if program.contains('/') {
            return Self::is_executable_file(Path::new(program));
        }

        if let Some(path_var) = env::var_os("PATH")
            && env::split_paths(&path_var).any(|dir| Self::is_executable_file(&dir.join(program)))
        {
            return true;
        }

        #[cfg(target_os = "macos")]
        {
            if MACOS_UNPRIVILEGED_FALLBACK_PATHS
                .iter()
                .any(|dir| Self::is_executable_file(&Path::new(dir).join(program)))
            {
                return true;
            }
        }

        false
    }

    fn privilege_backend_label(&self) -> &'static str {
        match self.effective_escalator() {
            Ok(EffectiveEscalator::DirectRoot) => "root",
            Ok(EffectiveEscalator::Pkexec) => "pkexec",
            Ok(EffectiveEscalator::Osascript) => "osascript",
            Ok(EffectiveEscalator::Sudo) => "sudo",
            Err(_) => match self.escalator {
                PrivilegeEscalator::Pkexec => "pkexec",
                PrivilegeEscalator::Osascript => "osascript",
                PrivilegeEscalator::Sudo => "sudo",
                PrivilegeEscalator::Auto => match HostPlatform::current() {
                    HostPlatform::Linux => "pkexec/sudo",
                    HostPlatform::MacOs => "sudo/osascript",
                },
            },
        }
    }
}

type BatchHandler = Arc<dyn Fn(&[CommandSpec]) -> Result<CommandOutput> + Send + Sync>;
type TasksBatchHandler =
    Arc<dyn Fn(&[PrivilegedTask]) -> Result<Vec<PrivilegedTaskOutcome>> + Send + Sync>;
type ExactResponseMap =
    Arc<Mutex<HashMap<(String, Vec<String>), std::result::Result<CommandOutput, String>>>>;
type ProgramResponseMap = Arc<Mutex<HashMap<String, std::result::Result<CommandOutput, String>>>>;
type RecordedCommandList = Arc<Mutex<Vec<(String, Vec<String>)>>>;

/// In-memory mock [`CommandRunner`] for deterministic unit and integration testing.
#[derive(Clone, Default)]
pub struct MockCommandRunner {
    available: Arc<Mutex<HashSet<String>>>,
    exact_responses: ExactResponseMap,
    program_responses: ProgramResponseMap,
    recorded_commands: RecordedCommandList,
    recorded_privileged_batches: Arc<Mutex<Vec<Vec<CommandSpec>>>>,
    privileged_handler: Arc<Mutex<Option<BatchHandler>>>,
    privileged_tasks_handler: Arc<Mutex<Option<TasksBatchHandler>>>,
}

impl MockCommandRunner {
    /// Creates an empty [`MockCommandRunner`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Marks `program` as available via [`CommandRunner::command_exists`].
    pub fn with_available(self, program: impl Into<String>) -> Self {
        self.available
            .lock()
            .expect("lock available")
            .insert(program.into());
        self
    }

    /// Marks multiple programs as available.
    pub fn with_available_all<I, S>(self, programs: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        {
            let mut set = self.available.lock().expect("lock available");
            for prog in programs {
                set.insert(prog.into());
            }
        }
        self
    }

    /// Registers an exact `(program, args)` response (and marks `program` as available).
    pub fn on_command(
        self,
        program: impl Into<String>,
        args: &[&str],
        output: std::result::Result<CommandOutput, String>,
    ) -> Self {
        let prog = program.into();
        self.available
            .lock()
            .expect("lock available")
            .insert(prog.clone());
        self.exact_responses.lock().expect("lock exact").insert(
            (prog, args.iter().map(|s| (*s).to_string()).collect()),
            output,
        );
        self
    }

    /// Registers an exact `(program, args)` [`CommandOutput`] (including non-zero exit codes).
    pub fn on_command_status(
        self,
        program: impl Into<String>,
        args: &[&str],
        output: CommandOutput,
    ) -> Self {
        self.on_command(program, args, Ok(output))
    }

    /// Registers a fallback response for any invocation of `program`.
    pub fn on_program(
        self,
        program: impl Into<String>,
        output: std::result::Result<CommandOutput, String>,
    ) -> Self {
        let prog = program.into();
        self.available
            .lock()
            .expect("lock available")
            .insert(prog.clone());
        self.program_responses
            .lock()
            .expect("lock program")
            .insert(prog, output);
        self
    }

    /// Sets a custom handler for [`CommandRunner::run_privileged_batch`].
    pub fn on_privileged_batch<F>(self, handler: F) -> Self
    where
        F: Fn(&[CommandSpec]) -> Result<CommandOutput> + Send + Sync + 'static,
    {
        *self.privileged_handler.lock().expect("lock handler") = Some(Arc::new(handler));
        self
    }

    /// Sets a custom handler for [`CommandRunner::run_privileged_tasks`].
    pub fn on_privileged_tasks<F>(self, handler: F) -> Self
    where
        F: Fn(&[PrivilegedTask]) -> Result<Vec<PrivilegedTaskOutcome>> + Send + Sync + 'static,
    {
        *self
            .privileged_tasks_handler
            .lock()
            .expect("lock tasks handler") = Some(Arc::new(handler));
        self
    }

    /// Returns all unprivileged commands executed so far.
    pub fn recorded_commands(&self) -> Vec<(String, Vec<String>)> {
        self.recorded_commands
            .lock()
            .expect("lock recorded")
            .clone()
    }

    /// Returns all privileged batches executed so far.
    pub fn recorded_privileged_batches(&self) -> Vec<Vec<CommandSpec>> {
        self.recorded_privileged_batches
            .lock()
            .expect("lock batches")
            .clone()
    }

    fn run_internal(
        &self,
        program: &str,
        args: &[&str],
        allow_nonzero: bool,
    ) -> Result<CommandOutput> {
        let owned_args: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
        self.recorded_commands
            .lock()
            .expect("lock recorded")
            .push((program.to_string(), owned_args.clone()));

        let resolve_result = |res: std::result::Result<CommandOutput, String>| match res {
            Ok(out) => {
                if !allow_nonzero && !out.success() {
                    Err(CleanerError::CommandFailed {
                        program: program.to_string(),
                        args: owned_args.clone(),
                        status: Some(out.status_code),
                        stderr: if out.stderr.trim().is_empty() {
                            out.stdout.trim().to_string()
                        } else {
                            out.stderr.trim().to_string()
                        },
                    })
                } else {
                    Ok(out)
                }
            }
            Err(stderr) => {
                if allow_nonzero {
                    Ok(CommandOutput {
                        status_code: 1,
                        stdout: String::new(),
                        stderr,
                    })
                } else {
                    Err(CleanerError::CommandFailed {
                        program: program.to_string(),
                        args: owned_args.clone(),
                        status: Some(1),
                        stderr,
                    })
                }
            }
        };

        if let Some(res) = self
            .exact_responses
            .lock()
            .expect("lock exact")
            .get(&(program.to_string(), owned_args.clone()))
            .cloned()
        {
            return resolve_result(res);
        }

        if let Some(res) = self
            .program_responses
            .lock()
            .expect("lock program")
            .get(program)
            .cloned()
        {
            return resolve_result(res);
        }

        if self.command_exists(program) {
            Ok(CommandOutput::ok(""))
        } else {
            Err(CleanerError::CommandNotFound {
                program: program.to_string(),
            })
        }
    }
}

impl CommandRunner for MockCommandRunner {
    fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutput> {
        self.run_internal(program, args, false)
    }

    fn run_allow_nonzero(&self, program: &str, args: &[&str]) -> Result<CommandOutput> {
        self.run_internal(program, args, true)
    }

    fn run_privileged_batch(&self, commands: &[CommandSpec]) -> Result<CommandOutput> {
        self.recorded_privileged_batches
            .lock()
            .expect("lock batches")
            .push(commands.to_vec());

        if let Some(handler) = self
            .privileged_handler
            .lock()
            .expect("lock handler")
            .as_ref()
        {
            return handler(commands);
        }

        Ok(CommandOutput::ok(""))
    }

    fn run_privileged_tasks(&self, tasks: &[PrivilegedTask]) -> Result<Vec<PrivilegedTaskOutcome>> {
        if tasks.is_empty() {
            return Ok(Vec::new());
        }

        let flattened: Vec<CommandSpec> = tasks
            .iter()
            .flat_map(|t| t.commands.iter().cloned())
            .collect();
        self.recorded_privileged_batches
            .lock()
            .expect("lock batches")
            .push(flattened.clone());

        if let Some(handler) = self
            .privileged_tasks_handler
            .lock()
            .expect("lock tasks handler")
            .as_ref()
        {
            return handler(tasks);
        }

        if let Some(handler) = self
            .privileged_handler
            .lock()
            .expect("lock handler")
            .as_ref()
        {
            let out = handler(&flattened)?;
            return Ok((0..tasks.len())
                .map(|task_index| PrivilegedTaskOutcome {
                    task_index,
                    exit_code: 0,
                    output: out.stdout.clone(),
                })
                .collect());
        }

        Ok((0..tasks.len())
            .map(|task_index| PrivilegedTaskOutcome {
                task_index,
                exit_code: 0,
                output: String::new(),
            })
            .collect())
    }

    fn command_exists(&self, program: &str) -> bool {
        self.available
            .lock()
            .expect("lock available")
            .contains(program)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shell_quoting_and_batch_script_escape_special_chars() {
        assert_eq!(
            shell_quote("/nix/var/nix/profiles"),
            "/nix/var/nix/profiles"
        );
        assert_eq!(shell_quote("hello world"), "'hello world'");
        assert_eq!(shell_quote("it's"), "'it'\\''s'");
        assert_eq!(shell_quote(""), "''");

        let script = build_privileged_batch_script(&[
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
        ]);
        assert!(script.starts_with("set -eu\nexport LC_ALL=C\n"));
        assert!(
            script.contains(
                "nix-env --profile /nix/var/nix/profiles/system --delete-generations 180"
            )
        );
        assert!(script.contains("journalctl --vacuum-size=200M"));
    }

    #[test]
    fn resolves_effective_privilege_escalator_for_all_host_environments() {
        // Linux: strict pkexec (GUI default)
        assert_eq!(
            resolve_effective_escalator(
                HostPlatform::Linux,
                PrivilegeEscalator::Pkexec,
                false,
                true,
                true,
                false,
                true
            )
            .unwrap(),
            EffectiveEscalator::Pkexec
        );
        let missing_pkexec = resolve_effective_escalator(
            HostPlatform::Linux,
            PrivilegeEscalator::Pkexec,
            false,
            true,
            false,
            false,
            true,
        )
        .unwrap_err();
        assert!(matches!(
            missing_pkexec,
            CleanerError::PrivilegeEscalationFailed { ref backend, .. } if backend == "pkexec"
        ));
        assert!(matches!(
            resolve_effective_escalator(
                HostPlatform::Linux,
                PrivilegeEscalator::Osascript,
                false,
                true,
                true,
                false,
                true
            ),
            Err(CleanerError::PrivilegeEscalationFailed { ref backend, .. }) if backend == "osascript"
        ));

        // Linux: explicit sudo
        assert_eq!(
            resolve_effective_escalator(
                HostPlatform::Linux,
                PrivilegeEscalator::Sudo,
                false,
                true,
                true,
                false,
                true
            )
            .unwrap(),
            EffectiveEscalator::Sudo
        );
        assert_eq!(
            resolve_effective_escalator(
                HostPlatform::Linux,
                PrivilegeEscalator::Sudo,
                true,
                false,
                false,
                false,
                false
            )
            .unwrap(),
            EffectiveEscalator::DirectRoot
        );
        assert!(matches!(
            resolve_effective_escalator(
                HostPlatform::Linux,
                PrivilegeEscalator::Sudo,
                false,
                true,
                true,
                false,
                false
            ),
            Err(CleanerError::PrivilegeEscalationFailed { ref backend, .. }) if backend == "sudo"
        ));

        // Linux: Auto mode
        assert_eq!(
            resolve_effective_escalator(
                HostPlatform::Linux,
                PrivilegeEscalator::Auto,
                true,
                false,
                false,
                false,
                false
            )
            .unwrap(),
            EffectiveEscalator::DirectRoot
        );
        assert_eq!(
            resolve_effective_escalator(
                HostPlatform::Linux,
                PrivilegeEscalator::Auto,
                false,
                true,
                true,
                false,
                true
            )
            .unwrap(),
            EffectiveEscalator::Pkexec
        );
        assert_eq!(
            resolve_effective_escalator(
                HostPlatform::Linux,
                PrivilegeEscalator::Auto,
                false,
                false,
                true,
                false,
                true
            )
            .unwrap(),
            EffectiveEscalator::Sudo
        );
        assert_eq!(
            resolve_effective_escalator(
                HostPlatform::Linux,
                PrivilegeEscalator::Auto,
                false,
                true,
                false,
                false,
                true
            )
            .unwrap(),
            EffectiveEscalator::Sudo
        );
        assert_eq!(
            resolve_effective_escalator(
                HostPlatform::Linux,
                PrivilegeEscalator::Auto,
                false,
                false,
                true,
                false,
                false
            )
            .unwrap(),
            EffectiveEscalator::Pkexec
        );
        assert!(matches!(
            resolve_effective_escalator(
                HostPlatform::Linux,
                PrivilegeEscalator::Auto,
                false,
                false,
                false,
                false,
                false
            ),
            Err(CleanerError::PrivilegeEscalationFailed { ref backend, .. }) if backend == "auto"
        ));

        // macOS: strict osascript (GUI default), auto prefers sudo, pkexec rejected
        assert_eq!(
            resolve_effective_escalator(
                HostPlatform::MacOs,
                PrivilegeEscalator::Osascript,
                false,
                true,
                false,
                true,
                true
            )
            .unwrap(),
            EffectiveEscalator::Osascript
        );
        assert!(matches!(
            resolve_effective_escalator(
                HostPlatform::MacOs,
                PrivilegeEscalator::Osascript,
                false,
                true,
                false,
                false,
                true
            ),
            Err(CleanerError::PrivilegeEscalationFailed { ref backend, .. }) if backend == "osascript"
        ));
        assert!(matches!(
            resolve_effective_escalator(
                HostPlatform::MacOs,
                PrivilegeEscalator::Pkexec,
                false,
                true,
                true,
                true,
                true
            ),
            Err(CleanerError::PrivilegeEscalationFailed { ref backend, .. }) if backend == "pkexec"
        ));
        assert_eq!(
            resolve_effective_escalator(
                HostPlatform::MacOs,
                PrivilegeEscalator::Auto,
                true,
                true,
                false,
                true,
                true
            )
            .unwrap(),
            EffectiveEscalator::DirectRoot
        );
        assert_eq!(
            resolve_effective_escalator(
                HostPlatform::MacOs,
                PrivilegeEscalator::Auto,
                false,
                true,
                false,
                true,
                true
            )
            .unwrap(),
            EffectiveEscalator::Sudo
        );
        assert_eq!(
            resolve_effective_escalator(
                HostPlatform::MacOs,
                PrivilegeEscalator::Auto,
                false,
                true,
                false,
                true,
                false
            )
            .unwrap(),
            EffectiveEscalator::Osascript
        );
        assert!(matches!(
            resolve_effective_escalator(
                HostPlatform::MacOs,
                PrivilegeEscalator::Auto,
                false,
                true,
                false,
                false,
                false
            ),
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

        let cmds = vec![CommandSpec::new(
            "/run/current-system/sw/bin/nix-env",
            [
                "--profile",
                "/nix/var/nix/profiles/system",
                "--delete-generations",
                "12",
                "path with \"quotes\" and 'single' and $(echo nope) and \\slash",
            ],
            true,
        )];

        let batch = build_privileged_batch_script(&cmds);
        assert!(batch.contains("/run/current-system/sw/bin:/nix/var/nix/profiles/default/bin"));
        assert!(!batch.contains("/opt/homebrew"));

        let script = build_osascript_privileged_script(&cmds).unwrap();
        assert!(script.starts_with("do shell script \"/bin/sh -eu -c 'set -eu\\n"));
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

        // Inner script failure must not be masked as an authentication cancellation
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
        // `osascript` appends a trailing newline when printing the script result to stdout.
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

        // Inner script exit code 1 should not be masked as a Polkit failure
        let inner_failure = classify_pkexec_failure(CleanerError::CommandFailed {
            program: "pkexec".to_string(),
            args: vec![],
            status: Some(1),
            stderr: "nix-collect-garbage: unexpected failure".to_string(),
        });
        assert!(matches!(inner_failure, CleanerError::CommandFailed { .. }));
    }

    #[test]
    fn resolves_nix_binaries_from_path_then_standard_nix_profiles() {
        let home = Path::new("/home/alice");
        let state = Path::new("/home/alice/.local/state");

        let path_runner = MockCommandRunner::new().with_available("nix");
        assert_eq!(
            resolve_nix_bin(&path_runner, home, state, "nix").as_deref(),
            Some("nix")
        );

        let system_sw_runner =
            MockCommandRunner::new().with_available("/run/current-system/sw/bin/nix");
        assert_eq!(
            resolve_nix_bin(&system_sw_runner, home, state, "nix").as_deref(),
            Some("/run/current-system/sw/bin/nix")
        );

        let multi_user_runner =
            MockCommandRunner::new().with_available("/nix/var/nix/profiles/default/bin/nix");
        assert_eq!(
            resolve_nix_bin(&multi_user_runner, home, state, "nix").as_deref(),
            Some("/nix/var/nix/profiles/default/bin/nix")
        );

        let xdg_runner =
            MockCommandRunner::new().with_available("/home/alice/.local/state/nix/profile/bin/nix");
        assert_eq!(
            resolve_nix_bin(&xdg_runner, home, state, "nix").as_deref(),
            Some("/home/alice/.local/state/nix/profile/bin/nix")
        );

        let empty_runner = MockCommandRunner::new();
        assert_eq!(resolve_nix_bin(&empty_runner, home, state, "nix"), None);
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

        // Execute live via unprivileged `/bin/sh -u -c` to verify real POSIX shell semantics.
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

        // Truncated output without end markers must fail loudly (exit_code = -1).
        let truncated = "__BJ_test_nonce_1_0_START__\npartial\n";
        let missing_outcomes = parse_resilient_privileged_batch_output(truncated, 2, nonce);
        assert_eq!(missing_outcomes[0].exit_code, -1);
        assert!(missing_outcomes[0].output.contains("missing status marker"));
        assert_eq!(missing_outcomes[1].exit_code, -1);
    }

    #[test]
    fn system_runner_run_allow_nonzero_preserves_stdout_and_status() {
        let runner = SystemCommandRunner::new();
        let out = runner
            .run_allow_nonzero("/bin/sh", &["-c", "echo hello; echo err >&2; exit 7"])
            .expect("run_allow_nonzero should not Err on exit 7");
        assert!(!out.success());
        assert_eq!(out.status_code, 7);
        assert_eq!(out.stdout.trim(), "hello");
        assert_eq!(out.stderr.trim(), "err");
    }
}
