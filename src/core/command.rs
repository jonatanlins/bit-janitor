use crate::core::error::{CleanerError, Result};
use crate::core::sys::{is_running_as_root, stdin_is_tty};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::env;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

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

/// Strategy for elevating privileged operations in [`SystemCommandRunner`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PrivilegeEscalator {
    /// Strictly use Polkit (`pkexec`). Always used by the GUI.
    #[default]
    Pkexec,
    /// Strictly use `sudo` (CLI only).
    Sudo,
    /// CLI automatic selection: direct `sh` if already root; `pkexec` when graphical session
    /// and `pkexec` are available; otherwise `sudo` when headless or `pkexec` is absent.
    Auto,
}

/// Concrete elevation mechanism selected for a privileged batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EffectiveEscalator {
    DirectRoot,
    Pkexec,
    Sudo,
}

/// Abstraction over external process execution so core modules are 100% testable.
pub trait CommandRunner: Send + Sync {
    /// Runs an unprivileged command and returns its output.
    fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutput>;

    /// Executes a batch of privileged commands in a single elevation prompt (`pkexec` or `sudo`).
    fn run_privileged_batch(&self, commands: &[CommandSpec]) -> Result<CommandOutput>;

    /// Returns `true` if `program` is available in `PATH` or as an executable path.
    fn command_exists(&self, program: &str) -> bool;

    /// Human-readable name of the privilege escalation backend used by this runner.
    fn privilege_backend_label(&self) -> &'static str {
        "pkexec"
    }
}

/// Determines which privilege escalation backend should execute a privileged batch.
pub fn resolve_effective_escalator(
    requested: PrivilegeEscalator,
    is_root: bool,
    has_display: bool,
    has_pkexec: bool,
    has_sudo: bool,
) -> Result<EffectiveEscalator> {
    match requested {
        PrivilegeEscalator::Pkexec => {
            if has_pkexec {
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
        PrivilegeEscalator::Sudo => {
            if is_root {
                Ok(EffectiveEscalator::DirectRoot)
            } else if has_sudo {
                Ok(EffectiveEscalator::Sudo)
            } else {
                Err(CleanerError::PrivilegeEscalationFailed {
                    backend: "sudo".to_string(),
                    reason: "sudo is not installed".to_string(),
                    hint: Some(
                        "Install `sudo` or run with `--elevator pkexec` in a desktop session with Polkit."
                            .to_string(),
                    ),
                })
            }
        }
        PrivilegeEscalator::Auto => {
            if is_root {
                Ok(EffectiveEscalator::DirectRoot)
            } else if has_display && has_pkexec {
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

/// Resolves a Nix CLI executable (`nix`, `nix-env`, `nix-collect-garbage`, etc.) by checking
/// `PATH` first via [`CommandRunner::command_exists`], then standard standalone Nix profile locations.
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

/// Builds a strict `sh -eu` script executing `commands` sequentially with `LC_ALL=C`.
pub fn build_privileged_batch_script(commands: &[CommandSpec]) -> String {
    let mut lines = Vec::with_capacity(commands.len() + 2);
    lines.push("set -eu".to_string());
    lines.push("export LC_ALL=C".to_string());
    for cmd in commands {
        lines.push(cmd.display_command());
    }
    lines.join("\n")
}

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
    /// Creates a [`SystemCommandRunner`] strictly using `pkexec` (required for GUI mode).
    pub fn new() -> Self {
        Self {
            escalator: PrivilegeEscalator::Pkexec,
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
        env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty())
            || env::var_os("DISPLAY").is_some_and(|v| !v.is_empty())
    }

    /// Resolves the concrete elevation backend for the current host environment.
    pub fn effective_escalator(&self) -> Result<EffectiveEscalator> {
        resolve_effective_escalator(
            self.escalator,
            is_running_as_root(),
            Self::has_graphical_display(),
            self.command_exists("pkexec"),
            self.command_exists("sudo"),
        )
    }

    fn is_executable_file(path: &Path) -> bool {
        fs::metadata(path)
            .map(|m| m.is_file() && (m.permissions().mode() & 0o111 != 0))
            .unwrap_or(false)
    }

    fn run_sudo_batch(&self, script: &str) -> Result<CommandOutput> {
        if !self.non_interactive && stdin_is_tty() {
            let child = Command::new("sudo")
                .args(["--", "sh", "-eu", "-c", script])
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
                            hint: Some(
                                "Install `sudo` or run with `--elevator pkexec` in a desktop session."
                                    .to_string(),
                            ),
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
                        "-eu".to_string(),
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

        match self.run("sudo", &["-n", "--", "sh", "-eu", "-c", script]) {
            Ok(out) => Ok(out),
            Err(CleanerError::CommandFailed { ref stderr, .. })
                if stderr.to_ascii_lowercase().contains("a password is required")
                    || stderr
                        .to_ascii_lowercase()
                        .contains("a terminal is required") =>
            {
                Err(CleanerError::PrivilegeEscalationFailed {
                    backend: "sudo".to_string(),
                    reason: stderr.clone(),
                    hint: Some(
                        "Run interactively in a terminal without `--json`, configure NOPASSWD sudoers, or use `--elevator pkexec` in a desktop session."
                            .to_string(),
                    ),
                })
            }
            Err(err) => Err(err),
        }
    }
}

impl CommandRunner for SystemCommandRunner {
    fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutput> {
        let output = Command::new(program)
            .args(args)
            .env("LC_ALL", "C")
            .output()
            .map_err(|e| {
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

        if !output.status.success() {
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

    fn run_privileged_batch(&self, commands: &[CommandSpec]) -> Result<CommandOutput> {
        if commands.is_empty() {
            return Ok(CommandOutput::ok(""));
        }

        let script = build_privileged_batch_script(commands);
        match self.effective_escalator()? {
            EffectiveEscalator::DirectRoot => self.run("sh", &["-eu", "-c", &script]),
            EffectiveEscalator::Pkexec => self
                .run("pkexec", &["sh", "-eu", "-c", &script])
                .map_err(classify_pkexec_failure),
            EffectiveEscalator::Sudo => self.run_sudo_batch(&script),
        }
    }

    fn command_exists(&self, program: &str) -> bool {
        if program.contains('/') {
            return Self::is_executable_file(Path::new(program));
        }

        let Some(path_var) = env::var_os("PATH") else {
            return false;
        };

        env::split_paths(&path_var).any(|dir| Self::is_executable_file(&dir.join(program)))
    }

    fn privilege_backend_label(&self) -> &'static str {
        match self.effective_escalator() {
            Ok(EffectiveEscalator::DirectRoot) => "root",
            Ok(EffectiveEscalator::Pkexec) => "pkexec",
            Ok(EffectiveEscalator::Sudo) => "sudo",
            Err(_) => match self.escalator {
                PrivilegeEscalator::Pkexec => "pkexec",
                PrivilegeEscalator::Sudo => "sudo",
                PrivilegeEscalator::Auto => "pkexec/sudo",
            },
        }
    }
}

type BatchHandler = Arc<dyn Fn(&[CommandSpec]) -> Result<CommandOutput> + Send + Sync>;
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
}

impl CommandRunner for MockCommandRunner {
    fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutput> {
        let owned_args: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
        self.recorded_commands
            .lock()
            .expect("lock recorded")
            .push((program.to_string(), owned_args.clone()));

        if let Some(res) = self
            .exact_responses
            .lock()
            .expect("lock exact")
            .get(&(program.to_string(), owned_args.clone()))
            .cloned()
        {
            return res.map_err(|stderr| CleanerError::CommandFailed {
                program: program.to_string(),
                args: owned_args,
                status: Some(1),
                stderr,
            });
        }

        if let Some(res) = self
            .program_responses
            .lock()
            .expect("lock program")
            .get(program)
            .cloned()
        {
            return res.map_err(|stderr| CleanerError::CommandFailed {
                program: program.to_string(),
                args: owned_args,
                status: Some(1),
                stderr,
            });
        }

        if self.command_exists(program) {
            Ok(CommandOutput::ok(""))
        } else {
            Err(CleanerError::CommandNotFound {
                program: program.to_string(),
            })
        }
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
        // Strict pkexec (GUI default)
        assert_eq!(
            resolve_effective_escalator(PrivilegeEscalator::Pkexec, false, true, true, true)
                .unwrap(),
            EffectiveEscalator::Pkexec
        );
        let missing_pkexec =
            resolve_effective_escalator(PrivilegeEscalator::Pkexec, false, true, false, true)
                .unwrap_err();
        assert!(matches!(
            missing_pkexec,
            CleanerError::PrivilegeEscalationFailed { ref backend, .. } if backend == "pkexec"
        ));

        // Explicit sudo
        assert_eq!(
            resolve_effective_escalator(PrivilegeEscalator::Sudo, false, true, true, true).unwrap(),
            EffectiveEscalator::Sudo
        );
        assert_eq!(
            resolve_effective_escalator(PrivilegeEscalator::Sudo, true, false, false, false)
                .unwrap(),
            EffectiveEscalator::DirectRoot
        );
        assert!(matches!(
            resolve_effective_escalator(PrivilegeEscalator::Sudo, false, true, true, false),
            Err(CleanerError::PrivilegeEscalationFailed { ref backend, .. }) if backend == "sudo"
        ));

        // Auto mode
        assert_eq!(
            resolve_effective_escalator(PrivilegeEscalator::Auto, true, false, false, false)
                .unwrap(),
            EffectiveEscalator::DirectRoot
        );
        assert_eq!(
            resolve_effective_escalator(PrivilegeEscalator::Auto, false, true, true, true).unwrap(),
            EffectiveEscalator::Pkexec
        );
        assert_eq!(
            resolve_effective_escalator(PrivilegeEscalator::Auto, false, false, true, true)
                .unwrap(),
            EffectiveEscalator::Sudo
        );
        assert_eq!(
            resolve_effective_escalator(PrivilegeEscalator::Auto, false, true, false, true)
                .unwrap(),
            EffectiveEscalator::Sudo
        );
        assert_eq!(
            resolve_effective_escalator(PrivilegeEscalator::Auto, false, false, true, false)
                .unwrap(),
            EffectiveEscalator::Pkexec
        );
        assert!(matches!(
            resolve_effective_escalator(PrivilegeEscalator::Auto, false, false, false, false),
            Err(CleanerError::PrivilegeEscalationFailed { ref backend, .. }) if backend == "auto"
        ));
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
}
