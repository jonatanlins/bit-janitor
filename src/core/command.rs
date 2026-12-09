use crate::core::error::{CleanerError, Result};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::env;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;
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

/// Abstraction over external process execution so core modules are 100% testable.
pub trait CommandRunner: Send + Sync {
    /// Runs an unprivileged command and returns its output.
    fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutput>;

    /// Executes a batch of privileged commands in a single elevation prompt (`pkexec`).
    fn run_privileged_batch(&self, commands: &[CommandSpec]) -> Result<CommandOutput>;

    /// Returns `true` if `program` is available in `PATH` or as an executable path.
    fn command_exists(&self, program: &str) -> bool;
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

/// Production [`CommandRunner`] executing real host binaries and `pkexec`.
#[derive(Debug, Default)]
pub struct SystemCommandRunner;

impl SystemCommandRunner {
    fn is_executable_file(path: &Path) -> bool {
        fs::metadata(path)
            .map(|m| m.is_file() && (m.permissions().mode() & 0o111 != 0))
            .unwrap_or(false)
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
        self.run("pkexec", &["sh", "-eu", "-c", &script])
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
}
