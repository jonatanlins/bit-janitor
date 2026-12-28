mod mock;
mod process;
mod system;

#[cfg(test)]
mod tests;

use crate::core::error::{CleanerError, Result};
use crate::core::privilege::PrivilegedTaskOutcome;
use crate::core::privilege::shell_quote;
pub use crate::core::privilege::{EffectiveEscalator, PkexecStatus, PrivilegeEscalator};
use crate::core::types::PrivilegedTask;
pub use mock::MockCommandRunner;
use serde::{Deserialize, Serialize};
pub use system::SystemCommandRunner;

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

    /// Combines `stdout` and `stderr` with a newline separator.
    pub fn combined(&self) -> String {
        format!("{}\n{}", self.stdout, self.stderr)
    }

    /// Returns the first trimmed line of `text`, or an empty string if none.
    pub fn first_line(text: &str) -> &str {
        text.lines().next().unwrap_or("").trim()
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

    /// Executes privileged [`PrivilegedTask`]s in one elevation prompt, isolating failures per task.
    fn run_privileged_tasks(&self, tasks: &[PrivilegedTask]) -> Result<Vec<PrivilegedTaskOutcome>>;

    /// Returns `true` if `program` is available in `PATH` or as an executable path.
    fn command_exists(&self, program: &str) -> bool;

    /// Human-readable name of the privilege escalation backend used by this runner.
    fn privilege_backend_label(&self) -> &'static str {
        if cfg!(target_os = "macos") {
            "osascript"
        } else {
            "Polkit"
        }
    }
}
