use std::path::PathBuf;
use thiserror::Error;

/// Convenience result alias using [`CleanerError`].
pub type Result<T> = std::result::Result<T, CleanerError>;

/// Errors produced by the BitJanitor core engine and CLI.
#[derive(Debug, Error)]
pub enum CleanerError {
    /// An I/O error occurred while accessing a specific filesystem path.
    #[error("I/O error at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    /// An external command exited with a non-zero status code or signal.
    #[error("command `{program} {}` failed (exit {status:?}): {stderr}", args.join(" "))]
    CommandFailed {
        program: String,
        args: Vec<String>,
        status: Option<i32>,
        stderr: String,
    },

    /// A required external binary could not be found.
    #[error("command not found: {program}")]
    CommandNotFound { program: String },

    /// Privileged batch execution failed (missing `run0`/`pkexec`/`osascript`/`sudo`, non-setuid `pkexec`, no auth agent, or dismissed).
    #[error(
        "privilege escalation via `{backend}` failed: {reason}{}",
        hint.as_deref().map(|h| format!(" Hint: {h}")).unwrap_or_default()
    )]
    PrivilegeEscalationFailed {
        backend: String,
        reason: String,
        hint: Option<String>,
    },

    /// A path violated one of the hard safety invariants (for example `/nix/store`).
    #[error("refusing unsafe filesystem operation on {path}: {reason}")]
    UnsafePath { path: PathBuf, reason: String },

    /// Caller supplied invalid configuration or module selection.
    #[error("invalid configuration: {0}")]
    InvalidConfig(String),

    /// Failed to parse structured or CLI output from an external tool.
    #[error("failed to parse output: {0}")]
    ParseError(String),

    /// Operation was cancelled before completion (e.g., closing the GUI during a scan).
    #[error("operation cancelled")]
    Cancelled,

    /// One or more clean actions reported errors during execution.
    #[error("one or more clean actions failed")]
    CleanFailed,

    /// Failed to serialize structured CLI output.
    #[error("failed to serialize output: {0}")]
    SerializationError(String),

    /// No supported OS scheduler backend is available on this host.
    #[error("no supported OS scheduler backend is available: {0}")]
    SchedulerUnavailable(String),

    /// Another scheduled clean process already holds the run lock.
    #[error("scheduled clean lock unavailable: {0}")]
    ScheduleLocked(String),

    /// Wraps a primary failure with one or more rollback restoration errors so neither is lost.
    #[error("{primary}; rollback also failed: {}", rollback_errors.join("; "))]
    RollbackFailed {
        #[source]
        primary: Box<CleanerError>,
        rollback_errors: Vec<String>,
    },
}

impl CleanerError {
    /// Builds a [`CleanerError::Io`] tagged with the offending path.
    pub fn io(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Self::Io {
            path: path.into(),
            source,
        }
    }

    /// Attaches rollback restoration errors to this primary error, leaving it unchanged when empty.
    pub fn with_rollback_errors(self, rollback_errors: Vec<String>) -> Self {
        if rollback_errors.is_empty() {
            self
        } else {
            Self::RollbackFailed {
                primary: Box::new(self),
                rollback_errors,
            }
        }
    }
}
