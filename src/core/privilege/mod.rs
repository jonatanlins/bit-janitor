mod batch;
mod classify;
mod resolve;

#[cfg(test)]
mod tests;

pub(crate) use batch::generate_batch_nonce;
pub use batch::{
    build_osascript_resilient_script, build_resilient_privileged_batch_script,
    escape_applescript_string, parse_resilient_privileged_batch_output, shell_quote,
};
pub use classify::{
    classify_osascript_failure, classify_pkexec_failure, classify_run0_failure,
    classify_sudo_failure,
};
pub use resolve::resolve_effective_escalator;

use crate::core::command::HostPlatform;
use crate::core::error::CleanerError;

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

pub(super) fn escalation_error(
    backend: &str,
    reason: impl Into<String>,
    hint: Option<&str>,
) -> CleanerError {
    CleanerError::PrivilegeEscalationFailed {
        backend: backend.to_string(),
        reason: reason.into(),
        hint: hint.map(str::to_string),
    }
}
