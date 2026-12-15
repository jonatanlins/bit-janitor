use crate::core::command::{CommandRunner, HostPlatform};
use crate::core::error::CleanerError;
use std::path::{Path, PathBuf};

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

/// Appends an actionable multi-user Nix daemon hint when `err` indicates socket/permission failure.
pub fn append_daemon_hint_if_needed(err: &CleanerError, platform: HostPlatform) -> String {
    let msg = err.to_string();
    let lower = msg.to_ascii_lowercase();
    if lower.contains("daemon-socket")
        || lower.contains("cannot connect to socket")
        || (lower.contains("permission denied") && lower.contains("/nix/var/nix"))
    {
        match platform {
            HostPlatform::Linux => format!(
                "{msg} Hint: multi-user Nix daemon may not be running (check: systemctl status nix-daemon.socket)."
            ),
            HostPlatform::MacOs => format!(
                "{msg} Hint: multi-user Nix daemon may not be running (check: launchctl print system/org.nixos.nix-daemon; Determinate Nix uses systems.determinate.nix-daemon)."
            ),
        }
    } else {
        msg
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::command::MockCommandRunner;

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
    fn appends_daemon_hint_only_for_daemon_errors() {
        let socket_err = CleanerError::CommandFailed {
            program: "nix-collect-garbage".to_string(),
            args: vec![],
            status: Some(1),
            stderr: "error: cannot connect to socket at '/nix/var/nix/daemon-socket/socket'"
                .to_string(),
        };
        assert!(
            append_daemon_hint_if_needed(&socket_err, HostPlatform::Linux).contains("systemctl")
        );
        assert!(
            append_daemon_hint_if_needed(&socket_err, HostPlatform::MacOs).contains("launchctl")
        );

        let other_err = CleanerError::CommandFailed {
            program: "nix".to_string(),
            args: vec![],
            status: Some(1),
            stderr: "unrelated failure".to_string(),
        };
        assert!(!append_daemon_hint_if_needed(&other_err, HostPlatform::Linux).contains("Hint:"));
    }
}
