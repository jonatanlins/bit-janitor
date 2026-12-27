use super::{
    EffectiveEscalator, EscalationEnvironment, PkexecStatus, PrivilegeEscalator, escalation_error,
};
use crate::core::command::HostPlatform;
use crate::core::error::Result;

const MACOS_ELEVATOR_HINT: &str = "Use `--elevator sudo` in a terminal or `--elevator osascript` for a graphical macOS administrator prompt.";

fn resolve_polkit(env: &EscalationEnvironment) -> Result<EffectiveEscalator> {
    if env.platform == HostPlatform::MacOs {
        return Err(escalation_error(
            "polkit",
            "Polkit (run0/pkexec) is only available on Linux",
            Some(MACOS_ELEVATOR_HINT),
        ));
    }
    if env.has_run0 {
        return Ok(EffectiveEscalator::Run0);
    }
    match env.pkexec_status {
        PkexecStatus::Usable => Ok(EffectiveEscalator::Pkexec),
        PkexecStatus::NotSetuidRoot => Err(escalation_error(
            "polkit",
            "`run0` is unavailable and `pkexec` is not setuid root (`pkexec must be setuid root`)",
            Some(
                "On NixOS, use systemd `run0` (enabled with `security.polkit.enable = true`) or set `security.polkit.enablePkexecWrapper = true`. On other distros, install systemd >= 256 (`run0`) or setuid `polkit`, or run from a terminal with `bit-janitor clean --elevator sudo`.",
            ),
        )),
        PkexecStatus::Missing => Err(escalation_error(
            "polkit",
            "neither `run0` (systemd) nor setuid `pkexec` (Polkit) is available",
            Some(
                "Install systemd >= 256 (`run0`) or `polkit` (`pkexec`), or run from a terminal with `bit-janitor clean --elevator sudo`.",
            ),
        )),
    }
}

fn resolve_run0(env: &EscalationEnvironment) -> Result<EffectiveEscalator> {
    if env.platform == HostPlatform::MacOs {
        return Err(escalation_error(
            "run0",
            "run0 (systemd/Polkit) is only available on Linux",
            Some(MACOS_ELEVATOR_HINT),
        ));
    }
    if env.has_run0 {
        return Ok(EffectiveEscalator::Run0);
    }
    Err(escalation_error(
        "run0",
        "`run0` is not available or systemd is not running as PID 1",
        Some(
            "Ensure systemd >= 256 is running with `run0`, or run with `--elevator pkexec` or `--elevator sudo`.",
        ),
    ))
}

fn resolve_pkexec(env: &EscalationEnvironment) -> Result<EffectiveEscalator> {
    if env.platform == HostPlatform::MacOs {
        return Err(escalation_error(
            "pkexec",
            "pkexec (Polkit) is only available on Linux",
            Some(MACOS_ELEVATOR_HINT),
        ));
    }
    match env.pkexec_status {
        PkexecStatus::Usable => Ok(EffectiveEscalator::Pkexec),
        PkexecStatus::NotSetuidRoot => Err(escalation_error(
            "pkexec",
            "pkexec is installed without the setuid root bit (`pkexec must be setuid root`)",
            Some(
                "On NixOS, set `security.polkit.enablePkexecWrapper = true`, or use `--elevator run0` / `bit-janitor clean --elevator sudo`.",
            ),
        )),
        PkexecStatus::Missing => Err(escalation_error(
            "pkexec",
            "pkexec is not installed",
            Some(
                "Install polkit (e.g. `sudo pacman -S polkit`, `sudo dnf install polkit`, `sudo apt install polkitd`), use `--elevator run0`, or run from a terminal with `bit-janitor clean --elevator sudo`.",
            ),
        )),
    }
}

fn resolve_osascript(env: &EscalationEnvironment) -> Result<EffectiveEscalator> {
    if env.platform != HostPlatform::MacOs {
        return Err(escalation_error(
            "osascript",
            "osascript administrator prompts are only available on macOS",
            Some(
                "Use `--elevator run0` or `--elevator pkexec` in a Linux desktop session, or `--elevator sudo` in a terminal.",
            ),
        ));
    }
    if env.has_osascript {
        return Ok(EffectiveEscalator::Osascript);
    }
    Err(escalation_error(
        "osascript",
        "osascript is not available",
        Some("Run from a terminal with `bit-janitor clean --elevator sudo`."),
    ))
}

fn resolve_sudo(env: &EscalationEnvironment) -> Result<EffectiveEscalator> {
    if env.is_root {
        return Ok(EffectiveEscalator::DirectRoot);
    }
    if env.has_sudo {
        return Ok(EffectiveEscalator::Sudo);
    }
    let hint = match env.platform {
        HostPlatform::Linux => {
            "Install `sudo` or run with `--elevator run0` / `--elevator pkexec` in a desktop session with Polkit."
        }
        HostPlatform::MacOs => {
            "Ensure `sudo` is installed or run with `--elevator osascript` for a graphical administrator prompt."
        }
    };
    Err(escalation_error(
        "sudo",
        "sudo is not installed",
        Some(hint),
    ))
}

fn resolve_auto_linux(env: &EscalationEnvironment) -> Result<EffectiveEscalator> {
    let candidates = if env.has_graphical_session {
        [
            (env.has_run0, EffectiveEscalator::Run0),
            (
                env.pkexec_status == PkexecStatus::Usable,
                EffectiveEscalator::Pkexec,
            ),
            (env.has_sudo, EffectiveEscalator::Sudo),
        ]
    } else {
        [
            (env.has_sudo, EffectiveEscalator::Sudo),
            (env.has_run0, EffectiveEscalator::Run0),
            (
                env.pkexec_status == PkexecStatus::Usable,
                EffectiveEscalator::Pkexec,
            ),
        ]
    };

    if let Some((_, chosen)) = candidates.into_iter().find(|(available, _)| *available) {
        return Ok(chosen);
    }

    if env.pkexec_status == PkexecStatus::NotSetuidRoot {
        return Err(escalation_error(
            "auto",
            "`run0` and `sudo` are unavailable, and `pkexec` is not setuid root (`pkexec must be setuid root`)",
            Some(
                "On NixOS, enable systemd `run0` (`security.polkit.enable = true`) or set `security.polkit.enablePkexecWrapper = true`, or install `sudo`.",
            ),
        ));
    }

    Err(escalation_error(
        "auto",
        "neither `run0`, `pkexec`, nor `sudo` is installed",
        Some(
            "Install systemd >= 256 (`run0`), `polkit` (`pkexec`), or `sudo`, or run the CLI as root for privileged system actions.",
        ),
    ))
}

fn resolve_auto_macos(env: &EscalationEnvironment) -> Result<EffectiveEscalator> {
    if env.has_sudo {
        return Ok(EffectiveEscalator::Sudo);
    }
    if env.has_osascript {
        return Ok(EffectiveEscalator::Osascript);
    }
    Err(escalation_error(
        "auto",
        "neither `sudo` nor `osascript` is available",
        Some("Run the CLI via `sudo` or as root for privileged system actions."),
    ))
}

/// Determines which privilege escalation backend should execute a privileged batch.
pub fn resolve_effective_escalator(env: &EscalationEnvironment) -> Result<EffectiveEscalator> {
    match env.policy {
        PrivilegeEscalator::Polkit => resolve_polkit(env),
        PrivilegeEscalator::Run0 => resolve_run0(env),
        PrivilegeEscalator::Pkexec => resolve_pkexec(env),
        PrivilegeEscalator::Osascript => resolve_osascript(env),
        PrivilegeEscalator::Sudo => resolve_sudo(env),
        PrivilegeEscalator::Auto => {
            if env.is_root {
                return Ok(EffectiveEscalator::DirectRoot);
            }
            match env.platform {
                HostPlatform::Linux => resolve_auto_linux(env),
                HostPlatform::MacOs => resolve_auto_macos(env),
            }
        }
    }
}
