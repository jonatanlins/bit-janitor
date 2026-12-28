use crate::core::command::HostPlatform;
use crate::core::platform::{HostCapabilities, LinuxDistro};
use std::path::Path;

/// Short GUI badge label for items requiring root privilege escalation.
pub const fn privilege_badge(platform: HostPlatform) -> &'static str {
    match platform {
        HostPlatform::Linux => "Polkit",
        HostPlatform::MacOs => "Admin",
    }
}

/// Overview summary suffix shown when selected items require elevation.
pub const fn privilege_required_suffix(platform: HostPlatform) -> &'static str {
    match platform {
        HostPlatform::Linux => " · Polkit auth required",
        HostPlatform::MacOs => " · admin authentication required",
    }
}

/// Confirmation modal notice explaining how privileged tasks escalate.
pub const fn privilege_modal_notice(platform: HostPlatform) -> &'static str {
    match platform {
        HostPlatform::Linux => {
            "Privilege Escalation: Root authentication via Polkit will be requested once for root-required actions."
        }
        HostPlatform::MacOs => {
            "Privilege Escalation: macOS administrator authentication will be requested once for root-required actions."
        }
    }
}

/// Status banner shown while running a privileged clean from the GUI.
pub const fn cleaning_prompt_status(platform: HostPlatform) -> &'static str {
    match platform {
        HostPlatform::Linux => {
            "Cleaning selected items (Polkit authentication prompt may appear)..."
        }
        HostPlatform::MacOs => "Cleaning selected items (macOS administrator prompt may appear)...",
    }
}

/// Error message printed when someone attempts to launch the GUI as UID 0.
pub const fn root_gui_refusal_message(platform: HostPlatform) -> &'static str {
    match platform {
        HostPlatform::Linux => {
            "Error: Refusing to launch the BitJanitor GUI as root. Run as your regular user; privileged actions use Polkit on demand."
        }
        HostPlatform::MacOs => {
            "Error: Refusing to launch the BitJanitor GUI as root. Run as your regular user; privileged actions request macOS administrator authorization on demand."
        }
    }
}

/// Dynamic OS badge label rendered in the overview top bar.
pub fn sidebar_subtitle(caps: &HostCapabilities) -> String {
    let base = match (caps.platform, caps.distro) {
        (HostPlatform::MacOs, _) => {
            if caps.has_nix {
                "macOS & Nix"
            } else {
                "macOS"
            }
        }
        (HostPlatform::Linux, Some(LinuxDistro::NixOs)) => "NixOS",
        (HostPlatform::Linux, Some(LinuxDistro::Fedora)) => {
            if caps.is_ostree {
                "Fedora Atomic"
            } else {
                "Fedora"
            }
        }
        (HostPlatform::Linux, Some(LinuxDistro::Arch)) => "Arch Linux",
        (HostPlatform::Linux, Some(LinuxDistro::OpenSuse)) => "openSUSE",
        (HostPlatform::Linux, Some(LinuxDistro::DebianUbuntu)) => "Debian / Ubuntu",
        (HostPlatform::Linux, _) => "Linux",
    };
    if caps.has_nix
        && caps.distro != Some(LinuxDistro::NixOs)
        && caps.platform != HostPlatform::MacOs
    {
        format!("{base} & Nix Maintenance")
    } else {
        format!("{base} · System Maintenance")
    }
}

/// Shortens paths under `home` to `~/...` for compact monospace table display.
pub fn shorten_home_path(path: &Path, home: Option<&Path>) -> String {
    if let Some(home_dir) = home
        && let Ok(rel) = path.strip_prefix(home_dir)
    {
        let rel_str = rel.to_string_lossy();
        if rel_str.is_empty() {
            return "~".to_string();
        }
        return format!("~/{rel_str}");
    }
    path.to_string_lossy().into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_sidebar_subtitle_by_platform_and_nix_presence() {
        assert_eq!(
            sidebar_subtitle(&HostCapabilities::nixos()),
            "NixOS · System Maintenance"
        );
        let mut arch_with_nix = HostCapabilities::linux(LinuxDistro::Arch);
        arch_with_nix.has_nix = true;
        assert_eq!(
            sidebar_subtitle(&arch_with_nix),
            "Arch Linux & Nix Maintenance"
        );

        let mut atomic = HostCapabilities::linux(LinuxDistro::Fedora);
        atomic.is_ostree = true;
        assert_eq!(
            sidebar_subtitle(&atomic),
            "Fedora Atomic · System Maintenance"
        );

        let mut mac_nix = HostCapabilities::macos();
        mac_nix.has_nix = true;
        assert_eq!(
            sidebar_subtitle(&mac_nix),
            "macOS & Nix · System Maintenance"
        );
    }

    #[test]
    fn shortens_home_prefix_to_tilde() {
        let home = Path::new("/home/alice");
        assert_eq!(
            shorten_home_path(Path::new("/home/alice/.cache/pip"), Some(home)),
            "~/.cache/pip"
        );
        assert_eq!(shorten_home_path(home, Some(home)), "~");
        assert_eq!(
            shorten_home_path(Path::new("/nix/var/nix/profiles/system-1-link"), Some(home)),
            "/nix/var/nix/profiles/system-1-link"
        );
        assert_eq!(
            shorten_home_path(Path::new("/var/log/journal"), None),
            "/var/log/journal"
        );
    }
}
