use super::os_release::{LinuxDistro, OsReleaseInfo};
use super::paths::HostPaths;
use super::resolve_nix_bin;
use crate::core::command::{CommandRunner, HostPlatform};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

/// Detected OS, Linux distribution, and cleaner tool availability on the host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostCapabilities {
    pub platform: HostPlatform,
    pub distro: Option<LinuxDistro>,
    pub pretty_os_name: Option<String>,
    pub is_ostree: bool,
    pub has_nix: bool,
    pub has_dnf: bool,
    pub has_rpm_ostree: bool,
    pub has_pacman: bool,
    pub has_paccache: bool,
    pub has_zypper: bool,
    pub has_snapper: bool,
    pub has_flatpak: bool,
    pub has_systemd_coredump: bool,
    pub has_homebrew: bool,
    pub has_xcode: bool,
    pub has_tmutil: bool,
}

impl HostCapabilities {
    fn has_profile_symlink(dir: &Path, prefix: &str) -> bool {
        if dir.as_os_str().is_empty() || !dir.is_dir() {
            return false;
        }
        if fs::symlink_metadata(dir.join(prefix)).is_ok() {
            return true;
        }
        let expected_prefix = format!("{prefix}-");
        fs::read_dir(dir)
            .ok()
            .into_iter()
            .flatten()
            .flatten()
            .any(|entry| {
                let name = entry.file_name();
                let name = name.to_string_lossy();
                name.starts_with(&expected_prefix) && name.ends_with("-link")
            })
    }

    fn detect_ostree(
        platform: HostPlatform,
        os_release: Option<&OsReleaseInfo>,
        paths: &HostPaths,
    ) -> bool {
        if platform != HostPlatform::Linux {
            return false;
        }
        let booted_marker =
            !paths.ostree_booted_path.as_os_str().is_empty() && paths.ostree_booted_path.exists();
        let ostree_variant = os_release
            .and_then(|info| info.variant_id.as_deref())
            .is_some_and(|v| {
                matches!(
                    v,
                    "silverblue" | "kinoite" | "sericea" | "onyx" | "iot" | "coreos"
                )
            });
        booted_marker || ostree_variant
    }

    fn detect_has_nix(runner: &dyn CommandRunner, paths: &HostPaths) -> bool {
        (!paths.nix_store_dir.as_os_str().is_empty() && paths.nix_store_dir.is_dir())
            || ["nix", "nix-env", "nix-collect-garbage"]
                .into_iter()
                .any(|bin| {
                    resolve_nix_bin(runner, &paths.home_dir, &paths.xdg_state_home, bin).is_some()
                })
            || Self::has_profile_symlink(&paths.system_profiles_dir, "system")
            || Self::has_profile_symlink(&paths.hm_profiles_dir, "home-manager")
    }

    fn detect_linux_tools(
        runner: &dyn CommandRunner,
        paths: &HostPaths,
    ) -> (bool, bool, bool, bool, bool, bool, bool, bool) {
        (
            runner.command_exists("dnf5")
                || runner.command_exists("dnf")
                || runner.command_exists("dnf4"),
            runner.command_exists("rpm-ostree"),
            runner.command_exists("pacman"),
            runner.command_exists("paccache"),
            runner.command_exists("zypper"),
            runner.command_exists("snapper"),
            runner.command_exists("flatpak"),
            runner.command_exists("coredumpctl")
                || (!paths.coredump_dir.as_os_str().is_empty() && paths.coredump_dir.is_dir()),
        )
    }

    fn detect_macos_tools(runner: &dyn CommandRunner, paths: &HostPaths) -> (bool, bool, bool) {
        (
            runner.command_exists("brew")
                || (!paths.homebrew_cache_dir.as_os_str().is_empty()
                    && paths.homebrew_cache_dir.is_dir()),
            (!paths.xcode_dir.as_os_str().is_empty() && paths.xcode_dir.is_dir())
                || runner.command_exists("xcrun"),
            runner.command_exists("tmutil"),
        )
    }

    /// Pure, deterministic capability detector testable offline with [`CommandRunner`].
    pub fn detect(
        platform: HostPlatform,
        os_release_content: Option<&str>,
        runner: &dyn CommandRunner,
        paths: &HostPaths,
    ) -> Self {
        let os_release = os_release_content.map(OsReleaseInfo::parse);
        let distro = (platform == HostPlatform::Linux).then(|| {
            os_release
                .as_ref()
                .map_or(LinuxDistro::Other, OsReleaseInfo::classify_distro)
        });
        let pretty_os_name = match platform {
            HostPlatform::Linux => os_release
                .as_ref()
                .and_then(|info| info.pretty_name.clone())
                .or_else(|| distro.map(|d| d.display_name().to_string())),
            HostPlatform::MacOs => Some("macOS".to_string()),
        };

        let (
            has_dnf,
            has_rpm_ostree,
            has_pacman,
            has_paccache,
            has_zypper,
            has_snapper,
            has_flatpak,
            has_systemd_coredump,
        ) = if platform == HostPlatform::Linux {
            Self::detect_linux_tools(runner, paths)
        } else {
            (false, false, false, false, false, false, false, false)
        };
        let (has_homebrew, has_xcode, has_tmutil) = if platform == HostPlatform::MacOs {
            Self::detect_macos_tools(runner, paths)
        } else {
            (false, false, false)
        };

        Self {
            platform,
            distro,
            pretty_os_name,
            is_ostree: Self::detect_ostree(platform, os_release.as_ref(), paths),
            has_nix: Self::detect_has_nix(runner, paths),
            has_dnf,
            has_rpm_ostree,
            has_pacman,
            has_paccache,
            has_zypper,
            has_snapper,
            has_flatpak,
            has_systemd_coredump,
            has_homebrew,
            has_xcode,
            has_tmutil,
        }
    }

    /// Probes the live host environment for platform, `/etc/os-release`, and cleaner binaries.
    pub fn from_host(runner: &dyn CommandRunner, paths: &HostPaths) -> Self {
        let platform = HostPlatform::current();
        let os_release_content = match platform {
            HostPlatform::Linux => fs::read_to_string("/etc/os-release")
                .or_else(|_| fs::read_to_string("/usr/lib/os-release"))
                .ok(),
            HostPlatform::MacOs => None,
        };
        Self::detect(platform, os_release_content.as_deref(), runner, paths)
    }

    /// Probes the live host environment using `$HOME` / `$XDG_STATE_HOME` (never fails if unset).
    pub fn from_host_env(runner: &dyn CommandRunner) -> Self {
        let platform = HostPlatform::current();
        let paths =
            HostPaths::from_host(platform).unwrap_or_else(|_| HostPaths::system_defaults(platform));
        Self::from_host(runner, &paths)
    }

    /// Constructs a baseline Linux capability preset for tests.
    pub fn linux(distro: LinuxDistro) -> Self {
        Self {
            platform: HostPlatform::Linux,
            distro: Some(distro),
            pretty_os_name: Some(distro.display_name().to_string()),
            is_ostree: false,
            has_nix: distro == LinuxDistro::NixOs,
            has_dnf: false,
            has_rpm_ostree: false,
            has_pacman: false,
            has_paccache: false,
            has_zypper: false,
            has_snapper: false,
            has_flatpak: false,
            has_systemd_coredump: false,
            has_homebrew: false,
            has_xcode: false,
            has_tmutil: false,
        }
    }

    /// Constructs a NixOS capability preset for tests.
    pub fn nixos() -> Self {
        Self::linux(LinuxDistro::NixOs)
    }

    /// Constructs a baseline macOS capability preset for tests.
    pub fn macos() -> Self {
        Self {
            platform: HostPlatform::MacOs,
            distro: None,
            pretty_os_name: Some("macOS".to_string()),
            is_ostree: false,
            has_nix: false,
            has_dnf: false,
            has_rpm_ostree: false,
            has_pacman: false,
            has_paccache: false,
            has_zypper: false,
            has_snapper: false,
            has_flatpak: false,
            has_systemd_coredump: false,
            has_homebrew: false,
            has_xcode: false,
            has_tmutil: false,
        }
    }

    /// Concise OS display string for CLI/GUI headers.
    pub fn display_os(&self) -> String {
        if let Some(pretty) = &self.pretty_os_name
            && !pretty.trim().is_empty()
        {
            return pretty.clone();
        }
        match (self.platform, self.distro) {
            (HostPlatform::MacOs, _) => "macOS".to_string(),
            (HostPlatform::Linux, Some(distro)) => distro.display_name().to_string(),
            (HostPlatform::Linux, None) => "Linux".to_string(),
        }
    }
}
