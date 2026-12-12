use crate::core::command::{CommandRunner, HostPlatform, resolve_nix_bin};
use serde::{Deserialize, Serialize};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

/// Linux distribution family classified from `/etc/os-release`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinuxDistro {
    NixOs,
    Fedora,
    Arch,
    OpenSuse,
    DebianUbuntu,
    Other,
}

impl LinuxDistro {
    /// Human-readable display label for the distribution family.
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::NixOs => "NixOS",
            Self::Fedora => "Fedora",
            Self::Arch => "Arch Linux",
            Self::OpenSuse => "openSUSE",
            Self::DebianUbuntu => "Debian / Ubuntu",
            Self::Other => "Linux",
        }
    }
}

/// Parsed fields from freedesktop `os-release` (`/etc/os-release` or `/usr/lib/os-release`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OsReleaseInfo {
    pub id: Option<String>,
    pub id_like: Vec<String>,
    pub variant_id: Option<String>,
    pub pretty_name: Option<String>,
}

impl OsReleaseInfo {
    fn unquote_and_unescape(raw: &str) -> String {
        let trimmed = raw.trim();
        if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
            let inner = &trimmed[1..trimmed.len() - 1];
            let mut out = String::with_capacity(inner.len());
            let mut chars = inner.chars();
            while let Some(ch) = chars.next() {
                if ch == '\\' {
                    if let Some(next) = chars.next() {
                        match next {
                            '"' | '\\' | '$' | '`' => out.push(next),
                            other => {
                                out.push('\\');
                                out.push(other);
                            }
                        }
                    } else {
                        out.push('\\');
                    }
                } else {
                    out.push(ch);
                }
            }
            out
        } else if trimmed.len() >= 2 && trimmed.starts_with('\'') && trimmed.ends_with('\'') {
            trimmed[1..trimmed.len() - 1].to_string()
        } else {
            trimmed.to_string()
        }
    }

    /// Parses freedesktop `os-release` text into [`OsReleaseInfo`].
    pub fn parse(content: &str) -> Self {
        let mut info = Self::default();

        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let Some((key, raw_val)) = trimmed.split_once('=') else {
                continue;
            };
            let key = key.trim();
            let val = Self::unquote_and_unescape(raw_val);
            if val.is_empty() {
                continue;
            }

            match key {
                "ID" => info.id = Some(val.to_ascii_lowercase()),
                "ID_LIKE" => {
                    info.id_like = val
                        .split_whitespace()
                        .map(|tok| tok.to_ascii_lowercase())
                        .collect();
                }
                "VARIANT_ID" => info.variant_id = Some(val.to_ascii_lowercase()),
                "PRETTY_NAME" => info.pretty_name = Some(val),
                _ => {}
            }
        }

        info
    }

    /// Classifies the host [`LinuxDistro`] from `ID` with `ID_LIKE` fallback.
    pub fn classify_distro(&self) -> LinuxDistro {
        if let Some(id) = self.id.as_deref() {
            match id {
                "nixos" => return LinuxDistro::NixOs,
                "fedora" | "rhel" | "centos" | "rocky" | "almalinux" | "nobara" | "bazzite"
                | "ultramarine" => return LinuxDistro::Fedora,
                "arch" | "cachyos" | "endeavouros" | "manjaro" | "garuda" | "artix" | "archarm" => {
                    return LinuxDistro::Arch;
                }
                "opensuse-tumbleweed"
                | "opensuse-slowroll"
                | "opensuse-leap"
                | "opensuse-microos"
                | "opensuse-aeon"
                | "opensuse-kalpa"
                | "opensuse"
                | "sles"
                | "sled" => return LinuxDistro::OpenSuse,
                "debian" | "ubuntu" | "pop" | "linuxmint" | "elementary" | "kali" | "raspbian" => {
                    return LinuxDistro::DebianUbuntu;
                }
                _ => {}
            }
        }

        for like in &self.id_like {
            match like.as_str() {
                "nixos" => return LinuxDistro::NixOs,
                "fedora" | "rhel" | "centos" => return LinuxDistro::Fedora,
                "arch" | "archlinux" => return LinuxDistro::Arch,
                "opensuse" | "suse" | "suse-linux" => return LinuxDistro::OpenSuse,
                "debian" | "ubuntu" => return LinuxDistro::DebianUbuntu,
                _ => {}
            }
        }

        LinuxDistro::Other
    }
}

/// Filesystem paths inspected by [`HostCapabilities::detect`], parameterized for hermetic tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityProbePaths {
    pub ostree_booted: PathBuf,
    pub coredump_dir: PathBuf,
    pub nix_store_dir: PathBuf,
    pub system_profiles_dir: PathBuf,
    pub hm_profiles_dir: PathBuf,
    pub home_dir: PathBuf,
    pub xdg_state_home: PathBuf,
    pub xcode_dir: PathBuf,
    pub homebrew_cache_dir: PathBuf,
}

impl CapabilityProbePaths {
    /// Returns standard host probe paths for the given platform and user directories.
    pub fn for_host(platform: HostPlatform, home_dir: PathBuf, xdg_state_home: PathBuf) -> Self {
        let hm_profiles_dir = xdg_state_home.join("nix/profiles");
        let xcode_dir = home_dir.join("Library/Developer/Xcode");
        let homebrew_cache_dir = home_dir.join("Library/Caches/Homebrew");

        match platform {
            HostPlatform::Linux => Self {
                ostree_booted: PathBuf::from("/run/ostree-booted"),
                coredump_dir: PathBuf::from("/var/lib/systemd/coredump"),
                nix_store_dir: PathBuf::from("/nix/store"),
                system_profiles_dir: PathBuf::from("/nix/var/nix/profiles"),
                hm_profiles_dir,
                home_dir,
                xdg_state_home,
                xcode_dir,
                homebrew_cache_dir,
            },
            HostPlatform::MacOs => Self {
                ostree_booted: PathBuf::new(),
                coredump_dir: PathBuf::new(),
                nix_store_dir: PathBuf::from("/nix/store"),
                system_profiles_dir: PathBuf::from("/nix/var/nix/profiles"),
                hm_profiles_dir,
                home_dir,
                xdg_state_home,
                xcode_dir,
                homebrew_cache_dir,
            },
        }
    }

    /// Returns hermetic test probe paths rooted under `home_dir`.
    pub fn for_home(platform: HostPlatform, home_dir: PathBuf) -> Self {
        let xdg_state_home = home_dir.join(".local/state");
        Self {
            ostree_booted: match platform {
                HostPlatform::Linux => home_dir.join("run/ostree-booted"),
                HostPlatform::MacOs => PathBuf::new(),
            },
            coredump_dir: match platform {
                HostPlatform::Linux => home_dir.join("var_lib_systemd_coredump"),
                HostPlatform::MacOs => PathBuf::new(),
            },
            nix_store_dir: home_dir.join("nix_store"),
            system_profiles_dir: home_dir.join("sys_profiles"),
            hm_profiles_dir: xdg_state_home.join("nix/profiles"),
            xcode_dir: home_dir.join("Library/Developer/Xcode"),
            homebrew_cache_dir: home_dir.join("Library/Caches/Homebrew"),
            home_dir,
            xdg_state_home,
        }
    }
}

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

    /// Pure, deterministic capability detector testable offline with [`CommandRunner`].
    pub fn detect(
        platform: HostPlatform,
        os_release_content: Option<&str>,
        runner: &dyn CommandRunner,
        probes: &CapabilityProbePaths,
    ) -> Self {
        let os_release = os_release_content.map(OsReleaseInfo::parse);
        let distro = match platform {
            HostPlatform::Linux => Some(
                os_release
                    .as_ref()
                    .map_or(LinuxDistro::Other, OsReleaseInfo::classify_distro),
            ),
            HostPlatform::MacOs => None,
        };
        let pretty_os_name = match platform {
            HostPlatform::Linux => os_release
                .as_ref()
                .and_then(|info| info.pretty_name.clone())
                .or_else(|| distro.map(|d| d.display_name().to_string())),
            HostPlatform::MacOs => Some("macOS".to_string()),
        };

        let is_ostree = platform == HostPlatform::Linux
            && ((!probes.ostree_booted.as_os_str().is_empty() && probes.ostree_booted.exists())
                || os_release
                    .as_ref()
                    .and_then(|info| info.variant_id.as_deref())
                    .is_some_and(|v| {
                        matches!(
                            v,
                            "silverblue" | "kinoite" | "sericea" | "onyx" | "iot" | "coreos"
                        )
                    }));

        let has_nix = (!probes.nix_store_dir.as_os_str().is_empty()
            && probes.nix_store_dir.is_dir())
            || resolve_nix_bin(runner, &probes.home_dir, &probes.xdg_state_home, "nix").is_some()
            || resolve_nix_bin(runner, &probes.home_dir, &probes.xdg_state_home, "nix-env")
                .is_some()
            || resolve_nix_bin(
                runner,
                &probes.home_dir,
                &probes.xdg_state_home,
                "nix-collect-garbage",
            )
            .is_some()
            || Self::has_profile_symlink(&probes.system_profiles_dir, "system")
            || Self::has_profile_symlink(&probes.hm_profiles_dir, "home-manager");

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
                    || (!probes.coredump_dir.as_os_str().is_empty()
                        && probes.coredump_dir.is_dir()),
            )
        } else {
            (false, false, false, false, false, false, false, false)
        };

        let (has_homebrew, has_xcode, has_tmutil) = if platform == HostPlatform::MacOs {
            (
                runner.command_exists("brew")
                    || (!probes.homebrew_cache_dir.as_os_str().is_empty()
                        && probes.homebrew_cache_dir.is_dir()),
                (!probes.xcode_dir.as_os_str().is_empty() && probes.xcode_dir.is_dir())
                    || runner.command_exists("xcrun"),
                runner.command_exists("tmutil"),
            )
        } else {
            (false, false, false)
        };

        Self {
            platform,
            distro,
            pretty_os_name,
            is_ostree,
            has_nix,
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
    pub fn from_host(runner: &dyn CommandRunner, home_dir: &Path, xdg_state_home: &Path) -> Self {
        let platform = HostPlatform::current();
        let os_release_content = match platform {
            HostPlatform::Linux => fs::read_to_string("/etc/os-release")
                .or_else(|_| fs::read_to_string("/usr/lib/os-release"))
                .ok(),
            HostPlatform::MacOs => None,
        };
        let probes = CapabilityProbePaths::for_host(
            platform,
            home_dir.to_path_buf(),
            xdg_state_home.to_path_buf(),
        );
        Self::detect(platform, os_release_content.as_deref(), runner, &probes)
    }

    /// Probes the live host environment using `$HOME` / `$XDG_STATE_HOME` (never fails if unset).
    pub fn from_host_env(runner: &dyn CommandRunner) -> Self {
        let home_dir = env::var_os("HOME")
            .map(PathBuf::from)
            .filter(|p| !p.as_os_str().is_empty() && p.is_absolute())
            .unwrap_or_else(|| PathBuf::from("/"));
        let xdg_state_home = env::var_os("XDG_STATE_HOME")
            .map(PathBuf::from)
            .filter(|p| !p.as_os_str().is_empty() && p.is_absolute())
            .unwrap_or_else(|| home_dir.join(".local/state"));
        Self::from_host(runner, &home_dir, &xdg_state_home)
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

    /// Dynamic sidebar subtitle shown in the Iced GUI.
    pub fn sidebar_subtitle(&self) -> String {
        let base = match (self.platform, self.distro) {
            (HostPlatform::MacOs, _) => {
                if self.has_nix {
                    "macOS & Nix"
                } else {
                    "macOS"
                }
            }
            (HostPlatform::Linux, Some(LinuxDistro::NixOs)) => "NixOS",
            (HostPlatform::Linux, Some(LinuxDistro::Fedora)) => {
                if self.is_ostree {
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
        if self.has_nix
            && self.distro != Some(LinuxDistro::NixOs)
            && self.platform != HostPlatform::MacOs
        {
            format!("{base} & Nix Maintenance")
        } else {
            format!("{base} · System Maintenance")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::command::MockCommandRunner;
    use std::os::unix::fs::symlink;

    #[test]
    fn parses_os_release_with_comments_quotes_and_escapes() {
        let raw = r#"
# Comment line
NAME="Fedora Linux"
ID=fedora
VERSION_ID=41
VARIANT_ID="silverblue"
PRETTY_NAME="Fedora Linux 41 (Silverblue \"Rawhide\" \\ \$test)"
ID_LIKE='rhel fedora'
EMPTY=
"#;
        let parsed = OsReleaseInfo::parse(raw);
        assert_eq!(parsed.id.as_deref(), Some("fedora"));
        assert_eq!(parsed.id_like, vec!["rhel", "fedora"]);
        assert_eq!(parsed.variant_id.as_deref(), Some("silverblue"));
        assert_eq!(
            parsed.pretty_name.as_deref(),
            Some(r#"Fedora Linux 41 (Silverblue "Rawhide" \ $test)"#)
        );
    }

    #[test]
    fn classifies_primary_distros_and_id_like_derivatives() {
        assert_eq!(
            OsReleaseInfo::parse("ID=nixos").classify_distro(),
            LinuxDistro::NixOs
        );
        assert_eq!(
            OsReleaseInfo::parse("ID=fedora").classify_distro(),
            LinuxDistro::Fedora
        );
        assert_eq!(
            OsReleaseInfo::parse("ID=bazzite\nID_LIKE=fedora").classify_distro(),
            LinuxDistro::Fedora
        );
        assert_eq!(
            OsReleaseInfo::parse("ID=custom-rpm\nID_LIKE=\"rhel centos\"").classify_distro(),
            LinuxDistro::Fedora
        );
        assert_eq!(
            OsReleaseInfo::parse("ID=arch").classify_distro(),
            LinuxDistro::Arch
        );
        assert_eq!(
            OsReleaseInfo::parse("ID=cachyos\nID_LIKE=arch").classify_distro(),
            LinuxDistro::Arch
        );
        assert_eq!(
            OsReleaseInfo::parse("ID=endeavouros").classify_distro(),
            LinuxDistro::Arch
        );
        assert_eq!(
            OsReleaseInfo::parse("ID=\"opensuse-tumbleweed\"\nID_LIKE=\"opensuse suse\"")
                .classify_distro(),
            LinuxDistro::OpenSuse
        );
        assert_eq!(
            OsReleaseInfo::parse("ID=custom-suse\nID_LIKE=suse").classify_distro(),
            LinuxDistro::OpenSuse
        );
        assert_eq!(
            OsReleaseInfo::parse("ID=ubuntu\nID_LIKE=debian").classify_distro(),
            LinuxDistro::DebianUbuntu
        );
        assert_eq!(
            OsReleaseInfo::parse("ID=alpine").classify_distro(),
            LinuxDistro::Other
        );
        assert_eq!(
            OsReleaseInfo::parse("").classify_distro(),
            LinuxDistro::Other
        );
    }

    #[test]
    fn detects_capabilities_across_nixos_fedora_silverblue_arch_tumbleweed_and_macos() {
        let dir = tempfile::tempdir().expect("tempdir");

        // 1. Fedora Silverblue with Flatpak + systemd coredumps + ostree-booted
        let sb_home = dir.path().join("silverblue");
        let sb_probes = CapabilityProbePaths::for_home(HostPlatform::Linux, sb_home);
        fs::create_dir_all(sb_probes.ostree_booted.parent().unwrap()).unwrap();
        fs::write(&sb_probes.ostree_booted, b"").unwrap();
        fs::create_dir_all(&sb_probes.coredump_dir).unwrap();
        let sb_runner = MockCommandRunner::new().with_available_all(["rpm-ostree", "flatpak"]);
        let sb_caps = HostCapabilities::detect(
            HostPlatform::Linux,
            Some("ID=fedora\nVARIANT_ID=silverblue\nPRETTY_NAME=\"Fedora Linux 41 (Silverblue)\""),
            &sb_runner,
            &sb_probes,
        );
        assert_eq!(sb_caps.distro, Some(LinuxDistro::Fedora));
        assert!(sb_caps.is_ostree);
        assert!(sb_caps.has_rpm_ostree);
        assert!(sb_caps.has_flatpak);
        assert!(sb_caps.has_systemd_coredump);
        assert!(!sb_caps.has_nix);
        assert!(!sb_caps.has_homebrew);
        assert!(!sb_caps.has_xcode);

        // 2. Fedora Workstation (DNF5)
        let fed_home = dir.path().join("fedora");
        let fed_probes = CapabilityProbePaths::for_home(HostPlatform::Linux, fed_home);
        let fed_runner = MockCommandRunner::new().with_available_all(["dnf5", "coredumpctl"]);
        let fed_caps = HostCapabilities::detect(
            HostPlatform::Linux,
            Some("ID=fedora\nPRETTY_NAME=\"Fedora Linux 41 (Workstation Edition)\""),
            &fed_runner,
            &fed_probes,
        );
        assert_eq!(fed_caps.distro, Some(LinuxDistro::Fedora));
        assert!(!fed_caps.is_ostree);
        assert!(fed_caps.has_dnf);
        assert!(fed_caps.has_systemd_coredump);
        assert!(!fed_caps.has_pacman);

        // 3. Arch Linux with pacman, paccache, and standalone Nix
        let arch_home = dir.path().join("arch");
        let arch_probes = CapabilityProbePaths::for_home(HostPlatform::Linux, arch_home);
        fs::create_dir_all(&arch_probes.hm_profiles_dir).unwrap();
        symlink(
            "/nix/store/1111-hm",
            arch_probes.hm_profiles_dir.join("home-manager"),
        )
        .unwrap();
        let arch_runner =
            MockCommandRunner::new().with_available_all(["pacman", "paccache", "coredumpctl"]);
        let arch_caps = HostCapabilities::detect(
            HostPlatform::Linux,
            Some("ID=arch\nPRETTY_NAME=\"Arch Linux\""),
            &arch_runner,
            &arch_probes,
        );
        assert_eq!(arch_caps.distro, Some(LinuxDistro::Arch));
        assert!(arch_caps.has_pacman);
        assert!(arch_caps.has_paccache);
        assert!(arch_caps.has_nix);

        // 4. openSUSE Tumbleweed with zypper + snapper
        let suse_home = dir.path().join("tumbleweed");
        let suse_probes = CapabilityProbePaths::for_home(HostPlatform::Linux, suse_home);
        let suse_runner = MockCommandRunner::new().with_available_all(["zypper", "snapper"]);
        let suse_caps = HostCapabilities::detect(
            HostPlatform::Linux,
            Some("ID=\"opensuse-tumbleweed\"\nID_LIKE=\"opensuse suse\""),
            &suse_runner,
            &suse_probes,
        );
        assert_eq!(suse_caps.distro, Some(LinuxDistro::OpenSuse));
        assert!(suse_caps.has_zypper);
        assert!(suse_caps.has_snapper);
        assert!(!suse_caps.has_dnf);

        // 5. macOS gates Linux tools off and detects Homebrew/Xcode/tmutil
        let mac_home = dir.path().join("macos");
        let mac_probes = CapabilityProbePaths::for_home(HostPlatform::MacOs, mac_home);
        fs::create_dir_all(&mac_probes.xcode_dir).unwrap();
        let mac_runner = MockCommandRunner::new()
            .with_available_all(["brew", "tmutil", "dnf", "pacman", "flatpak"]);
        let mac_caps =
            HostCapabilities::detect(HostPlatform::MacOs, None, &mac_runner, &mac_probes);
        assert_eq!(mac_caps.platform, HostPlatform::MacOs);
        assert_eq!(mac_caps.distro, None);
        assert!(mac_caps.has_homebrew);
        assert!(mac_caps.has_xcode);
        assert!(mac_caps.has_tmutil);
        assert!(!mac_caps.has_dnf);
        assert!(!mac_caps.has_pacman);
        assert!(!mac_caps.has_flatpak);
        assert!(!mac_caps.has_systemd_coredump);
    }
}
