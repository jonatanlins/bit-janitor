use crate::core::command::{CommandRunner, HostPlatform};
use crate::core::error::{CleanerError, Result};
use crate::core::safety::{assert_safe_user_clean_dir, canonical_or_normalized};
use serde::{Deserialize, Serialize};
use std::env;
use std::ffi::OsStr;
use std::fs;
use std::path::{Component, Path, PathBuf};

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

/// Unified filesystem path layout shared by [`HostCapabilities::detect`] and [`crate::core::types::ScanContext`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostPaths {
    pub home_dir: PathBuf,
    pub xdg_cache_home: PathBuf,
    pub xdg_data_home: PathBuf,
    pub xdg_state_home: PathBuf,
    pub system_profiles_dir: PathBuf,
    pub hm_profiles_dir: PathBuf,
    pub legacy_hm_profiles_dir: Option<PathBuf>,
    pub nix_store_dir: PathBuf,
    pub nix_daemon_socket: PathBuf,
    pub booted_system_path: PathBuf,
    pub switch_to_configuration_bin: PathBuf,
    pub ostree_booted_path: PathBuf,
    pub dnf4_cache_dir: PathBuf,
    pub dnf5_cache_dir: PathBuf,
    pub rpm_ostree_cache_dir: PathBuf,
    pub pacman_cache_dir: PathBuf,
    pub zypper_cache_dir: PathBuf,
    pub coredump_dir: PathBuf,
    pub xcode_dir: PathBuf,
    pub homebrew_cache_dir: PathBuf,
    pub cargo_home: PathBuf,
    pub go_path: PathBuf,
    pub go_cache: PathBuf,
    pub npm_cache: Option<PathBuf>,
    pub tmp_dirs: Vec<PathBuf>,
}

impl HostPaths {
    fn has_parent_dir_component(path: &Path) -> bool {
        path.components()
            .any(|comp| matches!(comp, Component::ParentDir))
    }

    /// Resolves an optional absolute directory path from an environment value, rejecting
    /// empty strings, relative paths, and `..` parent traversal segments.
    pub fn resolve_optional_abs_dir(raw: Option<&OsStr>) -> Option<PathBuf> {
        raw.map(PathBuf::from).filter(|p| {
            !p.as_os_str().is_empty() && p.is_absolute() && !Self::has_parent_dir_component(p)
        })
    }

    /// Resolves an XDG base directory path from an optional environment value.
    pub fn resolve_xdg_dir(raw: Option<&OsStr>, home: &Path, fallback_rel: &str) -> PathBuf {
        Self::resolve_optional_abs_dir(raw).unwrap_or_else(|| home.join(fallback_rel))
    }

    /// Resolves `$GOPATH`, taking the first valid absolute entry from a path-list string.
    pub fn resolve_gopath(raw: Option<&OsStr>, home: &Path) -> PathBuf {
        raw.and_then(|val| {
            env::split_paths(val).find(|p| {
                !p.as_os_str().is_empty() && p.is_absolute() && !Self::has_parent_dir_component(p)
            })
        })
        .unwrap_or_else(|| home.join("go"))
    }

    /// Resolves `$GOCACHE`, rejecting sentinel values such as `off` or relative paths.
    pub fn resolve_gocache(raw: Option<&OsStr>, xdg_cache_home: &Path) -> PathBuf {
        Self::resolve_gocache_for_platform(raw, xdg_cache_home, xdg_cache_home, HostPlatform::Linux)
    }

    /// Resolves `$GOCACHE` with platform-appropriate defaults (`~/Library/Caches/go-build` on
    /// macOS, `$XDG_CACHE_HOME/go-build` on Linux).
    pub fn resolve_gocache_for_platform(
        raw: Option<&OsStr>,
        home: &Path,
        xdg_cache_home: &Path,
        platform: HostPlatform,
    ) -> PathBuf {
        Self::resolve_optional_abs_dir(raw).unwrap_or_else(|| match platform {
            HostPlatform::MacOs => home.join("Library/Caches/go-build"),
            HostPlatform::Linux => xdg_cache_home.join("go-build"),
        })
    }

    /// Resolves candidate temporary directories for `system_temp`, appending validated macOS `$TMPDIR`
    /// and deduplicating canonical equivalents (such as `/tmp` vs `/private/tmp`).
    pub fn resolve_tmp_dirs(
        platform: HostPlatform,
        tmpdir_env: Option<&OsStr>,
        home: &Path,
    ) -> Vec<PathBuf> {
        let mut candidates = vec![PathBuf::from("/tmp"), PathBuf::from("/var/tmp")];

        if platform == HostPlatform::MacOs
            && let Some(raw_tmp) = Self::resolve_optional_abs_dir(tmpdir_env)
        {
            let normalized: PathBuf = raw_tmp.components().collect();
            if assert_safe_user_clean_dir(&normalized, home).is_ok() {
                candidates.push(normalized);
            }
        }

        let mut deduped = Vec::with_capacity(candidates.len());
        let mut seen_canonical = Vec::with_capacity(candidates.len());
        for cand in candidates {
            let canon = canonical_or_normalized(&cand);
            if !seen_canonical.contains(&canon) {
                seen_canonical.push(canon);
                deduped.push(cand);
            }
        }
        deduped
    }

    /// Validates a `$USER` environment value as a single safe path component.
    pub fn resolve_safe_username(raw: Option<&str>) -> Option<String> {
        raw.map(str::trim)
            .filter(|u| {
                !u.is_empty() && !u.contains('/') && !u.contains('\0') && *u != "." && *u != ".."
            })
            .map(str::to_string)
    }

    fn linux_system_probe_paths(platform: HostPlatform) -> (PathBuf, PathBuf, PathBuf, PathBuf) {
        match platform {
            HostPlatform::Linux => (
                PathBuf::from("/run/booted-system"),
                PathBuf::from("/run/current-system/bin/switch-to-configuration"),
                PathBuf::from("/run/ostree-booted"),
                PathBuf::from("/var/lib/systemd/coredump"),
            ),
            HostPlatform::MacOs => (
                PathBuf::new(),
                PathBuf::new(),
                PathBuf::new(),
                PathBuf::new(),
            ),
        }
    }

    /// Resolves standard host paths from the live environment.
    pub fn from_host(platform: HostPlatform) -> Result<Self> {
        let home =
            Self::resolve_optional_abs_dir(env::var_os("HOME").as_deref()).ok_or_else(|| {
                CleanerError::InvalidConfig(
                    "HOME environment variable is not set, is relative, or contains `..`"
                        .to_string(),
                )
            })?;

        let xdg_cache_home =
            Self::resolve_xdg_dir(env::var_os("XDG_CACHE_HOME").as_deref(), &home, ".cache");
        let xdg_data_home = Self::resolve_xdg_dir(
            env::var_os("XDG_DATA_HOME").as_deref(),
            &home,
            ".local/share",
        );
        let xdg_state_home = Self::resolve_xdg_dir(
            env::var_os("XDG_STATE_HOME").as_deref(),
            &home,
            ".local/state",
        );
        let legacy_hm_profiles_dir = Self::resolve_safe_username(env::var("USER").ok().as_deref())
            .map(|user| PathBuf::from("/nix/var/nix/profiles/per-user").join(user));
        let go_cache = Self::resolve_gocache_for_platform(
            env::var_os("GOCACHE").as_deref(),
            &home,
            &xdg_cache_home,
            platform,
        );
        let npm_cache = Self::resolve_optional_abs_dir(env::var_os("NPM_CONFIG_CACHE").as_deref())
            .or_else(|| Self::resolve_optional_abs_dir(env::var_os("npm_config_cache").as_deref()));

        let mut paths = Self::system_defaults(platform);
        paths.xcode_dir = home.join("Library/Developer/Xcode");
        paths.homebrew_cache_dir = home.join("Library/Caches/Homebrew");
        paths.hm_profiles_dir = xdg_state_home.join("nix/profiles");
        paths.legacy_hm_profiles_dir = legacy_hm_profiles_dir;
        paths.cargo_home =
            Self::resolve_xdg_dir(env::var_os("CARGO_HOME").as_deref(), &home, ".cargo");
        paths.go_path = Self::resolve_gopath(env::var_os("GOPATH").as_deref(), &home);
        paths.go_cache = go_cache;
        paths.npm_cache = npm_cache;
        paths.tmp_dirs = Self::resolve_tmp_dirs(platform, env::var_os("TMPDIR").as_deref(), &home);
        paths.home_dir = home;
        paths.xdg_cache_home = xdg_cache_home;
        paths.xdg_data_home = xdg_data_home;
        paths.xdg_state_home = xdg_state_home;
        Ok(paths)
    }

    /// Fallback system paths when `$HOME` is unset, preserving real system probe paths
    /// (`/nix/store`, `/nix/var/nix/profiles`, `/var/lib/systemd/coredump`, `/run/ostree-booted`)
    /// so host capability detection stays accurate.
    pub(crate) fn system_defaults(platform: HostPlatform) -> Self {
        let (booted_system_path, switch_to_configuration_bin, ostree_booted_path, coredump_dir) =
            Self::linux_system_probe_paths(platform);

        Self {
            home_dir: PathBuf::new(),
            xdg_cache_home: PathBuf::new(),
            xdg_data_home: PathBuf::new(),
            xdg_state_home: PathBuf::new(),
            system_profiles_dir: PathBuf::from("/nix/var/nix/profiles"),
            hm_profiles_dir: PathBuf::new(),
            legacy_hm_profiles_dir: None,
            nix_store_dir: PathBuf::from("/nix/store"),
            nix_daemon_socket: PathBuf::from("/nix/var/nix/daemon-socket/socket"),
            booted_system_path,
            switch_to_configuration_bin,
            ostree_booted_path,
            dnf4_cache_dir: PathBuf::from("/var/cache/dnf"),
            dnf5_cache_dir: PathBuf::from("/var/cache/libdnf5"),
            rpm_ostree_cache_dir: PathBuf::from("/var/cache/rpm-ostree"),
            pacman_cache_dir: PathBuf::from("/var/cache/pacman/pkg"),
            zypper_cache_dir: PathBuf::from("/var/cache/zypp"),
            coredump_dir,
            xcode_dir: PathBuf::new(),
            homebrew_cache_dir: PathBuf::new(),
            cargo_home: PathBuf::new(),
            go_path: PathBuf::new(),
            go_cache: PathBuf::new(),
            npm_cache: None,
            tmp_dirs: vec![PathBuf::from("/tmp"), PathBuf::from("/var/tmp")],
        }
    }

    /// Constructs hermetic test paths rooted under `home_dir`.
    pub fn for_home(platform: HostPlatform, home_dir: PathBuf) -> Self {
        let xdg_cache_home = home_dir.join(".cache");
        let xdg_data_home = home_dir.join(".local/share");
        let xdg_state_home = home_dir.join(".local/state");
        let hm_profiles_dir = xdg_state_home.join("nix/profiles");
        let go_cache = match platform {
            HostPlatform::Linux => xdg_cache_home.join("go-build"),
            HostPlatform::MacOs => home_dir.join("Library/Caches/go-build"),
        };

        Self {
            ostree_booted_path: match platform {
                HostPlatform::Linux => home_dir.join("run/ostree-booted"),
                HostPlatform::MacOs => PathBuf::new(),
            },
            coredump_dir: match platform {
                HostPlatform::Linux => home_dir.join("var_lib_systemd_coredump"),
                HostPlatform::MacOs => PathBuf::new(),
            },
            booted_system_path: PathBuf::new(),
            switch_to_configuration_bin: match platform {
                HostPlatform::Linux => home_dir.join("switch-to-configuration"),
                HostPlatform::MacOs => PathBuf::new(),
            },
            xcode_dir: home_dir.join("Library/Developer/Xcode"),
            homebrew_cache_dir: home_dir.join("Library/Caches/Homebrew"),
            system_profiles_dir: home_dir.join("sys_profiles"),
            hm_profiles_dir,
            legacy_hm_profiles_dir: None,
            nix_store_dir: home_dir.join("nix_store"),
            nix_daemon_socket: home_dir.join("nix_daemon_socket"),
            dnf4_cache_dir: home_dir.join("var_cache_dnf"),
            dnf5_cache_dir: home_dir.join("var_cache_libdnf5"),
            rpm_ostree_cache_dir: home_dir.join("var_cache_rpm_ostree"),
            pacman_cache_dir: home_dir.join("var_cache_pacman_pkg"),
            zypper_cache_dir: home_dir.join("var_cache_zypp"),
            cargo_home: home_dir.join(".cargo"),
            go_path: home_dir.join("go"),
            go_cache,
            npm_cache: None,
            tmp_dirs: Vec::new(),
            home_dir,
            xdg_cache_home,
            xdg_data_home,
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
        let sb_paths = HostPaths::for_home(HostPlatform::Linux, sb_home);
        fs::create_dir_all(sb_paths.ostree_booted_path.parent().unwrap()).unwrap();
        fs::write(&sb_paths.ostree_booted_path, b"").unwrap();
        fs::create_dir_all(&sb_paths.coredump_dir).unwrap();
        let sb_runner = MockCommandRunner::new().with_available_all(["rpm-ostree", "flatpak"]);
        let sb_caps = HostCapabilities::detect(
            HostPlatform::Linux,
            Some("ID=fedora\nVARIANT_ID=silverblue\nPRETTY_NAME=\"Fedora Linux 41 (Silverblue)\""),
            &sb_runner,
            &sb_paths,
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
        let fed_paths = HostPaths::for_home(HostPlatform::Linux, fed_home);
        let fed_runner = MockCommandRunner::new().with_available_all(["dnf5", "coredumpctl"]);
        let fed_caps = HostCapabilities::detect(
            HostPlatform::Linux,
            Some("ID=fedora\nPRETTY_NAME=\"Fedora Linux 41 (Workstation Edition)\""),
            &fed_runner,
            &fed_paths,
        );
        assert_eq!(fed_caps.distro, Some(LinuxDistro::Fedora));
        assert!(!fed_caps.is_ostree);
        assert!(fed_caps.has_dnf);
        assert!(fed_caps.has_systemd_coredump);
        assert!(!fed_caps.has_pacman);

        // 3. Arch Linux with pacman, paccache, and standalone Nix
        let arch_home = dir.path().join("arch");
        let arch_paths = HostPaths::for_home(HostPlatform::Linux, arch_home);
        fs::create_dir_all(&arch_paths.hm_profiles_dir).unwrap();
        symlink(
            "/nix/store/1111-hm",
            arch_paths.hm_profiles_dir.join("home-manager"),
        )
        .unwrap();
        let arch_runner =
            MockCommandRunner::new().with_available_all(["pacman", "paccache", "coredumpctl"]);
        let arch_caps = HostCapabilities::detect(
            HostPlatform::Linux,
            Some("ID=arch\nPRETTY_NAME=\"Arch Linux\""),
            &arch_runner,
            &arch_paths,
        );
        assert_eq!(arch_caps.distro, Some(LinuxDistro::Arch));
        assert!(arch_caps.has_pacman);
        assert!(arch_caps.has_paccache);
        assert!(arch_caps.has_nix);

        // 4. openSUSE Tumbleweed with zypper + snapper
        let suse_home = dir.path().join("tumbleweed");
        let suse_paths = HostPaths::for_home(HostPlatform::Linux, suse_home);
        let suse_runner = MockCommandRunner::new().with_available_all(["zypper", "snapper"]);
        let suse_caps = HostCapabilities::detect(
            HostPlatform::Linux,
            Some("ID=\"opensuse-tumbleweed\"\nID_LIKE=\"opensuse suse\""),
            &suse_runner,
            &suse_paths,
        );
        assert_eq!(suse_caps.distro, Some(LinuxDistro::OpenSuse));
        assert!(suse_caps.has_zypper);
        assert!(suse_caps.has_snapper);
        assert!(!suse_caps.has_dnf);

        // 5. macOS gates Linux tools off and detects Homebrew/Xcode/tmutil
        let mac_home = dir.path().join("macos");
        let mac_paths = HostPaths::for_home(HostPlatform::MacOs, mac_home);
        fs::create_dir_all(&mac_paths.xcode_dir).unwrap();
        let mac_runner = MockCommandRunner::new()
            .with_available_all(["brew", "tmutil", "dnf", "pacman", "flatpak"]);
        let mac_caps = HostCapabilities::detect(HostPlatform::MacOs, None, &mac_runner, &mac_paths);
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

    #[test]
    fn resolves_xdg_dirs_per_spec() {
        let home = Path::new("/home/alice");

        assert_eq!(
            HostPaths::resolve_xdg_dir(Some(OsStr::new("/custom/cache")), home, ".cache"),
            PathBuf::from("/custom/cache")
        );
        assert_eq!(
            HostPaths::resolve_xdg_dir(Some(OsStr::new("relative/cache")), home, ".cache"),
            home.join(".cache")
        );
        assert_eq!(
            HostPaths::resolve_xdg_dir(Some(OsStr::new("")), home, ".cache"),
            home.join(".cache")
        );
        assert_eq!(
            HostPaths::resolve_xdg_dir(None, home, ".local/share"),
            home.join(".local/share")
        );
        assert_eq!(
            HostPaths::resolve_xdg_dir(Some(OsStr::new("/tmp/../etc")), home, ".cache"),
            home.join(".cache")
        );
    }

    #[test]
    fn resolves_xdg_and_toolchain_env_dirs_with_safe_fallbacks() {
        let home = Path::new("/home/alice");
        let xdg_cache = Path::new("/fast-ssd/cache");

        assert_eq!(
            HostPaths::resolve_xdg_dir(Some(OsStr::new("/var/tmp/state")), home, ".local/state"),
            PathBuf::from("/var/tmp/state")
        );
        assert_eq!(
            HostPaths::resolve_xdg_dir(Some(OsStr::new("/opt/cargo")), home, ".cargo"),
            PathBuf::from("/opt/cargo")
        );
        assert_eq!(
            HostPaths::resolve_xdg_dir(None, home, ".cargo"),
            home.join(".cargo")
        );

        assert_eq!(
            HostPaths::resolve_gopath(Some(OsStr::new("/work/go")), home),
            PathBuf::from("/work/go")
        );
        assert_eq!(
            HostPaths::resolve_gopath(Some(OsStr::new("rel:/first/go:/second/go")), home),
            PathBuf::from("/first/go")
        );
        assert_eq!(
            HostPaths::resolve_gopath(Some(OsStr::new("relative/go:/../traversal")), home),
            home.join("go")
        );
        assert_eq!(
            HostPaths::resolve_gopath(Some(OsStr::new("")), home),
            home.join("go")
        );
        assert_eq!(HostPaths::resolve_gopath(None, home), home.join("go"));

        assert_eq!(
            HostPaths::resolve_gocache(Some(OsStr::new("/fast/go-build")), xdg_cache),
            PathBuf::from("/fast/go-build")
        );
        assert_eq!(
            HostPaths::resolve_gocache(Some(OsStr::new("off")), xdg_cache),
            xdg_cache.join("go-build")
        );
        assert_eq!(
            HostPaths::resolve_gocache(Some(OsStr::new("/tmp/../go")), xdg_cache),
            xdg_cache.join("go-build")
        );
        assert_eq!(
            HostPaths::resolve_gocache(None, xdg_cache),
            xdg_cache.join("go-build")
        );

        assert_eq!(
            HostPaths::resolve_optional_abs_dir(Some(OsStr::new("/tmp/npm-cache"))),
            Some(PathBuf::from("/tmp/npm-cache"))
        );
        assert_eq!(
            HostPaths::resolve_optional_abs_dir(Some(OsStr::new("relative-npm"))),
            None
        );
        assert_eq!(
            HostPaths::resolve_optional_abs_dir(Some(OsStr::new("/tmp/../npm"))),
            None
        );
        assert_eq!(HostPaths::resolve_optional_abs_dir(None), None);
    }

    #[test]
    fn resolves_macos_gocache_and_tmp_dirs_safely() {
        let mac_home = Path::new("/Users/alice");
        let xdg_cache = Path::new("/Users/alice/.cache");

        assert_eq!(
            HostPaths::resolve_gocache_for_platform(None, mac_home, xdg_cache, HostPlatform::MacOs),
            PathBuf::from("/Users/alice/Library/Caches/go-build")
        );
        assert_eq!(
            HostPaths::resolve_gocache_for_platform(
                Some(OsStr::new("/fast/go-build")),
                mac_home,
                xdg_cache,
                HostPlatform::MacOs
            ),
            PathBuf::from("/fast/go-build")
        );
        assert_eq!(
            HostPaths::resolve_gocache_for_platform(None, mac_home, xdg_cache, HostPlatform::Linux),
            PathBuf::from("/Users/alice/.cache/go-build")
        );

        let dirs = HostPaths::resolve_tmp_dirs(
            HostPlatform::MacOs,
            Some(OsStr::new("/var/folders/ab/cdef/T/")),
            mac_home,
        );
        assert_eq!(
            dirs,
            vec![
                PathBuf::from("/tmp"),
                PathBuf::from("/var/tmp"),
                PathBuf::from("/var/folders/ab/cdef/T"),
            ]
        );

        let dedup_tmp =
            HostPaths::resolve_tmp_dirs(HostPlatform::MacOs, Some(OsStr::new("/tmp/")), mac_home);
        assert_eq!(
            dedup_tmp,
            vec![PathBuf::from("/tmp"), PathBuf::from("/var/tmp")]
        );

        for unsafe_tmp in ["/", "/Users/alice", "/Users/alice/Library", "/var/folders"] {
            let safe = HostPaths::resolve_tmp_dirs(
                HostPlatform::MacOs,
                Some(OsStr::new(unsafe_tmp)),
                mac_home,
            );
            assert_eq!(
                safe,
                vec![PathBuf::from("/tmp"), PathBuf::from("/var/tmp")],
                "unsafe TMPDIR `{unsafe_tmp}` must not be added"
            );
        }

        let linux_dirs = HostPaths::resolve_tmp_dirs(
            HostPlatform::Linux,
            Some(OsStr::new("/var/folders/ab/cdef/T")),
            mac_home,
        );
        assert_eq!(
            linux_dirs,
            vec![PathBuf::from("/tmp"), PathBuf::from("/var/tmp")]
        );
    }

    #[test]
    fn validates_usernames_and_preserves_real_system_paths_in_fallback_defaults() {
        assert_eq!(
            HostPaths::resolve_safe_username(Some("alice")),
            Some("alice".to_string())
        );
        assert_eq!(HostPaths::resolve_safe_username(Some("")), None);
        assert_eq!(HostPaths::resolve_safe_username(Some(".")), None);
        assert_eq!(HostPaths::resolve_safe_username(Some("..")), None);
        assert_eq!(HostPaths::resolve_safe_username(Some("../system")), None);
        assert_eq!(HostPaths::resolve_safe_username(Some("alice/bob")), None);

        let fallback = HostPaths::system_defaults(HostPlatform::Linux);
        assert_eq!(fallback.nix_store_dir, PathBuf::from("/nix/store"));
        assert_eq!(
            fallback.system_profiles_dir,
            PathBuf::from("/nix/var/nix/profiles")
        );
        assert_eq!(
            fallback.coredump_dir,
            PathBuf::from("/var/lib/systemd/coredump")
        );
        assert_eq!(
            fallback.ostree_booted_path,
            PathBuf::from("/run/ostree-booted")
        );
    }
}
