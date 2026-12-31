use crate::core::command::HostPlatform;
use crate::core::error::{CleanerError, Result};
use crate::core::safety::{assert_safe_user_clean_dir, canonical_or_normalized};
use std::env;
use std::ffi::OsStr;
use std::path::{Component, Path, PathBuf};

/// Unified filesystem path layout shared by [`HostCapabilities::detect`] and [`crate::core::types::ScanContext`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostPaths {
    pub home_dir: PathBuf,
    pub xdg_config_home: Option<PathBuf>,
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

        let xdg_cache =
            Self::resolve_xdg_dir(env::var_os("XDG_CACHE_HOME").as_deref(), &home, ".cache");
        let xdg_state = Self::resolve_xdg_dir(
            env::var_os("XDG_STATE_HOME").as_deref(),
            &home,
            ".local/state",
        );

        let mut paths = Self::system_defaults(platform);
        paths.xcode_dir = home.join("Library/Developer/Xcode");
        paths.homebrew_cache_dir = home.join("Library/Caches/Homebrew");
        paths.hm_profiles_dir = xdg_state.join("nix/profiles");
        paths.legacy_hm_profiles_dir =
            Self::resolve_safe_username(env::var("USER").ok().as_deref())
                .map(|user| PathBuf::from("/nix/var/nix/profiles/per-user").join(user));
        paths.cargo_home =
            Self::resolve_xdg_dir(env::var_os("CARGO_HOME").as_deref(), &home, ".cargo");
        paths.go_path = Self::resolve_gopath(env::var_os("GOPATH").as_deref(), &home);
        paths.go_cache = Self::resolve_gocache_for_platform(
            env::var_os("GOCACHE").as_deref(),
            &home,
            &xdg_cache,
            platform,
        );
        paths.npm_cache = Self::resolve_optional_abs_dir(
            env::var_os("NPM_CONFIG_CACHE").as_deref(),
        )
        .or_else(|| Self::resolve_optional_abs_dir(env::var_os("npm_config_cache").as_deref()));
        paths.tmp_dirs = Self::resolve_tmp_dirs(platform, env::var_os("TMPDIR").as_deref(), &home);
        paths.xdg_config_home = Some(Self::resolve_xdg_dir(
            env::var_os("XDG_CONFIG_HOME").as_deref(),
            &home,
            ".config",
        ));
        paths.xdg_data_home = Self::resolve_xdg_dir(
            env::var_os("XDG_DATA_HOME").as_deref(),
            &home,
            ".local/share",
        );
        paths.home_dir = home;
        paths.xdg_cache_home = xdg_cache;
        paths.xdg_state_home = xdg_state;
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
            xdg_config_home: None,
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
        let xdg_config_home = Some(home_dir.join(".config"));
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
            xdg_config_home,
            xdg_cache_home,
            xdg_data_home,
            xdg_state_home,
        }
    }
}
