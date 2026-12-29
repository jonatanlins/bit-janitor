use crate::core::command::HostPlatform;
use crate::core::safety::resolve_safe_user_clean_dirs;
use crate::core::types::ScanContext;
use std::path::PathBuf;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum TargetPlatform {
    All,
    LinuxOnly,
}

impl TargetPlatform {
    fn matches(self, host: HostPlatform) -> bool {
        match self {
            Self::All => true,
            Self::LinuxOnly => host == HostPlatform::Linux,
        }
    }
}

#[derive(Clone, Copy)]
pub(super) enum CacheDir {
    Home(&'static str),
    XdgCache(&'static str),
    XdgData(&'static str),
    MacOsCache(&'static str),
    MacOsLibrary(&'static str),
    CargoHome(&'static str),
    GoCache,
    GoModCache,
    NpmCache,
}

impl CacheDir {
    fn resolve(self, ctx: &ScanContext) -> Vec<PathBuf> {
        match self {
            Self::Home(rel) => vec![ctx.paths.home_dir.join(rel)],
            Self::XdgCache(rel) => vec![ctx.paths.xdg_cache_home.join(rel)],
            Self::XdgData(rel) => vec![ctx.paths.xdg_data_home.join(rel)],
            Self::MacOsCache(rel) => {
                if ctx.platform == HostPlatform::MacOs {
                    vec![ctx.paths.home_dir.join("Library/Caches").join(rel)]
                } else {
                    Vec::new()
                }
            }
            Self::MacOsLibrary(rel) => {
                if ctx.platform == HostPlatform::MacOs {
                    vec![ctx.paths.home_dir.join("Library").join(rel)]
                } else {
                    Vec::new()
                }
            }
            Self::CargoHome(rel) => vec![ctx.paths.cargo_home.join(rel)],
            Self::GoCache => vec![ctx.paths.go_cache.clone()],
            Self::GoModCache => vec![ctx.paths.go_path.join("pkg/mod/cache")],
            Self::NpmCache => ctx.paths.npm_cache.as_ref().map_or_else(
                || {
                    vec![
                        ctx.paths.home_dir.join(".npm"),
                        ctx.paths.xdg_cache_home.join("npm"),
                    ]
                },
                |custom| vec![custom.clone()],
            ),
        }
    }
}

pub(super) struct CacheTarget {
    pub(super) id_suffix: &'static str,
    pub(super) title: &'static str,
    pub(super) description: &'static str,
    pub(super) platform: TargetPlatform,
    pub(super) dirs: &'static [CacheDir],
    pub(super) native_cmd: Option<(&'static [&'static str], &'static [&'static str])>,
}

pub(super) const CACHE_TARGETS: &[CacheTarget] = &[
    CacheTarget {
        id_suffix: "nix",
        title: "Nix flake & evaluation cache",
        description: "Cached Nix flake tarballs, fetcher metadata, and evaluation cache ($XDG_CACHE_HOME/nix)",
        platform: TargetPlatform::All,
        dirs: &[CacheDir::XdgCache("nix")],
        native_cmd: None,
    },
    CacheTarget {
        id_suffix: "thumbnails",
        title: "Desktop thumbnails cache",
        description: "Freedesktop image/video thumbnails ($XDG_CACHE_HOME/thumbnails)",
        platform: TargetPlatform::LinuxOnly,
        dirs: &[CacheDir::XdgCache("thumbnails")],
        native_cmd: None,
    },
    CacheTarget {
        id_suffix: "uv",
        title: "uv Python package cache",
        description: "uv wheel/archive cache (~/Library/Caches/uv on macOS, $XDG_CACHE_HOME/uv)",
        platform: TargetPlatform::All,
        dirs: &[CacheDir::MacOsCache("uv"), CacheDir::XdgCache("uv")],
        native_cmd: Some((&["uv"], &["cache", "clean"])),
    },
    CacheTarget {
        id_suffix: "npm",
        title: "npm cache",
        description: "Node.js npm HTTP & tarball cache ($NPM_CONFIG_CACHE, ~/.npm, $XDG_CACHE_HOME/npm)",
        platform: TargetPlatform::All,
        dirs: &[CacheDir::NpmCache],
        native_cmd: Some((&["npm"], &["cache", "clean", "--force"])),
    },
    CacheTarget {
        id_suffix: "pnpm",
        title: "pnpm store cache",
        description: "pnpm content-addressable package store (runs `pnpm store prune` when available, otherwise clears store/cache dirs)",
        platform: TargetPlatform::All,
        dirs: &[
            CacheDir::MacOsLibrary("pnpm/store"),
            CacheDir::MacOsCache("pnpm"),
            CacheDir::XdgData("pnpm/store"),
            CacheDir::XdgCache("pnpm"),
        ],
        native_cmd: Some((&["pnpm"], &["store", "prune"])),
    },
    CacheTarget {
        id_suffix: "yarn",
        title: "Yarn cache",
        description: "Yarn Classic and Berry global package cache (~/Library/Caches/Yarn on macOS, $XDG_CACHE_HOME/yarn, ~/.yarn/berry/cache, $XDG_DATA_HOME/yarn/berry/cache)",
        platform: TargetPlatform::All,
        dirs: &[
            CacheDir::MacOsCache("Yarn"),
            CacheDir::XdgCache("yarn"),
            CacheDir::Home(".yarn/berry/cache"),
            CacheDir::XdgData("yarn/berry/cache"),
        ],
        // Clear global cache dirs directly instead of running `yarn cache clean`:
        // Yarn v1 and Yarn Berry use incompatible flags, Berry defaults to cleaning
        // project-local `.yarn/cache` (Zero-Installs), and Nix devShells / Linux distros
        // often provide `yarn` only inside per-project environments.
        native_cmd: None,
    },
    CacheTarget {
        id_suffix: "cargo",
        title: "Cargo registry & git cache",
        description: "Downloaded crate archives, unpacked registry sources, and git checkouts (preserves $CARGO_HOME/bin)",
        platform: TargetPlatform::All,
        dirs: &[
            CacheDir::CargoHome("registry/cache"),
            CacheDir::CargoHome("registry/src"),
            CacheDir::CargoHome("git/checkouts"),
            CacheDir::CargoHome("git/db"),
        ],
        native_cmd: None,
    },
    CacheTarget {
        id_suffix: "go",
        title: "Go build & module cache",
        description: "Go compiler build cache ($GOCACHE) and downloaded module cache ($GOPATH/pkg/mod/cache)",
        platform: TargetPlatform::All,
        dirs: &[CacheDir::GoCache, CacheDir::GoModCache],
        native_cmd: Some((&["go"], &["clean", "-cache", "-modcache"])),
    },
    CacheTarget {
        id_suffix: "pip",
        title: "pip Python cache",
        description: "pip HTTP and wheel cache (~/Library/Caches/pip on macOS, $XDG_CACHE_HOME/pip)",
        platform: TargetPlatform::All,
        dirs: &[CacheDir::MacOsCache("pip"), CacheDir::XdgCache("pip")],
        native_cmd: Some((&["pip", "pip3"], &["cache", "purge"])),
    },
];

pub(super) fn find_target(suffix: &str) -> Option<&'static CacheTarget> {
    CACHE_TARGETS.iter().find(|t| t.id_suffix == suffix)
}

pub(super) fn resolve_target_dirs(
    ctx: &ScanContext,
    target: &CacheTarget,
    warnings: &mut Vec<String>,
) -> Vec<PathBuf> {
    if !target.platform.matches(ctx.platform) {
        return Vec::new();
    }
    let candidates: Vec<PathBuf> = target
        .dirs
        .iter()
        .flat_map(|dir| dir.resolve(ctx))
        .collect();
    let label = format!("{} cache", target.id_suffix);
    resolve_safe_user_clean_dirs(&candidates, &ctx.paths.home_dir, &label, warnings)
}
