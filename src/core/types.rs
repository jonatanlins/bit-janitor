use crate::core::command::{CommandRunner, CommandSpec, HostPlatform};
use crate::core::error::{CleanerError, Result};
use crate::core::platform::{CapabilityProbePaths, HostCapabilities};
use crate::core::safety::{assert_safe_user_clean_dir, canonical_or_normalized};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::env;
use std::ffi::OsStr;
use std::fmt;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};

/// Safety classification for a cleaner module or individual item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RiskLevel {
    Safe,
    Moderate,
    Caution,
}

impl fmt::Display for RiskLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RiskLevel::Safe => write!(f, "Safe"),
            RiskLevel::Moderate => write!(f, "Moderate"),
            RiskLevel::Caution => write!(f, "Caution"),
        }
    }
}

/// Functional category grouping for cleaner modules in CLI and GUI listings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModuleCategory {
    Nix,
    #[default]
    System,
    PackageManager,
    Developer,
    User,
}

impl ModuleCategory {
    /// Short badge label displayed in GUI cards and detail headers.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Nix => "Nix",
            Self::System => "System",
            Self::PackageManager => "Packages",
            Self::Developer => "Developer",
            Self::User => "User",
        }
    }
}

/// Noun unit used for retention controls in UIs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RetentionUnit {
    Generations,
    Snapshots,
}

impl RetentionUnit {
    pub const fn plural_label(self) -> &'static str {
        match self {
            Self::Generations => "generations",
            Self::Snapshots => "snapshots",
        }
    }
}

/// Retention policy capabilities supported by a [`CleanerModule`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RetentionMode {
    #[default]
    None,
    GenerationsAndAge {
        unit: RetentionUnit,
    },
    PackageVersions,
}

/// Retention settings governing which old Nix / Home Manager generations, Btrfs snapshots,
/// or Pacman package cache versions may be removed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionPolicy {
    /// Keep at least the newest `N` generations, snapshots, or package versions.
    pub keep_generations: Option<usize>,
    /// Only delete generations/snapshots older than `D` days (combined conservatively with `keep_generations`).
    pub older_than_days: Option<u64>,
}

impl Default for RetentionPolicy {
    fn default() -> Self {
        Self {
            keep_generations: Some(5),
            older_than_days: None,
        }
    }
}

/// A single cleanable item detected during a module scan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanItem {
    pub id: String,
    pub title: String,
    pub description: String,
    pub path: Option<PathBuf>,
    pub size_bytes: u64,
    pub size_estimated: bool,
    pub risk_level: RiskLevel,
    pub selected_by_default: bool,
    pub requires_root: bool,
}

/// Scan output for one [`CleanerModule`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanReport {
    pub module_id: String,
    pub module_name: String,
    pub module_description: String,
    #[serde(default)]
    pub category: ModuleCategory,
    #[serde(default)]
    pub retention_mode: RetentionMode,
    pub risk_level: RiskLevel,
    pub requires_root: bool,
    pub available: bool,
    pub unavailable_reason: Option<String>,
    pub items: Vec<ScanItem>,
    pub warnings: Vec<String>,
}

impl ScanReport {
    /// Sum of reclaimable bytes across all items in this report.
    pub fn total_bytes(&self) -> u64 {
        self.items.iter().map(|i| i.size_bytes).sum()
    }

    /// Sum of reclaimable bytes for items present in `selected_ids`.
    pub fn selected_bytes(&self, selected_ids: &HashSet<String>) -> u64 {
        self.items
            .iter()
            .filter(|i| selected_ids.contains(&i.id))
            .map(|i| i.size_bytes)
            .sum()
    }

    /// Returns `true` if any item in this report has an estimated size.
    pub fn has_estimated(&self) -> bool {
        self.items.iter().any(|i| i.size_estimated)
    }

    /// Returns `true` if any selected item in this report requires privilege escalation.
    pub fn requires_root_for(&self, selected_ids: &HashSet<String>) -> bool {
        self.items
            .iter()
            .any(|i| selected_ids.contains(&i.id) && i.requires_root)
    }

    /// Returns the set of item IDs selected by default.
    pub fn default_selected_ids(&self) -> HashSet<String> {
        self.items
            .iter()
            .filter(|i| i.selected_by_default)
            .map(|i| i.id.clone())
            .collect()
    }
}

/// Outcome of cleaning a single item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionStatus {
    Cleaned,
    DryRun,
    Skipped,
    Failed(String),
}

/// Result record for a single item handled during [`CleanerModule::clean`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanActionResult {
    pub item_id: String,
    pub description: String,
    pub bytes_reclaimed: u64,
    pub bytes_estimated: bool,
    pub command: Option<String>,
    pub status: ActionStatus,
}

/// Clean output for one [`CleanerModule`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanReport {
    pub module_id: String,
    pub module_name: String,
    pub dry_run: bool,
    pub actions: Vec<CleanActionResult>,
    pub bytes_reclaimed: u64,
    pub logs: Vec<String>,
    pub errors: Vec<String>,
}

/// A deferred privileged task queued by a module for single-prompt elevated execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivilegedTask {
    pub module_id: String,
    pub item_id: String,
    #[serde(default)]
    pub item_ids: Vec<String>,
    pub description: String,
    pub estimated_bytes: u64,
    pub commands: Vec<CommandSpec>,
}

/// Shared read-only execution context passed to [`CleanerModule::scan`].
#[derive(Clone)]
pub struct ScanContext {
    pub platform: HostPlatform,
    pub capabilities: HostCapabilities,
    pub runner: Arc<dyn CommandRunner>,
    pub home_dir: PathBuf,
    pub xdg_cache_home: PathBuf,
    pub xdg_data_home: PathBuf,
    pub xdg_state_home: PathBuf,
    pub system_profiles_dir: PathBuf,
    pub hm_profiles_dir: PathBuf,
    pub legacy_hm_profiles_dir: Option<PathBuf>,
    pub nix_store_dir: PathBuf,
    pub nix_daemon_socket: PathBuf,
    pub switch_to_configuration_bin: PathBuf,
    pub ostree_booted_path: PathBuf,
    pub dnf4_cache_dir: PathBuf,
    pub dnf5_cache_dir: PathBuf,
    pub rpm_ostree_cache_dir: PathBuf,
    pub pacman_cache_dir: PathBuf,
    pub zypper_cache_dir: PathBuf,
    pub coredump_dir: PathBuf,
    pub homebrew_cache_dir: PathBuf,
    pub cargo_home: PathBuf,
    pub go_path: PathBuf,
    pub go_cache: PathBuf,
    pub npm_cache: Option<PathBuf>,
    pub tmp_dirs: Vec<PathBuf>,
    pub retention: RetentionPolicy,
    pub gc_root_max_depth: usize,
    pub journal_vacuum_size: String,
    pub tmp_min_age_days: u64,
    pub now: DateTime<Utc>,
}

impl ScanContext {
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
    ///
    /// Per the XDG Base Directory Specification, non-absolute, empty, or traversal
    /// values are ignored and replaced by `home.join(fallback_rel)`.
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

    /// Constructs a hermetic Linux [`ScanContext`] rooted under `home_dir` for unit and integration tests.
    pub fn for_home(runner: Arc<dyn CommandRunner>, home_dir: PathBuf) -> Self {
        let xdg_cache_home = home_dir.join(".cache");
        let xdg_data_home = home_dir.join(".local/share");
        let xdg_state_home = home_dir.join(".local/state");
        let hm_profiles_dir = xdg_state_home.join("nix/profiles");
        let go_cache = xdg_cache_home.join("go-build");
        let probes = CapabilityProbePaths::for_home(HostPlatform::Linux, home_dir.clone());
        let capabilities =
            HostCapabilities::detect(HostPlatform::Linux, None, runner.as_ref(), &probes);

        Self {
            platform: HostPlatform::Linux,
            capabilities,
            runner,
            xdg_cache_home,
            xdg_data_home,
            xdg_state_home,
            system_profiles_dir: home_dir.join("sys_profiles"),
            hm_profiles_dir,
            legacy_hm_profiles_dir: None,
            nix_store_dir: home_dir.join("nix_store"),
            nix_daemon_socket: home_dir.join("nix_daemon_socket"),
            switch_to_configuration_bin: home_dir.join("switch-to-configuration"),
            ostree_booted_path: probes.ostree_booted,
            dnf4_cache_dir: home_dir.join("var_cache_dnf"),
            dnf5_cache_dir: home_dir.join("var_cache_libdnf5"),
            rpm_ostree_cache_dir: home_dir.join("var_cache_rpm_ostree"),
            pacman_cache_dir: home_dir.join("var_cache_pacman_pkg"),
            zypper_cache_dir: home_dir.join("var_cache_zypp"),
            coredump_dir: probes.coredump_dir,
            homebrew_cache_dir: probes.homebrew_cache_dir,
            cargo_home: home_dir.join(".cargo"),
            go_path: home_dir.join("go"),
            go_cache,
            npm_cache: None,
            home_dir,
            tmp_dirs: Vec::new(),
            retention: RetentionPolicy::default(),
            gc_root_max_depth: 4,
            journal_vacuum_size: "200M".to_string(),
            tmp_min_age_days: 7,
            now: Utc::now(),
        }
    }

    /// Constructs a hermetic macOS [`ScanContext`] rooted under `home_dir` for unit and integration tests.
    pub fn for_macos_home(runner: Arc<dyn CommandRunner>, home_dir: PathBuf) -> Self {
        let mut ctx = Self::for_home(runner, home_dir.clone());
        let probes = CapabilityProbePaths::for_home(HostPlatform::MacOs, home_dir.clone());
        ctx.platform = HostPlatform::MacOs;
        ctx.capabilities =
            HostCapabilities::detect(HostPlatform::MacOs, None, ctx.runner.as_ref(), &probes);
        ctx.go_cache = home_dir.join("Library/Caches/go-build");
        ctx.switch_to_configuration_bin = PathBuf::new();
        ctx.ostree_booted_path = PathBuf::new();
        ctx.coredump_dir = PathBuf::new();
        ctx.homebrew_cache_dir = probes.homebrew_cache_dir;
        ctx
    }

    /// Constructs a [`ScanContext`] targeting the real host environment.
    pub fn from_host(runner: Arc<dyn CommandRunner>) -> Result<Self> {
        let platform = HostPlatform::current();
        let home = env::var_os("HOME")
            .map(PathBuf::from)
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or_else(|| {
                CleanerError::InvalidConfig(
                    "HOME environment variable is not set or is empty".to_string(),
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

        let legacy_hm_profiles_dir = env::var("USER")
            .ok()
            .filter(|u| !u.is_empty())
            .map(|user| PathBuf::from("/nix/var/nix/profiles/per-user").join(user));

        let hm_profiles_dir = xdg_state_home.join("nix/profiles");
        let cargo_home =
            Self::resolve_xdg_dir(env::var_os("CARGO_HOME").as_deref(), &home, ".cargo");
        let go_path = Self::resolve_gopath(env::var_os("GOPATH").as_deref(), &home);
        let go_cache = Self::resolve_gocache_for_platform(
            env::var_os("GOCACHE").as_deref(),
            &home,
            &xdg_cache_home,
            platform,
        );
        let npm_cache = Self::resolve_optional_abs_dir(env::var_os("NPM_CONFIG_CACHE").as_deref())
            .or_else(|| Self::resolve_optional_abs_dir(env::var_os("npm_config_cache").as_deref()));
        let tmp_dirs = Self::resolve_tmp_dirs(platform, env::var_os("TMPDIR").as_deref(), &home);
        let switch_to_configuration_bin = match platform {
            HostPlatform::Linux => PathBuf::from("/run/current-system/bin/switch-to-configuration"),
            HostPlatform::MacOs => PathBuf::new(),
        };
        let capabilities = HostCapabilities::from_host(runner.as_ref(), &home, &xdg_state_home);
        let homebrew_cache_dir = home.join("Library/Caches/Homebrew");

        Ok(Self {
            platform,
            capabilities,
            runner,
            home_dir: home,
            xdg_cache_home,
            xdg_data_home,
            xdg_state_home,
            system_profiles_dir: PathBuf::from("/nix/var/nix/profiles"),
            hm_profiles_dir,
            legacy_hm_profiles_dir,
            nix_store_dir: PathBuf::from("/nix/store"),
            nix_daemon_socket: PathBuf::from("/nix/var/nix/daemon-socket/socket"),
            switch_to_configuration_bin,
            ostree_booted_path: PathBuf::from("/run/ostree-booted"),
            dnf4_cache_dir: PathBuf::from("/var/cache/dnf"),
            dnf5_cache_dir: PathBuf::from("/var/cache/libdnf5"),
            rpm_ostree_cache_dir: PathBuf::from("/var/cache/rpm-ostree"),
            pacman_cache_dir: PathBuf::from("/var/cache/pacman/pkg"),
            zypper_cache_dir: PathBuf::from("/var/cache/zypp"),
            coredump_dir: PathBuf::from("/var/lib/systemd/coredump"),
            homebrew_cache_dir,
            cargo_home,
            go_path,
            go_cache,
            npm_cache,
            tmp_dirs,
            retention: RetentionPolicy::default(),
            gc_root_max_depth: 4,
            journal_vacuum_size: "200M".to_string(),
            tmp_min_age_days: 7,
            now: Utc::now(),
        })
    }
}

/// Execution context passed to [`CleanerModule::clean`].
#[derive(Clone)]
pub struct CleanContext {
    pub scan: ScanContext,
    /// When `Some`, only items whose IDs are in this set are cleaned.
    /// When `None`, module default selection (plus opt-in flags) applies.
    pub selected_item_ids: Option<HashSet<String>>,
    /// Enables opt-in container volume pruning when `selected_item_ids` is `None`.
    pub include_volumes: bool,
    /// Enables opt-in `nix store optimise` when `selected_item_ids` is `None`.
    pub optimise_store: bool,
    /// Enables opt-in `dnf autoremove` (Caution) when `selected_item_ids` is `None`.
    pub include_autoremove: bool,
    /// Enables opt-in `pacman -Rns` orphan package removal (Caution) when `selected_item_ids` is `None`.
    pub include_orphans: bool,
    /// Enables opt-in Xcode `Archives` removal (Caution) when `selected_item_ids` is `None`.
    pub include_xcode_archives: bool,
    /// Enables opt-in APFS local Time Machine snapshot deletion when `selected_item_ids` is `None`.
    pub include_apfs_snapshots: bool,
    /// Enables opt-in `rpm-ostree cleanup --rollback` (Caution) when `selected_item_ids` is `None`.
    pub include_ostree_rollback: bool,
    /// Optional shared queue used by `Engine::clean_all` to batch all privileged commands into one elevated call.
    pub privileged_queue: Option<Arc<Mutex<Vec<PrivilegedTask>>>>,
}

impl CleanContext {
    /// Creates a [`CleanContext`] from a [`ScanContext`] with default selection rules.
    pub fn new(scan: ScanContext) -> Self {
        Self {
            scan,
            selected_item_ids: None,
            include_volumes: false,
            optimise_store: false,
            include_autoremove: false,
            include_orphans: false,
            include_xcode_archives: false,
            include_apfs_snapshots: false,
            include_ostree_rollback: false,
            privileged_queue: None,
        }
    }

    /// Returns `true` if `item` should be cleaned in this run.
    pub fn is_selected(&self, item: &ScanItem) -> bool {
        if let Some(selected) = &self.selected_item_ids {
            return selected.contains(&item.id);
        }
        if item.selected_by_default {
            return true;
        }
        if self.include_volumes && item.id.ends_with(":volumes") {
            return true;
        }
        if self.optimise_store && item.id == "nix_store:optimise" {
            return true;
        }
        if self.include_autoremove && item.id == "fedora_dnf:autoremove" {
            return true;
        }
        if self.include_orphans && item.id == "arch_pacman:orphans" {
            return true;
        }
        if self.include_xcode_archives && item.id == "xcode:archives" {
            return true;
        }
        if self.include_apfs_snapshots && item.id.starts_with("apfs_snapshots:tm:") {
            return true;
        }
        if self.include_ostree_rollback && item.id == "fedora_dnf:ostree_rollback" {
            return true;
        }
        false
    }
}

/// Trait implemented by every BitJanitor plugin module.
pub trait CleanerModule: Send + Sync {
    fn id(&self) -> &'static str;
    fn name(&self) -> &'static str;
    fn short_name(&self) -> &'static str {
        self.name()
    }
    fn description(&self) -> &'static str;
    fn category(&self) -> ModuleCategory {
        ModuleCategory::System
    }
    fn retention_mode(&self) -> RetentionMode {
        RetentionMode::None
    }
    fn risk_level(&self) -> RiskLevel;
    fn requires_root(&self) -> bool;
    fn scan(&self, ctx: &ScanContext) -> Result<ScanReport>;
    fn clean(&self, ctx: &CleanContext, dry_run: bool) -> Result<CleanReport>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_xdg_dirs_per_spec() {
        let home = Path::new("/home/alice");

        assert_eq!(
            ScanContext::resolve_xdg_dir(Some(OsStr::new("/custom/cache")), home, ".cache"),
            PathBuf::from("/custom/cache")
        );
        assert_eq!(
            ScanContext::resolve_xdg_dir(Some(OsStr::new("relative/cache")), home, ".cache"),
            home.join(".cache")
        );
        assert_eq!(
            ScanContext::resolve_xdg_dir(Some(OsStr::new("")), home, ".cache"),
            home.join(".cache")
        );
        assert_eq!(
            ScanContext::resolve_xdg_dir(None, home, ".local/share"),
            home.join(".local/share")
        );
        assert_eq!(
            ScanContext::resolve_xdg_dir(Some(OsStr::new("/tmp/../etc")), home, ".cache"),
            home.join(".cache")
        );
    }

    #[test]
    fn resolves_xdg_and_toolchain_env_dirs_with_safe_fallbacks() {
        let home = Path::new("/home/alice");
        let xdg_cache = Path::new("/fast-ssd/cache");

        // XDG_STATE_HOME & CARGO_HOME via resolve_xdg_dir
        assert_eq!(
            ScanContext::resolve_xdg_dir(Some(OsStr::new("/var/tmp/state")), home, ".local/state"),
            PathBuf::from("/var/tmp/state")
        );
        assert_eq!(
            ScanContext::resolve_xdg_dir(Some(OsStr::new("/opt/cargo")), home, ".cargo"),
            PathBuf::from("/opt/cargo")
        );
        assert_eq!(
            ScanContext::resolve_xdg_dir(None, home, ".cargo"),
            home.join(".cargo")
        );

        // GOPATH (single, multi-entry, invalid/relative)
        assert_eq!(
            ScanContext::resolve_gopath(Some(OsStr::new("/work/go")), home),
            PathBuf::from("/work/go")
        );
        assert_eq!(
            ScanContext::resolve_gopath(Some(OsStr::new("rel:/first/go:/second/go")), home),
            PathBuf::from("/first/go")
        );
        assert_eq!(
            ScanContext::resolve_gopath(Some(OsStr::new("relative/go:/../traversal")), home),
            home.join("go")
        );
        assert_eq!(
            ScanContext::resolve_gopath(Some(OsStr::new("")), home),
            home.join("go")
        );
        assert_eq!(ScanContext::resolve_gopath(None, home), home.join("go"));

        // GOCACHE (valid, sentinel `off`, relative, traversal, unset)
        assert_eq!(
            ScanContext::resolve_gocache(Some(OsStr::new("/fast/go-build")), xdg_cache),
            PathBuf::from("/fast/go-build")
        );
        assert_eq!(
            ScanContext::resolve_gocache(Some(OsStr::new("off")), xdg_cache),
            xdg_cache.join("go-build")
        );
        assert_eq!(
            ScanContext::resolve_gocache(Some(OsStr::new("/tmp/../go")), xdg_cache),
            xdg_cache.join("go-build")
        );
        assert_eq!(
            ScanContext::resolve_gocache(None, xdg_cache),
            xdg_cache.join("go-build")
        );

        // NPM_CONFIG_CACHE
        assert_eq!(
            ScanContext::resolve_optional_abs_dir(Some(OsStr::new("/tmp/npm-cache"))),
            Some(PathBuf::from("/tmp/npm-cache"))
        );
        assert_eq!(
            ScanContext::resolve_optional_abs_dir(Some(OsStr::new("relative-npm"))),
            None
        );
        assert_eq!(
            ScanContext::resolve_optional_abs_dir(Some(OsStr::new("/tmp/../npm"))),
            None
        );
        assert_eq!(ScanContext::resolve_optional_abs_dir(None), None);
    }

    #[test]
    fn resolves_macos_gocache_and_tmp_dirs_safely() {
        let mac_home = Path::new("/Users/alice");
        let xdg_cache = Path::new("/Users/alice/.cache");

        assert_eq!(
            ScanContext::resolve_gocache_for_platform(
                None,
                mac_home,
                xdg_cache,
                HostPlatform::MacOs
            ),
            PathBuf::from("/Users/alice/Library/Caches/go-build")
        );
        assert_eq!(
            ScanContext::resolve_gocache_for_platform(
                Some(OsStr::new("/fast/go-build")),
                mac_home,
                xdg_cache,
                HostPlatform::MacOs
            ),
            PathBuf::from("/fast/go-build")
        );
        assert_eq!(
            ScanContext::resolve_gocache_for_platform(
                None,
                mac_home,
                xdg_cache,
                HostPlatform::Linux
            ),
            PathBuf::from("/Users/alice/.cache/go-build")
        );

        // macOS $TMPDIR with trailing slash is normalized & preserved
        let dirs = ScanContext::resolve_tmp_dirs(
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

        // Deduplicates TMPDIR pointing to /tmp or canonical /private/tmp
        let dedup_tmp =
            ScanContext::resolve_tmp_dirs(HostPlatform::MacOs, Some(OsStr::new("/tmp/")), mac_home);
        assert_eq!(
            dedup_tmp,
            vec![PathBuf::from("/tmp"), PathBuf::from("/var/tmp")]
        );

        // Rejects unsafe TMPDIR pointing to `/`, `/Users/alice`, or `/Users/alice/Library`
        for unsafe_tmp in ["/", "/Users/alice", "/Users/alice/Library", "/var/folders"] {
            let safe = ScanContext::resolve_tmp_dirs(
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

        // Linux ignores macOS $TMPDIR
        let linux_dirs = ScanContext::resolve_tmp_dirs(
            HostPlatform::Linux,
            Some(OsStr::new("/var/folders/ab/cdef/T")),
            mac_home,
        );
        assert_eq!(
            linux_dirs,
            vec![PathBuf::from("/tmp"), PathBuf::from("/var/tmp")]
        );
    }
}
