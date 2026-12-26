use crate::core::cancel::CancelToken;
use crate::core::command::{CommandRunner, CommandSpec, HostPlatform};
use crate::core::error::Result;
use crate::core::platform::{HostCapabilities, HostPaths};
use crate::core::session::SharedPrivilegedBatch;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;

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

/// Typed opt-in category attached directly to non-default [`ScanItem`]s by their owning module.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OptInKind {
    ContainerVolumes,
    NixStoreOptimise,
    DnfAutoremove,
    PacmanOrphans,
    XcodeArchives,
    ApfsSnapshots,
    OstreeRollback,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub opt_in: Option<OptInKind>,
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
    /// Constructs a [`ScanReport`] populated with `module`'s metadata, computing `requires_root`
    /// from whether any scanned item requires privilege escalation.
    pub fn for_module(
        module: &dyn CleanerModule,
        available: bool,
        unavailable_reason: Option<String>,
        items: Vec<ScanItem>,
        warnings: Vec<String>,
    ) -> Self {
        let requires_root = items.iter().any(|i| i.requires_root);
        Self {
            module_id: module.id().to_string(),
            module_name: module.name().to_string(),
            module_description: module.description().to_string(),
            category: module.category(),
            retention_mode: module.retention_mode(),
            risk_level: module.risk_level(),
            requires_root,
            available,
            unavailable_reason,
            items,
            warnings,
        }
    }

    /// Constructs an unavailable [`ScanReport`] with empty items.
    pub fn unavailable(
        module: &dyn CleanerModule,
        reason: impl Into<String>,
        warnings: Vec<String>,
    ) -> Self {
        Self::for_module(module, false, Some(reason.into()), Vec::new(), warnings)
    }

    /// Sum of reclaimable bytes across all items in this report.
    pub fn total_bytes(&self) -> u64 {
        self.items
            .iter()
            .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes))
    }

    /// Sum of reclaimable bytes for items present in `selected_ids`.
    pub fn selected_bytes(&self, selected_ids: &HashSet<String>) -> u64 {
        self.items
            .iter()
            .filter(|i| selected_ids.contains(&i.id))
            .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes))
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

/// Tunable scan policy parameters separated from filesystem paths.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanPolicy {
    pub retention: RetentionPolicy,
    pub gc_root_max_depth: usize,
    pub journal_vacuum_size: String,
    pub tmp_min_age_days: u64,
}

impl Default for ScanPolicy {
    fn default() -> Self {
        Self {
            retention: RetentionPolicy::default(),
            gc_root_max_depth: 4,
            journal_vacuum_size: "200M".to_string(),
            tmp_min_age_days: 7,
        }
    }
}

/// Shared read-only execution context passed to [`CleanerModule::scan`].
#[derive(Clone)]
pub struct ScanContext {
    pub platform: HostPlatform,
    pub capabilities: HostCapabilities,
    pub runner: Arc<dyn CommandRunner>,
    pub paths: HostPaths,
    pub policy: ScanPolicy,
    pub now: DateTime<Utc>,
    pub cancel: CancelToken,
}

impl ScanContext {
    /// Constructs a [`ScanContext`] from explicit `paths`, detecting matching [`HostCapabilities`].
    pub fn from_parts(
        platform: HostPlatform,
        runner: Arc<dyn CommandRunner>,
        paths: HostPaths,
        os_release_content: Option<&str>,
    ) -> Self {
        let capabilities =
            HostCapabilities::detect(platform, os_release_content, runner.as_ref(), &paths);
        Self {
            platform,
            capabilities,
            runner,
            paths,
            policy: ScanPolicy::default(),
            now: Utc::now(),
            cancel: CancelToken::new(),
        }
    }

    /// Re-detects [`HostCapabilities`] against the current `self.paths` (useful after test overrides).
    pub fn refresh_capabilities(&mut self, os_release_content: Option<&str>) {
        self.capabilities = HostCapabilities::detect(
            self.platform,
            os_release_content,
            self.runner.as_ref(),
            &self.paths,
        );
    }

    /// Constructs a hermetic Linux [`ScanContext`] rooted under `home_dir` for unit and integration tests.
    pub fn for_home(runner: Arc<dyn CommandRunner>, home_dir: PathBuf) -> Self {
        let paths = HostPaths::for_home(HostPlatform::Linux, home_dir);
        Self::from_parts(HostPlatform::Linux, runner, paths, None)
    }

    /// Constructs a hermetic macOS [`ScanContext`] rooted under `home_dir` for unit and integration tests.
    pub fn for_macos_home(runner: Arc<dyn CommandRunner>, home_dir: PathBuf) -> Self {
        let paths = HostPaths::for_home(HostPlatform::MacOs, home_dir);
        Self::from_parts(HostPlatform::MacOs, runner, paths, None)
    }

    /// Constructs a [`ScanContext`] targeting the real host environment.
    pub fn from_host(runner: Arc<dyn CommandRunner>) -> Result<Self> {
        let platform = HostPlatform::current();
        let paths = HostPaths::from_host(platform)?;
        let capabilities = HostCapabilities::from_host(runner.as_ref(), &paths);

        Ok(Self {
            platform,
            capabilities,
            runner,
            paths,
            policy: ScanPolicy::default(),
            now: Utc::now(),
            cancel: CancelToken::new(),
        })
    }

    /// Attaches a cooperative [`CancelToken`] to this scan context.
    pub fn with_cancel(mut self, cancel: CancelToken) -> Self {
        self.cancel = cancel;
        self
    }

    /// Returns `true` if cancellation has been requested for this scan.
    pub fn is_cancelled(&self) -> bool {
        self.cancel.is_cancelled()
    }

    /// Returns `Err(CleanerError::Cancelled)` if cancellation has been requested.
    pub fn check_cancelled(&self) -> Result<()> {
        self.cancel.check()
    }
}

/// Item selection mode for [`CleanContext`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ItemSelection {
    /// Clean items marked `selected_by_default`, plus any matching enabled [`OptInKind`].
    Default { opt_ins: HashSet<OptInKind> },
    /// Clean only items whose IDs are explicitly listed (used by GUI interactive selection).
    Explicit(HashSet<String>),
}

impl Default for ItemSelection {
    fn default() -> Self {
        Self::Default {
            opt_ins: HashSet::new(),
        }
    }
}

impl ItemSelection {
    /// Creates a [`ItemSelection::Default`] with the provided opt-in flags enabled.
    pub fn with_opt_ins(opt_ins: impl IntoIterator<Item = OptInKind>) -> Self {
        Self::Default {
            opt_ins: opt_ins.into_iter().collect(),
        }
    }

    /// Enables an opt-in flag when in [`ItemSelection::Default`] mode.
    pub fn enable_opt_in(&mut self, kind: OptInKind) {
        if let Self::Default { opt_ins } = self {
            opt_ins.insert(kind);
        }
    }

    /// Returns `true` if `item` should be cleaned under this selection mode.
    pub fn is_selected(&self, item: &ScanItem) -> bool {
        match self {
            Self::Explicit(ids) => ids.contains(&item.id),
            Self::Default { opt_ins } => {
                item.selected_by_default || item.opt_in.is_some_and(|kind| opt_ins.contains(&kind))
            }
        }
    }
}

/// Execution context passed to [`CleanerModule::clean`].
#[derive(Clone)]
pub struct CleanContext {
    pub scan: ScanContext,
    /// Selection mode governing which scanned items are cleaned.
    pub selection: ItemSelection,
    /// Optional shared batch used by `Engine::clean_all` to execute privileged tasks in one prompt.
    pub(crate) shared_batch: Option<SharedPrivilegedBatch>,
}

impl CleanContext {
    /// Creates a [`CleanContext`] from a [`ScanContext`] with default selection rules.
    pub fn new(scan: ScanContext) -> Self {
        Self {
            scan,
            selection: ItemSelection::default(),
            shared_batch: None,
        }
    }

    /// Attaches a crate-internal [`SharedPrivilegedBatch`] collector for `Engine::clean_all`.
    pub(crate) fn with_shared_batch(&self, batch: SharedPrivilegedBatch) -> Self {
        let mut cloned = self.clone();
        cloned.shared_batch = Some(batch);
        cloned
    }

    /// Replaces the [`ItemSelection`] mode on this context.
    pub fn with_selection(mut self, selection: ItemSelection) -> Self {
        self.selection = selection;
        self
    }

    /// Enables a single [`OptInKind`] flag on default selection.
    pub fn with_opt_in(mut self, kind: OptInKind) -> Self {
        self.selection.enable_opt_in(kind);
        self
    }

    /// Restricts cleaning to an explicit set of item IDs.
    pub fn with_explicit_ids(mut self, ids: HashSet<String>) -> Self {
        self.selection = ItemSelection::Explicit(ids);
        self
    }

    /// Returns `true` if `item` should be cleaned in this run.
    pub fn is_selected(&self, item: &ScanItem) -> bool {
        self.selection.is_selected(item)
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
    /// Returns `true` when this module should be registered for a host with `caps`.
    fn is_relevant(&self, _caps: &HostCapabilities) -> bool {
        true
    }
    fn scan(&self, ctx: &ScanContext) -> Result<ScanReport>;
    fn clean(&self, ctx: &CleanContext, dry_run: bool) -> Result<CleanReport>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn item_selection_handles_defaults_opt_ins_and_explicit_ids() {
        let default_item = ScanItem {
            id: "dev_caches:pip".to_string(),
            title: "pip cache".to_string(),
            description: String::new(),
            path: None,
            size_bytes: 10,
            size_estimated: false,
            risk_level: RiskLevel::Safe,
            selected_by_default: true,
            opt_in: None,
            requires_root: false,
        };
        let opt_in_item = ScanItem {
            id: "containers:docker:volumes".to_string(),
            title: "Docker volumes".to_string(),
            description: String::new(),
            path: None,
            size_bytes: 20,
            size_estimated: true,
            risk_level: RiskLevel::Caution,
            selected_by_default: false,
            opt_in: Some(OptInKind::ContainerVolumes),
            requires_root: false,
        };

        let mut default_sel = ItemSelection::default();
        assert!(default_sel.is_selected(&default_item));
        assert!(!default_sel.is_selected(&opt_in_item));

        default_sel.enable_opt_in(OptInKind::ContainerVolumes);
        assert!(default_sel.is_selected(&opt_in_item));

        let explicit = ItemSelection::Explicit(HashSet::from([opt_in_item.id.clone()]));
        assert!(!explicit.is_selected(&default_item));
        assert!(explicit.is_selected(&opt_in_item));
    }
}
