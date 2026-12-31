use super::models::{CleanReport, ScanItem, ScanReport};
use super::policy::{
    ItemSelection, ModuleCategory, OptInKind, RetentionMode, RiskLevel, ScanPolicy,
    UnattendedSupport,
};
use crate::core::cancel::CancelToken;
use crate::core::command::{CommandRunner, HostPlatform};
use crate::core::error::Result;
use crate::core::platform::{HostCapabilities, HostPaths};
use crate::core::session::SharedPrivilegedBatch;
use chrono::{DateTime, Utc};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;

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
    /// Constructs a [`ScanContext`] with pre-detected [`HostCapabilities`].
    pub fn with_capabilities(
        platform: HostPlatform,
        runner: Arc<dyn CommandRunner>,
        paths: HostPaths,
        capabilities: HostCapabilities,
    ) -> Self {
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

    /// Constructs a [`ScanContext`] from explicit `paths`, detecting matching [`HostCapabilities`].
    pub fn from_parts(
        platform: HostPlatform,
        runner: Arc<dyn CommandRunner>,
        paths: HostPaths,
        os_release_content: Option<&str>,
    ) -> Self {
        let capabilities =
            HostCapabilities::detect(platform, os_release_content, runner.as_ref(), &paths);
        Self::with_capabilities(platform, runner, paths, capabilities)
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

    /// Constructs a [`ScanContext`] targeting the real host environment, reusing pre-detected
    /// `capabilities`.
    pub fn from_host_with_capabilities(
        runner: Arc<dyn CommandRunner>,
        capabilities: HostCapabilities,
    ) -> Result<Self> {
        let platform = HostPlatform::current();
        let paths = HostPaths::from_host(platform)?;
        Ok(Self::with_capabilities(
            platform,
            runner,
            paths,
            capabilities,
        ))
    }

    /// Constructs a [`ScanContext`] targeting the real host environment.
    pub fn from_host(runner: Arc<dyn CommandRunner>) -> Result<Self> {
        let platform = HostPlatform::current();
        let paths = HostPaths::from_host(platform)?;
        let capabilities = HostCapabilities::from_host(runner.as_ref(), &paths);
        Ok(Self::with_capabilities(
            platform,
            runner,
            paths,
            capabilities,
        ))
    }

    /// Attaches a cooperative [`CancelToken`] to this scan context.
    pub fn with_cancel(mut self, cancel: CancelToken) -> Self {
        self.cancel = cancel;
        self
    }
}

/// Execution context passed to [`CleanerModule::clean`].
#[derive(Clone)]
pub struct CleanContext {
    pub scan: ScanContext,
    /// Selection mode governing which scanned items are cleaned.
    pub selection: ItemSelection,
    /// Optional cached scan reports reused by modules to avoid re-scanning during clean.
    pub(crate) cached_scans: Option<Arc<HashMap<String, Arc<ScanReport>>>>,
    /// Optional shared batch used by `Engine::clean_all` to execute privileged tasks in one prompt.
    pub(crate) shared_batch: Option<SharedPrivilegedBatch>,
}

impl CleanContext {
    /// Creates a [`CleanContext`] from a [`ScanContext`] with default selection rules.
    pub fn new(scan: ScanContext) -> Self {
        Self {
            scan,
            selection: ItemSelection::default(),
            cached_scans: None,
            shared_batch: None,
        }
    }

    /// Attaches a crate-internal [`SharedPrivilegedBatch`] collector for `Engine::clean_all`.
    pub(crate) fn with_shared_batch(mut self, batch: SharedPrivilegedBatch) -> Self {
        self.shared_batch = Some(batch);
        self
    }

    /// Attaches prior [`ScanReport`]s so `clean()` can reuse them without re-scanning.
    pub fn with_cached_scans(mut self, reports: impl IntoIterator<Item = ScanReport>) -> Self {
        let map: HashMap<String, Arc<ScanReport>> = reports
            .into_iter()
            .map(|r| (r.module_id.clone(), Arc::new(r)))
            .collect();
        self.cached_scans = Some(Arc::new(map));
        self
    }

    /// Returns a cached [`ScanReport`] for `module` when present, otherwise runs `module.scan`.
    pub fn scan_or_reuse(&self, module: &dyn CleanerModule) -> Result<Arc<ScanReport>> {
        if let Some(report) = self
            .cached_scans
            .as_ref()
            .and_then(|map| map.get(module.id()))
        {
            return Ok(Arc::clone(report));
        }
        module.scan(&self.scan).map(Arc::new)
    }

    /// Replaces the [`ItemSelection`] mode on this context.
    pub fn with_selection(mut self, selection: ItemSelection) -> Self {
        self.selection = selection;
        self
    }

    /// Fallibly enables a single [`OptInKind`] flag on default selection.
    ///
    /// Returns [`crate::core::error::CleanerError::InvalidConfig`] when selection is
    /// [`ItemSelection::Explicit`].
    pub fn try_with_opt_in(mut self, kind: OptInKind) -> Result<Self> {
        self.selection.enable_opt_in(kind)?;
        Ok(self)
    }

    /// Enables a single [`OptInKind`] flag on default selection.
    ///
    /// Panics if called when selection is [`ItemSelection::Explicit`]; use [`Self::try_with_opt_in`]
    /// when the selection mode may be explicit.
    pub fn with_opt_in(self, kind: OptInKind) -> Self {
        self.try_with_opt_in(kind)
            .expect("with_opt_in cannot be called on ItemSelection::Explicit")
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
    fn name_for(&self, _platform: HostPlatform) -> &'static str {
        self.name()
    }
    fn short_name(&self) -> &'static str {
        self.name()
    }
    fn short_name_for(&self, _platform: HostPlatform) -> &'static str {
        self.short_name()
    }
    fn description(&self) -> &'static str;
    fn description_for(&self, _platform: HostPlatform) -> &'static str {
        self.description()
    }
    fn category(&self) -> ModuleCategory {
        ModuleCategory::System
    }
    fn retention_mode(&self) -> RetentionMode {
        RetentionMode::None
    }
    fn risk_level(&self) -> RiskLevel;
    fn requires_root(&self) -> bool;
    fn requires_root_for(&self, _platform: HostPlatform) -> bool {
        self.requires_root()
    }
    /// Describes which unprivileged items this module can clean in unattended scheduled runs.
    fn unattended_support(&self, platform: HostPlatform) -> UnattendedSupport {
        if self.requires_root_for(platform) {
            UnattendedSupport::ROOT_ONLY
        } else {
            match self.risk_level() {
                RiskLevel::Safe => UnattendedSupport {
                    safe_items: true,
                    moderate_items: false,
                    has_root_only_items: false,
                },
                RiskLevel::Moderate => UnattendedSupport {
                    safe_items: false,
                    moderate_items: true,
                    has_root_only_items: false,
                },
                RiskLevel::Caution => UnattendedSupport::default(),
            }
        }
    }
    /// Returns `true` when this module should be registered for a host with `caps`.
    fn is_relevant(&self, _caps: &HostCapabilities) -> bool {
        true
    }
    fn scan(&self, ctx: &ScanContext) -> Result<ScanReport>;
    fn clean(&self, ctx: &CleanContext, dry_run: bool) -> Result<CleanReport>;
}
