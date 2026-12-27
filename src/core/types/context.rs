use super::models::{CleanReport, ScanItem, ScanReport};
use super::policy::{
    ItemSelection, ModuleCategory, OptInKind, RetentionMode, RiskLevel, ScanPolicy,
};
use crate::core::cancel::CancelToken;
use crate::core::command::{CommandRunner, HostPlatform};
use crate::core::error::Result;
use crate::core::platform::{HostCapabilities, HostPaths};
use crate::core::session::SharedPrivilegedBatch;
use chrono::{DateTime, Utc};
use std::collections::HashSet;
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
