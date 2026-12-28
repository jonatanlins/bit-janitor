use super::context::CleanerModule;
use super::policy::{ModuleCategory, OptInKind, RetentionMode, RiskLevel};
use crate::core::command::{CommandSpec, HostPlatform};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::PathBuf;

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

impl ScanItem {
    /// Creates a [`ScanItem`] with safe defaults (`path: None`, `size_estimated: false`,
    /// `risk_level: Safe`, `selected_by_default: true`, `opt_in: None`, `requires_root: false`).
    pub fn new(
        id: impl Into<String>,
        title: impl Into<String>,
        description: impl Into<String>,
        size_bytes: u64,
    ) -> Self {
        Self {
            id: id.into(),
            title: title.into(),
            description: description.into(),
            path: None,
            size_bytes,
            size_estimated: false,
            risk_level: RiskLevel::Safe,
            selected_by_default: true,
            opt_in: None,
            requires_root: false,
        }
    }

    pub fn with_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.path = Some(path.into());
        self
    }

    pub fn with_optional_path(mut self, path: Option<PathBuf>) -> Self {
        self.path = path;
        self
    }

    pub fn with_estimated(mut self, estimated: bool) -> Self {
        self.size_estimated = estimated;
        self
    }

    pub fn with_risk(mut self, risk_level: RiskLevel) -> Self {
        self.risk_level = risk_level;
        self
    }

    pub fn with_selected_by_default(mut self, selected: bool) -> Self {
        self.selected_by_default = selected;
        self
    }

    /// Marks this item as requiring an explicit opt-in (`selected_by_default = false`).
    pub fn with_opt_in(mut self, kind: OptInKind) -> Self {
        self.opt_in = Some(kind);
        self.selected_by_default = false;
        self
    }

    pub fn with_requires_root(mut self, requires_root: bool) -> Self {
        self.requires_root = requires_root;
        self
    }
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
    /// Constructs a [`ScanReport`] populated with `module`'s metadata for `platform`, computing
    /// `requires_root` from whether any scanned item requires privilege escalation.
    pub fn for_module_on(
        module: &dyn CleanerModule,
        platform: HostPlatform,
        available: bool,
        unavailable_reason: Option<String>,
        items: Vec<ScanItem>,
        warnings: Vec<String>,
    ) -> Self {
        let requires_root = items.iter().any(|i| i.requires_root);
        Self {
            module_id: module.id().to_string(),
            module_name: module.name_for(platform).to_string(),
            module_description: module.description_for(platform).to_string(),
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

    /// Constructs a [`ScanReport`] populated with `module`'s metadata for the current host platform.
    pub fn for_module(
        module: &dyn CleanerModule,
        available: bool,
        unavailable_reason: Option<String>,
        items: Vec<ScanItem>,
        warnings: Vec<String>,
    ) -> Self {
        Self::for_module_on(
            module,
            HostPlatform::current(),
            available,
            unavailable_reason,
            items,
            warnings,
        )
    }

    /// Constructs an unavailable [`ScanReport`] for `platform` with empty items.
    pub fn unavailable_on(
        module: &dyn CleanerModule,
        platform: HostPlatform,
        reason: impl Into<String>,
        warnings: Vec<String>,
    ) -> Self {
        Self::for_module_on(
            module,
            platform,
            false,
            Some(reason.into()),
            Vec::new(),
            warnings,
        )
    }

    /// Constructs an unavailable [`ScanReport`] with empty items.
    pub fn unavailable(
        module: &dyn CleanerModule,
        reason: impl Into<String>,
        warnings: Vec<String>,
    ) -> Self {
        Self::unavailable_on(module, HostPlatform::current(), reason, warnings)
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
    #[serde(default)]
    pub item_ids: Vec<String>,
    pub description: String,
    pub estimated_bytes: u64,
    pub commands: Vec<CommandSpec>,
}
