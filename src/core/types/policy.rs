use super::models::ScanItem;
use crate::core::error::{CleanerError, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt;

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

/// Retention policy capabilities supported by a [`super::CleanerModule`].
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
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

impl OptInKind {
    /// Returns `true` if this opt-in cleans unprivileged items (eligible for unattended schedules).
    pub const fn is_unprivileged(self) -> bool {
        matches!(
            self,
            Self::ContainerVolumes | Self::NixStoreOptimise | Self::XcodeArchives
        )
    }

    /// Stable CLI/config identifier for diagnostics and flags.
    pub const fn cli_name(self) -> &'static str {
        match self {
            Self::ContainerVolumes => "container-volumes",
            Self::NixStoreOptimise => "nix-optimise",
            Self::DnfAutoremove => "dnf-autoremove",
            Self::PacmanOrphans => "pacman-orphans",
            Self::XcodeArchives => "xcode-archives",
            Self::ApfsSnapshots => "apfs-snapshots",
            Self::OstreeRollback => "ostree-rollback",
        }
    }
}

/// Describes which unprivileged items a [`super::CleanerModule`] can clean during unattended
/// background scheduled runs (which never prompt for or execute root commands).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct UnattendedSupport {
    /// Whether the module has unprivileged `RiskLevel::Safe` items eligible for the Safe profile.
    pub safe_items: bool,
    /// Whether the module has unprivileged `RiskLevel::Moderate` items eligible for the Complete profile.
    pub moderate_items: bool,
    /// Whether the module also produces root-only items that are skipped in unattended runs.
    pub has_root_only_items: bool,
}

impl UnattendedSupport {
    /// Module whose items all require root privileges (never eligible for unattended runs).
    pub const ROOT_ONLY: Self = Self {
        safe_items: false,
        moderate_items: false,
        has_root_only_items: true,
    };

    /// Returns `true` if the module has at least one unprivileged item eligible for unattended runs.
    pub const fn any_unprivileged(self) -> bool {
        self.safe_items || self.moderate_items
    }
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

/// Item selection mode for [`super::CleanContext`].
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
    ///
    /// Returns [`CleanerError::InvalidConfig`] when called on [`ItemSelection::Explicit`].
    pub fn enable_opt_in(&mut self, kind: OptInKind) -> Result<()> {
        match self {
            Self::Default { opt_ins } => {
                opt_ins.insert(kind);
                Ok(())
            }
            Self::Explicit(_) => Err(CleanerError::InvalidConfig(
                "cannot enable opt-in flag on explicit item selection".to_string(),
            )),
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
