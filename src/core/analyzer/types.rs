use crate::core::analyzer::insights::{AnalyzerInsight, compute_insights};
use crate::core::sys::DiskUsage;
use serde::{Deserialize, Serialize, Serializer};
use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::path::PathBuf;

/// Arena index into [`AnalysisTree`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct NodeId(pub usize);

impl NodeId {
    /// Arena index of the analysis root directory.
    pub const ROOT: Self = Self(0);

    /// Returns the raw zero-based arena index.
    pub const fn index(self) -> usize {
        self.0
    }
}

/// Space measurement metric used for ranking and reporting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SizeMetric {
    /// On-disk allocated blocks (`st_blocks * 512` on Unix), matching `du` and `df`.
    #[default]
    Allocated,
    /// Apparent logical byte length (`st_size`).
    Apparent,
}

impl SizeMetric {
    /// Returns a descriptive label for CLI headers and tooltips.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Allocated => "On-disk allocated size",
            Self::Apparent => "Apparent logical size",
        }
    }

    /// Returns a concise label for compact GUI toggles.
    pub const fn short_label(self) -> &'static str {
        match self {
            Self::Allocated => "Disk Size",
            Self::Apparent => "Apparent",
        }
    }

    /// Returns the complementary [`SizeMetric`].
    pub const fn other(self) -> Self {
        match self {
            Self::Allocated => Self::Apparent,
            Self::Apparent => Self::Allocated,
        }
    }
}

/// Kind of filesystem entry stored in [`AnalysisTree`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeKind {
    Directory,
    File,
}

/// Observational classification for well-known high-footprint directory and file types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FootprintCategory {
    BuildArtifacts,
    Dependencies,
    Caches,
    ContainersAndVms,
    VersionControl,
    LogsAndCrashData,
    MediaAndArchives,
    AppOrPackageStore,
}

impl FootprintCategory {
    /// Returns a concise human-readable category title.
    pub const fn label(self) -> &'static str {
        match self {
            Self::BuildArtifacts => "Build Artifacts",
            Self::Dependencies => "Dependencies",
            Self::Caches => "Cache",
            Self::ContainersAndVms => "Containers & VMs",
            Self::VersionControl => "Version Control",
            Self::LogsAndCrashData => "Logs & Crash Data",
            Self::MediaAndArchives => "Archives & Media",
            Self::AppOrPackageStore => "App / Package Store",
        }
    }

    /// Returns a neutral plural noun phrase used in observational insight details.
    pub const fn plural_noun(self) -> &'static str {
        match self {
            Self::BuildArtifacts => "build artifact directories",
            Self::Dependencies => "dependency directories",
            Self::Caches => "cache directories",
            Self::ContainersAndVms => "container and VM storage paths",
            Self::VersionControl => "version-control metadata directories",
            Self::LogsAndCrashData => "log and crash-report paths",
            Self::MediaAndArchives => "archive and media paths",
            Self::AppOrPackageStore => "application and package store paths",
        }
    }

    /// Returns a neutral plural noun phrase tailored to whether matched entries are directories, files, or both.
    pub const fn plural_noun_for_kinds(self, has_dirs: bool, has_files: bool) -> &'static str {
        match (self, has_dirs, has_files) {
            (Self::LogsAndCrashData, true, false) => "log and crash-report directories",
            (Self::LogsAndCrashData, false, true) => "log and crash-report files",
            (Self::LogsAndCrashData, _, _) => "log and crash-report paths",
            (Self::MediaAndArchives, true, false) => "archive and media directories",
            (Self::MediaAndArchives, false, true) => "archive and media files",
            (Self::MediaAndArchives, _, _) => "archive and media paths",
            (Self::ContainersAndVms, true, false) => "container and VM storage directories",
            (Self::ContainersAndVms, false, true) => "container and VM image files",
            (Self::ContainersAndVms, _, _) => "container and VM storage paths",
            _ => self.plural_noun(),
        }
    }
}

/// Configuration for a read-only disk space analysis run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnalyzerConfig {
    pub root: PathBuf,
    pub metric: SizeMetric,
    pub one_file_system: bool,
    pub include_hidden: bool,
    pub max_files_per_dir: usize,
    pub max_nodes: usize,
    pub max_error_samples: usize,
    pub max_largest_files: usize,
}

impl AnalyzerConfig {
    pub const DEFAULT_MAX_FILES_PER_DIR: usize = 50;
    pub const DEFAULT_MAX_NODES: usize = 500_000;
    pub const DEFAULT_MAX_ERROR_SAMPLES: usize = 20;
    pub const DEFAULT_MAX_LARGEST_FILES: usize = 20;

    /// Builds a default configuration targeting `root` (allocated size, same FS, hidden included).
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            metric: SizeMetric::Allocated,
            one_file_system: true,
            include_hidden: true,
            max_files_per_dir: Self::DEFAULT_MAX_FILES_PER_DIR,
            max_nodes: Self::DEFAULT_MAX_NODES,
            max_error_samples: Self::DEFAULT_MAX_ERROR_SAMPLES,
            max_largest_files: Self::DEFAULT_MAX_LARGEST_FILES,
        }
    }

    /// Sets the primary [`SizeMetric`] used for pre-sorting and default display.
    pub const fn with_metric(mut self, metric: SizeMetric) -> Self {
        self.metric = metric;
        self
    }

    /// Controls whether traversal stays on the root's filesystem device.
    pub const fn with_one_file_system(mut self, one_fs: bool) -> Self {
        self.one_file_system = one_fs;
        self
    }

    /// Controls whether dot-prefixed hidden entries are included in the analysis.
    pub const fn with_include_hidden(mut self, include_hidden: bool) -> Self {
        self.include_hidden = include_hidden;
        self
    }

    /// Caps the number of direct file nodes retained per directory (excess files are rolled up).
    pub const fn with_max_files_per_dir(mut self, max: usize) -> Self {
        self.max_files_per_dir = max;
        self
    }

    /// Caps total arena nodes allocated before falling back to overflow measurement.
    pub const fn with_max_nodes(mut self, max: usize) -> Self {
        self.max_nodes = max;
        self
    }
}

/// Incremental progress snapshot emitted during a disk analysis walk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnalyzeProgress {
    pub scanned_files: u64,
    pub scanned_dirs: u64,
    pub scanned_allocated_bytes: u64,
    pub scanned_apparent_bytes: u64,
    pub unreadable_entries: u64,
    pub current_path: PathBuf,
}

impl AnalyzeProgress {
    /// Returns the running scanned byte count for `metric`.
    pub const fn scanned_bytes(&self, metric: SizeMetric) -> u64 {
        match metric {
            SizeMetric::Allocated => self.scanned_allocated_bytes,
            SizeMetric::Apparent => self.scanned_apparent_bytes,
        }
    }
}

/// Single directory or retained file node inside [`AnalysisTree`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnalyzerNode {
    pub id: NodeId,
    pub parent: Option<NodeId>,
    pub name: String,
    pub path: PathBuf,
    pub kind: NodeKind,
    pub category: Option<FootprintCategory>,
    pub allocated_bytes: u64,
    pub apparent_bytes: u64,
    pub file_count: u64,
    pub dir_count: u64,
    pub direct_file_count: u64,
    pub omitted_file_count: u64,
    pub omitted_allocated_bytes: u64,
    pub omitted_apparent_bytes: u64,
    pub unreadable_count: u64,
    pub truncated: bool,
    pub children: Vec<NodeId>,
}

impl AnalyzerNode {
    /// Returns this node's size according to `metric`.
    pub const fn size(&self, metric: SizeMetric) -> u64 {
        match metric {
            SizeMetric::Allocated => self.allocated_bytes,
            SizeMetric::Apparent => self.apparent_bytes,
        }
    }

    /// Returns bytes folded into this directory from omitted direct files or overflow subtrees.
    pub const fn omitted_bytes(&self, metric: SizeMetric) -> u64 {
        match metric {
            SizeMetric::Allocated => self.omitted_allocated_bytes,
            SizeMetric::Apparent => self.omitted_apparent_bytes,
        }
    }

    /// Returns `true` when this node represents a directory.
    pub const fn is_dir(&self) -> bool {
        matches!(self.kind, NodeKind::Directory)
    }
}

/// Metadata for one of the largest individual regular files discovered during analysis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LargeFileEntry {
    pub name: String,
    pub path: PathBuf,
    pub parent_id: NodeId,
    pub category: Option<FootprintCategory>,
    pub allocated_bytes: u64,
    pub apparent_bytes: u64,
}

impl LargeFileEntry {
    /// Returns this file's size according to `metric`.
    pub const fn size(&self, metric: SizeMetric) -> u64 {
        match metric {
            SizeMetric::Allocated => self.allocated_bytes,
            SizeMetric::Apparent => self.apparent_bytes,
        }
    }
}

/// Bounded per-category aggregate for omitted direct files or overflow subtrees
/// folded into a retained directory node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OmittedCategoryTotal {
    pub category: FootprintCategory,
    pub allocated_bytes: u64,
    pub apparent_bytes: u64,
    pub file_count: u64,
    pub dir_count: u64,
    pub sample_path: PathBuf,
    pub sample_is_dir: bool,
    pub sample_allocated_bytes: u64,
    pub sample_apparent_bytes: u64,
}

impl OmittedCategoryTotal {
    pub(crate) const fn size(&self, metric: SizeMetric) -> u64 {
        match metric {
            SizeMetric::Allocated => self.allocated_bytes,
            SizeMetric::Apparent => self.apparent_bytes,
        }
    }

    pub(crate) const fn sample_size(&self, metric: SizeMetric) -> u64 {
        match metric {
            SizeMetric::Allocated => self.sample_allocated_bytes,
            SizeMetric::Apparent => self.sample_apparent_bytes,
        }
    }
}

/// Arena-backed directory tree supporting instant drill-down and metric switching.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnalysisTree {
    nodes: Vec<AnalyzerNode>,
    largest_files: Vec<LargeFileEntry>,
    omitted_categories: BTreeMap<NodeId, Vec<OmittedCategoryTotal>>,
}

impl AnalysisTree {
    /// Constructs a validated arena tree whose index `0` is always [`NodeId::ROOT`].
    #[cfg(test)]
    pub(crate) fn new(nodes: Vec<AnalyzerNode>, largest_files: Vec<LargeFileEntry>) -> Self {
        Self::with_omitted_categories(nodes, largest_files, BTreeMap::new())
    }

    /// Constructs a validated arena tree with per-node omitted category aggregates.
    pub(crate) fn with_omitted_categories(
        nodes: Vec<AnalyzerNode>,
        largest_files: Vec<LargeFileEntry>,
        omitted_categories: BTreeMap<NodeId, Vec<OmittedCategoryTotal>>,
    ) -> Self {
        debug_assert!(!nodes.is_empty(), "AnalysisTree must contain a root node");
        Self {
            nodes,
            largest_files,
            omitted_categories,
        }
    }

    /// Returns bounded per-category aggregates folded directly into `id` from omitted files or overflow subtrees.
    pub(crate) fn omitted_categories(&self, id: NodeId) -> &[OmittedCategoryTotal] {
        self.omitted_categories.get(&id).map_or(&[], Vec::as_slice)
    }

    /// Returns [`NodeId::ROOT`].
    pub const fn root_id(&self) -> NodeId {
        NodeId::ROOT
    }

    /// Returns the root [`AnalyzerNode`].
    pub fn root(&self) -> &AnalyzerNode {
        &self.nodes[0]
    }

    /// Looks up an [`AnalyzerNode`] by its [`NodeId`].
    pub fn node(&self, id: NodeId) -> Option<&AnalyzerNode> {
        self.nodes.get(id.0)
    }

    /// Returns the total number of retained nodes in the arena.
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    /// Returns `true` if the arena contains no nodes.
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// Returns the global top-K largest regular files discovered across the scan.
    pub fn largest_files(&self) -> &[LargeFileEntry] {
        &self.largest_files
    }

    /// Returns the ancestor trail from [`NodeId::ROOT`] down to `id` (inclusive).
    ///
    /// Returns an empty vector if `id` does not exist in this tree.
    pub fn breadcrumbs(&self, id: NodeId) -> Vec<NodeId> {
        if self.node(id).is_none() {
            return Vec::new();
        }
        let mut trail = Vec::new();
        let mut cursor = Some(id);
        while let Some(current) = cursor {
            trail.push(current);
            cursor = self
                .node(current)
                .and_then(|n| n.parent)
                .filter(|parent| parent.0 < current.0);
        }
        trail.reverse();
        trail
    }

    /// Returns direct children of `id` sorted descending by `metric` (then apparent size and name).
    pub fn children_sorted(&self, id: NodeId, metric: SizeMetric) -> Vec<&AnalyzerNode> {
        let Some(parent) = self.node(id) else {
            return Vec::new();
        };
        let mut children: Vec<&AnalyzerNode> = parent
            .children
            .iter()
            .filter_map(|&child_id| self.node(child_id))
            .collect();
        children.sort_by(|a, b| compare_analyzer_nodes(a, b, metric));
        children
    }

    /// Returns `true` if `candidate` equals `ancestor` or lies within `ancestor`'s subtree.
    ///
    /// Returns `false` if either [`NodeId`] is out of bounds.
    pub fn is_descendant_of(&self, candidate: NodeId, ancestor: NodeId) -> bool {
        if self.node(candidate).is_none() || self.node(ancestor).is_none() {
            return false;
        }
        let mut cursor = Some(candidate);
        while let Some(current) = cursor {
            if current == ancestor {
                return true;
            }
            if current.0 < ancestor.0 {
                return false;
            }
            cursor = self
                .node(current)
                .and_then(|n| n.parent)
                .filter(|parent| parent.0 < current.0);
        }
        false
    }

    /// Computes `part / whole * 100.0`, returning `0.0` when `whole == 0`.
    pub fn share_pct(part: u64, whole: u64) -> f64 {
        if whole == 0 {
            0.0
        } else {
            ((part as f64 / whole as f64) * 100.0).clamp(0.0, 100.0)
        }
    }
}

/// Deterministic descending size comparator for [`AnalyzerNode`]s.
pub(crate) fn compare_analyzer_nodes(
    a: &AnalyzerNode,
    b: &AnalyzerNode,
    metric: SizeMetric,
) -> Ordering {
    b.size(metric)
        .cmp(&a.size(metric))
        .then_with(|| b.apparent_bytes.cmp(&a.apparent_bytes))
        .then_with(|| b.allocated_bytes.cmp(&a.allocated_bytes))
        .then_with(|| a.name.cmp(&b.name))
}

/// Top-level aggregate counters and diagnostics from a disk analysis run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalysisSummary {
    pub allocated_bytes: u64,
    pub apparent_bytes: u64,
    pub file_count: u64,
    pub dir_count: u64,
    pub unreadable_entries: u64,
    #[serde(serialize_with = "serialize_paths_lossy")]
    pub unreadable_samples: Vec<PathBuf>,
    pub skipped_other_fs_count: u64,
    #[serde(serialize_with = "serialize_paths_lossy")]
    pub skipped_other_fs_samples: Vec<PathBuf>,
    pub hardlink_duplicates_skipped: u64,
    pub truncated: bool,
    pub duration_ms: u64,
}

fn serialize_paths_lossy<S>(paths: &[PathBuf], serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    use serde::ser::SerializeSeq;
    let mut seq = serializer.serialize_seq(Some(paths.len()))?;
    for path in paths {
        seq.serialize_element(&path.to_string_lossy())?;
    }
    seq.end()
}

impl AnalysisSummary {
    /// Returns the total analyzed size according to `metric`.
    pub const fn size(&self, metric: SizeMetric) -> u64 {
        match metric {
            SizeMetric::Allocated => self.allocated_bytes,
            SizeMetric::Apparent => self.apparent_bytes,
        }
    }
}

/// Complete read-only disk analysis result shared across CLI and GUI frontends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnalysisReport {
    pub root_path: PathBuf,
    pub default_metric: SizeMetric,
    pub one_file_system: bool,
    pub include_hidden: bool,
    pub disk_usage: Option<DiskUsage>,
    pub summary: AnalysisSummary,
    pub tree: AnalysisTree,
}

impl AnalysisReport {
    /// Computes observational insights scoped to `focus` under `metric`.
    pub fn insights_for(&self, focus: NodeId, metric: SizeMetric) -> Vec<AnalyzerInsight> {
        compute_insights(&self.tree, focus, metric)
    }

    /// Computes observational insights scoped to the analysis root under `metric`.
    pub fn root_insights(&self, metric: SizeMetric) -> Vec<AnalyzerInsight> {
        compute_insights(&self.tree, self.tree.root_id(), metric)
    }
}
