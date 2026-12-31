use crate::core::analyzer::types::{
    AnalysisTree, AnalyzerNode, FootprintCategory, NodeId, NodeKind, OmittedCategoryTotal,
    SizeMetric,
};
use crate::core::format::format_bytes;
use serde::{Deserialize, Serialize, Serializer};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Category of observational space-impact insight produced for a directory focus.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InsightKind {
    DominantEntry,
    TopConcentration,
    CategoryFootprint,
    LargeSingleFile,
    UnreadablePaths,
}

/// Strictly observational, read-only analytical finding about disk space distribution.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AnalyzerInsight {
    pub kind: InsightKind,
    pub category: Option<FootprintCategory>,
    pub title: String,
    pub detail: String,
    pub bytes: u64,
    pub share_of_focus_pct: f64,
    pub share_of_root_pct: f64,
    #[serde(serialize_with = "serialize_opt_path_lossy")]
    pub path: Option<PathBuf>,
    #[serde(skip)]
    pub target_node: Option<NodeId>,
}

fn serialize_opt_path_lossy<S>(path: &Option<PathBuf>, serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    match path {
        Some(p) => serializer.serialize_some(&p.to_string_lossy()),
        None => serializer.serialize_none(),
    }
}

/// Deterministic thresholds governing which [`AnalyzerInsight`] items are emitted.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct InsightThresholds {
    pub dominant_min_pct: f64,
    pub top3_min_pct: f64,
    pub category_min_pct: f64,
    pub large_file_min_pct: f64,
    pub large_file_min_bytes: u64,
    pub max_insights: usize,
}

impl Default for InsightThresholds {
    fn default() -> Self {
        Self {
            dominant_min_pct: 35.0,
            top3_min_pct: 70.0,
            category_min_pct: 10.0,
            large_file_min_pct: 15.0,
            large_file_min_bytes: 50 * 1024 * 1024,
            max_insights: 5,
        }
    }
}

/// Computes prioritized observational insights for `focus` using default thresholds.
pub fn compute_insights(
    tree: &AnalysisTree,
    focus: NodeId,
    metric: SizeMetric,
) -> Vec<AnalyzerInsight> {
    compute_insights_with_thresholds(tree, focus, metric, InsightThresholds::default())
}

/// Computes prioritized observational insights for `focus` using explicit `thresholds`.
pub fn compute_insights_with_thresholds(
    tree: &AnalysisTree,
    focus: NodeId,
    metric: SizeMetric,
    thresholds: InsightThresholds,
) -> Vec<AnalyzerInsight> {
    if thresholds.max_insights == 0 {
        return Vec::new();
    }
    let Some(focus_node) = tree.node(focus) else {
        return Vec::new();
    };

    let focus_bytes = focus_node.size(metric);
    let root_bytes = tree.root().size(metric);
    let mut insights = if focus_bytes > 0 {
        collect_size_insights(
            tree,
            focus_node,
            focus_bytes,
            root_bytes,
            metric,
            thresholds,
        )
    } else {
        Vec::new()
    };

    append_with_unreadable_priority(
        &mut insights,
        unreadable_paths_insight(focus_node),
        thresholds.max_insights,
    );
    insights
}

fn collect_size_insights(
    tree: &AnalysisTree,
    focus_node: &AnalyzerNode,
    focus_bytes: u64,
    root_bytes: u64,
    metric: SizeMetric,
    thresholds: InsightThresholds,
) -> Vec<AnalyzerInsight> {
    let children = tree.children_sorted(focus_node.id, metric);
    let mut insights = Vec::new();
    if let Some(insight) =
        dominant_entry_insight(&children, focus_bytes, root_bytes, metric, thresholds)
    {
        insights.push(insight);
    }
    if let Some(insight) = top_concentration_insight(
        focus_node,
        &children,
        focus_bytes,
        root_bytes,
        metric,
        thresholds,
    ) {
        insights.push(insight);
    }
    insights.extend(category_footprint_insights(
        tree,
        focus_node,
        focus_bytes,
        root_bytes,
        metric,
        thresholds,
    ));
    if let Some(insight) = large_single_file_insight(
        tree,
        focus_node.id,
        focus_bytes,
        root_bytes,
        metric,
        thresholds,
    ) {
        insights.push(insight);
    }
    insights
}

fn append_with_unreadable_priority(
    insights: &mut Vec<AnalyzerInsight>,
    unreadable: Option<AnalyzerInsight>,
    max_insights: usize,
) {
    match unreadable {
        Some(notice) => {
            insights.truncate(max_insights.saturating_sub(1));
            insights.push(notice);
        }
        None => insights.truncate(max_insights),
    }
}

fn dominant_entry_insight(
    children: &[&AnalyzerNode],
    focus_bytes: u64,
    root_bytes: u64,
    metric: SizeMetric,
    thresholds: InsightThresholds,
) -> Option<AnalyzerInsight> {
    if children.len() < 2 {
        return None;
    }
    let top = children[0];
    let bytes = top.size(metric);
    let share_focus = AnalysisTree::share_pct(bytes, focus_bytes);
    if share_focus < thresholds.dominant_min_pct {
        return None;
    }
    Some(AnalyzerInsight {
        kind: InsightKind::DominantEntry,
        category: top.category,
        title: format!("Primary space holder: {}", top.name),
        detail: format!(
            "Accounts for {share_focus:.1}% ({}) of this directory.",
            format_bytes(bytes)
        ),
        bytes,
        share_of_focus_pct: share_focus,
        share_of_root_pct: AnalysisTree::share_pct(bytes, root_bytes),
        path: Some(top.path.clone()),
        target_node: top.is_dir().then_some(top.id),
    })
}

fn top_concentration_insight(
    focus_node: &AnalyzerNode,
    children: &[&AnalyzerNode],
    focus_bytes: u64,
    root_bytes: u64,
    metric: SizeMetric,
    thresholds: InsightThresholds,
) -> Option<AnalyzerInsight> {
    if children.len() < 4 {
        return None;
    }
    let top3 = &children[..3];
    let bytes = top3
        .iter()
        .map(|node| node.size(metric))
        .fold(0u64, u64::saturating_add);
    let share_focus = AnalysisTree::share_pct(bytes, focus_bytes);
    if share_focus < thresholds.top3_min_pct {
        return None;
    }
    let names = format!("{}, {}, {}", top3[0].name, top3[1].name, top3[2].name);
    Some(AnalyzerInsight {
        kind: InsightKind::TopConcentration,
        category: None,
        title: "Concentrated usage in top 3 entries".into(),
        detail: format!(
            "Top 3 entries ({names}) account for {share_focus:.1}% ({}) of this directory.",
            format_bytes(bytes)
        ),
        bytes,
        share_of_focus_pct: share_focus,
        share_of_root_pct: AnalysisTree::share_pct(bytes, root_bytes),
        path: Some(focus_node.path.clone()),
        target_node: None,
    })
}

struct CategoryMatch {
    target_node: Option<NodeId>,
    bytes: u64,
    apparent_bytes: u64,
    path: PathBuf,
    label: String,
}

#[derive(Default)]
struct CategoryAccum {
    bytes: u64,
    dir_count: u64,
    file_count: u64,
    matches: Vec<CategoryMatch>,
}

fn category_footprint_insights(
    tree: &AnalysisTree,
    focus_node: &AnalyzerNode,
    focus_bytes: u64,
    root_bytes: u64,
    metric: SizeMetric,
    thresholds: InsightThresholds,
) -> Vec<AnalyzerInsight> {
    let totals = collect_category_totals(tree, focus_node, metric);
    let mut ranked: Vec<(FootprintCategory, CategoryAccum)> = totals
        .into_iter()
        .filter(|(_, acc)| {
            AnalysisTree::share_pct(acc.bytes, focus_bytes) >= thresholds.category_min_pct
        })
        .collect();
    ranked.sort_by(|(cat_a, acc_a), (cat_b, acc_b)| {
        acc_b.bytes.cmp(&acc_a.bytes).then_with(|| cat_a.cmp(cat_b))
    });

    ranked
        .into_iter()
        .take(2)
        .filter_map(|(category, acc)| {
            build_category_insight(category, acc, focus_bytes, root_bytes)
        })
        .collect()
}

/// Traverses descendants of `focus_node` without descending into already-categorized subtrees,
/// preventing nested matches from being double-counted while including omitted category aggregates.
fn collect_category_totals(
    tree: &AnalysisTree,
    focus_node: &AnalyzerNode,
    metric: SizeMetric,
) -> BTreeMap<FootprintCategory, CategoryAccum> {
    let mut totals: BTreeMap<FootprintCategory, CategoryAccum> = BTreeMap::new();
    record_omitted_category_totals(&mut totals, tree, focus_node, focus_node, metric);
    let mut stack: Vec<NodeId> = focus_node.children.clone();

    while let Some(node_id) = stack.pop() {
        let Some(node) = tree.node(node_id) else {
            continue;
        };
        if let Some(category) = node.category {
            record_category_match(&mut totals, category, node, focus_node, metric);
        } else if node.is_dir() {
            record_omitted_category_totals(&mut totals, tree, node, focus_node, metric);
            stack.extend(node.children.iter().copied());
        }
    }
    totals
}

fn record_omitted_category_totals(
    totals: &mut BTreeMap<FootprintCategory, CategoryAccum>,
    tree: &AnalysisTree,
    owner: &AnalyzerNode,
    focus_node: &AnalyzerNode,
    metric: SizeMetric,
) {
    for bucket in tree.omitted_categories(owner.id) {
        record_omitted_bucket(totals, bucket, owner.id, focus_node, metric);
    }
}

fn record_omitted_bucket(
    totals: &mut BTreeMap<FootprintCategory, CategoryAccum>,
    bucket: &OmittedCategoryTotal,
    owner_id: NodeId,
    focus_node: &AnalyzerNode,
    metric: SizeMetric,
) {
    let bytes = bucket.size(metric);
    if bytes == 0 {
        return;
    }
    let acc = totals.entry(bucket.category).or_default();
    acc.bytes = acc.bytes.saturating_add(bytes);
    acc.dir_count = acc.dir_count.saturating_add(bucket.dir_count);
    acc.file_count = acc.file_count.saturating_add(bucket.file_count);
    let fallback = bucket
        .sample_path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| bucket.sample_path.display().to_string());
    acc.matches.push(CategoryMatch {
        target_node: (owner_id != focus_node.id).then_some(owner_id),
        bytes: bucket.sample_size(metric),
        apparent_bytes: bucket.sample_apparent_bytes,
        label: relative_label(&bucket.sample_path, &focus_node.path, &fallback),
        path: bucket.sample_path.clone(),
    });
}

fn record_category_match(
    totals: &mut BTreeMap<FootprintCategory, CategoryAccum>,
    category: FootprintCategory,
    node: &AnalyzerNode,
    focus_node: &AnalyzerNode,
    metric: SizeMetric,
) {
    let bytes = node.size(metric);
    if bytes == 0 {
        return;
    }
    let acc = totals.entry(category).or_default();
    acc.bytes = acc.bytes.saturating_add(bytes);
    if node.is_dir() {
        acc.dir_count = acc.dir_count.saturating_add(1);
    } else {
        acc.file_count = acc.file_count.saturating_add(1);
    }
    let target_node = if node.is_dir() {
        Some(node.id)
    } else {
        node.parent.filter(|&parent| parent != focus_node.id)
    };
    acc.matches.push(CategoryMatch {
        target_node,
        bytes,
        apparent_bytes: node.apparent_bytes,
        path: node.path.clone(),
        label: relative_label(&node.path, &focus_node.path, &node.name),
    });
}

fn build_category_insight(
    category: FootprintCategory,
    mut acc: CategoryAccum,
    focus_bytes: u64,
    root_bytes: u64,
) -> Option<AnalyzerInsight> {
    acc.matches.sort_by(|a, b| {
        b.bytes
            .cmp(&a.bytes)
            .then_with(|| b.apparent_bytes.cmp(&a.apparent_bytes))
            .then_with(|| a.path.cmp(&b.path))
    });
    let primary = acc.matches.first()?;
    let share_focus = AnalysisTree::share_pct(acc.bytes, focus_bytes);
    let count = acc.dir_count.saturating_add(acc.file_count);
    let has_dirs = acc.dir_count > 0;
    let has_files = acc.file_count > 0;
    let title = format_category_title(
        category,
        count,
        has_dirs && !has_files,
        !has_dirs && has_files,
    );
    let noun = category.plural_noun_for_kinds(has_dirs, has_files);
    let examples = format_example_labels(&acc.matches);

    Some(AnalyzerInsight {
        kind: InsightKind::CategoryFootprint,
        category: Some(category),
        title,
        detail: format!(
            "Recognized {noun} (e.g. {examples}) total {} ({share_focus:.1}% of this directory).",
            format_bytes(acc.bytes)
        ),
        bytes: acc.bytes,
        share_of_focus_pct: share_focus,
        share_of_root_pct: AnalysisTree::share_pct(acc.bytes, root_bytes),
        path: Some(primary.path.clone()),
        target_node: primary.target_node,
    })
}

fn format_category_title(
    category: FootprintCategory,
    count: u64,
    all_dirs: bool,
    all_files: bool,
) -> String {
    let label = category.label();
    match (count, all_dirs, all_files) {
        (1, true, _) => format!("{label} footprint in 1 folder"),
        (1, _, true) => format!("{label} footprint in 1 file"),
        (1, false, false) => format!("{label} footprint in 1 path"),
        (n, true, _) => format!("{label} footprint across {n} folders"),
        (n, _, true) => format!("{label} footprint across {n} files"),
        (n, false, false) => format!("{label} footprint across {n} paths"),
    }
}

fn format_example_labels(matches: &[CategoryMatch]) -> String {
    let labels: Vec<&str> = matches.iter().take(2).map(|m| m.label.as_str()).collect();
    labels.join(", ")
}

fn relative_label(path: &Path, focus_path: &Path, fallback: &str) -> String {
    path.strip_prefix(focus_path)
        .ok()
        .filter(|rel| !rel.as_os_str().is_empty())
        .map(|rel| rel.display().to_string())
        .unwrap_or_else(|| fallback.to_string())
}

struct FileCandidate<'a> {
    name: &'a str,
    path: &'a Path,
    parent_id: NodeId,
    category: Option<FootprintCategory>,
    bytes: u64,
    apparent_bytes: u64,
}

fn large_single_file_insight(
    tree: &AnalysisTree,
    focus: NodeId,
    focus_bytes: u64,
    root_bytes: u64,
    metric: SizeMetric,
    thresholds: InsightThresholds,
) -> Option<AnalyzerInsight> {
    let best = find_largest_file_in_subtree(tree, focus, metric)?;
    if best.bytes < thresholds.large_file_min_bytes {
        return None;
    }
    let share_focus = AnalysisTree::share_pct(best.bytes, focus_bytes);
    if share_focus < thresholds.large_file_min_pct {
        return None;
    }
    Some(AnalyzerInsight {
        kind: InsightKind::LargeSingleFile,
        category: best.category,
        title: format!("Large individual file: {}", best.name),
        detail: format!(
            "Single file occupies {} ({share_focus:.1}% of this directory).",
            format_bytes(best.bytes)
        ),
        bytes: best.bytes,
        share_of_focus_pct: share_focus,
        share_of_root_pct: AnalysisTree::share_pct(best.bytes, root_bytes),
        path: Some(best.path.to_path_buf()),
        target_node: (best.parent_id != focus).then_some(best.parent_id),
    })
}

fn find_largest_file_in_subtree(
    tree: &AnalysisTree,
    focus: NodeId,
    metric: SizeMetric,
) -> Option<FileCandidate<'_>> {
    let mut best = None;
    consider_global_largest_files(tree, focus, metric, &mut best);
    consider_retained_subtree_files(tree, focus, metric, &mut best);
    best
}

fn consider_global_largest_files<'a>(
    tree: &'a AnalysisTree,
    focus: NodeId,
    metric: SizeMetric,
    best: &mut Option<FileCandidate<'a>>,
) {
    for entry in tree.largest_files() {
        if !tree.is_descendant_of(entry.parent_id, focus) {
            continue;
        }
        update_best_file(
            best,
            FileCandidate {
                name: &entry.name,
                path: &entry.path,
                parent_id: entry.parent_id,
                category: entry.category,
                bytes: entry.size(metric),
                apparent_bytes: entry.apparent_bytes,
            },
        );
    }
}

fn consider_retained_subtree_files<'a>(
    tree: &'a AnalysisTree,
    focus: NodeId,
    metric: SizeMetric,
    best: &mut Option<FileCandidate<'a>>,
) {
    let mut stack = vec![focus];
    while let Some(node_id) = stack.pop() {
        let Some(node) = tree.node(node_id) else {
            continue;
        };
        if matches!(node.kind, NodeKind::File)
            && let Some(parent_id) = node.parent
        {
            update_best_file(
                best,
                FileCandidate {
                    name: &node.name,
                    path: &node.path,
                    parent_id,
                    category: node.category,
                    bytes: node.size(metric),
                    apparent_bytes: node.apparent_bytes,
                },
            );
        } else if node.is_dir() {
            stack.extend(node.children.iter().copied());
        }
    }
}

fn update_best_file<'a>(best: &mut Option<FileCandidate<'a>>, candidate: FileCandidate<'a>) {
    let replace = match best {
        None => true,
        Some(current) => {
            (
                candidate.bytes,
                candidate.apparent_bytes,
                std::cmp::Reverse(candidate.path),
            ) > (
                current.bytes,
                current.apparent_bytes,
                std::cmp::Reverse(current.path),
            )
        }
    };
    if replace {
        *best = Some(candidate);
    }
}

fn unreadable_paths_insight(focus_node: &AnalyzerNode) -> Option<AnalyzerInsight> {
    let count = focus_node.unreadable_count;
    if count == 0 {
        return None;
    }
    let noun = if count == 1 { "path" } else { "paths" };
    Some(AnalyzerInsight {
        kind: InsightKind::UnreadablePaths,
        category: None,
        title: format!("Partial visibility: {count} unreadable {noun}"),
        detail: format!(
            "{count} {noun} could not be read; reported totals reflect readable entries only."
        ),
        bytes: 0,
        share_of_focus_pct: 0.0,
        share_of_root_pct: 0.0,
        path: Some(focus_node.path.clone()),
        target_node: None,
    })
}
