use super::{AnalyzeRenderOptions, ModuleDescriptor};
use crate::core::analyzer::{
    AnalysisReport, AnalysisTree, AnalyzerInsight, AnalyzerNode, FootprintCategory, NodeId,
    NodeKind, SizeMetric,
};
use crate::core::platform::HostCapabilities;
use crate::core::sys::DiskUsage;
use crate::core::types::{CleanReport, ScanReport};
use serde::Serialize;
use std::borrow::Cow;

#[derive(Serialize)]
struct JsonModulesOutput<'a> {
    capabilities: &'a HostCapabilities,
    modules: &'a [ModuleDescriptor],
}

#[derive(Serialize)]
struct JsonScanOutput<'a> {
    disk_usage: Option<DiskUsage>,
    total_reclaimable_bytes: u64,
    reports: &'a [ScanReport],
}

#[derive(Serialize)]
struct JsonCleanOutput<'a> {
    dry_run: bool,
    total_bytes_reclaimed: u64,
    reports: &'a [CleanReport],
}

pub fn render_modules_json(
    capabilities: &HostCapabilities,
    modules: &[ModuleDescriptor],
) -> serde_json::Result<String> {
    let payload = JsonModulesOutput {
        capabilities,
        modules,
    };
    serde_json::to_string_pretty(&payload)
}

pub fn render_scan_json(
    disk_usage: Option<DiskUsage>,
    reports: &[ScanReport],
) -> serde_json::Result<String> {
    let total_reclaimable_bytes: u64 = reports
        .iter()
        .fold(0u64, |acc, r| acc.saturating_add(r.total_bytes()));
    let payload = JsonScanOutput {
        disk_usage,
        total_reclaimable_bytes,
        reports,
    };
    serde_json::to_string_pretty(&payload)
}

pub fn render_clean_json(dry_run: bool, reports: &[CleanReport]) -> serde_json::Result<String> {
    let total_bytes_reclaimed: u64 = reports
        .iter()
        .fold(0u64, |acc, r| acc.saturating_add(r.bytes_reclaimed));
    let payload = JsonCleanOutput {
        dry_run,
        total_bytes_reclaimed,
        reports,
    };
    serde_json::to_string_pretty(&payload)
}

#[derive(Serialize)]
struct JsonAnalyzeOutput<'a> {
    read_only: bool,
    root_path: Cow<'a, str>,
    metric: SizeMetric,
    one_file_system: bool,
    include_hidden: bool,
    disk_usage: Option<DiskUsage>,
    summary: JsonAnalyzeSummary<'a>,
    entries: Vec<JsonAnalyzeEntry<'a>>,
    insights: Vec<AnalyzerInsight>,
}

#[derive(Serialize)]
struct JsonAnalyzeSummary<'a> {
    size_bytes: u64,
    allocated_bytes: u64,
    apparent_bytes: u64,
    file_count: u64,
    dir_count: u64,
    unreadable_entries: u64,
    unreadable_samples: Vec<Cow<'a, str>>,
    skipped_other_fs_count: u64,
    hardlink_duplicates_skipped: u64,
    truncated: bool,
    duration_ms: u64,
}

#[derive(Serialize)]
struct JsonAnalyzeEntry<'a> {
    name: &'a str,
    path: Cow<'a, str>,
    kind: NodeKind,
    category: Option<FootprintCategory>,
    size_bytes: u64,
    allocated_bytes: u64,
    apparent_bytes: u64,
    share_of_parent_pct: f64,
    share_of_root_pct: f64,
    file_count: u64,
    dir_count: u64,
    unreadable_count: u64,
    children: Vec<JsonAnalyzeEntry<'a>>,
}

/// Renders a read-only disk analysis report as pretty-printed JSON.
///
/// Non-UTF-8 Unix path bytes are encoded lossily with Unicode replacement
/// characters (`U+FFFD`) so JSON output always stays valid UTF-8.
pub fn render_analyze_json(
    report: &AnalysisReport,
    opts: &AnalyzeRenderOptions,
) -> serde_json::Result<String> {
    let root_bytes = report.tree.root().size(opts.metric);
    let summary = &report.summary;
    let payload = JsonAnalyzeOutput {
        read_only: true,
        root_path: report.root_path.to_string_lossy(),
        metric: opts.metric,
        one_file_system: report.one_file_system,
        include_hidden: report.include_hidden,
        disk_usage: report.disk_usage,
        summary: JsonAnalyzeSummary {
            size_bytes: summary.size(opts.metric),
            allocated_bytes: summary.allocated_bytes,
            apparent_bytes: summary.apparent_bytes,
            file_count: summary.file_count,
            dir_count: summary.dir_count,
            unreadable_entries: summary.unreadable_entries,
            unreadable_samples: summary
                .unreadable_samples
                .iter()
                .map(|path| path.to_string_lossy())
                .collect(),
            skipped_other_fs_count: summary.skipped_other_fs_count,
            hardlink_duplicates_skipped: summary.hardlink_duplicates_skipped,
            truncated: summary.truncated,
            duration_ms: summary.duration_ms,
        },
        entries: project_entries_json(&report.tree, NodeId::ROOT, root_bytes, 1, opts),
        insights: report.root_insights(opts.metric),
    };
    serde_json::to_string_pretty(&payload)
}

fn project_entries_json<'a>(
    tree: &'a AnalysisTree,
    parent_id: NodeId,
    root_bytes: u64,
    current_depth: usize,
    opts: &AnalyzeRenderOptions,
) -> Vec<JsonAnalyzeEntry<'a>> {
    let parent_bytes = tree
        .node(parent_id)
        .map_or(0, |node| node.size(opts.metric));
    let filtered = super::filtered_children(tree, parent_id, opts);
    filtered
        .visible
        .into_iter()
        .map(|child| project_entry_json(tree, child, parent_bytes, root_bytes, current_depth, opts))
        .collect()
}

fn project_entry_json<'a>(
    tree: &'a AnalysisTree,
    node: &'a AnalyzerNode,
    parent_bytes: u64,
    root_bytes: u64,
    current_depth: usize,
    opts: &AnalyzeRenderOptions,
) -> JsonAnalyzeEntry<'a> {
    let size_bytes = node.size(opts.metric);
    let children = if node.is_dir() && current_depth < opts.depth {
        project_entries_json(tree, node.id, root_bytes, current_depth + 1, opts)
    } else {
        Vec::new()
    };
    JsonAnalyzeEntry {
        name: &node.name,
        path: node.path.to_string_lossy(),
        kind: node.kind,
        category: node.category,
        size_bytes,
        allocated_bytes: node.allocated_bytes,
        apparent_bytes: node.apparent_bytes,
        share_of_parent_pct: AnalysisTree::share_pct(size_bytes, parent_bytes),
        share_of_root_pct: AnalysisTree::share_pct(size_bytes, root_bytes),
        file_count: node.file_count,
        dir_count: node.dir_count,
        unreadable_count: node.unreadable_count,
        children,
    }
}
