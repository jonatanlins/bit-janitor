mod human;
mod json;
mod schedule;
#[cfg(test)]
mod tests;

use crate::core::analyzer::{AnalysisTree, AnalyzerNode, NodeId, SizeMetric};
use crate::core::types::{ModuleCategory, RetentionMode, RiskLevel};
use serde::Serialize;

pub use human::{write_analyze_human, write_clean_human, write_modules_human, write_scan_human};
pub use json::{render_analyze_json, render_clean_json, render_modules_json, render_scan_json};

/// Display and filtering options for CLI disk-analyzer output rendering.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AnalyzeRenderOptions {
    pub metric: SizeMetric,
    pub top: usize,
    pub depth: usize,
    pub min_percent: f64,
}

impl Default for AnalyzeRenderOptions {
    fn default() -> Self {
        Self {
            metric: SizeMetric::Allocated,
            top: 15,
            depth: 1,
            min_percent: 0.0,
        }
    }
}

pub(super) struct FilteredChildren<'a> {
    pub visible: Vec<&'a AnalyzerNode>,
    pub hidden_by_top: usize,
    pub hidden_by_min_percent: usize,
}

pub(super) fn filtered_children<'a>(
    tree: &'a AnalysisTree,
    parent_id: NodeId,
    opts: &AnalyzeRenderOptions,
) -> FilteredChildren<'a> {
    let root_bytes = tree.root().size(opts.metric);
    let all = tree.children_sorted(parent_id, opts.metric);
    let mut matching = Vec::with_capacity(all.len());
    let mut hidden_by_min_percent = 0usize;

    for child in all {
        let share_root = AnalysisTree::share_pct(child.size(opts.metric), root_bytes);
        if opts.min_percent <= 0.0 || share_root >= opts.min_percent {
            matching.push(child);
        } else {
            hidden_by_min_percent += 1;
        }
    }

    let hidden_by_top = matching.len().saturating_sub(opts.top);
    matching.truncate(opts.top);
    FilteredChildren {
        visible: matching,
        hidden_by_top,
        hidden_by_min_percent,
    }
}
pub use schedule::{
    render_schedule_history_cleared_json, render_schedule_history_json, render_schedule_run_json,
    render_schedule_status_json, write_schedule_history_human, write_schedule_run_human,
    write_schedule_status_human,
};

/// Serializable description of a registered [`CleanerModule`](crate::core::types::CleanerModule).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ModuleDescriptor {
    pub id: String,
    pub short_name: String,
    pub name: String,
    pub category: ModuleCategory,
    pub risk_level: RiskLevel,
    pub requires_root: bool,
    pub retention_mode: RetentionMode,
    pub active_on_host: bool,
    pub description: String,
}
