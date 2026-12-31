mod classify;
mod dir_walk;
mod files;
mod insights;
mod scanner;
mod types;

#[cfg(test)]
mod tests;

pub use classify::{classify_node, is_virtual_or_firmlink_path};
pub use files::FileRef;
pub use insights::{
    AnalyzerInsight, InsightKind, InsightThresholds, compute_insights,
    compute_insights_with_thresholds,
};
pub use types::{
    AnalysisReport, AnalysisSummary, AnalysisTree, AnalyzeProgress, AnalyzerConfig, AnalyzerNode,
    FootprintCategory, LargeFileEntry, NodeId, NodeKind, SizeMetric,
};

use crate::core::cancel::CancelToken;
use crate::core::error::Result;

/// Analyzes disk space usage under `config.root` in strictly read-only mode,
/// invoking `on_progress` periodically with live traversal counters.
pub fn analyze_path(
    config: &AnalyzerConfig,
    cancel: &CancelToken,
    on_progress: &mut dyn FnMut(&AnalyzeProgress),
) -> Result<AnalysisReport> {
    scanner::analyze_directory_tree(config, cancel, on_progress)
}

/// Convenience wrapper around [`analyze_path`] for callers that do not stream live progress.
pub fn analyze_path_quiet(config: &AnalyzerConfig, cancel: &CancelToken) -> Result<AnalysisReport> {
    let mut noop = |_: &AnalyzeProgress| {};
    analyze_path(config, cancel, &mut noop)
}
