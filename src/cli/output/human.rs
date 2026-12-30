use super::{AnalyzeRenderOptions, FilteredChildren, ModuleDescriptor};
use crate::core::analyzer::{
    AnalysisReport, AnalysisSummary, AnalysisTree, AnalyzerNode, NodeId, SizeMetric,
};
use crate::core::format::format_bytes;
use crate::core::platform::HostCapabilities;
use crate::core::sys::{DiskUsage, primary_disk_label};
use crate::core::types::{
    ActionStatus, CleanActionResult, CleanReport, RetentionMode, RetentionUnit, RiskLevel,
    ScanItem, ScanReport,
};
use std::borrow::Cow;
use std::io::Write;

const RULE_WIDTH: usize = 72;
const ANALYZE_BAR_WIDTH: usize = 16;
const MAX_UNREADABLE_SAMPLES_HUMAN: usize = 3;

fn estimate_prefix(estimated: bool, bytes: u64) -> &'static str {
    if estimated && bytes > 0 { "~" } else { "" }
}

fn risk_tag(risk: RiskLevel) -> &'static str {
    match risk {
        RiskLevel::Safe => "[Safe]",
        RiskLevel::Moderate => "[Moderate]",
        RiskLevel::Caution => "[Caution]",
    }
}

fn retention_label(mode: RetentionMode) -> &'static str {
    match mode {
        RetentionMode::None => "none",
        RetentionMode::GenerationsAndAge { unit } => match unit {
            RetentionUnit::Generations => "keep + min-age (generations)",
            RetentionUnit::Snapshots => "keep + min-age (snapshots)",
        },
        RetentionMode::PackageVersions => "keep N cached versions",
    }
}

pub fn write_modules_human(
    out: &mut impl Write,
    capabilities: &HostCapabilities,
    modules: &[ModuleDescriptor],
    showing_all: bool,
) -> std::io::Result<()> {
    writeln!(out, "BitJanitor — Cleaner Modules")?;
    writeln!(
        out,
        "Host: {} (Nix: {}, ostree: {})",
        capabilities.display_os(),
        if capabilities.has_nix { "yes" } else { "no" },
        if capabilities.is_ostree { "yes" } else { "no" }
    )?;
    if showing_all {
        writeln!(out, "Scope: all built-in modules ({})", modules.len())?;
    } else {
        writeln!(
            out,
            "Scope: active on this host ({}; pass --all for full catalog)",
            modules.len()
        )?;
    }
    writeln!(out, "{}", "=".repeat(RULE_WIDTH))?;

    for module in modules {
        write_module_descriptor_human(out, module, showing_all)?;
    }
    Ok(())
}

fn write_module_descriptor_human(
    out: &mut impl Write,
    module: &ModuleDescriptor,
    showing_all: bool,
) -> std::io::Result<()> {
    let status_tag = match (showing_all, module.active_on_host) {
        (true, true) => " [active]",
        (true, false) => " [inactive]",
        (false, _) => "",
    };
    let root_tag = if module.requires_root { " [root]" } else { "" };
    writeln!(
        out,
        "\n{} [{}] {} ({}){}{}",
        risk_tag(module.risk_level),
        module.category.label(),
        module.name,
        module.id,
        status_tag,
        root_tag
    )?;
    writeln!(out, "  {}", module.description)?;
    if module.retention_mode != RetentionMode::None {
        writeln!(
            out,
            "  Retention: {}",
            retention_label(module.retention_mode)
        )?;
    }
    Ok(())
}

pub fn write_scan_human(
    out: &mut impl Write,
    disk_usage: Option<DiskUsage>,
    reports: &[ScanReport],
) -> std::io::Result<()> {
    writeln!(out, "BitJanitor — Scan Report")?;
    if let Some(du) = disk_usage {
        writeln!(
            out,
            "{}: {} used / {} total ({:.1}% used, {} free)",
            primary_disk_label(),
            format_bytes(du.used_bytes),
            format_bytes(du.total_bytes),
            du.used_percent(),
            format_bytes(du.available_bytes),
        )?;
    }
    writeln!(out, "{}", "=".repeat(RULE_WIDTH))?;

    let mut grand_total = 0u64;
    let mut default_selected_total = 0u64;

    for report in reports {
        let mod_total = report.total_bytes();
        let default_ids = report.default_selected_ids();
        let mod_selected = report.selected_bytes(&default_ids);
        grand_total = grand_total.saturating_add(mod_total);
        default_selected_total = default_selected_total.saturating_add(mod_selected);
        write_scan_report_human(out, report, mod_total)?;
    }

    writeln!(out, "\n{}", "=".repeat(RULE_WIDTH))?;
    writeln!(
        out,
        "Total detected: ~{} (selected by default: ~{})",
        format_bytes(grand_total),
        format_bytes(default_selected_total)
    )?;
    Ok(())
}

fn write_scan_report_human(
    out: &mut impl Write,
    report: &ScanReport,
    mod_total: u64,
) -> std::io::Result<()> {
    if !report.available {
        writeln!(
            out,
            "\n{} {} ({}) — N/A",
            risk_tag(report.risk_level),
            report.module_name,
            report.module_id
        )?;
        writeln!(
            out,
            "  Unavailable: {}",
            report
                .unavailable_reason
                .as_deref()
                .unwrap_or("not available on this host")
        )?;
        return Ok(());
    }

    let est_prefix = estimate_prefix(report.has_estimated(), mod_total);
    let root_note = if report.requires_root {
        " (may require root)"
    } else {
        ""
    };
    writeln!(
        out,
        "\n{} {} ({}) — {}{}{}",
        risk_tag(report.risk_level),
        report.module_name,
        report.module_id,
        est_prefix,
        format_bytes(mod_total),
        root_note
    )?;

    if report.items.is_empty() {
        writeln!(out, "  Nothing to clean.")?;
    } else {
        for item in &report.items {
            write_scan_item_human(out, item)?;
        }
    }

    for warning in &report.warnings {
        writeln!(out, "  Warning: {warning}")?;
    }
    Ok(())
}

fn write_scan_item_human(out: &mut impl Write, item: &ScanItem) -> std::io::Result<()> {
    let mark = if item.selected_by_default { "*" } else { "-" };
    let est = estimate_prefix(item.size_estimated, item.size_bytes);
    let priv_tag = if item.requires_root { " [root]" } else { "" };
    let desc = if item.description.is_empty() {
        String::new()
    } else {
        format!(" — {}", item.description)
    };
    writeln!(
        out,
        "  [{mark}] {} {}{} ({}{}){priv_tag}",
        risk_tag(item.risk_level),
        item.title,
        desc,
        est,
        format_bytes(item.size_bytes)
    )
}

pub fn write_clean_human(
    out: &mut impl Write,
    dry_run: bool,
    reports: &[CleanReport],
) -> std::io::Result<()> {
    let header = if dry_run {
        "BitJanitor — Dry-Run Preview (no changes made)"
    } else {
        "BitJanitor — Clean Summary"
    };
    writeln!(out, "{header}")?;
    writeln!(out, "{}", "=".repeat(RULE_WIDTH))?;

    let mut total_freed = 0u64;
    let mut total_errors = 0usize;

    for report in reports {
        total_freed = total_freed.saturating_add(report.bytes_reclaimed);
        total_errors += report.errors.len();
        write_clean_report_human(out, report)?;
    }

    writeln!(out, "\n{}", "=".repeat(RULE_WIDTH))?;
    if dry_run {
        writeln!(
            out,
            "Estimated reclaimable space (dry-run): ~{}",
            format_bytes(total_freed)
        )?;
    } else {
        writeln!(out, "Total space reclaimed: ~{}", format_bytes(total_freed))?;
    }
    if total_errors > 0 {
        writeln!(out, "Completed with {total_errors} error(s).")?;
    }
    Ok(())
}

fn write_clean_report_human(out: &mut impl Write, report: &CleanReport) -> std::io::Result<()> {
    writeln!(
        out,
        "\n{} ({}) — {}",
        report.module_name,
        report.module_id,
        format_bytes(report.bytes_reclaimed)
    )?;

    if report.actions.is_empty() {
        writeln!(out, "  No actions executed.")?;
    } else {
        for action in &report.actions {
            write_clean_action_human(out, action)?;
        }
    }

    for log in &report.logs {
        writeln!(out, "  > {log}")?;
    }
    for err in &report.errors {
        writeln!(out, "  ! Error: {err}")?;
    }
    Ok(())
}

fn write_clean_action_human(
    out: &mut impl Write,
    action: &CleanActionResult,
) -> std::io::Result<()> {
    let status = match &action.status {
        ActionStatus::Cleaned => "CLEANED".to_string(),
        ActionStatus::DryRun => "DRY-RUN".to_string(),
        ActionStatus::Skipped => "SKIPPED".to_string(),
        ActionStatus::Failed(err) => format!("FAILED: {err}"),
    };
    let est = estimate_prefix(action.bytes_estimated, action.bytes_reclaimed);
    writeln!(
        out,
        "  [{status}] {} ({}{})",
        action.description,
        est,
        format_bytes(action.bytes_reclaimed)
    )
}

fn plural(count: u64, singular: &'static str, plural_form: &'static str) -> &'static str {
    if count == 1 { singular } else { plural_form }
}

/// Renders a strictly read-only, informational human-readable disk space report.
pub fn write_analyze_human(
    out: &mut impl Write,
    report: &AnalysisReport,
    opts: &AnalyzeRenderOptions,
) -> std::io::Result<()> {
    write_analyze_header(out, report, opts)?;
    write_analyze_entries_section(out, report, opts)?;
    write_analyze_insights_section(out, report, opts)?;
    write_analyze_notes_section(out, report)?;
    write_analyze_footer(out)
}

fn format_analyze_scope(report: &AnalysisReport, opts: &AnalyzeRenderOptions) -> String {
    let fs_scope = if report.one_file_system {
        "same filesystem"
    } else {
        "cross-devices"
    };
    let hidden_scope = if report.include_hidden {
        "hidden included"
    } else {
        "hidden excluded"
    };
    let min_part = if opts.min_percent > 0.0 {
        format!(", min {:.1}%", opts.min_percent)
    } else {
        String::new()
    };
    format!(
        "{fs_scope}, {hidden_scope}, top {}, depth {}{min_part}",
        opts.top, opts.depth
    )
}

fn write_analyze_header(
    out: &mut impl Write,
    report: &AnalysisReport,
    opts: &AnalyzeRenderOptions,
) -> std::io::Result<()> {
    let summary = &report.summary;
    writeln!(out, "BitJanitor — Disk Space Analyzer (Read-Only)")?;
    writeln!(
        out,
        "Target:   {}",
        escape_terminal_text(&report.root_path.to_string_lossy())
    )?;
    writeln!(out, "Metric:   {}", opts.metric.label())?;
    writeln!(out, "Scope:    {}", format_analyze_scope(report, opts))?;
    if let Some(du) = report.disk_usage {
        writeln!(
            out,
            "Volume:   {} used / {} total ({:.1}% used, {} available)",
            format_bytes(du.used_bytes),
            format_bytes(du.total_bytes),
            du.used_percent(),
            format_bytes(du.available_bytes),
        )?;
    }
    writeln!(
        out,
        "Analyzed: {} across {} {} and {} {} ({} ms)",
        format_bytes(summary.size(opts.metric)),
        summary.file_count,
        plural(summary.file_count, "file", "files"),
        summary.dir_count,
        plural(summary.dir_count, "folder", "folders"),
        summary.duration_ms,
    )?;
    if summary.allocated_bytes != summary.apparent_bytes {
        writeln!(
            out,
            "Totals:   {} on-disk allocated | {} apparent logical",
            format_bytes(summary.allocated_bytes),
            format_bytes(summary.apparent_bytes),
        )?;
    }
    writeln!(out, "{}", "=".repeat(RULE_WIDTH))
}

fn write_analyze_entries_section(
    out: &mut impl Write,
    report: &AnalysisReport,
    opts: &AnalyzeRenderOptions,
) -> std::io::Result<()> {
    let min_suffix = if opts.min_percent > 0.0 {
        format!(", >= {:.1}%", opts.min_percent)
    } else {
        String::new()
    };
    writeln!(
        out,
        "\nLargest Entries (top {}, depth {}{min_suffix})",
        opts.top, opts.depth
    )?;

    let root = report.tree.root();
    if root.children.is_empty() && root.omitted_file_count == 0 {
        let empty_msg = if root.unreadable_count > 0 {
            "  Directory could not be read."
        } else {
            "  Directory is empty."
        };
        return writeln!(out, "{empty_msg}");
    }

    let filtered = super::filtered_children(&report.tree, NodeId::ROOT, opts);
    if filtered.visible.is_empty() && filtered.hidden_by_min_percent > 0 {
        writeln!(
            out,
            "  No entries meet the --min-percent filter ({:.1}%).",
            opts.min_percent
        )?;
        return write_omitted_files_line(out, root, "  ", opts.metric);
    }

    write_analyze_filtered_level(out, &report.tree, root, &filtered, 1, opts)
}

fn write_analyze_level(
    out: &mut impl Write,
    tree: &AnalysisTree,
    parent_id: NodeId,
    current_depth: usize,
    opts: &AnalyzeRenderOptions,
) -> std::io::Result<()> {
    let Some(parent) = tree.node(parent_id) else {
        return Ok(());
    };
    let filtered = super::filtered_children(tree, parent_id, opts);
    write_analyze_filtered_level(out, tree, parent, &filtered, current_depth, opts)
}

fn write_analyze_filtered_level(
    out: &mut impl Write,
    tree: &AnalysisTree,
    parent: &AnalyzerNode,
    filtered: &FilteredChildren<'_>,
    current_depth: usize,
    opts: &AnalyzeRenderOptions,
) -> std::io::Result<()> {
    let parent_bytes = parent.size(opts.metric);
    for child in &filtered.visible {
        write_analyze_entry_row(out, child, parent_bytes, current_depth, opts.metric)?;
        if child.is_dir() && current_depth < opts.depth {
            write_analyze_level(out, tree, child.id, current_depth + 1, opts)?;
        }
    }
    write_analyze_level_disclosures(out, parent, filtered, current_depth, opts)
}

fn write_analyze_entry_row(
    out: &mut impl Write,
    node: &AnalyzerNode,
    parent_bytes: u64,
    current_depth: usize,
    metric: SizeMetric,
) -> std::io::Result<()> {
    let indent = "  ".repeat(current_depth);
    let size = node.size(metric);
    let share = AnalysisTree::share_pct(size, parent_bytes);
    let bar = format_share_bar(share);
    let slash = if node.is_dir() { "/" } else { "" };
    let category_tag = node
        .category
        .map_or_else(String::new, |cat| format!("  [{}]", cat.label()));
    let unreadable_tag = if node.unreadable_count > 0 {
        format!("  ({} unreadable)", node.unreadable_count)
    } else {
        String::new()
    };
    let truncated_tag = if node.truncated { "  [truncated]" } else { "" };

    writeln!(
        out,
        "{indent}{bar} {:5.1}%  {:>10}  {}{slash}{category_tag}{unreadable_tag}{truncated_tag}",
        share,
        format_bytes(size),
        escape_terminal_text(&node.name),
    )
}

fn write_analyze_level_disclosures(
    out: &mut impl Write,
    parent: &AnalyzerNode,
    filtered: &FilteredChildren<'_>,
    current_depth: usize,
    opts: &AnalyzeRenderOptions,
) -> std::io::Result<()> {
    let indent = "  ".repeat(current_depth);
    if filtered.hidden_by_top > 0 {
        let count = filtered.hidden_by_top as u64;
        writeln!(
            out,
            "{indent}... {count} additional {} not shown (increase --top to view more)",
            plural(count, "entry", "entries")
        )?;
    }
    if filtered.hidden_by_min_percent > 0 {
        let count = filtered.hidden_by_min_percent as u64;
        let scope = if opts.depth > 1 { " of root" } else { "" };
        writeln!(
            out,
            "{indent}... {count} {} below {:.1}%{scope} threshold hidden",
            plural(count, "entry", "entries"),
            opts.min_percent
        )?;
    }
    write_omitted_files_line(out, parent, &indent, opts.metric)
}

fn write_omitted_files_line(
    out: &mut impl Write,
    parent: &AnalyzerNode,
    indent: &str,
    metric: SizeMetric,
) -> std::io::Result<()> {
    if parent.omitted_file_count == 0 {
        return Ok(());
    }
    let count = parent.omitted_file_count;
    if parent.truncated {
        writeln!(
            out,
            "{indent}... {count} {} from omitted files and overflowed subtrees ({}) rolled into totals",
            plural(count, "file", "files"),
            format_bytes(parent.omitted_bytes(metric)),
        )
    } else {
        writeln!(
            out,
            "{indent}... {count} smaller direct {} ({}) rolled into totals",
            plural(count, "file", "files"),
            format_bytes(parent.omitted_bytes(metric)),
        )
    }
}

fn format_share_bar(share_pct: f64) -> String {
    let clamped = if share_pct.is_finite() {
        share_pct.clamp(0.0, 100.0)
    } else {
        0.0
    };
    let filled = ((clamped / 100.0) * ANALYZE_BAR_WIDTH as f64).round() as usize;
    let filled = filled.min(ANALYZE_BAR_WIDTH);
    let empty = ANALYZE_BAR_WIDTH - filled;
    format!("[{}{}]", "#".repeat(filled), ".".repeat(empty))
}

fn write_analyze_insights_section(
    out: &mut impl Write,
    report: &AnalysisReport,
    opts: &AnalyzeRenderOptions,
) -> std::io::Result<()> {
    let insights = report.root_insights(opts.metric);
    if insights.is_empty() {
        return Ok(());
    }
    writeln!(out, "\nSpace Insights (Observational)")?;
    for insight in &insights {
        writeln!(out, "  - {}", escape_terminal_text(&insight.title))?;
        writeln!(out, "    {}", escape_terminal_text(&insight.detail))?;
    }
    Ok(())
}

fn write_analyze_notes_section(
    out: &mut impl Write,
    report: &AnalysisReport,
) -> std::io::Result<()> {
    let summary = &report.summary;
    let has_notes = summary.truncated
        || summary.unreadable_entries > 0
        || summary.skipped_other_fs_count > 0
        || summary.hardlink_duplicates_skipped > 0;
    if !has_notes {
        return Ok(());
    }

    writeln!(out, "\nNotes")?;
    if summary.truncated {
        writeln!(
            out,
            "  - Node retention limit reached; deeper subtrees were folded into their nearest retained parent so reported totals remain exact."
        )?;
    }
    if summary.unreadable_entries > 0 {
        write_analyze_unreadable_note(out, summary)?;
    }
    write_analyze_skipped_fs_note(out, report)?;
    if summary.hardlink_duplicates_skipped > 0 {
        let count = summary.hardlink_duplicates_skipped;
        writeln!(
            out,
            "  - {count} duplicate {} deduplicated so shared inodes are counted once.",
            plural(count, "hardlink was", "hardlinks were")
        )?;
    }
    Ok(())
}

fn write_analyze_skipped_fs_note(
    out: &mut impl Write,
    report: &AnalysisReport,
) -> std::io::Result<()> {
    let count = report.summary.skipped_other_fs_count;
    if count == 0 {
        return Ok(());
    }
    if report.one_file_system {
        writeln!(
            out,
            "  - {count} {} on other filesystems or virtual mounts were skipped (pass --cross-devices to traverse other mounts).",
            plural(count, "path", "paths")
        )
    } else {
        writeln!(
            out,
            "  - {count} virtual/system {} skipped.",
            plural(count, "mount was", "mounts were")
        )
    }
}

fn write_analyze_unreadable_note(
    out: &mut impl Write,
    summary: &AnalysisSummary,
) -> std::io::Result<()> {
    let count = summary.unreadable_entries;
    writeln!(
        out,
        "  - {count} {} could not be read; totals reflect readable entries only.",
        plural(count, "path", "paths")
    )?;
    if summary.unreadable_samples.is_empty() {
        return Ok(());
    }
    let shown: Vec<String> = summary
        .unreadable_samples
        .iter()
        .take(MAX_UNREADABLE_SAMPLES_HUMAN)
        .map(|p| escape_terminal_text(&p.to_string_lossy()).into_owned())
        .collect();
    let remaining = summary
        .unreadable_entries
        .saturating_sub(shown.len() as u64);
    let extra = if remaining > 0 {
        format!(" (+{remaining} more)")
    } else {
        String::new()
    };
    writeln!(
        out,
        "    Sample unreadable paths: {}{extra}",
        shown.join(", ")
    )
}

fn escape_terminal_text(text: &str) -> Cow<'_, str> {
    if !text.chars().any(char::is_control) {
        return Cow::Borrowed(text);
    }
    let mut escaped = String::with_capacity(text.len());
    for ch in text.chars() {
        if ch.is_control() {
            escaped.extend(ch.escape_default());
        } else {
            escaped.push(ch);
        }
    }
    Cow::Owned(escaped)
}

fn write_analyze_footer(out: &mut impl Write) -> std::io::Result<()> {
    writeln!(out, "\n{}", "=".repeat(RULE_WIDTH))?;
    writeln!(
        out,
        "Read-only report: BitJanitor made no changes to your files."
    )?;
    writeln!(
        out,
        "Inspect any paths of interest manually in your file manager or shell."
    )
}
