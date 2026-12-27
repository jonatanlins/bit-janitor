use super::ModuleDescriptor;
use crate::core::format::format_bytes;
use crate::core::platform::HostCapabilities;
use crate::core::sys::{DiskUsage, primary_disk_label};
use crate::core::types::{
    ActionStatus, CleanActionResult, CleanReport, RetentionMode, RetentionUnit, RiskLevel,
    ScanItem, ScanReport,
};
use std::io::Write;

const RULE_WIDTH: usize = 72;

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
