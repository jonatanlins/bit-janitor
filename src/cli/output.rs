use crate::core::format::format_bytes;
use crate::core::sys::{DiskUsage, primary_disk_label};
use crate::core::types::{ActionStatus, CleanReport, RiskLevel, ScanReport};
use serde::Serialize;
use std::io::Write;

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

fn risk_tag(risk: RiskLevel) -> &'static str {
    match risk {
        RiskLevel::Safe => "[Safe]",
        RiskLevel::Moderate => "[Moderate]",
        RiskLevel::Caution => "[Caution]",
    }
}

pub fn render_scan_json(
    disk_usage: Option<DiskUsage>,
    reports: &[ScanReport],
) -> serde_json::Result<String> {
    let total_reclaimable_bytes: u64 = reports.iter().map(ScanReport::total_bytes).sum();
    let payload = JsonScanOutput {
        disk_usage,
        total_reclaimable_bytes,
        reports,
    };
    serde_json::to_string_pretty(&payload)
}

pub fn render_clean_json(dry_run: bool, reports: &[CleanReport]) -> serde_json::Result<String> {
    let total_bytes_reclaimed: u64 = reports.iter().map(|r| r.bytes_reclaimed).sum();
    let payload = JsonCleanOutput {
        dry_run,
        total_bytes_reclaimed,
        reports,
    };
    serde_json::to_string_pretty(&payload)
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
    writeln!(out, "{}", "=".repeat(72))?;

    let mut grand_total = 0u64;
    let mut default_selected_total = 0u64;

    for report in reports {
        let mod_total = report.total_bytes();
        let default_ids = report.default_selected_ids();
        let mod_selected = report.selected_bytes(&default_ids);
        grand_total = grand_total.saturating_add(mod_total);
        default_selected_total = default_selected_total.saturating_add(mod_selected);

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
            continue;
        }

        let est_prefix = if report.has_estimated() && mod_total > 0 {
            "~"
        } else {
            ""
        };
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
                let mark = if item.selected_by_default { "*" } else { "-" };
                let est = if item.size_estimated && item.size_bytes > 0 {
                    "~"
                } else {
                    ""
                };
                let priv_tag = if item.requires_root { " [root]" } else { "" };
                writeln!(
                    out,
                    "  [{mark}] {} {}{} ({}{}){priv_tag}",
                    risk_tag(item.risk_level),
                    item.title,
                    if item.description.is_empty() {
                        String::new()
                    } else {
                        format!(" — {}", item.description)
                    },
                    est,
                    format_bytes(item.size_bytes)
                )?;
            }
        }

        for warning in &report.warnings {
            writeln!(out, "  Warning: {warning}")?;
        }
    }

    writeln!(out, "\n{}", "=".repeat(72))?;
    writeln!(
        out,
        "Total detected: ~{} (selected by default: ~{})",
        format_bytes(grand_total),
        format_bytes(default_selected_total)
    )?;
    Ok(())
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
    writeln!(out, "{}", "=".repeat(72))?;

    let mut total_freed = 0u64;
    let mut total_errors = 0usize;

    for report in reports {
        total_freed = total_freed.saturating_add(report.bytes_reclaimed);
        total_errors += report.errors.len();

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
                let status = match &action.status {
                    ActionStatus::Cleaned => "CLEANED".to_string(),
                    ActionStatus::DryRun => "DRY-RUN".to_string(),
                    ActionStatus::Skipped => "SKIPPED".to_string(),
                    ActionStatus::Failed(err) => format!("FAILED: {err}"),
                };
                let est = if action.bytes_estimated && action.bytes_reclaimed > 0 {
                    "~"
                } else {
                    ""
                };
                writeln!(
                    out,
                    "  [{status}] {} ({}{})",
                    action.description,
                    est,
                    format_bytes(action.bytes_reclaimed)
                )?;
            }
        }

        for log in &report.logs {
            writeln!(out, "  > {log}")?;
        }
        for err in &report.errors {
            writeln!(out, "  ! Error: {err}")?;
        }
    }

    writeln!(out, "\n{}", "=".repeat(72))?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unavailable_module_renders_na_without_root_or_byte_suffix() {
        let report = ScanReport {
            module_id: "generations".to_string(),
            module_name: "NixOS & Home Manager Generations".to_string(),
            module_description: "desc".to_string(),
            risk_level: RiskLevel::Moderate,
            requires_root: false,
            available: false,
            unavailable_reason: Some(
                "Nix is not installed (no NixOS system or Home Manager profiles found)".to_string(),
            ),
            items: vec![],
            warnings: vec![],
        };

        let mut buf = Vec::new();
        write_scan_human(&mut buf, None, &[report]).expect("write scan human");
        let rendered = String::from_utf8(buf).expect("utf8");
        assert!(
            rendered.contains("[Moderate] NixOS & Home Manager Generations (generations) — N/A")
        );
        assert!(rendered.contains("Unavailable: Nix is not installed"));
        assert!(!rendered.contains("pkexec"));
    }
}
