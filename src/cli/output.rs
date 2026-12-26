use crate::core::format::format_bytes;
use crate::core::platform::HostCapabilities;
use crate::core::sys::{DiskUsage, primary_disk_label};
use crate::core::types::{
    ActionStatus, CleanReport, ModuleCategory, RetentionMode, RiskLevel, ScanReport,
};
use serde::Serialize;
use std::io::Write;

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
            crate::core::types::RetentionUnit::Generations => "keep + min-age (generations)",
            crate::core::types::RetentionUnit::Snapshots => "keep + min-age (snapshots)",
        },
        RetentionMode::PackageVersions => "keep N cached versions",
    }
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
    writeln!(out, "{}", "=".repeat(72))?;

    for m in modules {
        let status_tag = if showing_all {
            if m.active_on_host {
                " [active]"
            } else {
                " [inactive]"
            }
        } else {
            ""
        };
        let root_tag = if m.requires_root { " [root]" } else { "" };
        writeln!(
            out,
            "\n{} [{}] {} ({}){}{}",
            risk_tag(m.risk_level),
            m.category.label(),
            m.name,
            m.id,
            status_tag,
            root_tag
        )?;
        writeln!(out, "  {}", m.description)?;
        if m.retention_mode != RetentionMode::None {
            writeln!(out, "  Retention: {}", retention_label(m.retention_mode))?;
        }
    }

    Ok(())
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
            category: ModuleCategory::Nix,
            retention_mode: RetentionMode::None,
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

    #[test]
    fn modules_human_and_json_render_capabilities_and_metadata() {
        use crate::core::platform::LinuxDistro;
        use crate::core::types::RetentionUnit;

        let mut caps = HostCapabilities::linux(LinuxDistro::OpenSuse);
        caps.has_zypper = true;
        caps.has_snapper = true;

        let mods = vec![
            ModuleDescriptor {
                id: "snapper".to_string(),
                short_name: "Snapper".to_string(),
                name: "Btrfs Snapper Snapshots".to_string(),
                category: ModuleCategory::System,
                risk_level: RiskLevel::Moderate,
                requires_root: true,
                retention_mode: RetentionMode::GenerationsAndAge {
                    unit: RetentionUnit::Snapshots,
                },
                active_on_host: true,
                description: "Safely prunes old Snapper snapshots".to_string(),
            },
            ModuleDescriptor {
                id: "homebrew".to_string(),
                short_name: "Homebrew".to_string(),
                name: "Homebrew Cache & Cleanup".to_string(),
                category: ModuleCategory::PackageManager,
                risk_level: RiskLevel::Safe,
                requires_root: false,
                retention_mode: RetentionMode::None,
                active_on_host: false,
                description: "macOS Homebrew cache".to_string(),
            },
        ];

        let mut human = Vec::new();
        write_modules_human(&mut human, &caps, &mods, true).expect("human");
        let human_str = String::from_utf8(human).unwrap();
        assert!(human_str.contains("Btrfs Snapper Snapshots (snapper) [active] [root]"));
        assert!(human_str.contains("keep + min-age (snapshots)"));
        assert!(human_str.contains("Homebrew Cache & Cleanup (homebrew) [inactive]"));

        let json = render_modules_json(&caps, &mods).expect("json");
        assert!(json.contains("\"distro\": \"open_suse\""));
        assert!(json.contains("\"short_name\": \"Snapper\""));
        assert!(json.contains("\"active_on_host\": true"));
    }
}
