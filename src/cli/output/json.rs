use super::ModuleDescriptor;
use crate::core::platform::HostCapabilities;
use crate::core::sys::DiskUsage;
use crate::core::types::{CleanReport, ScanReport};
use serde::Serialize;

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
