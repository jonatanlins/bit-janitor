use super::CoredumpsModule;
use super::parse::parse_coredumpctl_list_summary;
use crate::core::command::HostPlatform;
use crate::core::error::{CleanerError, Result};
use crate::core::types::{RiskLevel, ScanContext, ScanItem, ScanReport};
use std::fs;
use std::io::ErrorKind;

struct CoredumpScanCounts {
    count: usize,
    total_bytes: u64,
    size_estimated: bool,
}

impl CoredumpScanCounts {
    fn empty() -> Self {
        Self {
            count: 0,
            total_bytes: 0,
            size_estimated: false,
        }
    }
}

pub(super) fn scan_coredumps(module: &CoredumpsModule, ctx: &ScanContext) -> Result<ScanReport> {
    if ctx.platform != HostPlatform::Linux {
        return Ok(ScanReport::unavailable(
            module,
            "Systemd coredumps are only supported on Linux",
            Vec::new(),
        ));
    }

    let dir_meta = fs::symlink_metadata(&ctx.paths.coredump_dir);
    let has_coredumpctl = ctx.runner.command_exists("coredumpctl");

    if dir_meta.is_err() && !has_coredumpctl {
        return Ok(ScanReport::unavailable(
            module,
            "Neither /var/lib/systemd/coredump nor `coredumpctl` is present",
            Vec::new(),
        ));
    }

    let mut items = Vec::new();
    let mut warnings = Vec::new();
    let Some(counts) = inspect_coredumps(ctx, dir_meta, has_coredumpctl, &mut warnings)? else {
        return Ok(ScanReport::for_module(module, true, None, items, warnings));
    };

    if counts.count > 0 {
        items.push(ScanItem {
            id: "coredumps:systemd".to_string(),
            title: format!("Systemd coredumps ({} file(s))", counts.count),
            description: format!("Crash dumps in {}", ctx.paths.coredump_dir.display()),
            path: Some(ctx.paths.coredump_dir.clone()),
            size_bytes: counts.total_bytes,
            size_estimated: counts.size_estimated,
            risk_level: RiskLevel::Safe,
            selected_by_default: true,
            opt_in: None,
            requires_root: true,
        });
    }

    Ok(ScanReport::for_module(module, true, None, items, warnings))
}

fn inspect_coredumps(
    ctx: &ScanContext,
    dir_meta: std::io::Result<fs::Metadata>,
    has_coredumpctl: bool,
    warnings: &mut Vec<String>,
) -> Result<Option<CoredumpScanCounts>> {
    match dir_meta {
        Ok(meta) if meta.file_type().is_symlink() => {
            warnings.push(format!(
                "Skipping {} because it is a symlink",
                ctx.paths.coredump_dir.display()
            ));
            Ok(None)
        }
        Ok(meta) if meta.is_dir() => inspect_coredump_dir(ctx, has_coredumpctl, warnings).map(Some),
        Ok(_) => {
            warnings.push(format!(
                "Skipping {} because it is not a directory",
                ctx.paths.coredump_dir.display()
            ));
            Ok(Some(CoredumpScanCounts::empty()))
        }
        Err(_) if has_coredumpctl => query_coredumpctl_fallback(ctx, true, warnings).map(Some),
        Err(_) => Ok(Some(CoredumpScanCounts::empty())),
    }
}

fn inspect_coredump_dir(
    ctx: &ScanContext,
    has_coredumpctl: bool,
    warnings: &mut Vec<String>,
) -> Result<CoredumpScanCounts> {
    match fs::read_dir(&ctx.paths.coredump_dir) {
        Ok(entries) => {
            let (count, total_bytes) = scan_coredump_entries(ctx, entries)?;
            Ok(CoredumpScanCounts {
                count,
                total_bytes,
                size_estimated: false,
            })
        }
        Err(err) if err.kind() == ErrorKind::PermissionDenied => {
            if has_coredumpctl {
                query_coredumpctl_fallback(ctx, false, warnings)
            } else {
                warnings.push(format!(
                    "Permission denied reading {}; elevate during clean to inspect",
                    ctx.paths.coredump_dir.display()
                ));
                Ok(CoredumpScanCounts::empty())
            }
        }
        Err(err) => {
            warnings.push(format!(
                "Cannot inspect {}: {err}",
                ctx.paths.coredump_dir.display()
            ));
            Ok(CoredumpScanCounts::empty())
        }
    }
}

fn scan_coredump_entries(ctx: &ScanContext, entries: fs::ReadDir) -> Result<(usize, u64)> {
    let mut count = 0usize;
    let mut total_bytes = 0u64;
    for entry_res in entries {
        ctx.check_cancelled()?;
        let Ok(entry) = entry_res else {
            continue;
        };
        if !entry.file_name().to_string_lossy().starts_with("core.") {
            continue;
        }
        let path = entry.path();
        let Ok(file_meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !file_meta.file_type().is_symlink() && file_meta.is_file() {
            count += 1;
            total_bytes = total_bytes.saturating_add(file_meta.len());
        }
    }
    Ok((count, total_bytes))
}

fn query_coredumpctl_fallback(
    ctx: &ScanContext,
    skip_empty_warning: bool,
    warnings: &mut Vec<String>,
) -> Result<CoredumpScanCounts> {
    let mut result = CoredumpScanCounts {
        count: 0,
        total_bytes: 0,
        size_estimated: true,
    };
    match ctx
        .runner
        .run_allow_nonzero("coredumpctl", &["list", "--no-pager", "--no-legend"])
    {
        Ok(out) if out.success() => {
            (result.count, result.total_bytes) = parse_coredumpctl_list_summary(&out.stdout);
        }
        Ok(out) => {
            let combined = format!("{}\n{}", out.stdout, out.stderr);
            if !combined.to_ascii_lowercase().contains("no coredumps")
                && (!skip_empty_warning || !combined.trim().is_empty())
            {
                warnings.push(format!(
                    "Could not list coredumps via coredumpctl: {}",
                    combined.trim()
                ));
            }
        }
        Err(CleanerError::Cancelled) => return Err(CleanerError::Cancelled),
        Err(err) => warnings.push(format!("coredumpctl fallback failed: {err}")),
    }
    Ok(result)
}
