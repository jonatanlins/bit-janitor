use crate::core::format::parse_human_size;
use crate::core::types::{RiskLevel, ScanItem};
use std::collections::BTreeMap;

/// Parses `zypper --non-interactive --no-refresh purge-kernels --dry-run` output into
/// `Some((package_count, freed_bytes))`.
pub(super) fn parse_zypper_purge_kernels_dry_run(output: &str) -> Option<(usize, u64)> {
    if output.contains("Nothing to do.") {
        return Some((0, 0));
    }

    let mut count: Option<usize> = None;
    let mut freed_bytes: u64 = 0;

    for raw_line in output.lines() {
        let line = raw_line.trim();
        if let Some(rest) = line.strip_prefix("The following ")
            && line.contains("REMOVED:")
        {
            if rest.starts_with("package ") {
                count = Some(1);
            } else if let Some(num_tok) = rest.split_whitespace().next()
                && let Ok(n) = num_tok.parse::<usize>()
            {
                count = Some(n);
            }
        } else if line.ends_with("packages to remove.") || line.ends_with("package to remove.") {
            if let Some(num_tok) = line.split_whitespace().next()
                && let Ok(n) = num_tok.parse::<usize>()
            {
                count = Some(n);
            }
        } else if let Some(after) = line.strip_prefix("After the operation, ")
            && let Some(size_part) = after.split(" will be freed").next()
            && let Some(bytes) = parse_human_size(size_part.trim())
        {
            freed_bytes = bytes;
        }
    }

    count.map(|c| (c, freed_bytes))
}

/// Estimates surplus multiversion kernels (> 2 per kernel flavor) from `rpm -qa --qf '%{NAME}\t%{VERSION}-%{RELEASE}\t%{SIZE}\n'`.
pub(super) fn parse_rpm_kernel_surplus(output: &str) -> (usize, u64) {
    let mut by_flavor: BTreeMap<String, Vec<u64>> = BTreeMap::new();
    for raw_line in output.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let parts: Vec<&str> = line.split('\t').collect();
        if parts.len() < 3 {
            continue;
        }
        let name = parts[0].trim();
        if !name.starts_with("kernel-") {
            continue;
        }
        let size = parts[2].trim().parse::<u64>().unwrap_or(0);
        by_flavor.entry(name.to_string()).or_default().push(size);
    }

    let mut surplus_count = 0usize;
    let mut surplus_bytes = 0u64;
    for (_, mut sizes) in by_flavor {
        if sizes.len() > 2 {
            let extra = sizes.len() - 2;
            sizes.sort_unstable();
            surplus_count += extra;
            for s in sizes.into_iter().take(extra) {
                surplus_bytes = surplus_bytes.saturating_add(s);
            }
        }
    }
    (surplus_count, surplus_bytes)
}

pub(super) fn needs_rpm_fallback(combined: &str) -> bool {
    let lower = combined.to_ascii_lowercase();
    lower.contains("root privileges")
        || lower.contains("must be root")
        || lower.contains("system management is locked")
}

pub(super) fn make_purge_kernels_item(title: String, size_bytes: u64) -> ScanItem {
    ScanItem {
        id: "opensuse_zypper:purge_kernels".to_string(),
        title,
        description: "Prunes superseded multiversion kernels via `zypper purge-kernels`"
            .to_string(),
        path: None,
        size_bytes,
        size_estimated: true,
        risk_level: RiskLevel::Moderate,
        selected_by_default: true,
        opt_in: None,
        requires_root: true,
    }
}
