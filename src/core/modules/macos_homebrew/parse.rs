use crate::core::format::parse_human_size;
use crate::core::types::{RiskLevel, ScanItem};
use std::path::Path;

pub(super) fn build_brew_cleanup_item(
    homebrew_cache_dir: &Path,
    dry_run_info: (usize, u64),
    cache_info: (bool, u64),
) -> Option<ScanItem> {
    let (dry_count, dry_bytes) = dry_run_info;
    let (cache_valid, cache_bytes) = cache_info;
    if dry_count == 0 && cache_bytes == 0 {
        return None;
    }
    let title = if dry_count > 0 {
        format!("Homebrew outdated bottles & downloads ({dry_count} item(s))")
    } else {
        "Homebrew download cache (`brew cleanup -s`)".to_string()
    };
    Some(ScanItem {
        id: "homebrew:cleanup".to_string(),
        title,
        description: format!(
            "Runs `brew cleanup -s` (cache: {}; preserves installed formulae and casks)",
            homebrew_cache_dir.display()
        ),
        path: cache_valid.then(|| homebrew_cache_dir.to_path_buf()),
        size_bytes: dry_bytes.max(cache_bytes),
        size_estimated: dry_bytes > cache_bytes,
        risk_level: RiskLevel::Safe,
        selected_by_default: true,
        opt_in: None,
        requires_root: false,
    })
}

/// Parses `brew cleanup -s -n` dry-run output into `(candidate_count, freed_bytes)`.
pub(super) fn parse_brew_cleanup_dry_run(output: &str) -> (usize, u64) {
    let mut count = 0usize;
    let mut freed_bytes = 0u64;

    for raw_line in output.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with("Would remove:") {
            count += 1;
        }
        if let Some(bytes) = parse_freed_line(line) {
            freed_bytes = freed_bytes.max(bytes);
        }
    }

    (count, freed_bytes)
}

fn parse_freed_line(line: &str) -> Option<u64> {
    let lower = line.to_ascii_lowercase();
    let idx = lower.find("would free approximately ")?;
    let rest = &line[idx + "would free approximately ".len()..];
    let size_slice = rest
        .split(" of ")
        .next()
        .unwrap_or(rest)
        .trim()
        .trim_end_matches(['.', ',', ';'])
        .trim();

    if let Some(bytes) = parse_human_size(size_slice) {
        return Some(bytes);
    }

    let mut tokens = size_slice.split_whitespace();
    let first = tokens.next()?.trim_end_matches(['.', ',', ';']);
    if let Some(bytes) = parse_human_size(first) {
        return Some(bytes);
    }
    let second = tokens.next()?.trim_end_matches(['.', ',', ';']);
    parse_human_size(&format!("{first} {second}"))
}
