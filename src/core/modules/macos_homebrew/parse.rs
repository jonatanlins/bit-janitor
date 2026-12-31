use crate::core::format::parse_human_size;
use crate::core::types::ScanItem;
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
    Some(
        ScanItem::new(
            "homebrew:cleanup",
            title,
            format!(
                "Runs `brew cleanup -s` (cache: {}; preserves installed formulae and casks)",
                homebrew_cache_dir.display()
            ),
            dry_bytes.max(cache_bytes),
        )
        .with_optional_path(cache_valid.then(|| homebrew_cache_dir.to_path_buf()))
        .with_estimated(dry_bytes > cache_bytes),
    )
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

/// Parses the freed-space summary: "would free" in dry-run output, "has freed" after a real cleanup.
pub(super) fn parse_freed_line(line: &str) -> Option<u64> {
    let lower = line.to_ascii_lowercase();
    let rest = ["would free approximately ", "has freed approximately "]
        .iter()
        .find_map(|marker| lower.find(marker).map(|idx| &line[idx + marker.len()..]))?;
    let size_slice = rest
        .split(" of ")
        .next()
        .unwrap_or(rest)
        .trim()
        .trim_end_matches(['.', ',', ';'])
        .trim();

    parse_human_size(size_slice).or_else(|| {
        let mut tokens = size_slice.split_whitespace();
        let first = tokens.next()?.trim_end_matches(['.', ',', ';']);
        let second = tokens.next().map(|s| s.trim_end_matches(['.', ',', ';']));
        second.map_or_else(
            || parse_human_size(first),
            |unit| parse_human_size(&format!("{first} {unit}")),
        )
    })
}
