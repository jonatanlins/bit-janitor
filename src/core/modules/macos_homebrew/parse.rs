use crate::core::format::parse_human_size;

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
