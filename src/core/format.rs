/// Formats a byte count into a human-readable binary unit string (`B`, `KB`, `MB`, `GB`, `TB`).
pub fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    const TIB: f64 = GIB * 1024.0;

    let b = bytes as f64;
    if bytes < 1024 {
        format!("{bytes} B")
    } else if b < MIB {
        format!("{:.1} KB", b / KIB)
    } else if b < GIB {
        format!("{:.1} MB", b / MIB)
    } else if b < TIB {
        format!("{:.2} GB", b / GIB)
    } else {
        format!("{:.2} TB", b / TIB)
    }
}

/// Parses human-readable byte sizes such as `"307.6M"`, `"13.92GB (58%)"`, `"8.192kB"`, `"200MiB"`, or `"512 B"`.
///
/// Single-letter suffixes (`K`, `M`, `G`, `T`, `P`) and IEC suffixes (`KiB`, `MiB`, `GiB`, `TiB`, `PiB`)
/// use binary base-1024 multipliers (matching `journalctl` and `nix` CLI conventions).
/// SI two-letter suffixes (`kB`/`KB`, `MB`, `GB`, `TB`, `PB`) use base-1000 multipliers
/// (matching `docker system df` output).
pub fn parse_human_size(input: &str) -> Option<u64> {
    let normalized = input.replace(['\u{a0}', '\u{202f}'], " ");
    let without_pct = normalized.split('(').next()?.trim();
    if without_pct.is_empty() {
        return None;
    }

    let split_idx = without_pct
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(without_pct.len());

    let (num_str, unit_raw) = without_pct.split_at(split_idx);
    let num: f64 = num_str.trim().parse().ok()?;
    if !num.is_finite() || num < 0.0 {
        return None;
    }

    let unit = unit_raw.trim().to_ascii_lowercase();
    let multiplier: f64 = match unit.as_str() {
        "" | "b" | "byte" | "bytes" => 1.0,
        "k" | "kib" => 1024.0,
        "m" | "mib" => 1024.0 * 1024.0,
        "g" | "gib" => 1024.0 * 1024.0 * 1024.0,
        "t" | "tib" => 1024.0 * 1024.0 * 1024.0 * 1024.0,
        "p" | "pib" => 1024.0 * 1024.0 * 1024.0 * 1024.0 * 1024.0,
        "kb" => 1000.0,
        "mb" => 1000.0 * 1000.0,
        "gb" => 1000.0 * 1000.0 * 1000.0,
        "tb" => 1000.0 * 1000.0 * 1000.0 * 1000.0,
        "pb" => 1000.0 * 1000.0 * 1000.0 * 1000.0 * 1000.0,
        _ => return None,
    };

    let bytes = (num * multiplier).round();
    if !bytes.is_finite() || bytes < 0.0 || bytes >= (u64::MAX as f64) {
        return None;
    }
    Some(bytes as u64)
}

/// Safely computes `now - days` without panicking or wrapping negative on extreme `u64` inputs.
///
/// Returns `None` when `days` overflows representable chrono `TimeDelta` or `DateTime<Utc>`,
/// signaling callers to keep items conservatively rather than treating them as stale.
pub fn checked_cutoff_days(
    now: chrono::DateTime<chrono::Utc>,
    days: u64,
) -> Option<chrono::DateTime<chrono::Utc>> {
    let days_i64 = i64::try_from(days).ok()?;
    let delta = chrono::TimeDelta::try_days(days_i64)?;
    now.checked_sub_signed(delta)
}

/// Formats up to `max_shown` comma-separated labels, appending ` (+N more)` when truncated.
pub fn format_sample_list<S: AsRef<str>>(items: &[S], max_shown: usize) -> String {
    let shown: Vec<&str> = items.iter().take(max_shown).map(AsRef::as_ref).collect();
    if items.len() > max_shown {
        format!("{} (+{} more)", shown.join(", "), items.len() - max_shown)
    } else {
        shown.join(", ")
    }
}

/// Joins displayed paths with `", "` without allocating an intermediate `Vec<String>`.
pub(crate) fn join_display_paths(paths: &[std::path::PathBuf]) -> String {
    use std::fmt::Write;

    let mut out = String::new();
    for (idx, path) in paths.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        let _ = write!(out, "{}", path.display());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_byte_ranges() {
        assert_eq!(format_bytes(0), "0 B");
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(1536), "1.5 KB");
        assert_eq!(format_bytes(5 * 1024 * 1024), "5.0 MB");
        assert_eq!(format_bytes(3 * 1024 * 1024 * 1024), "3.00 GB");
        assert_eq!(format_bytes(2 * 1024 * 1024 * 1024 * 1024), "2.00 TB");
    }

    #[test]
    fn parses_docker_and_journal_sizes() {
        assert_eq!(parse_human_size("0B"), Some(0));
        assert_eq!(parse_human_size("8.192kB (0%)"), Some(8_192));
        assert_eq!(parse_human_size("75.82MB (49%)"), Some(75_820_000));
        assert_eq!(parse_human_size("13.92GB (58%)"), Some(13_920_000_000));
        assert_eq!(parse_human_size("11.6GB"), Some(11_600_000_000));
        assert_eq!(parse_human_size("200M"), Some(200 * 1024 * 1024));
        assert_eq!(
            parse_human_size("307.6M"),
            Some((307.6_f64 * 1024.0 * 1024.0).round() as u64)
        );
        assert_eq!(parse_human_size("2GiB"), Some(2 * 1024 * 1024 * 1024));
        assert_eq!(parse_human_size("512 bytes"), Some(512));
        assert_eq!(parse_human_size("642.5\u{a0}MB"), Some(642_500_000));
        assert_eq!(parse_human_size("642.5\u{202f}MB"), Some(642_500_000));
        assert_eq!(parse_human_size("1PB"), Some(1_000_000_000_000_000));
        assert_eq!(parse_human_size("99999999999999999999TB"), None);
        assert_eq!(parse_human_size("invalid"), None);
        assert_eq!(parse_human_size("-5M"), None);
    }

    #[test]
    fn checked_cutoff_days_handles_extreme_values_without_panic_or_wrap() {
        let now = chrono::Utc::now();
        assert!(checked_cutoff_days(now, 0).is_some_and(|dt| dt == now));
        assert!(checked_cutoff_days(now, 30).is_some_and(|dt| dt < now));
        assert_eq!(checked_cutoff_days(now, u64::MAX), None);
        assert_eq!(checked_cutoff_days(now, i64::MAX as u64), None);
        assert_eq!(checked_cutoff_days(now, 100_000_000_000_000), None);
    }

    #[test]
    fn formats_sample_lists_with_and_without_truncation() {
        assert_eq!(format_sample_list::<&str>(&[], 3), "");
        assert_eq!(format_sample_list(&["a", "b"], 3), "a, b");
        assert_eq!(format_sample_list(&["a", "b", "c"], 3), "a, b, c");
        assert_eq!(
            format_sample_list(&["a", "b", "c", "d", "e"], 3),
            "a, b, c (+2 more)"
        );
    }
}
