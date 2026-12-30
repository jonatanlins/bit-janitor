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

/// Formats a duration in milliseconds into a concise human-readable string
/// (e.g., `"450 ms"`, `"1.5 s"`, `"42 s"`, `"2m 15s"`, `"1h 4m"`).
pub fn format_duration_ms(duration_ms: u64) -> String {
    if duration_ms < 1_000 {
        return format!("{duration_ms} ms");
    }
    if duration_ms < 10_000 {
        return format!("{:.1} s", duration_ms as f64 / 1_000.0);
    }
    let total_secs = duration_ms / 1_000;
    if total_secs < 60 {
        return format!("{total_secs} s");
    }
    let total_mins = total_secs / 60;
    let rem_secs = total_secs % 60;
    if total_mins < 60 {
        return if rem_secs == 0 {
            format!("{total_mins}m")
        } else {
            format!("{total_mins}m {rem_secs}s")
        };
    }
    let hours = total_mins / 60;
    let rem_mins = total_mins % 60;
    if rem_mins == 0 {
        format!("{hours}h")
    } else {
        format!("{hours}h {rem_mins}m")
    }
}

/// Formats the time remaining until `target` relative to `now`
/// (e.g., `"in 2d 4h"`, `"in 3h 15m"`, `"in 12m"`, `"in < 1m"`, `"due now"`, `"overdue"`).
pub fn format_relative_until(
    target: chrono::DateTime<chrono::Utc>,
    now: chrono::DateTime<chrono::Utc>,
) -> String {
    let delta = target.signed_duration_since(now);
    if delta <= chrono::TimeDelta::zero() {
        return if delta >= -chrono::TimeDelta::minutes(5) {
            "due now".to_string()
        } else {
            "overdue".to_string()
        };
    }
    let total_mins = delta.num_minutes();
    if total_mins == 0 {
        return "in < 1m".to_string();
    }
    if total_mins < 60 {
        return format!("in {total_mins}m");
    }
    let total_hours = delta.num_hours();
    let rem_mins = total_mins % 60;
    if total_hours < 24 {
        return if rem_mins == 0 {
            format!("in {total_hours}h")
        } else {
            format!("in {total_hours}h {rem_mins}m")
        };
    }
    let days = delta.num_days();
    let rem_hours = total_hours % 24;
    if rem_hours == 0 {
        format!("in {days}d")
    } else {
        format!("in {days}d {rem_hours}h")
    }
}

/// Formats how long ago `past` occurred relative to `now`
/// (e.g., `"just now"`, `"12m ago"`, `"3h ago"`, `"5d ago"`, or `"YYYY-MM-DD"` when >= 30 days).
pub fn format_relative_ago(
    past: chrono::DateTime<chrono::Utc>,
    now: chrono::DateTime<chrono::Utc>,
) -> String {
    let delta = now.signed_duration_since(past);
    if delta < chrono::TimeDelta::seconds(60) {
        return "just now".to_string();
    }
    if delta < chrono::TimeDelta::hours(1) {
        return format!("{}m ago", delta.num_minutes());
    }
    if delta < chrono::TimeDelta::days(1) {
        return format!("{}h ago", delta.num_hours());
    }
    if delta < chrono::TimeDelta::days(30) {
        return format!("{}d ago", delta.num_days());
    }
    past.format("%Y-%m-%d").to_string()
}

/// Formats a UTC timestamp in the given fixed timezone offset (e.g., `"Sun, Dec 29 at 03:00"`).
pub fn format_timestamp_with_offset(
    ts: chrono::DateTime<chrono::Utc>,
    offset: chrono::FixedOffset,
) -> String {
    ts.with_timezone(&offset)
        .format("%a, %b %-d at %H:%M")
        .to_string()
}

/// Formats a UTC timestamp in the local timezone (e.g., `"Sun, Dec 29 at 03:00"`).
pub fn format_timestamp_local(ts: chrono::DateTime<chrono::Utc>) -> String {
    ts.with_timezone(&chrono::Local)
        .format("%a, %b %-d at %H:%M")
        .to_string()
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

    #[test]
    fn formats_durations_cleanly() {
        assert_eq!(format_duration_ms(0), "0 ms");
        assert_eq!(format_duration_ms(450), "450 ms");
        assert_eq!(format_duration_ms(1_500), "1.5 s");
        assert_eq!(format_duration_ms(9_500), "9.5 s");
        assert_eq!(format_duration_ms(12_300), "12 s");
        assert_eq!(format_duration_ms(60_000), "1m");
        assert_eq!(format_duration_ms(135_000), "2m 15s");
        assert_eq!(format_duration_ms(3_600_000), "1h");
        assert_eq!(format_duration_ms(3_840_000), "1h 4m");
    }

    #[test]
    fn formats_relative_until_and_ago_and_timestamps() {
        use chrono::{FixedOffset, TimeDelta, TimeZone, Utc};

        let now = Utc.with_ymd_and_hms(2026, 12, 29, 12, 0, 0).unwrap();
        assert_eq!(format_relative_until(now, now), "due now");
        assert_eq!(
            format_relative_until(now - TimeDelta::minutes(3), now),
            "due now"
        );
        assert_eq!(
            format_relative_until(now - TimeDelta::minutes(10), now),
            "overdue"
        );
        assert_eq!(
            format_relative_until(now + TimeDelta::seconds(30), now),
            "in < 1m"
        );
        assert_eq!(
            format_relative_until(now + TimeDelta::minutes(15), now),
            "in 15m"
        );
        assert_eq!(
            format_relative_until(now + TimeDelta::hours(3), now),
            "in 3h"
        );
        assert_eq!(
            format_relative_until(now + TimeDelta::minutes(195), now),
            "in 3h 15m"
        );
        assert_eq!(
            format_relative_until(now + TimeDelta::days(2), now),
            "in 2d"
        );
        assert_eq!(
            format_relative_until(now + TimeDelta::hours(52), now),
            "in 2d 4h"
        );

        assert_eq!(
            format_relative_ago(now + TimeDelta::seconds(5), now),
            "just now"
        );
        assert_eq!(
            format_relative_ago(now - TimeDelta::seconds(45), now),
            "just now"
        );
        assert_eq!(
            format_relative_ago(now - TimeDelta::minutes(12), now),
            "12m ago"
        );
        assert_eq!(
            format_relative_ago(now - TimeDelta::hours(5), now),
            "5h ago"
        );
        assert_eq!(format_relative_ago(now - TimeDelta::days(7), now), "7d ago");
        assert_eq!(
            format_relative_ago(now - TimeDelta::days(45), now),
            "2026-11-14"
        );

        let utc_minus_3 = FixedOffset::west_opt(3 * 3600).unwrap();
        let sample = Utc.with_ymd_and_hms(2026, 12, 27, 6, 0, 0).unwrap();
        assert_eq!(
            format_timestamp_with_offset(sample, utc_minus_3),
            "Sun, Dec 27 at 03:00"
        );
    }
}
