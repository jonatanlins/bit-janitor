use crate::core::format::parse_human_size;

/// Parses `coredumpctl list --no-pager --no-legend` output into
/// `(on_disk_count, estimated_bytes)`.
///
/// Entries whose `COREFILE` column is `missing`, `none`, or `journal` do not correspond
/// to removable files in `/var/lib/systemd/coredump` and are excluded.
pub(super) fn parse_coredumpctl_list_summary(output: &str) -> (usize, u64) {
    let mut count = 0usize;
    let mut total_bytes = 0u64;

    for raw_line in output.lines() {
        let line = raw_line.trim();
        if line.is_empty()
            || line.eq_ignore_ascii_case("no coredumps found.")
            || line.starts_with("TIME ")
        {
            continue;
        }

        let tokens: Vec<&str> = line.split_whitespace().collect();
        if let Some(cf) = extract_corefile_token(&tokens)
            && matches!(
                cf.to_ascii_lowercase().as_str(),
                "missing" | "none" | "journal"
            )
        {
            continue;
        }

        count += 1;
        if let Some(bytes) = tokens.last().and_then(|last| parse_trailing_size(last)) {
            total_bytes = total_bytes.saturating_add(bytes);
        }
    }

    (count, total_bytes)
}

/// Counts on-disk coredump entries returned by `coredumpctl list --no-pager --no-legend`.
pub(super) fn parse_coredumpctl_list_count(output: &str) -> usize {
    parse_coredumpctl_list_summary(output).0
}

fn extract_corefile_token<'a>(tokens: &[&'a str]) -> Option<&'a str> {
    tokens
        .iter()
        .position(|t| t.starts_with("SIG"))
        .and_then(|sig_idx| tokens.get(sig_idx + 1).copied())
        .or_else(|| {
            if tokens.len() >= 10
                && tokens[4..=7]
                    .iter()
                    .all(|t| !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()))
            {
                tokens.get(8).copied()
            } else {
                None
            }
        })
}

fn parse_trailing_size(last: &str) -> Option<u64> {
    let starts_digit = last.bytes().next().is_some_and(|b| b.is_ascii_digit());
    let has_alpha = last.bytes().any(|b| b.is_ascii_alphabetic());
    if starts_digit && has_alpha {
        parse_human_size(last)
    } else {
        None
    }
}
