use crate::core::format::parse_human_size;
use crate::core::types::ScanContext;

/// Parses `paccache -d` output into `Some((candidate_count, bytes_saved))`.
pub(super) fn parse_paccache_dry_run(output: &str) -> Option<(usize, u64)> {
    let lower = output.to_ascii_lowercase();
    if lower.contains("no candidate packages found") {
        return Some((0, 0));
    }

    for line in output.lines() {
        let line_lower = line.to_ascii_lowercase();
        let Some(after_colon) = line_lower
            .find("finished dry run:")
            .map(|idx| &line[idx + "finished dry run:".len()..])
        else {
            continue;
        };

        let trimmed = after_colon.trim();
        let count_str = trimmed.split_whitespace().next()?;
        let count = count_str.parse::<usize>().ok()?;

        let saved_bytes = if let Some(saved_idx) = trimmed.to_ascii_lowercase().find("saved:") {
            let rest = &trimmed[saved_idx + "saved:".len()..];
            let size_part = rest.split(')').next().unwrap_or(rest).trim();
            parse_human_size(size_part).unwrap_or(0)
        } else {
            0
        };

        return Some((count, saved_bytes));
    }

    None
}

/// Validates an Arch package name token before passing it to `pacman -Rns`.
pub(super) fn is_valid_arch_pkg_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+' | b'@'))
}

/// Sums `Installed Size : <value>` fields from `pacman -Qi` output.
pub(super) fn parse_pacman_installed_sizes(output: &str) -> u64 {
    let mut total = 0u64;
    for line in output.lines() {
        let Some((key, val)) = line.split_once(':') else {
            continue;
        };
        if key.trim().eq_ignore_ascii_case("Installed Size")
            && let Some(bytes) = parse_human_size(val.trim())
        {
            total = total.saturating_add(bytes);
        }
    }
    total
}

/// Splits `pacman -Qtdq` stdout into `(valid_package_names, rejected_count)`.
pub(super) fn parse_orphan_lines(stdout: &str) -> (Vec<String>, usize) {
    let mut orphans = Vec::new();
    let mut rejected = 0usize;
    for line in stdout.lines() {
        let pkg = line.trim();
        if pkg.is_empty() {
            continue;
        }
        if is_valid_arch_pkg_name(pkg) {
            orphans.push(pkg.to_string());
        } else {
            rejected += 1;
        }
    }
    (orphans, rejected)
}

pub(super) fn effective_keep(ctx: &ScanContext, warnings: &mut Option<&mut Vec<String>>) -> usize {
    // TODO(audit): Defaults `keep_generations: None` to 3 here, whereas
    // `RetentionPolicy::default()` and `snapper` default to 5.
    let raw = ctx.policy.retention.keep_generations.unwrap_or(3);
    if raw == 0 {
        if let Some(w) = warnings.as_deref_mut() {
            w.push(
                "Clamped Pacman cache retention from 0 to 1 (refusing to wipe all cached package versions)"
                    .to_string(),
            );
        }
        1
    } else {
        raw
    }
}
