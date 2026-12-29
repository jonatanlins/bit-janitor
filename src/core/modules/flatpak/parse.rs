use crate::core::format::{format_sample_list, parse_human_size};
use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum FlatpakScope {
    User,
    System,
}

impl FlatpakScope {
    pub(super) fn flag(self) -> &'static str {
        match self {
            Self::User => "--user",
            Self::System => "--system",
        }
    }

    pub(super) fn item_id(self) -> &'static str {
        match self {
            Self::User => "flatpak:user:unused",
            Self::System => "flatpak:system:unused",
        }
    }

    pub(super) fn label(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::System => "system",
        }
    }

    pub(super) fn requires_root(self) -> bool {
        matches!(self, Self::System)
    }

    pub(super) fn from_item_id(id: &str) -> Option<Self> {
        match id {
            "flatpak:user:unused" => Some(Self::User),
            "flatpak:system:unused" => Some(Self::System),
            _ => None,
        }
    }
}

/// Parses `flatpak uninstall [--user|--system] --unused` table output into `(app_id, branch)` pairs.
///
/// Ignores informational pinned-runtime notices and returns empty when nothing unused is listed.
pub(super) fn parse_flatpak_unused_output(output: &str) -> Vec<(String, String)> {
    if output.contains("Nothing unused to uninstall") {
        return Vec::new();
    }

    output.lines().filter_map(parse_unused_line).collect()
}

fn parse_unused_line(raw_line: &str) -> Option<(String, String)> {
    let trimmed = raw_line.trim();
    let (num_prefix, rest) = trimmed.split_once('.')?;
    if num_prefix.is_empty() || !num_prefix.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }

    let mut tokens = rest.split_whitespace();
    let mut first = tokens.next()?;
    if first.starts_with('[') && first.ends_with(']') {
        first = tokens.next()?;
    }

    // Full ref triple (`runtime/org.foo.Platform/x86_64/23.08`) vs table columns (`org.foo.Platform 23.08 r`)
    if let Some(id_and_rest) = first.strip_prefix("runtime/") {
        let parts: Vec<&str> = id_and_rest.split('/').collect();
        if let (Some(app_id), Some(branch)) = (parts.first(), parts.last())
            && !app_id.is_empty()
        {
            return Some(((*app_id).to_string(), (*branch).to_string()));
        }
    }

    let branch = tokens.next().unwrap_or_default().to_string();
    Some((first.to_string(), branch))
}

/// Parses `flatpak list --runtime --columns=application,branch,size` output into `(app_id, branch) -> bytes`.
pub(super) fn parse_flatpak_runtime_sizes(output: &str) -> HashMap<(String, String), u64> {
    let mut sizes = HashMap::new();
    for raw_line in output.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some((app, branch, bytes)) = parse_runtime_size_line(line) {
            sizes.insert((app, branch), bytes);
        }
    }
    sizes
}

fn parse_runtime_size_line(line: &str) -> Option<(String, String, u64)> {
    let (app_id, branch, size_str) = if line.contains('\t') {
        let mut cols = line.split('\t').map(str::trim);
        (cols.next()?, cols.next()?, cols.next()?.to_string())
    } else {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 3 {
            return None;
        }
        // `size` may be `"642.5 MB"` (two tokens) or `"642.5MB"` (one token)
        (parts[0], parts[1], parts[2..].join(" "))
    };
    if app_id.eq_ignore_ascii_case("application") && size_str.eq_ignore_ascii_case("size") {
        return None;
    }
    let bytes = parse_human_size(&size_str)?;
    Some((app_id.to_string(), branch.to_string(), bytes))
}

pub(super) fn format_ref_sample(refs: &[(String, String)]) -> String {
    let formatted: Vec<Cow<'_, str>> = refs
        .iter()
        .map(|(id, branch)| {
            if branch.is_empty() {
                Cow::Borrowed(id.as_str())
            } else {
                Cow::Owned(format!("{id}/{branch}"))
            }
        })
        .collect();
    format_sample_list(&formatted, 4)
}

pub(super) fn sum_unused_runtime_bytes(
    unused_refs: &[(String, String)],
    size_map: &HashMap<(String, String), u64>,
) -> u64 {
    if unused_refs.is_empty() || size_map.is_empty() {
        return 0;
    }

    let mut by_app: HashMap<&str, BTreeMap<&str, u64>> = HashMap::new();
    for ((app, branch), &bytes) in size_map {
        by_app
            .entry(app.as_str())
            .or_default()
            .insert(branch.as_str(), bytes);
    }

    let mut total_bytes = 0u64;
    for (app_id, branch) in unused_refs {
        if let Some(&b) = by_app.get(app_id.as_str()).and_then(|branches| {
            branches
                .get(branch.as_str())
                .or_else(|| branches.values().next())
        }) {
            total_bytes = total_bytes.saturating_add(b);
        }
    }
    total_bytes
}

pub(super) fn is_prompt_or_empty_output(combined: &str) -> bool {
    let lower = combined.to_ascii_lowercase();
    combined.contains("Nothing unused to uninstall")
        || combined.contains("Proceed with")
        || lower.contains("[y/n]")
        || lower.contains("aborted")
        || combined.trim().is_empty()
}
