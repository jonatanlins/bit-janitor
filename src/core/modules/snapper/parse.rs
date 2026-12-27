use crate::core::error::{CleanerError, Result};
use crate::core::format::parse_human_size;
use chrono::{DateTime, NaiveDateTime, Utc};

/// Snapper snapshot type parsed from `snapper --csvout list`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotType {
    Single,
    Pre,
    Post,
}

/// One Btrfs snapshot row parsed from Snapper CSV output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapperSnapshot {
    pub number: u64,
    pub is_default: bool,
    pub is_active: bool,
    pub snap_type: SnapshotType,
    pub pre_number: Option<u64>,
    pub date: Option<DateTime<Utc>>,
    pub used_bytes: u64,
    pub description: String,
    pub is_important: bool,
}

impl SnapperSnapshot {
    /// Returns `true` if this snapshot must NEVER be removed automatically.
    pub fn is_protected(&self) -> bool {
        self.number == 0 || self.is_active || self.is_default || self.is_important
    }
}

struct CsvColumns {
    number: usize,
    default: Option<usize>,
    active: Option<usize>,
    snap_type: Option<usize>,
    pre_number: Option<usize>,
    date: Option<usize>,
    used_space: Option<usize>,
    description: Option<usize>,
    userdata: Option<usize>,
}

impl CsvColumns {
    fn from_header(header_line: &str) -> Result<Self> {
        let header: Vec<String> = parse_csv_line(header_line)
            .into_iter()
            .map(|h| h.to_ascii_lowercase())
            .collect();
        let col_idx = |name: &str| header.iter().position(|h| h == name);

        let number = col_idx("number").ok_or_else(|| {
            CleanerError::ParseError("snapper CSV missing `number` column".to_string())
        })?;
        Ok(Self {
            number,
            default: col_idx("default"),
            active: col_idx("active"),
            snap_type: col_idx("type"),
            pre_number: col_idx("pre-number"),
            date: col_idx("date"),
            used_space: col_idx("used-space"),
            description: col_idx("description"),
            userdata: col_idx("userdata"),
        })
    }
}

/// Parses one RFC-4180 CSV line (supporting quoted fields with embedded commas and `""` escapes).
pub(super) fn parse_csv_line(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();

    while let Some(ch) = chars.next() {
        if in_quotes {
            if ch == '"' && chars.peek() == Some(&'"') {
                chars.next();
                current.push('"');
            } else if ch == '"' {
                in_quotes = false;
            } else {
                current.push(ch);
            }
        } else if ch == '"' {
            in_quotes = true;
        } else if ch == ',' {
            fields.push(current.trim().to_string());
            current.clear();
        } else {
            current.push(ch);
        }
    }
    fields.push(current.trim().to_string());
    fields
}

pub(super) fn is_valid_snapper_config(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Parses `snapper --csvout list-configs` into `(config_name, subvolume)` pairs.
pub(super) fn parse_snapper_configs_csv(csv: &str) -> Vec<(String, String)> {
    let mut lines = csv.lines().map(str::trim).filter(|l| !l.is_empty());
    let Some(header_line) = lines.next() else {
        return Vec::new();
    };
    let header: Vec<String> = parse_csv_line(header_line)
        .into_iter()
        .map(|h| h.to_ascii_lowercase())
        .collect();
    let Some(cfg_idx) = header.iter().position(|h| h == "config") else {
        return Vec::new();
    };
    let sub_idx = header.iter().position(|h| h == "subvolume").unwrap_or(1);

    let mut configs = Vec::new();
    for line in lines {
        let cols = parse_csv_line(line);
        let Some(cfg) = cols.get(cfg_idx).map(String::as_str) else {
            continue;
        };
        if is_valid_snapper_config(cfg) {
            let sub = cols.get(sub_idx).cloned().unwrap_or_default();
            configs.push((cfg.to_string(), sub));
        }
    }
    configs
}

/// Extracts snapshot ID from `btrfs subvolume get-default /` output
/// (e.g., `... path @/.snapshots/42/snapshot` or `... path .snapshots/42/snapshot`).
pub(super) fn parse_btrfs_default_snapshot_id(output: &str) -> Option<u64> {
    let rest = if let Some(idx) = output.find("/.snapshots/") {
        &output[idx + "/.snapshots/".len()..]
    } else if let Some(idx) = output.find(" .snapshots/") {
        &output[idx + " .snapshots/".len()..]
    } else {
        output.trim_start().strip_prefix(".snapshots/")?
    };
    let id_str = rest.split('/').next()?.trim();
    id_str.parse::<u64>().ok()
}

/// Parses header-driven CSV output from `snapper --utc --csvout -c <config> list`.
pub(super) fn parse_snapper_csv(csv: &str) -> Result<Vec<SnapperSnapshot>> {
    let mut lines = csv.lines().map(str::trim).filter(|l| !l.is_empty());
    let Some(header_line) = lines.next() else {
        return Ok(Vec::new());
    };
    let cols_map = CsvColumns::from_header(header_line)?;

    let snapshots = lines
        .filter_map(|line| {
            let cols = parse_csv_line(line);
            parse_snapshot_row(&cols, &cols_map)
        })
        .collect();
    Ok(snapshots)
}

fn parse_snapshot_row(cols: &[String], map: &CsvColumns) -> Option<SnapperSnapshot> {
    let raw_num = cols.get(map.number)?.trim();
    let col_default = map
        .default
        .and_then(|i| cols.get(i))
        .is_some_and(|v| parse_snapper_bool(v));
    let col_active = map
        .active
        .and_then(|i| cols.get(i))
        .is_some_and(|v| parse_snapper_bool(v));

    let (number, is_default, is_active) = parse_number_and_flags(raw_num, col_default, col_active)?;

    Some(SnapperSnapshot {
        number,
        is_default,
        is_active,
        snap_type: parse_snapshot_type(map.snap_type.and_then(|i| cols.get(i))),
        pre_number: map
            .pre_number
            .and_then(|i| cols.get(i))
            .and_then(|s| s.trim().parse::<u64>().ok()),
        date: map
            .date
            .and_then(|i| cols.get(i))
            .and_then(|s| parse_snapper_date(s)),
        used_bytes: map
            .used_space
            .and_then(|i| cols.get(i))
            .and_then(|s| parse_used_space(s))
            .unwrap_or(0),
        description: map
            .description
            .and_then(|i| cols.get(i))
            .cloned()
            .unwrap_or_default(),
        is_important: map
            .userdata
            .and_then(|i| cols.get(i))
            .is_some_and(|u| has_important_userdata(u)),
    })
}

fn parse_snapshot_type(raw: Option<&String>) -> SnapshotType {
    match raw.map(|s| s.to_ascii_lowercase()).as_deref() {
        Some("pre") => SnapshotType::Pre,
        Some("post") => SnapshotType::Post,
        _ => SnapshotType::Single,
    }
}

fn parse_used_space(raw: &str) -> Option<u64> {
    let t = raw.trim();
    t.parse::<u64>().ok().or_else(|| parse_human_size(t))
}

fn parse_number_and_flags(
    raw_num: &str,
    mut is_default: bool,
    mut is_active: bool,
) -> Option<(u64, bool, bool)> {
    let stripped_num = raw_num.trim_end_matches(['*', '+', '-']);
    if raw_num.ends_with('*') {
        is_default = true;
        is_active = true;
    } else if raw_num.ends_with('-') {
        is_active = true;
    } else if raw_num.ends_with('+') {
        is_default = true;
    }
    let number = stripped_num.parse::<u64>().ok()?;
    Some((number, is_default, is_active))
}

fn parse_snapper_bool(val: &str) -> bool {
    let lower = val.trim().to_ascii_lowercase();
    matches!(lower.as_str(), "yes" | "true" | "1")
}

fn parse_snapper_date(raw: &str) -> Option<DateTime<Utc>> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(naive) = NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S") {
        return Some(DateTime::<Utc>::from_naive_utc_and_offset(naive, Utc));
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(s) {
        return Some(dt.with_timezone(&Utc));
    }
    None
}

fn has_important_userdata(userdata: &str) -> bool {
    userdata.split([',', ';']).any(|pair| {
        pair.split_once('=').is_some_and(|(k, v)| {
            k.trim().eq_ignore_ascii_case("important") && v.trim().eq_ignore_ascii_case("yes")
        })
    })
}

pub(super) fn is_permission_denied_msg(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("no permissions")
        || lower.contains("permission denied")
        || lower.contains("access denied")
        || lower.contains("org.freedesktop.dbus.error.accessdenied")
        || lower.contains("failure (io error)")
}
