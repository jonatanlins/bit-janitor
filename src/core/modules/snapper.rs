use crate::core::command::{CommandSpec, HostPlatform};
use crate::core::error::{CleanerError, Result};
use crate::core::format::{format_bytes, parse_human_size};
use crate::core::types::{
    ActionStatus, CleanActionResult, CleanContext, CleanReport, CleanerModule, ModuleCategory,
    PrivilegedTask, RetentionMode, RetentionPolicy, RetentionUnit, RiskLevel, ScanContext,
    ScanItem, ScanReport,
};
use chrono::{DateTime, Duration, NaiveDateTime, Utc};
use std::collections::{BTreeMap, HashMap};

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

/// Logical retention unit: either an atomic `Pre`+`Post` pair or an unpaired `Single` snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnapshotUnit {
    Pair {
        pre: SnapperSnapshot,
        post: SnapperSnapshot,
    },
    Single(SnapperSnapshot),
}

impl SnapshotUnit {
    /// Highest snapshot number in this unit (used for newest-first ordering).
    pub fn newest_number(&self) -> u64 {
        match self {
            Self::Pair { pre, post } => pre.number.max(post.number),
            Self::Single(s) => s.number,
        }
    }

    /// Most recent known timestamp for the unit; returns `None` if either snapshot in a pair lacks a valid date.
    pub fn newest_date(&self) -> Option<DateTime<Utc>> {
        match self {
            Self::Pair { pre, post } => Some(pre.date?.max(post.date?)),
            Self::Single(s) => s.date,
        }
    }

    /// Returns `true` if any member snapshot is `#0`, active, default, or marked `important=yes`.
    pub fn is_protected(&self) -> bool {
        match self {
            Self::Pair { pre, post } => pre.is_protected() || post.is_protected(),
            Self::Single(s) => s.is_protected(),
        }
    }

    pub fn used_bytes(&self) -> u64 {
        match self {
            Self::Pair { pre, post } => pre.used_bytes.saturating_add(post.used_bytes),
            Self::Single(s) => s.used_bytes,
        }
    }

    pub fn numbers(&self) -> Vec<u64> {
        match self {
            Self::Pair { pre, post } => vec![pre.number, post.number],
            Self::Single(s) => vec![s.number],
        }
    }
}

/// Cleaner module for openSUSE Btrfs Snapper snapshots (`snapper`).
#[derive(Debug, Default)]
pub struct SnapperModule;

impl SnapperModule {
    pub fn new() -> Self {
        Self
    }

    /// Parses one RFC-4180 CSV line (supporting quoted fields with embedded commas and `""` escapes).
    pub fn parse_csv_line(line: &str) -> Vec<String> {
        let mut fields = Vec::new();
        let mut current = String::new();
        let mut in_quotes = false;
        let mut chars = line.chars().peekable();

        while let Some(ch) = chars.next() {
            if in_quotes {
                if ch == '"' {
                    if chars.peek() == Some(&'"') {
                        chars.next();
                        current.push('"');
                    } else {
                        in_quotes = false;
                    }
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

    pub fn is_valid_snapper_config(name: &str) -> bool {
        !name.is_empty()
            && !name.starts_with('-')
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    }

    /// Parses `snapper --csvout list-configs` into `(config_name, subvolume)` pairs.
    pub fn parse_snapper_configs_csv(csv: &str) -> Vec<(String, String)> {
        let mut lines = csv.lines().map(str::trim).filter(|l| !l.is_empty());
        let Some(header_line) = lines.next() else {
            return Vec::new();
        };
        let header: Vec<String> = Self::parse_csv_line(header_line)
            .into_iter()
            .map(|h| h.to_ascii_lowercase())
            .collect();
        let cfg_idx = header.iter().position(|h| h == "config").unwrap_or(0);
        let sub_idx = header.iter().position(|h| h == "subvolume").unwrap_or(1);

        let mut configs = Vec::new();
        for line in lines {
            let cols = Self::parse_csv_line(line);
            let Some(cfg) = cols.get(cfg_idx).map(String::as_str) else {
                continue;
            };
            if Self::is_valid_snapper_config(cfg) {
                let sub = cols.get(sub_idx).cloned().unwrap_or_default();
                configs.push((cfg.to_string(), sub));
            }
        }
        configs
    }

    /// Extracts snapshot ID from `btrfs subvolume get-default /` output (e.g., `... path @/.snapshots/42/snapshot`).
    pub fn parse_btrfs_default_snapshot_id(output: &str) -> Option<u64> {
        let idx = output.find("/.snapshots/")?;
        let rest = &output[idx + "/.snapshots/".len()..];
        let id_str = rest.split('/').next()?.trim();
        id_str.parse::<u64>().ok()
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

    /// Parses header-driven CSV output from `snapper --utc --csvout -c <config> list`.
    pub fn parse_snapper_csv(csv: &str) -> Result<Vec<SnapperSnapshot>> {
        let mut lines = csv.lines().map(str::trim).filter(|l| !l.is_empty());
        let Some(header_line) = lines.next() else {
            return Ok(Vec::new());
        };

        let header: Vec<String> = Self::parse_csv_line(header_line)
            .into_iter()
            .map(|h| h.to_ascii_lowercase())
            .collect();
        let col_idx = |name: &str| header.iter().position(|h| h == name);

        let num_col = col_idx("number").ok_or_else(|| {
            CleanerError::ParseError("snapper CSV missing `number` column".to_string())
        })?;
        let def_col = col_idx("default");
        let act_col = col_idx("active");
        let type_col = col_idx("type");
        let pre_col = col_idx("pre-number");
        let date_col = col_idx("date");
        let space_col = col_idx("used-space");
        let desc_col = col_idx("description");
        let userdata_col = col_idx("userdata");

        let mut snapshots = Vec::new();
        for line in lines {
            let cols = Self::parse_csv_line(line);
            let Some(raw_num) = cols.get(num_col).map(|s| s.trim()) else {
                continue;
            };
            let mut is_default = def_col
                .and_then(|i| cols.get(i))
                .is_some_and(|v| Self::parse_snapper_bool(v));
            let mut is_active = act_col
                .and_then(|i| cols.get(i))
                .is_some_and(|v| Self::parse_snapper_bool(v));

            let stripped_num = raw_num.trim_end_matches(['*', '+', '-']);
            if raw_num.ends_with('*') {
                is_default = true;
                is_active = true;
            } else if raw_num.ends_with('-') {
                is_active = true;
            } else if raw_num.ends_with('+') {
                is_default = true;
            }

            let Ok(number) = stripped_num.parse::<u64>() else {
                continue;
            };

            let snap_type = match type_col
                .and_then(|i| cols.get(i))
                .map(|s| s.to_ascii_lowercase())
                .as_deref()
            {
                Some("pre") => SnapshotType::Pre,
                Some("post") => SnapshotType::Post,
                _ => SnapshotType::Single,
            };

            let pre_number = pre_col
                .and_then(|i| cols.get(i))
                .and_then(|s| s.trim().parse::<u64>().ok());

            let date = date_col
                .and_then(|i| cols.get(i))
                .and_then(|s| Self::parse_snapper_date(s));

            let used_bytes = space_col
                .and_then(|i| cols.get(i))
                .and_then(|s| {
                    let t = s.trim();
                    t.parse::<u64>().ok().or_else(|| parse_human_size(t))
                })
                .unwrap_or(0);

            let description = desc_col
                .and_then(|i| cols.get(i))
                .cloned()
                .unwrap_or_default();

            let is_important = userdata_col
                .and_then(|i| cols.get(i))
                .is_some_and(|u| Self::has_important_userdata(u));

            snapshots.push(SnapperSnapshot {
                number,
                is_default,
                is_active,
                snap_type,
                pre_number,
                date,
                used_bytes,
                description,
                is_important,
            });
        }

        Ok(snapshots)
    }

    /// Pairs matching `Pre`/`Post` snapshots into atomic [`SnapshotUnit`]s and filters
    /// removable units under `policy`.
    ///
    /// - Snapshot `#0`, active, default, and `important=yes` snapshots (and their pair mates)
    ///   are ALWAYS protected.
    /// - `keep_generations` is clamped to `>= 1`.
    /// - When `older_than_days` is set, units missing a valid date are conservatively skipped.
    pub fn select_removable_snapshot_units(
        snapshots: &[SnapperSnapshot],
        policy: &RetentionPolicy,
        now: DateTime<Utc>,
    ) -> (Vec<SnapshotUnit>, bool) {
        let mut by_num: BTreeMap<u64, SnapperSnapshot> = BTreeMap::new();
        for snap in snapshots {
            if snap.number > 0 {
                by_num.insert(snap.number, snap.clone());
            }
        }

        // Map pre_number -> lowest matching post snapshot number
        let mut pre_to_post: HashMap<u64, u64> = HashMap::new();
        for snap in by_num.values() {
            if snap.snap_type == SnapshotType::Post
                && let Some(pre_num) = snap.pre_number
                && by_num
                    .get(&pre_num)
                    .is_some_and(|p| p.snap_type == SnapshotType::Pre)
            {
                pre_to_post.entry(pre_num).or_insert(snap.number);
            }
        }

        let mut consumed: HashMap<u64, bool> = HashMap::new();
        let mut units = Vec::new();
        for (pre_num, post_num) in &pre_to_post {
            if let (Some(pre), Some(post)) = (by_num.get(pre_num), by_num.get(post_num)) {
                consumed.insert(*pre_num, true);
                consumed.insert(*post_num, true);
                units.push(SnapshotUnit::Pair {
                    pre: pre.clone(),
                    post: post.clone(),
                });
            }
        }
        for (num, snap) in &by_num {
            if !consumed.contains_key(num) {
                units.push(SnapshotUnit::Single(snap.clone()));
            }
        }

        units.sort_by_key(|u| std::cmp::Reverse(u.newest_number()));

        let raw_keep = policy.keep_generations.unwrap_or(5);
        let clamped_keep_zero = raw_keep == 0;
        let keep = raw_keep.max(1);
        let cutoff = policy
            .older_than_days
            .map(|days| now - Duration::days(days as i64));

        let removable = units
            .into_iter()
            .enumerate()
            .filter(|(idx, unit)| {
                if unit.is_protected() {
                    return false;
                }
                if *idx < keep {
                    return false;
                }
                if let Some(cutoff_dt) = cutoff {
                    return unit.newest_date().is_some_and(|dt| dt <= cutoff_dt);
                }
                true
            })
            .map(|(_, unit)| unit)
            .collect();

        (removable, clamped_keep_zero)
    }

    fn is_permission_denied_msg(msg: &str) -> bool {
        let lower = msg.to_ascii_lowercase();
        lower.contains("no permissions")
            || lower.contains("permission denied")
            || lower.contains("access denied")
            || lower.contains("org.freedesktop.dbus.error.accessdenied")
            || lower.contains("failure (io error)")
    }

    fn scan_report(
        &self,
        available: bool,
        unavailable_reason: Option<String>,
        items: Vec<ScanItem>,
        warnings: Vec<String>,
    ) -> ScanReport {
        ScanReport {
            module_id: self.id().to_string(),
            module_name: self.name().to_string(),
            module_description: self.description().to_string(),
            category: self.category(),
            retention_mode: self.retention_mode(),
            risk_level: self.risk_level(),
            requires_root: available && !items.is_empty(),
            available,
            unavailable_reason,
            items,
            warnings,
        }
    }
}

impl CleanerModule for SnapperModule {
    fn id(&self) -> &'static str {
        "snapper"
    }

    fn name(&self) -> &'static str {
        "Btrfs Snapper Snapshots"
    }

    fn short_name(&self) -> &'static str {
        "Snapper"
    }

    fn description(&self) -> &'static str {
        "Safely prunes old Btrfs Snapper snapshots while protecting #0, active/default subvolumes, and pre/post pairs"
    }

    fn category(&self) -> ModuleCategory {
        ModuleCategory::System
    }

    fn retention_mode(&self) -> RetentionMode {
        RetentionMode::GenerationsAndAge {
            unit: RetentionUnit::Snapshots,
        }
    }

    fn risk_level(&self) -> RiskLevel {
        RiskLevel::Moderate
    }

    fn requires_root(&self) -> bool {
        true
    }

    fn scan(&self, ctx: &ScanContext) -> Result<ScanReport> {
        if ctx.platform != HostPlatform::Linux {
            return Ok(self.scan_report(
                false,
                Some("Btrfs Snapper is only supported on Linux".to_string()),
                Vec::new(),
                Vec::new(),
            ));
        }

        if !ctx.runner.command_exists("snapper") {
            return Ok(self.scan_report(
                false,
                Some("Snapper (`snapper`) is not installed".to_string()),
                Vec::new(),
                Vec::new(),
            ));
        }

        let cfg_out = match ctx
            .runner
            .run_allow_nonzero("snapper", &["--csvout", "list-configs"])
        {
            Ok(out) => out,
            Err(err) => {
                return Ok(self.scan_report(
                    false,
                    Some(format!("Failed to list Snapper configs: {err}")),
                    Vec::new(),
                    Vec::new(),
                ));
            }
        };

        let cfg_combined = format!("{}\n{}", cfg_out.stdout, cfg_out.stderr);
        if !cfg_out.success() && Self::is_permission_denied_msg(&cfg_combined) {
            return Ok(self.scan_report(
                false,
                Some(
                    "Snapper requires root or ALLOW_USERS permission to list snapshots; run CLI with sudo or configure ALLOW_USERS in /etc/snapper/configs/<name>."
                        .to_string(),
                ),
                Vec::new(),
                Vec::new(),
            ));
        }
        if !cfg_out.success() {
            return Ok(self.scan_report(
                false,
                Some(format!(
                    "Snapper list-configs failed: {}",
                    cfg_combined.trim()
                )),
                Vec::new(),
                Vec::new(),
            ));
        }

        let configs = Self::parse_snapper_configs_csv(&cfg_out.stdout);
        if configs.is_empty() {
            return Ok(self.scan_report(true, None, Vec::new(), Vec::new()));
        }

        let btrfs_default_root_id = if ctx.runner.command_exists("btrfs") {
            ctx.runner
                .run_allow_nonzero("btrfs", &["subvolume", "get-default", "/"])
                .ok()
                .filter(|o| o.success())
                .and_then(|o| Self::parse_btrfs_default_snapshot_id(&o.stdout))
        } else {
            None
        };

        let mut items = Vec::new();
        let mut warnings = Vec::new();
        let mut warned_clamp = false;
        let mut permission_blocked_configs = 0usize;

        for (config, subvolume) in &configs {
            let list_out = match ctx
                .runner
                .run_allow_nonzero("snapper", &["--utc", "--csvout", "-c", config, "list"])
            {
                Ok(out) => out,
                Err(err) => {
                    warnings.push(format!("Failed to list Snapper config `{config}`: {err}"));
                    continue;
                }
            };

            let combined = format!("{}\n{}", list_out.stdout, list_out.stderr);
            if !list_out.success() {
                if Self::is_permission_denied_msg(&combined) {
                    permission_blocked_configs += 1;
                    warnings.push(format!(
                        "Permission denied listing Snapper config `{config}` (configure ALLOW_USERS or run CLI with sudo)"
                    ));
                } else {
                    warnings.push(format!(
                        "Snapper list for `{config}` failed: {}",
                        combined.trim()
                    ));
                }
                continue;
            }

            let mut snapshots = match Self::parse_snapper_csv(&list_out.stdout) {
                Ok(snaps) => snaps,
                Err(err) => {
                    warnings.push(format!("Failed to parse Snapper CSV for `{config}`: {err}"));
                    continue;
                }
            };

            if subvolume == "/"
                && let Some(default_id) = btrfs_default_root_id
            {
                for s in &mut snapshots {
                    if s.number == default_id {
                        s.is_default = true;
                    }
                }
            }

            let (removable_units, clamped) =
                Self::select_removable_snapshot_units(&snapshots, &ctx.retention, ctx.now);
            if clamped && !warned_clamp {
                warned_clamp = true;
                warnings.push(
                    "Clamped Snapper snapshot retention from 0 to 1 (active/default snapshots are always preserved)"
                        .to_string(),
                );
            }

            for unit in removable_units {
                match &unit {
                    SnapshotUnit::Pair { pre, post } => {
                        let date_str = post
                            .date
                            .or(pre.date)
                            .map(|d| d.format("%Y-%m-%d %H:%M UTC").to_string())
                            .unwrap_or_else(|| "unknown date".to_string());
                        let desc = if !pre.description.is_empty() {
                            pre.description.clone()
                        } else {
                            post.description.clone()
                        };
                        let bytes = unit.used_bytes();
                        items.push(ScanItem {
                            id: format!("snapper:{config}:pair:{}:{}", pre.number, post.number),
                            title: format!(
                                "Snapper [{config}] pair #{} + #{}",
                                pre.number, post.number
                            ),
                            description: format!(
                                "{date_str} — {} (used {})",
                                if desc.is_empty() { "pre/post" } else { &desc },
                                format_bytes(bytes)
                            ),
                            path: None,
                            size_bytes: bytes,
                            size_estimated: true,
                            risk_level: RiskLevel::Moderate,
                            selected_by_default: true,
                            requires_root: true,
                        });
                    }
                    SnapshotUnit::Single(snap) => {
                        let date_str = snap
                            .date
                            .map(|d| d.format("%Y-%m-%d %H:%M UTC").to_string())
                            .unwrap_or_else(|| "unknown date".to_string());
                        let bytes = snap.used_bytes;
                        items.push(ScanItem {
                            id: format!("snapper:{config}:single:{}", snap.number),
                            title: format!("Snapper [{config}] snapshot #{}", snap.number),
                            description: format!(
                                "{date_str} — {} (used {})",
                                if snap.description.is_empty() {
                                    "single"
                                } else {
                                    &snap.description
                                },
                                format_bytes(bytes)
                            ),
                            path: None,
                            size_bytes: bytes,
                            size_estimated: true,
                            risk_level: RiskLevel::Moderate,
                            selected_by_default: true,
                            requires_root: true,
                        });
                    }
                }
            }
        }

        if permission_blocked_configs == configs.len() && items.is_empty() {
            return Ok(self.scan_report(
                false,
                Some(
                    "Snapper requires root or ALLOW_USERS permission to list snapshots; run CLI with sudo or configure ALLOW_USERS in /etc/snapper/configs/<name>."
                        .to_string(),
                ),
                items,
                warnings,
            ));
        }

        Ok(self.scan_report(true, None, items, warnings))
    }

    fn clean(&self, ctx: &CleanContext, dry_run: bool) -> Result<CleanReport> {
        let scan_report = self.scan(&ctx.scan)?;
        let mut actions = Vec::new();
        let mut logs = Vec::new();
        let mut errors = Vec::new();
        let mut bytes_reclaimed = 0u64;

        if !scan_report.available {
            return Ok(CleanReport {
                module_id: self.id().to_string(),
                module_name: self.name().to_string(),
                dry_run,
                actions,
                bytes_reclaimed,
                logs,
                errors,
            });
        }

        let mut per_config: BTreeMap<String, (Vec<u64>, Vec<ScanItem>)> = BTreeMap::new();
        for item in &scan_report.items {
            if !ctx.is_selected(item) {
                continue;
            }
            let Some(rest) = item.id.strip_prefix("snapper:") else {
                continue;
            };
            let parts: Vec<&str> = rest.split(':').collect();
            let Some(config) = parts.first().copied() else {
                continue;
            };
            if !Self::is_valid_snapper_config(config) {
                continue;
            }

            let parsed_nums: Option<Vec<u64>> = match parts.get(1).copied() {
                Some("pair") if parts.len() == 4 => parts[2]
                    .parse::<u64>()
                    .ok()
                    .zip(parts[3].parse::<u64>().ok())
                    .filter(|(a, b)| *a > 0 && *b > 0)
                    .map(|(a, b)| vec![a, b]),
                Some("single") if parts.len() == 3 => parts[2]
                    .parse::<u64>()
                    .ok()
                    .filter(|n| *n > 0)
                    .map(|n| vec![n]),
                _ => None,
            };

            let Some(nums) = parsed_nums else {
                let msg = format!("Refusing invalid or protected snapshot ID `{}`", item.id);
                errors.push(msg.clone());
                actions.push(CleanActionResult {
                    item_id: item.id.clone(),
                    description: item.title.clone(),
                    bytes_reclaimed: 0,
                    bytes_estimated: true,
                    command: None,
                    status: ActionStatus::Failed(msg),
                });
                continue;
            };

            let entry = per_config.entry(config.to_string()).or_default();
            entry.0.extend(nums);
            entry.1.push(item.clone());
        }

        let backend = ctx.scan.runner.privilege_backend_label();
        let mut local_tasks: Vec<PrivilegedTask> = Vec::new();

        for (config, (mut nums, cfg_items)) in per_config {
            nums.sort_unstable();
            nums.dedup();
            if nums.is_empty() || nums.contains(&0) {
                continue;
            }

            let mut args = vec![
                "-c".to_string(),
                config.clone(),
                "delete".to_string(),
                "--sync".to_string(),
            ];
            for n in &nums {
                args.push(n.to_string());
            }
            let spec = CommandSpec::new("snapper", args, true);
            let cmd_display = spec.display_command();
            let total_est: u64 = cfg_items.iter().map(|i| i.size_bytes).sum();

            if dry_run {
                logs.push(format!(
                    "[dry-run] Would execute ({backend}): {cmd_display}"
                ));
                bytes_reclaimed = bytes_reclaimed.saturating_add(total_est);
                for item in cfg_items {
                    actions.push(CleanActionResult {
                        item_id: item.id,
                        description: item.title,
                        bytes_reclaimed: item.size_bytes,
                        bytes_estimated: true,
                        command: Some(cmd_display.clone()),
                        status: ActionStatus::DryRun,
                    });
                }
            } else {
                let item_ids: Vec<String> = cfg_items.iter().map(|i| i.id.clone()).collect();
                let task = PrivilegedTask {
                    module_id: self.id().to_string(),
                    item_id: format!("snapper:{config}:batch"),
                    item_ids,
                    description: format!(
                        "Delete {} snapshot(s) from Snapper config `{config}`",
                        nums.len()
                    ),
                    estimated_bytes: total_est,
                    commands: vec![spec],
                };
                if let Some(queue) = &ctx.privileged_queue {
                    let mut q = queue.lock().expect("lock privileged queue");
                    q.push(task);
                    logs.push(format!(
                        "Queued privileged Snapper cleanup ({cmd_display}) for single {backend} batch"
                    ));
                    for item in cfg_items {
                        actions.push(CleanActionResult {
                            item_id: item.id,
                            description: item.title,
                            bytes_reclaimed: item.size_bytes,
                            bytes_estimated: true,
                            command: Some(cmd_display.clone()),
                            status: ActionStatus::Skipped,
                        });
                    }
                } else {
                    local_tasks.push(task);
                    for item in cfg_items {
                        actions.push(CleanActionResult {
                            item_id: item.id,
                            description: item.title,
                            bytes_reclaimed: item.size_bytes,
                            bytes_estimated: true,
                            command: Some(cmd_display.clone()),
                            status: ActionStatus::Skipped,
                        });
                    }
                }
            }
        }

        if !dry_run && !local_tasks.is_empty() {
            match ctx.scan.runner.run_privileged_tasks(&local_tasks) {
                Ok(outcomes) => {
                    for (idx, task) in local_tasks.iter().enumerate() {
                        let cmd_display = task
                            .commands
                            .iter()
                            .map(CommandSpec::display_command)
                            .collect::<Vec<_>>()
                            .join("; ");
                        let outcome = outcomes.get(idx);
                        if outcome.is_some_and(|o| o.success()) {
                            logs.push(format!("Executed ({backend}): {cmd_display}"));
                            for action in &mut actions {
                                if task.item_ids.contains(&action.item_id) {
                                    action.status = ActionStatus::Cleaned;
                                    bytes_reclaimed =
                                        bytes_reclaimed.saturating_add(action.bytes_reclaimed);
                                }
                            }
                        } else {
                            let msg = match outcome {
                                Some(o) if !o.output.trim().is_empty() => format!(
                                    "command `{cmd_display}` failed (exit {}): {}",
                                    o.exit_code,
                                    o.output.trim()
                                ),
                                Some(o) => {
                                    format!("command `{cmd_display}` failed (exit {})", o.exit_code)
                                }
                                None => format!("missing outcome for `{cmd_display}`"),
                            };
                            errors.push(msg.clone());
                            for action in &mut actions {
                                if task.item_ids.contains(&action.item_id) {
                                    action.status = ActionStatus::Failed(msg.clone());
                                    action.bytes_reclaimed = 0;
                                }
                            }
                        }
                    }
                }
                Err(err) => {
                    let msg = err.to_string();
                    errors.push(msg.clone());
                    for action in &mut actions {
                        if action.status == ActionStatus::Skipped {
                            action.status = ActionStatus::Failed(msg.clone());
                            action.bytes_reclaimed = 0;
                        }
                    }
                }
            }
        }

        Ok(CleanReport {
            module_id: self.id().to_string(),
            module_name: self.name().to_string(),
            dry_run,
            actions,
            bytes_reclaimed,
            logs,
            errors,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::command::{CommandOutput, MockCommandRunner};
    use std::path::PathBuf;
    use std::sync::Arc;

    #[test]
    fn parses_csv_with_quotes_commas_important_and_markers() {
        let csv = "\
config,subvolume,number,default,active,type,pre-number,date,user,used-space,cleanup,description,userdata
root,/,0,no,no,single,,,root,0,,current,
root,/,10,no,no,pre,,2026-10-01 12:00:00,root,1048576,number,\"zypp(zypper), update\",
root,/,11,no,no,post,10,2026-10-01 12:05:00,root,2097152,number,after update,
root,/,12*,no,no,single,,2026-12-08 09:00:00,root,4194304,number,booted snapshot,\"important=yes, foo=bar\"
root,/,13-,no,no,single,,2026-12-08 10:00:00,root,1024,number,active only,
root,/,14+,no,no,single,,2026-12-08 11:00:00,root,1024,number,default only,
root,/,15,-,no,single,,2026-12-08 12:00:00,root,1024,number,dash placeholder,
";
        let snaps = SnapperModule::parse_snapper_csv(csv).expect("parse csv");
        assert_eq!(snaps.len(), 7);
        assert_eq!(snaps[0].number, 0);
        assert!(snaps[0].is_protected());

        assert_eq!(snaps[1].snap_type, SnapshotType::Pre);
        assert_eq!(snaps[1].description, "zypp(zypper), update");
        assert_eq!(snaps[1].used_bytes, 1_048_576);

        assert_eq!(snaps[2].snap_type, SnapshotType::Post);
        assert_eq!(snaps[2].pre_number, Some(10));

        assert_eq!(snaps[3].number, 12);
        assert!(snaps[3].is_default);
        assert!(snaps[3].is_active);
        assert!(snaps[3].is_important);
        assert!(snaps[3].is_protected());

        assert_eq!(snaps[4].number, 13);
        assert!(snaps[4].is_active);
        assert!(!snaps[4].is_default);
        assert!(snaps[4].is_protected());

        assert_eq!(snaps[5].number, 14);
        assert!(snaps[5].is_default);
        assert!(!snaps[5].is_active);
        assert!(snaps[5].is_protected());

        assert_eq!(snaps[6].number, 15);
        assert!(!snaps[6].is_default);
        assert!(!snaps[6].is_active);
        assert!(!snaps[6].is_protected());
    }

    #[test]
    fn protects_active_default_important_zero_pairs_and_respects_keep_days_intersection() {
        let now = DateTime::parse_from_rfc3339("2026-12-09T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let mk_date = |days_ago: i64| Some(now - Duration::days(days_ago));

        let snaps = vec![
            SnapperSnapshot {
                number: 0,
                is_default: false,
                is_active: false,
                snap_type: SnapshotType::Single,
                pre_number: None,
                date: None,
                used_bytes: 0,
                description: "current".into(),
                is_important: false,
            },
            // Old pair #1/#2 (50 days old) -> removable when keep <= 2
            SnapperSnapshot {
                number: 1,
                is_default: false,
                is_active: false,
                snap_type: SnapshotType::Pre,
                pre_number: None,
                date: mk_date(50),
                used_bytes: 1000,
                description: "zypper".into(),
                is_important: false,
            },
            SnapperSnapshot {
                number: 2,
                is_default: false,
                is_active: false,
                snap_type: SnapshotType::Post,
                pre_number: Some(1),
                date: mk_date(50),
                used_bytes: 2000,
                description: "".into(),
                is_important: false,
            },
            // Pair #3/#4 where #4 is active -> BOTH #3 and #4 must be protected!
            SnapperSnapshot {
                number: 3,
                is_default: false,
                is_active: false,
                snap_type: SnapshotType::Pre,
                pre_number: None,
                date: mk_date(40),
                used_bytes: 500,
                description: "active pair pre".into(),
                is_important: false,
            },
            SnapperSnapshot {
                number: 4,
                is_default: false,
                is_active: true,
                snap_type: SnapshotType::Post,
                pre_number: Some(3),
                date: mk_date(40),
                used_bytes: 500,
                description: "active pair post".into(),
                is_important: false,
            },
            // Snapshot #5 with invalid/missing date -> must NOT be deleted when --days is active
            SnapperSnapshot {
                number: 5,
                is_default: false,
                is_active: false,
                snap_type: SnapshotType::Single,
                pre_number: None,
                date: None,
                used_bytes: 777,
                description: "no date".into(),
                is_important: false,
            },
            // Recent single #6 (2 days old) -> protected by both keep=1 and days=14
            SnapperSnapshot {
                number: 6,
                is_default: false,
                is_active: false,
                snap_type: SnapshotType::Single,
                pre_number: None,
                date: mk_date(2),
                used_bytes: 888,
                description: "recent".into(),
                is_important: false,
            },
        ];

        // keep=0 clamps to 1, days=14 protects #6 and #5 (no date) and #3+#4 (active), deletes pair #1+#2
        let (removable, clamped) = SnapperModule::select_removable_snapshot_units(
            &snaps,
            &RetentionPolicy {
                keep_generations: Some(0),
                older_than_days: Some(14),
            },
            now,
        );
        assert!(clamped);
        assert_eq!(removable.len(), 1);
        assert_eq!(removable[0].numbers(), vec![1, 2]);
        assert_eq!(removable[0].used_bytes(), 3000);
    }

    #[test]
    fn btrfs_get_default_cross_check_and_explicit_delete_ids_without_ranges() {
        assert_eq!(
            SnapperModule::parse_btrfs_default_snapshot_id(
                "ID 267 gen 12345 top level 256 path @/.snapshots/42/snapshot\n"
            ),
            Some(42)
        );

        let configs_csv = "config,subvolume\nroot,/\nhome,/home\n";
        let root_csv = "\
config,subvolume,number,default,active,type,pre-number,date,user,used-space,cleanup,description,userdata
root,/,0,no,no,single,,,root,0,,current,
root,/,10,no,no,pre,,2026-01-01 00:00:00,root,1000,number,dup pre,
root,/,11,no,no,post,10,2026-01-01 00:05:00,root,2000,number,dup post,
root,/,42,no,no,single,,2026-01-02 00:00:00,root,3000,number,btrfs default disguised,
root,/,50,yes,yes,single,,2026-12-08 00:00:00,root,4000,number,active,
";
        let runner = Arc::new(
            MockCommandRunner::new()
                .on_command(
                    "snapper",
                    &["--csvout", "list-configs"],
                    Ok(CommandOutput::ok(configs_csv)),
                )
                .on_command(
                    "snapper",
                    &["--utc", "--csvout", "-c", "root", "list"],
                    Ok(CommandOutput::ok(root_csv)),
                )
                .on_command(
                    "snapper",
                    &["--utc", "--csvout", "-c", "home", "list"],
                    Ok(CommandOutput::ok("config,subvolume,number\n")),
                )
                .on_command(
                    "btrfs",
                    &["subvolume", "get-default", "/"],
                    Ok(CommandOutput::ok(
                        "ID 300 gen 99 top level 256 path @/.snapshots/42/snapshot\n",
                    )),
                ),
        );

        let mut ctx = ScanContext::for_home(runner.clone(), PathBuf::from("/tmp"));
        ctx.retention = RetentionPolicy {
            keep_generations: Some(1),
            older_than_days: None,
        };
        let module = SnapperModule::new();
        let scan = module.scan(&ctx).expect("scan");
        assert!(scan.available);
        assert_eq!(scan.items.len(), 1);
        assert_eq!(scan.items[0].id, "snapper:root:pair:10:11");
        assert!(!scan.items.iter().any(|i| i.id.contains("42")));

        let clean = module.clean(&CleanContext::new(ctx), false).expect("clean");
        assert!(clean.errors.is_empty());
        let batches = runner.recorded_privileged_batches();
        assert_eq!(batches.len(), 1);
        assert_eq!(batches[0][0].program, "snapper");
        assert_eq!(
            batches[0][0].args,
            vec!["-c", "root", "delete", "--sync", "10", "11"]
        );
    }

    #[test]
    fn reports_unavailable_on_permission_denied_with_allow_users_hint() {
        let runner = Arc::new(MockCommandRunner::new().on_command_status(
            "snapper",
            &["--csvout", "list-configs"],
            CommandOutput {
                status_code: 1,
                stdout: String::new(),
                stderr: "Failure (no permissions).".to_string(),
            },
        ));
        let ctx = ScanContext::for_home(runner, PathBuf::from("/tmp"));
        let scan = SnapperModule::new().scan(&ctx).expect("scan");
        assert!(!scan.available);
        assert!(
            scan.unavailable_reason
                .as_deref()
                .unwrap()
                .contains("ALLOW_USERS")
        );
    }
}
