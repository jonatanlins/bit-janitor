use crate::core::error::{CleanerError, Result};
use crate::core::types::{CleanReport, OptInKind, RetentionPolicy, RiskLevel};
use chrono::{DateTime, Local, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use std::fmt;

/// Current JSON schema version for persisted schedule config and history files.
pub const SCHEDULE_SCHEMA_VERSION: u32 = 1;

/// Maximum number of run history entries retained in `schedule-history.json` (newest first).
pub const MAX_HISTORY_ENTRIES: usize = 100;

fn default_schema_version() -> u32 {
    SCHEDULE_SCHEMA_VERSION
}

fn default_day_of_month() -> u8 {
    1
}

/// Recurrence cadence for unattended scheduled cleans.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScheduleFrequency {
    Daily,
    Every2Days,
    Every3Days,
    #[default]
    Weekly,
    Monthly,
}

impl ScheduleFrequency {
    /// All supported frequencies in UI presentation order.
    pub const fn all() -> &'static [Self] {
        &[
            Self::Daily,
            Self::Every2Days,
            Self::Every3Days,
            Self::Weekly,
            Self::Monthly,
        ]
    }

    /// Human-readable label for GUI and CLI summaries.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Daily => "Daily",
            Self::Every2Days => "Every 2 days",
            Self::Every3Days => "Every 3 days",
            Self::Weekly => "Weekly",
            Self::Monthly => "Monthly",
        }
    }

    /// Compact pill label for constrained UI rows.
    pub const fn short_label(self) -> &'static str {
        match self {
            Self::Daily => "Daily",
            Self::Every2Days => "2 Days",
            Self::Every3Days => "3 Days",
            Self::Weekly => "Weekly",
            Self::Monthly => "Monthly",
        }
    }

    /// Canonical CLI flag token (kebab-case).
    pub const fn cli_name(self) -> &'static str {
        match self {
            Self::Daily => "daily",
            Self::Every2Days => "every-2-days",
            Self::Every3Days => "every-3-days",
            Self::Weekly => "weekly",
            Self::Monthly => "monthly",
        }
    }

    /// Parses a CLI cadence token (accepts kebab-case or snake_case aliases).
    pub fn from_cli_name(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "daily" => Some(Self::Daily),
            "every-2-days" | "every_2_days" | "2d" => Some(Self::Every2Days),
            "every-3-days" | "every_3_days" | "3d" => Some(Self::Every3Days),
            "weekly" => Some(Self::Weekly),
            "monthly" => Some(Self::Monthly),
            _ => None,
        }
    }

    /// Returns the fixed day interval for multi-day cadences (`Some(2)` or `Some(3)`).
    pub const fn interval_days(self) -> Option<u32> {
        match self {
            Self::Every2Days => Some(2),
            Self::Every3Days => Some(3),
            Self::Daily | Self::Weekly | Self::Monthly => None,
        }
    }
}

impl fmt::Display for ScheduleFrequency {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// Day of the week used when [`ScheduleFrequency::Weekly`] is active.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Weekday {
    Mon,
    Tue,
    Wed,
    Thu,
    Fri,
    Sat,
    #[default]
    Sun,
}

impl Weekday {
    /// All weekdays in Monday-through-Sunday presentation order.
    pub const fn all() -> &'static [Self] {
        &[
            Self::Mon,
            Self::Tue,
            Self::Wed,
            Self::Thu,
            Self::Fri,
            Self::Sat,
            Self::Sun,
        ]
    }

    /// Converts to [`chrono::Weekday`].
    pub const fn to_chrono(self) -> chrono::Weekday {
        match self {
            Self::Mon => chrono::Weekday::Mon,
            Self::Tue => chrono::Weekday::Tue,
            Self::Wed => chrono::Weekday::Wed,
            Self::Thu => chrono::Weekday::Thu,
            Self::Fri => chrono::Weekday::Fri,
            Self::Sat => chrono::Weekday::Sat,
            Self::Sun => chrono::Weekday::Sun,
        }
    }

    /// Converts from [`chrono::Weekday`].
    pub const fn from_chrono(day: chrono::Weekday) -> Self {
        match day {
            chrono::Weekday::Mon => Self::Mon,
            chrono::Weekday::Tue => Self::Tue,
            chrono::Weekday::Wed => Self::Wed,
            chrono::Weekday::Thu => Self::Thu,
            chrono::Weekday::Fri => Self::Fri,
            chrono::Weekday::Sat => Self::Sat,
            chrono::Weekday::Sun => Self::Sun,
        }
    }

    /// 3-letter weekday abbreviation expected by `systemd.time(7)` `OnCalendar`.
    pub const fn systemd_name(self) -> &'static str {
        self.short_label()
    }

    /// Numeric weekday expected by cron and `launchd` (`0` = Sunday .. `6` = Saturday).
    pub const fn cron_number(self) -> u8 {
        match self {
            Self::Sun => 0,
            Self::Mon => 1,
            Self::Tue => 2,
            Self::Wed => 3,
            Self::Thu => 4,
            Self::Fri => 5,
            Self::Sat => 6,
        }
    }

    /// Numeric weekday expected by `launchd.plist(5)` `StartCalendarInterval` (`0` = Sunday .. `6` = Saturday).
    pub const fn launchd_number(self) -> u8 {
        self.cron_number()
    }

    /// Short 3-letter label (`"Mon"`..`"Sun"`).
    pub const fn short_label(self) -> &'static str {
        match self {
            Self::Mon => "Mon",
            Self::Tue => "Tue",
            Self::Wed => "Wed",
            Self::Thu => "Thu",
            Self::Fri => "Fri",
            Self::Sat => "Sat",
            Self::Sun => "Sun",
        }
    }

    /// Full English weekday name (`"Monday"`..`"Sunday"`).
    pub const fn full_label(self) -> &'static str {
        match self {
            Self::Mon => "Monday",
            Self::Tue => "Tuesday",
            Self::Wed => "Wednesday",
            Self::Thu => "Thursday",
            Self::Fri => "Friday",
            Self::Sat => "Saturday",
            Self::Sun => "Sunday",
        }
    }

    /// Canonical lowercase CLI token (`"mon"`..`"sun"`).
    pub const fn cli_name(self) -> &'static str {
        match self {
            Self::Mon => "mon",
            Self::Tue => "tue",
            Self::Wed => "wed",
            Self::Thu => "thu",
            Self::Fri => "fri",
            Self::Sat => "sat",
            Self::Sun => "sun",
        }
    }

    /// Parses a short or full weekday token (case-insensitive).
    pub fn from_cli_name(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "mon" | "monday" => Some(Self::Mon),
            "tue" | "tuesday" => Some(Self::Tue),
            "wed" | "wednesday" => Some(Self::Wed),
            "thu" | "thursday" => Some(Self::Thu),
            "fri" | "friday" => Some(Self::Fri),
            "sat" | "saturday" => Some(Self::Sat),
            "sun" | "sunday" => Some(Self::Sun),
            _ => None,
        }
    }
}

impl fmt::Display for Weekday {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.full_label())
    }
}

/// Local wall-clock time (`00:00`..`23:59`) when scheduled cleans run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TimeOfDay {
    pub hour: u8,
    pub minute: u8,
}

impl Default for TimeOfDay {
    fn default() -> Self {
        Self { hour: 3, minute: 0 }
    }
}

impl TimeOfDay {
    /// Constructs a validated [`TimeOfDay`], rejecting `hour > 23` or `minute > 59`.
    pub fn new(hour: u8, minute: u8) -> Result<Self> {
        let time = Self { hour, minute };
        time.validate()?;
        Ok(time)
    }

    /// Validates `hour <= 23` and `minute <= 59`.
    pub fn validate(self) -> Result<()> {
        if self.hour > 23 {
            return Err(CleanerError::InvalidConfig(format!(
                "invalid schedule hour `{}` (expected 0..=23)",
                self.hour
            )));
        }
        if self.minute > 59 {
            return Err(CleanerError::InvalidConfig(format!(
                "invalid schedule minute `{}` (expected 0..=59)",
                self.minute
            )));
        }
        Ok(())
    }

    /// Parses `"HH:MM"` (24-hour clock) into a validated [`TimeOfDay`].
    pub fn parse_hh_mm(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        let Some((h_str, m_str)) = trimmed.split_once(':') else {
            return Err(CleanerError::InvalidConfig(format!(
                "invalid time `{raw}` (expected HH:MM in 24-hour format)"
            )));
        };
        if h_str.is_empty()
            || h_str.len() > 2
            || m_str.len() != 2
            || !h_str.bytes().all(|b| b.is_ascii_digit())
            || !m_str.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(CleanerError::InvalidConfig(format!(
                "invalid time `{raw}` (expected HH:MM in 24-hour format)"
            )));
        }
        let hour: u8 = h_str.parse().map_err(|_| {
            CleanerError::InvalidConfig(format!("invalid schedule hour in `{raw}`"))
        })?;
        let minute: u8 = m_str.parse().map_err(|_| {
            CleanerError::InvalidConfig(format!("invalid schedule minute in `{raw}`"))
        })?;
        Self::new(hour, minute)
    }

    /// Formats as zero-padded `"HH:MM"`.
    pub fn format_hh_mm(self) -> String {
        format!("{:02}:{:02}", self.hour, self.minute)
    }
}

impl fmt::Display for TimeOfDay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:02}:{:02}", self.hour, self.minute)
    }
}

/// Risk scope controlling which unprivileged items are eligible during scheduled runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScheduleProfile {
    /// Cleans only `RiskLevel::Safe`, non-root, default-selected items plus safe unprivileged opt-ins.
    #[default]
    Safe,
    /// Cleans all non-root default-selected items (`Safe` + `Moderate`) plus enabled unprivileged opt-ins.
    Complete,
}

impl ScheduleProfile {
    /// All supported profiles in presentation order.
    pub const fn all() -> &'static [Self] {
        &[Self::Safe, Self::Complete]
    }

    /// Human-readable name.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Safe => "Safe",
            Self::Complete => "Complete",
        }
    }

    /// Concise user-facing explanation of what the profile cleans.
    pub const fn description(self) -> &'static str {
        match self {
            Self::Safe => {
                "Safe-risk caches, temp files, user runtimes, and Nix GC only (never touches Trash, containers, or generations)"
            }
            Self::Complete => {
                "All non-root default cleaners including Trash, unused container images/build cache, Home Manager generations (respecting retention), and stale Nix GC roots"
            }
        }
    }

    /// Canonical CLI flag token.
    pub const fn cli_name(self) -> &'static str {
        match self {
            Self::Safe => "safe",
            Self::Complete => "complete",
        }
    }

    /// Parses a CLI profile token (case-insensitive).
    pub fn from_cli_name(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "safe" => Some(Self::Safe),
            "complete" => Some(Self::Complete),
            _ => None,
        }
    }
}

impl fmt::Display for ScheduleProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// Persisted user configuration for unattended scheduled cleans (`schedule.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduleConfig {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub frequency: ScheduleFrequency,
    #[serde(default)]
    pub time: TimeOfDay,
    #[serde(default)]
    pub weekday: Weekday,
    #[serde(default = "default_day_of_month")]
    pub day_of_month: u8,
    #[serde(default)]
    pub profile: ScheduleProfile,
    #[serde(default)]
    pub retention: RetentionPolicy,
    #[serde(default)]
    pub excluded_modules: Vec<String>,
    #[serde(default)]
    pub opt_ins: Vec<OptInKind>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub instance_id: String,
    #[serde(default)]
    pub cadence_generation: u64,
    pub anchor_date: NaiveDate,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_scheduled_run_at: Option<DateTime<Utc>>,
    pub updated_at: DateTime<Utc>,
}

impl Default for ScheduleConfig {
    fn default() -> Self {
        let now = Local::now();
        Self::default_at(now)
    }
}

impl ScheduleConfig {
    /// Creates a disabled default [`ScheduleConfig`] anchored at `now`.
    pub fn default_at(now: DateTime<Local>) -> Self {
        Self {
            schema_version: SCHEDULE_SCHEMA_VERSION,
            enabled: false,
            frequency: ScheduleFrequency::Weekly,
            time: TimeOfDay::default(),
            weekday: Weekday::Sun,
            day_of_month: 1,
            profile: ScheduleProfile::Safe,
            retention: RetentionPolicy::default(),
            excluded_modules: Vec::new(),
            opt_ins: Vec::new(),
            instance_id: String::new(),
            cadence_generation: 0,
            anchor_date: now.date_naive(),
            last_scheduled_run_at: None,
            updated_at: now.with_timezone(&Utc),
        }
    }

    /// Normalizes canonical list ordering and deduplication (`excluded_modules`, `opt_ins`).
    pub fn normalize(&mut self) {
        for id in &mut self.excluded_modules {
            let trimmed = id.trim();
            if trimmed.len() != id.len() {
                *id = trimmed.to_string();
            }
        }
        self.excluded_modules.sort();
        self.excluded_modules.dedup();
        self.opt_ins.sort();
        self.opt_ins.dedup();
    }

    /// Validates all configuration invariants, failing loudly on invalid fields.
    pub fn validate(&self) -> Result<()> {
        if self.schema_version != SCHEDULE_SCHEMA_VERSION {
            return Err(CleanerError::InvalidConfig(format!(
                "unsupported schedule config schema_version `{}` (expected `{SCHEDULE_SCHEMA_VERSION}`)",
                self.schema_version
            )));
        }
        self.time.validate()?;
        if self.instance_id.chars().any(char::is_control) {
            return Err(CleanerError::InvalidConfig(
                "schedule instance_id must not contain control characters".to_string(),
            ));
        }
        if !(1..=28).contains(&self.day_of_month) {
            return Err(CleanerError::InvalidConfig(format!(
                "invalid schedule day_of_month `{}` (expected 1..=28)",
                self.day_of_month
            )));
        }
        for id in &self.excluded_modules {
            if id.trim().is_empty() {
                return Err(CleanerError::InvalidConfig(
                    "excluded_modules must not contain empty module IDs".to_string(),
                ));
            }
        }
        for opt_in in &self.opt_ins {
            if !opt_in.is_unprivileged() {
                return Err(CleanerError::InvalidConfig(format!(
                    "opt-in `{}` requires root privileges and cannot be enabled for unattended scheduled cleans",
                    opt_in.cli_name()
                )));
            }
        }
        Ok(())
    }

    /// Returns a concise human-readable cadence description (e.g., `"Sundays at 03:00"`).
    pub fn cadence_summary(&self) -> String {
        let time = self.time.format_hh_mm();
        match self.frequency {
            ScheduleFrequency::Daily => format!("Daily at {time}"),
            ScheduleFrequency::Every2Days => format!("Every 2 days at {time}"),
            ScheduleFrequency::Every3Days => format!("Every 3 days at {time}"),
            ScheduleFrequency::Weekly => format!("{}s at {time}", self.weekday.full_label()),
            ScheduleFrequency::Monthly => {
                format!("Day {} of each month at {time}", self.day_of_month)
            }
        }
    }
}

/// How a recorded scheduled-clean execution was triggered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScheduleTrigger {
    Scheduled,
    Manual,
}

impl ScheduleTrigger {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Scheduled => "Scheduled",
            Self::Manual => "Manual",
        }
    }
}

/// Overall outcome of a scheduled-clean execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunOutcome {
    Success,
    Partial,
    Failed,
}

impl RunOutcome {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Success => "Success",
            Self::Partial => "Partial",
            Self::Failed => "Failed",
        }
    }
}

/// Per-module outcome summary persisted inside [`ScheduleHistoryEntry`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleRunSummary {
    pub module_id: String,
    pub module_name: String,
    pub bytes_reclaimed: u64,
    pub items_cleaned: usize,
    pub items_failed: usize,
    #[serde(default)]
    pub errors: Vec<String>,
}

/// Persisted record of a single scheduled or manual unattended clean run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduleHistoryEntry {
    pub id: String,
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub duration_ms: u64,
    pub trigger: ScheduleTrigger,
    pub profile: ScheduleProfile,
    pub outcome: RunOutcome,
    pub total_bytes_reclaimed: u64,
    pub modules_cleaned: usize,
    pub modules_failed: usize,
    pub summary: String,
    #[serde(default)]
    pub modules: Vec<ModuleRunSummary>,
    #[serde(default)]
    pub errors: Vec<String>,
}

/// On-disk JSON envelope for `schedule-history.json` (newest entries first, capped at [`MAX_HISTORY_ENTRIES`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduleHistoryFile {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    #[serde(default)]
    pub entries: Vec<ScheduleHistoryEntry>,
}

impl Default for ScheduleHistoryFile {
    fn default() -> Self {
        Self {
            schema_version: SCHEDULE_SCHEMA_VERSION,
            entries: Vec::new(),
        }
    }
}

/// Active native OS scheduler backend detected on the host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SchedulerBackendKind {
    SystemdUser,
    Cron,
    Launchd,
    Unavailable,
}

impl SchedulerBackendKind {
    /// Human-readable backend name for CLI and GUI status indicators.
    pub const fn label(self) -> &'static str {
        match self {
            Self::SystemdUser => "systemd user timer",
            Self::Cron => "user crontab",
            Self::Launchd => "macOS LaunchAgent",
            Self::Unavailable => "unavailable",
        }
    }
}

impl fmt::Display for SchedulerBackendKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// Live inspection snapshot of the host's OS scheduler registration state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackendStatus {
    pub backend: SchedulerBackendKind,
    pub installed: bool,
    pub active: bool,
    pub detail: String,
}

/// Dynamic metadata describing a host-active module that has unprivileged items for scheduled runs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EligibleModuleInfo {
    pub id: String,
    pub name: String,
    pub short_name: String,
    pub description: String,
    pub risk_level: RiskLevel,
    pub safe_profile_eligible: bool,
    pub complete_profile_eligible: bool,
    pub has_partial_root_items: bool,
}

/// Combined schedule status returned to CLI and GUI callers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduleStatus {
    pub config: ScheduleConfig,
    pub backend: BackendStatus,
    pub next_run_at: Option<DateTime<Utc>>,
    pub history: Vec<ScheduleHistoryEntry>,
    pub eligible_modules: Vec<EligibleModuleInfo>,
}

/// Result of invoking [`crate::core::schedule::run_scheduled_clean`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ScheduledRunResult {
    SkippedNotEnabled,
    SkippedNotDue {
        next_run_at: Option<DateTime<Utc>>,
    },
    Executed {
        entry: ScheduleHistoryEntry,
        dry_run: bool,
        reports: Vec<CleanReport>,
    },
}
