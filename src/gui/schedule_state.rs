use crate::core::platform::HostCapabilities;
use crate::core::schedule::{
    BackendStatus, EligibleModuleInfo, MAX_HISTORY_ENTRIES, RunOutcome, ScheduleConfig,
    ScheduleFrequency, ScheduleHistoryEntry, ScheduleProfile, ScheduleStatus, ScheduledRunResult,
    SchedulerBackendKind, TimeOfDay, Weekday, eligible_modules_for,
};
use crate::core::types::OptInKind;
use chrono::{DateTime, Utc};

const MIN_KEEP_GENERATIONS: usize = 1;
const MAX_KEEP_GENERATIONS: usize = 50;
const MIN_DAY_OF_MONTH: i16 = 1;
const MAX_DAY_OF_MONTH: i16 = 28;

/// Single user-initiated schedule mutation replayed onto the latest persisted config at save time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScheduleEdit {
    ToggleEnabled(bool),
    SetFrequency(ScheduleFrequency),
    SetWeekday(Weekday),
    AdjustDayOfMonth(i8),
    SetTime(TimeOfDay),
    AdjustHour(i8),
    AdjustMinute(i8),
    SetProfile(ScheduleProfile),
    AdjustKeepGenerations(isize),
    SetOlderThanDays(Option<u64>),
    ToggleModule { module_id: String, included: bool },
    ToggleOptIn { kind: OptInKind, enabled: bool },
}

impl ScheduleEdit {
    /// Extracts an interactive config edit from a [`ScheduleMessage`], if the message mutates config.
    pub fn from_message(msg: ScheduleMessage) -> Option<Self> {
        match msg {
            ScheduleMessage::ToggleEnabled(enabled) => Some(Self::ToggleEnabled(enabled)),
            ScheduleMessage::SetFrequency(freq) => Some(Self::SetFrequency(freq)),
            ScheduleMessage::SetWeekday(day) => Some(Self::SetWeekday(day)),
            ScheduleMessage::AdjustDayOfMonth(delta) => Some(Self::AdjustDayOfMonth(delta)),
            ScheduleMessage::SetTime(time) => Some(Self::SetTime(time)),
            ScheduleMessage::AdjustHour(delta) => Some(Self::AdjustHour(delta)),
            ScheduleMessage::AdjustMinute(delta) => Some(Self::AdjustMinute(delta)),
            ScheduleMessage::SetProfile(profile) => Some(Self::SetProfile(profile)),
            ScheduleMessage::AdjustKeepGenerations(delta) => {
                Some(Self::AdjustKeepGenerations(delta))
            }
            ScheduleMessage::SetOlderThanDays(days) => Some(Self::SetOlderThanDays(days)),
            ScheduleMessage::ToggleModule {
                module_id,
                included,
            } => Some(Self::ToggleModule {
                module_id,
                included,
            }),
            ScheduleMessage::ToggleOptIn { kind, enabled } => {
                Some(Self::ToggleOptIn { kind, enabled })
            }
            _ => None,
        }
    }

    /// Applies this edit to `config`.
    ///
    /// Returns `Some(reanchor)` when the config changed (`reanchor == true` when cadence/time/enable
    /// changed), or `None` when the edit was a no-op or rejected.
    pub fn apply(&self, config: &mut ScheduleConfig) -> Option<bool> {
        match self {
            Self::ToggleEnabled(enabled) => toggle_enabled(config, *enabled),
            Self::SetFrequency(freq) => set_frequency(config, *freq),
            Self::SetWeekday(day) => set_weekday(config, *day),
            Self::AdjustDayOfMonth(delta) => adjust_day_of_month(config, *delta),
            Self::SetTime(time) => set_time(config, *time),
            Self::AdjustHour(delta) => adjust_hour(config, *delta),
            Self::AdjustMinute(delta) => adjust_minute(config, *delta),
            Self::SetProfile(profile) => set_profile(config, *profile),
            Self::AdjustKeepGenerations(delta) => adjust_keep_generations(config, *delta),
            Self::SetOlderThanDays(days) => set_older_than_days(config, *days),
            Self::ToggleModule {
                module_id,
                included,
            } => toggle_module(config, module_id, *included),
            Self::ToggleOptIn { kind, enabled } => toggle_opt_in(config, *kind, *enabled),
        }
    }
}

fn toggle_enabled(config: &mut ScheduleConfig, enabled: bool) -> Option<bool> {
    (config.enabled != enabled).then(|| {
        config.enabled = enabled;
        enabled
    })
}

fn set_frequency(config: &mut ScheduleConfig, freq: ScheduleFrequency) -> Option<bool> {
    (config.frequency != freq).then(|| {
        config.frequency = freq;
        true
    })
}

fn set_weekday(config: &mut ScheduleConfig, day: Weekday) -> Option<bool> {
    (config.weekday != day).then(|| {
        config.weekday = day;
        true
    })
}

fn adjust_day_of_month(config: &mut ScheduleConfig, delta: i8) -> Option<bool> {
    let updated = (i16::from(config.day_of_month) + i16::from(delta))
        .clamp(MIN_DAY_OF_MONTH, MAX_DAY_OF_MONTH) as u8;
    (config.day_of_month != updated).then(|| {
        config.day_of_month = updated;
        true
    })
}

fn set_time(config: &mut ScheduleConfig, time: TimeOfDay) -> Option<bool> {
    (time.validate().is_ok() && config.time != time).then(|| {
        config.time = time;
        true
    })
}

fn adjust_hour(config: &mut ScheduleConfig, delta: i8) -> Option<bool> {
    let updated = (i16::from(config.time.hour) + i16::from(delta)).rem_euclid(24) as u8;
    (config.time.hour != updated).then(|| {
        config.time.hour = updated;
        true
    })
}

fn adjust_minute(config: &mut ScheduleConfig, delta: i8) -> Option<bool> {
    let updated = (i16::from(config.time.minute) + i16::from(delta)).rem_euclid(60) as u8;
    (config.time.minute != updated).then(|| {
        config.time.minute = updated;
        true
    })
}

fn set_profile(config: &mut ScheduleConfig, profile: ScheduleProfile) -> Option<bool> {
    (config.profile != profile).then(|| {
        config.profile = profile;
        false
    })
}

fn adjust_keep_generations(config: &mut ScheduleConfig, delta: isize) -> Option<bool> {
    let current = config.retention.keep_generations.unwrap_or(5);
    let updated = if delta < 0 {
        current
            .saturating_sub(delta.unsigned_abs())
            .max(MIN_KEEP_GENERATIONS)
    } else {
        current
            .saturating_add(delta.unsigned_abs())
            .min(current.max(MAX_KEEP_GENERATIONS))
            .max(MIN_KEEP_GENERATIONS)
    };
    (config.retention.keep_generations != Some(updated)).then(|| {
        config.retention.keep_generations = Some(updated);
        false
    })
}

fn set_older_than_days(config: &mut ScheduleConfig, days: Option<u64>) -> Option<bool> {
    (config.retention.older_than_days != days).then(|| {
        config.retention.older_than_days = days;
        false
    })
}

fn toggle_module(config: &mut ScheduleConfig, module_id: &str, included: bool) -> Option<bool> {
    let currently_excluded = config.excluded_modules.iter().any(|id| id == module_id);
    if included && currently_excluded {
        config.excluded_modules.retain(|id| id != module_id);
        Some(false)
    } else if !included && !currently_excluded {
        config.excluded_modules.push(module_id.to_string());
        Some(false)
    } else {
        None
    }
}

fn toggle_opt_in(config: &mut ScheduleConfig, kind: OptInKind, enabled: bool) -> Option<bool> {
    if !kind.is_unprivileged() {
        return None;
    }
    let present = config.opt_ins.contains(&kind);
    if enabled && !present {
        config.opt_ins.push(kind);
        Some(false)
    } else if !enabled && present {
        config.opt_ins.retain(|&k| k != kind);
        Some(false)
    } else {
        None
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum ScheduleSaveStatus {
    #[default]
    Idle,
    Saving,
    Saved,
    Error(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduleRunBanner {
    pub outcome: RunOutcome,
    pub bytes_reclaimed: u64,
    pub summary: String,
}

#[derive(Debug, Clone)]
pub enum ScheduleMessage {
    Refresh,
    Loaded(Result<ScheduleStatus, String>),
    ToggleEnabled(bool),
    SetFrequency(ScheduleFrequency),
    SetWeekday(Weekday),
    AdjustDayOfMonth(i8),
    SetTime(TimeOfDay),
    AdjustHour(i8),
    AdjustMinute(i8),
    SetProfile(ScheduleProfile),
    AdjustKeepGenerations(isize),
    SetOlderThanDays(Option<u64>),
    ToggleModule {
        module_id: String,
        included: bool,
    },
    ToggleOptIn {
        kind: OptInKind,
        enabled: bool,
    },
    RetrySave,
    Saved {
        revision: u64,
        result: Result<ScheduleStatus, String>,
    },
    RunNow,
    RunNowFinished(Result<ScheduledRunResult, String>),
    ClearHistory,
    HistoryCleared(Result<(), String>),
    DismissError,
    DismissRunBanner,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ScheduleBackendMode {
    /// Spawns real host persistence and OS scheduler worker threads (production default).
    #[default]
    LiveHost,
    /// Skips spawning host worker threads so unit/characterization tests stay 100% hermetic.
    NoOp,
}

#[derive(Debug, Clone)]
pub struct ScheduleUiState {
    pub config: ScheduleConfig,
    pub backend: Option<BackendStatus>,
    pub next_run_at: Option<DateTime<Utc>>,
    pub history: Vec<ScheduleHistoryEntry>,
    pub eligible_modules: Vec<EligibleModuleInfo>,
    pub has_loaded: bool,
    pub is_loading: bool,
    pub is_running_now: bool,
    pub is_clearing_history: bool,
    pub history_revision: u64,
    pub save_started_history_rev: u64,
    pub load_started_history_rev: u64,
    pub save_revision: u64,
    pub save_in_flight: bool,
    pub pending_save: bool,
    pub close_after_save: bool,
    pub save_status: ScheduleSaveStatus,
    pub last_error: Option<String>,
    pub last_run_banner: Option<ScheduleRunBanner>,
    pub last_persisted_config: ScheduleConfig,
    pub pending_retry_config: Option<ScheduleConfig>,
    pub in_flight_edits: Vec<ScheduleEdit>,
    pub queued_edits: Vec<ScheduleEdit>,
    pub pending_retry_edits: Option<Vec<ScheduleEdit>>,
    pub backend_mode: ScheduleBackendMode,
}

impl Default for ScheduleUiState {
    fn default() -> Self {
        let config = ScheduleConfig::default();
        Self {
            last_persisted_config: config.clone(),
            config,
            backend: None,
            next_run_at: None,
            history: Vec::new(),
            eligible_modules: Vec::new(),
            has_loaded: false,
            is_loading: false,
            is_running_now: false,
            is_clearing_history: false,
            history_revision: 0,
            save_started_history_rev: 0,
            load_started_history_rev: 0,
            save_revision: 0,
            save_in_flight: false,
            pending_save: false,
            close_after_save: false,
            save_status: ScheduleSaveStatus::Idle,
            last_error: None,
            last_run_banner: None,
            pending_retry_config: None,
            in_flight_edits: Vec::new(),
            queued_edits: Vec::new(),
            pending_retry_edits: None,
            backend_mode: ScheduleBackendMode::LiveHost,
        }
    }
}

impl ScheduleUiState {
    pub fn for_capabilities(capabilities: &HostCapabilities) -> Self {
        Self {
            eligible_modules: eligible_modules_for(capabilities),
            has_loaded: false,
            is_loading: true,
            backend_mode: ScheduleBackendMode::LiveHost,
            ..Self::default()
        }
    }

    /// Creates a hermetic [`ScheduleUiState`] for tests that avoids spawning live OS scheduler workers.
    pub fn for_test() -> Self {
        Self {
            has_loaded: true,
            is_loading: false,
            backend_mode: ScheduleBackendMode::NoOp,
            ..Self::default()
        }
    }

    pub fn apply_status(&mut self, status: ScheduleStatus) {
        self.apply_status_with_history(status, true);
    }

    pub fn has_pending_save_error(&self) -> bool {
        matches!(self.save_status, ScheduleSaveStatus::Error(_))
            || self.pending_retry_edits.is_some()
            || self.pending_retry_config.is_some()
    }

    pub fn apply_loaded_status(&mut self, status: ScheduleStatus, apply_history: bool) {
        self.has_loaded = true;
        self.last_persisted_config = status.config.clone();
        self.config = status.config;
        self.backend = Some(status.backend);
        self.next_run_at = status.next_run_at;
        if apply_history {
            self.history = status.history;
        }
        self.eligible_modules = status.eligible_modules;
        if !self.has_pending_save_error() {
            self.last_error = None;
            self.save_status = ScheduleSaveStatus::Idle;
        }
    }

    pub fn apply_status_with_history(&mut self, status: ScheduleStatus, apply_history: bool) {
        self.has_loaded = true;
        self.last_persisted_config = status.config.clone();
        self.config = status.config;
        self.backend = Some(status.backend);
        self.next_run_at = status.next_run_at;
        if apply_history {
            self.history = status.history;
        }
        self.eligible_modules = status.eligible_modules;
        self.last_error = None;
        self.pending_retry_config = None;
        self.pending_retry_edits = None;
        self.save_status = ScheduleSaveStatus::Idle;
    }

    pub fn prepend_history_entry(&mut self, entry: ScheduleHistoryEntry) {
        if self.history.iter().any(|existing| existing.id == entry.id) {
            return;
        }
        self.history.insert(0, entry);
        self.history.truncate(MAX_HISTORY_ENTRIES);
    }

    pub fn is_module_excluded(&self, module_id: &str) -> bool {
        self.config
            .excluded_modules
            .iter()
            .any(|id| id == module_id)
    }

    pub fn is_module_eligible_for_profile(&self, module: &EligibleModuleInfo) -> bool {
        match self.config.profile {
            ScheduleProfile::Safe => module.safe_profile_eligible,
            ScheduleProfile::Complete => module.complete_profile_eligible,
        }
    }

    pub fn active_module_count(&self) -> usize {
        self.eligible_modules
            .iter()
            .filter(|m| self.is_module_eligible_for_profile(m) && !self.is_module_excluded(&m.id))
            .count()
    }

    pub fn has_opt_in(&self, kind: OptInKind) -> bool {
        self.config.opt_ins.contains(&kind)
    }

    pub fn total_reclaimed_bytes(&self) -> u64 {
        self.history.iter().fold(0u64, |acc, entry| {
            acc.saturating_add(entry.total_bytes_reclaimed)
        })
    }

    pub fn backend_unavailable(&self) -> bool {
        self.backend
            .as_ref()
            .is_some_and(|b| b.backend == SchedulerBackendKind::Unavailable)
    }

    pub fn summary_line(&self) -> String {
        let cadence = self.config.cadence_summary();
        let profile = match self.config.profile {
            ScheduleProfile::Safe => "Safe Clean",
            ScheduleProfile::Complete => "Complete Clean",
        };
        let count = self.active_module_count();
        let noun = if count == 1 { "module" } else { "modules" };
        format!("{cadence} · {profile} · {count} {noun}")
    }
}
