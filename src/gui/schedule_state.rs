use crate::core::platform::HostCapabilities;
use crate::core::schedule::{
    BackendStatus, EligibleModuleInfo, MAX_HISTORY_ENTRIES, RunOutcome, ScheduleConfig,
    ScheduleFrequency, ScheduleHistoryEntry, ScheduleProfile, ScheduleStatus, ScheduledRunResult,
    SchedulerBackendKind, TimeOfDay, Weekday, eligible_modules_for,
};
use crate::core::types::OptInKind;
use chrono::{DateTime, Utc};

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
    pub is_loading: bool,
    pub is_running_now: bool,
    pub save_revision: u64,
    pub save_in_flight: bool,
    pub pending_save: bool,
    pub save_status: ScheduleSaveStatus,
    pub last_error: Option<String>,
    pub last_run_banner: Option<ScheduleRunBanner>,
    pub last_persisted_config: ScheduleConfig,
    pub pending_retry_config: Option<ScheduleConfig>,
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
            is_loading: false,
            is_running_now: false,
            save_revision: 0,
            save_in_flight: false,
            pending_save: false,
            save_status: ScheduleSaveStatus::Idle,
            last_error: None,
            last_run_banner: None,
            pending_retry_config: None,
            backend_mode: ScheduleBackendMode::LiveHost,
        }
    }
}

impl ScheduleUiState {
    pub fn for_capabilities(capabilities: &HostCapabilities) -> Self {
        Self {
            eligible_modules: eligible_modules_for(capabilities),
            is_loading: true,
            backend_mode: ScheduleBackendMode::LiveHost,
            ..Self::default()
        }
    }

    /// Creates a hermetic [`ScheduleUiState`] for tests that avoids spawning live OS scheduler workers.
    pub fn for_test() -> Self {
        Self {
            backend_mode: ScheduleBackendMode::NoOp,
            ..Self::default()
        }
    }

    pub fn apply_status(&mut self, status: ScheduleStatus) {
        self.last_persisted_config = status.config.clone();
        self.config = status.config;
        self.backend = Some(status.backend);
        self.next_run_at = status.next_run_at;
        self.history = status.history;
        self.eligible_modules = status.eligible_modules;
        self.last_error = None;
        self.pending_retry_config = None;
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
