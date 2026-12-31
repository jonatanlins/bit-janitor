pub mod backend;
pub mod calc;
pub mod model;
pub mod runner;
pub mod store;

#[cfg(test)]
mod tests;

pub use backend::{
    apply_backend, detect_backend, disable_backend, inspect_backend, resolve_executable_path,
    resolve_nix_stable_executable,
};
pub use calc::{
    DUE_EARLY_TOLERANCE_MINUTES, SCHEDULED_DEDUP_WINDOW_MINUTES, compute_next_run,
    compute_next_run_in_tz, is_due, is_due_in_tz, local_datetime_on,
};
pub use model::{
    BackendStatus, EligibleModuleInfo, MAX_HISTORY_ENTRIES, ModuleRunSummary, RunOutcome,
    SCHEDULE_SCHEMA_VERSION, ScheduleConfig, ScheduleFrequency, ScheduleHistoryEntry,
    ScheduleHistoryFile, ScheduleProfile, ScheduleStatus, ScheduleTrigger, ScheduledRunResult,
    SchedulerBackendKind, TimeOfDay, Weekday,
};
pub use runner::{
    ScheduleRuntime, clear_history, disable, eligible_modules_for, inspect_status,
    run_scheduled_clean, run_scheduled_clean_cancellable, save_and_apply, update_and_apply,
};
pub use store::{
    ScheduleConfigLock, ScheduleHistoryLock, SchedulePaths, ScheduleRunLock, acquire_config_lock,
    acquire_history_lock, acquire_run_lock, append_history_entry, load_config, load_history,
    save_config, write_atomic,
};
