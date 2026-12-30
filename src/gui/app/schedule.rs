use crate::core::format::format_bytes;
use crate::core::schedule::{
    RunOutcome, ScheduleConfig, ScheduleFrequency, ScheduleHistoryEntry, ScheduleProfile,
    ScheduleStatus, ScheduledRunResult, TimeOfDay, Weekday, compute_next_run, local_datetime_on,
};
use crate::core::sys::primary_disk_usage;
use crate::core::types::OptInKind;
use crate::gui::state::{
    App, AppPhase, LogCategory, Message, ScheduleMessage, ScheduleRunBanner, ScheduleSaveStatus,
};
use chrono::{DateTime, Days, Local, NaiveDate, Utc};
use iced::Task;

const MIN_KEEP_GENERATIONS: isize = 1;
const MAX_KEEP_GENERATIONS: isize = 50;
const MIN_DAY_OF_MONTH: i16 = 1;
const MAX_DAY_OF_MONTH: i16 = 28;

impl App {
    pub(super) fn handle_schedule_message(&mut self, msg: ScheduleMessage) -> Task<Message> {
        match msg {
            ScheduleMessage::Refresh => self.handle_schedule_refresh(),
            ScheduleMessage::Loaded(res) => self.handle_schedule_loaded(res),
            ScheduleMessage::RetrySave => self.handle_schedule_retry_save(),
            ScheduleMessage::Saved { revision, result } => {
                self.handle_schedule_saved(revision, result)
            }
            ScheduleMessage::RunNow => self.handle_schedule_run_now(),
            ScheduleMessage::RunNowFinished(res) => self.handle_schedule_run_now_finished(res),
            ScheduleMessage::ClearHistory => self.handle_schedule_clear_history(),
            ScheduleMessage::HistoryCleared(res) => self.handle_schedule_history_cleared(res),
            ScheduleMessage::DismissError => {
                self.dismiss_schedule_error();
                Task::none()
            }
            ScheduleMessage::DismissRunBanner => {
                self.schedule.last_run_banner = None;
                Task::none()
            }
            edit => self.handle_schedule_edit(edit),
        }
    }

    fn handle_schedule_edit(&mut self, msg: ScheduleMessage) -> Task<Message> {
        if self.schedule.is_loading || self.schedule.is_running_now {
            return Task::none();
        }
        let Some(reanchor) = apply_config_edit(&mut self.schedule.config, msg) else {
            return Task::none();
        };
        self.commit_schedule_edit(reanchor)
    }

    fn commit_schedule_edit(&mut self, reanchor: bool) -> Task<Message> {
        let now = Local::now();
        if reanchor {
            self.schedule.config.last_scheduled_run_at = None;
            self.schedule.config.anchor_date = optimistic_anchor_date(&self.schedule.config, now);
        }
        self.schedule.config.normalize();
        self.schedule.config.updated_at = now.with_timezone(&Utc);
        self.schedule.next_run_at = compute_next_run(&self.schedule.config, now);
        self.schedule.last_error = None;
        self.schedule.pending_retry_config = None;
        self.dispatch_schedule_save()
    }

    fn dispatch_schedule_save(&mut self) -> Task<Message> {
        self.schedule.save_revision = self.schedule.save_revision.wrapping_add(1);
        self.schedule.save_status = ScheduleSaveStatus::Saving;
        if self.schedule.save_in_flight {
            self.schedule.pending_save = true;
            return Task::none();
        }
        self.schedule.save_in_flight = true;
        self.schedule.pending_save = false;
        self.spawn_save_schedule_task(self.schedule.config.clone(), self.schedule.save_revision)
    }

    fn handle_schedule_refresh(&mut self) -> Task<Message> {
        if self.schedule.is_loading || self.schedule.save_in_flight {
            return Task::none();
        }
        self.schedule.is_loading = true;
        self.schedule.last_error = None;
        self.spawn_load_schedule_task()
    }

    fn handle_schedule_loaded(&mut self, result: Result<ScheduleStatus, String>) -> Task<Message> {
        self.schedule.is_loading = false;
        if self.schedule.save_in_flight || self.schedule.pending_save {
            if let Ok(status) = result {
                self.schedule.last_persisted_config = status.config;
                self.schedule.backend = Some(status.backend);
                self.schedule.history = status.history;
                self.schedule.eligible_modules = status.eligible_modules;
            }
            return Task::none();
        }

        match result {
            Ok(status) => self.schedule.apply_status(status),
            Err(err) => {
                self.schedule.last_error = Some(format!("Failed to load schedule: {err}"));
                self.push_log(
                    LogCategory::Error,
                    false,
                    format!("[schedule] Load failed: {err}"),
                );
            }
        }
        Task::none()
    }

    fn handle_schedule_retry_save(&mut self) -> Task<Message> {
        if self.schedule.is_loading || self.schedule.is_running_now {
            return Task::none();
        }
        if let Some(cfg) = self.schedule.pending_retry_config.take() {
            self.schedule.config = cfg;
        }
        let now = Local::now();
        self.schedule.config.updated_at = now.with_timezone(&Utc);
        self.schedule.next_run_at = compute_next_run(&self.schedule.config, now);
        self.schedule.last_error = None;
        self.dispatch_schedule_save()
    }

    fn handle_schedule_saved(
        &mut self,
        revision: u64,
        result: Result<ScheduleStatus, String>,
    ) -> Task<Message> {
        if self.schedule.pending_save {
            if let Ok(status) = result {
                self.schedule.last_persisted_config = status.config;
                self.schedule.backend = Some(status.backend);
                self.schedule.history = status.history;
                self.schedule.eligible_modules = status.eligible_modules;
            }
            self.schedule.pending_save = false;
            self.schedule.save_in_flight = true;
            self.schedule.save_status = ScheduleSaveStatus::Saving;
            return self.spawn_save_schedule_task(
                self.schedule.config.clone(),
                self.schedule.save_revision,
            );
        }

        if revision != self.schedule.save_revision {
            return Task::none();
        }

        self.schedule.save_in_flight = false;
        match result {
            Ok(status) => {
                self.schedule.apply_status(status);
                self.schedule.save_status = ScheduleSaveStatus::Saved;
            }
            Err(err) => self.record_schedule_save_error(err),
        }
        Task::none()
    }

    fn record_schedule_save_error(&mut self, err: String) {
        self.schedule.pending_retry_config = Some(self.schedule.config.clone());
        self.schedule.config = self.schedule.last_persisted_config.clone();
        self.schedule.next_run_at = compute_next_run(&self.schedule.config, Local::now());
        self.schedule.save_status = ScheduleSaveStatus::Error(err.clone());
        self.schedule.last_error = Some(err.clone());
        self.push_log(
            LogCategory::Error,
            false,
            format!("[schedule] Auto-save failed: {err}"),
        );
    }

    fn handle_schedule_run_now(&mut self) -> Task<Message> {
        if self.schedule.is_running_now
            || self.phase == AppPhase::Cleaning
            || self.schedule.save_in_flight
        {
            return Task::none();
        }
        self.schedule.is_running_now = true;
        self.schedule.last_error = None;
        self.schedule.last_run_banner = None;
        self.push_log(
            LogCategory::Clean,
            false,
            "[schedule] Starting manual unattended cleanup...",
        );
        self.spawn_run_scheduled_clean_task()
    }

    fn handle_schedule_run_now_finished(
        &mut self,
        result: Result<ScheduledRunResult, String>,
    ) -> Task<Message> {
        self.schedule.is_running_now = false;
        if self.phase != AppPhase::Cleaning {
            self.show_close_during_clean_modal = false;
        }
        self.disk_usage = primary_disk_usage().ok().or(self.disk_usage);

        match result {
            Ok(ScheduledRunResult::Executed { entry, .. }) => {
                self.record_scheduled_run_entry(entry);
            }
            Ok(
                ScheduledRunResult::SkippedNotEnabled | ScheduledRunResult::SkippedNotDue { .. },
            ) => {
                self.schedule.last_run_banner = Some(ScheduleRunBanner {
                    outcome: RunOutcome::Success,
                    bytes_reclaimed: 0,
                    summary: "Scheduled cleanup skipped (not due).".to_string(),
                });
            }
            Err(err) => {
                self.schedule.last_error = Some(format!("Scheduled cleanup failed: {err}"));
                self.push_log(
                    LogCategory::Error,
                    false,
                    format!("[schedule] Run failed: {err}"),
                );
            }
        }
        Task::none()
    }

    fn record_scheduled_run_entry(&mut self, entry: ScheduleHistoryEntry) {
        let log_cat = match entry.outcome {
            RunOutcome::Failed => LogCategory::Error,
            RunOutcome::Success | RunOutcome::Partial => LogCategory::Clean,
        };
        let is_notice = entry.outcome == RunOutcome::Partial;
        self.push_log(
            log_cat,
            is_notice,
            format!(
                "[schedule] {} (~{} reclaimed)",
                entry.summary,
                format_bytes(entry.total_bytes_reclaimed)
            ),
        );
        for err in &entry.errors {
            self.push_log(LogCategory::Error, false, format!("[schedule:error] {err}"));
        }
        self.schedule.last_run_banner = Some(ScheduleRunBanner {
            outcome: entry.outcome,
            bytes_reclaimed: entry.total_bytes_reclaimed,
            summary: entry.summary.clone(),
        });
        self.schedule.prepend_history_entry(entry);
    }

    fn handle_schedule_clear_history(&mut self) -> Task<Message> {
        if self.schedule.history.is_empty() || self.schedule.is_running_now {
            return Task::none();
        }
        self.spawn_clear_schedule_history_task()
    }

    fn handle_schedule_history_cleared(&mut self, result: Result<(), String>) -> Task<Message> {
        match result {
            Ok(()) => {
                self.schedule.history.clear();
                self.schedule.last_error = None;
            }
            Err(err) => {
                self.schedule.last_error = Some(format!("Failed to clear history: {err}"));
                self.push_log(
                    LogCategory::Error,
                    false,
                    format!("[schedule] Clear history failed: {err}"),
                );
            }
        }
        Task::none()
    }

    fn dismiss_schedule_error(&mut self) {
        self.schedule.last_error = None;
        self.schedule.pending_retry_config = None;
        if matches!(self.schedule.save_status, ScheduleSaveStatus::Error(_)) {
            self.schedule.save_status = ScheduleSaveStatus::Idle;
        }
    }
}

fn optimistic_anchor_date(config: &ScheduleConfig, now: DateTime<Local>) -> NaiveDate {
    let today = now.date_naive();
    if let Some(step) = config.frequency.interval_days() {
        if local_datetime_on(&now.timezone(), today, config.time) > now {
            today
        } else {
            today + Days::new(u64::from(step))
        }
    } else {
        today
    }
}

/// Applies an interactive schedule edit to `config`.
///
/// Returns `Some(reanchor)` when the config changed (`reanchor == true` when cadence/time/enable
/// changed), or `None` when the edit was a no-op.
fn apply_config_edit(config: &mut ScheduleConfig, msg: ScheduleMessage) -> Option<bool> {
    match msg {
        ScheduleMessage::ToggleEnabled(enabled) => toggle_enabled(config, enabled),
        ScheduleMessage::SetFrequency(freq) => set_frequency(config, freq),
        ScheduleMessage::SetWeekday(day) => set_weekday(config, day),
        ScheduleMessage::AdjustDayOfMonth(delta) => adjust_day_of_month(config, delta),
        ScheduleMessage::SetTime(time) => set_time(config, time),
        ScheduleMessage::AdjustHour(delta) => adjust_hour(config, delta),
        ScheduleMessage::AdjustMinute(delta) => adjust_minute(config, delta),
        ScheduleMessage::SetProfile(profile) => set_profile(config, profile),
        ScheduleMessage::AdjustKeepGenerations(delta) => adjust_keep_generations(config, delta),
        ScheduleMessage::SetOlderThanDays(days) => set_older_than_days(config, days),
        ScheduleMessage::ToggleModule {
            module_id,
            included,
        } => toggle_module(config, &module_id, included),
        ScheduleMessage::ToggleOptIn { kind, enabled } => toggle_opt_in(config, kind, enabled),
        _ => None,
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
    let updated =
        (current as isize + delta).clamp(MIN_KEEP_GENERATIONS, MAX_KEEP_GENERATIONS) as usize;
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
