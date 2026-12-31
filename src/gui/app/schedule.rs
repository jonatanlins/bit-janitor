use crate::core::format::format_bytes;
use crate::core::schedule::{
    RunOutcome, ScheduleConfig, ScheduleHistoryEntry, ScheduleStatus, ScheduledRunResult,
    compute_next_run, local_datetime_on,
};
use crate::core::selection::CleanupSelection;
use crate::core::sys::primary_disk_usage;
use crate::gui::schedule_state::ScheduleEdit;
use crate::gui::state::{
    App, AppPhase, LogCategory, Message, ScheduleMessage, ScheduleRunBanner, ScheduleSaveStatus,
};
use chrono::{DateTime, Days, Local, NaiveDate, Utc};
use iced::Task;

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
            ScheduleMessage::DismissOperationError => {
                self.clear_operation_error();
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
        let Some(edit) = ScheduleEdit::from_message(msg) else {
            return Task::none();
        };
        let Some(reanchor) = edit.apply(&mut self.schedule.config) else {
            return Task::none();
        };
        self.commit_schedule_edit(edit, reanchor)
    }

    fn commit_schedule_edit(&mut self, edit: ScheduleEdit, reanchor: bool) -> Task<Message> {
        let now = Local::now();
        if reanchor {
            self.schedule.config.last_scheduled_run_at = None;
            self.schedule.config.anchor_date = optimistic_anchor_date(&self.schedule.config, now);
        }
        self.schedule.config.normalize();
        self.schedule.config.updated_at = now.with_timezone(&Utc);
        self.schedule.next_run_at = compute_next_run(&self.schedule.config, now);
        self.schedule.last_error = None;
        self.schedule.pending_retry_edits = None;
        self.dispatch_schedule_save(vec![edit])
    }

    fn dispatch_schedule_save(&mut self, edits: Vec<ScheduleEdit>) -> Task<Message> {
        self.schedule.save_revision = self.schedule.save_revision.wrapping_add(1);
        self.schedule.save_status = ScheduleSaveStatus::Saving;
        if self.schedule.save_in_flight {
            self.schedule.queued_edits.extend(edits);
            self.schedule.pending_save = true;
            return Task::none();
        }
        self.schedule.save_in_flight = true;
        self.schedule.pending_save = false;
        self.schedule.in_flight_edits = edits.clone();
        self.schedule.save_started_history_rev = self.schedule.history_revision;
        self.spawn_save_schedule_task(edits, self.schedule.save_revision)
    }

    pub(super) fn begin_schedule_load(&mut self) -> Task<Message> {
        self.schedule.is_loading = true;
        self.clear_operation_error();
        self.schedule.load_started_history_rev = self.schedule.history_revision;
        self.spawn_load_schedule_task()
    }

    fn handle_schedule_refresh(&mut self) -> Task<Message> {
        if self.schedule.is_loading
            || self.schedule.save_in_flight
            || self.schedule.pending_save
            || self.schedule.is_clearing_history
        {
            return Task::none();
        }
        self.begin_schedule_load()
    }

    fn handle_schedule_loaded(&mut self, result: Result<ScheduleStatus, String>) -> Task<Message> {
        self.schedule.is_loading = false;
        if self.schedule.save_in_flight || self.schedule.pending_save {
            if let Ok(status) = result {
                self.schedule.has_loaded = true;
                self.schedule.last_persisted_config = status.config;
                self.schedule.backend = Some(status.backend);
                if !self.schedule.is_clearing_history
                    && self.schedule.load_started_history_rev == self.schedule.history_revision
                {
                    self.schedule.history = status.history;
                }
                self.schedule.eligible_modules = status.eligible_modules;
            }
            return Task::none();
        }

        match result {
            Ok(status) => {
                let apply_history = !self.schedule.is_clearing_history
                    && self.schedule.load_started_history_rev == self.schedule.history_revision;
                self.schedule.apply_loaded_status(status, apply_history);
            }
            Err(err) => {
                if !self.schedule.has_pending_save_error() {
                    self.schedule.last_error = Some(format!("Failed to load schedule: {err}"));
                }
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
        let Some(edits) = self.schedule.pending_retry_edits.take() else {
            return Task::none();
        };
        let now = Local::now();
        let mut reanchor = false;
        for edit in &edits {
            if let Some(edit_reanchors) = edit.apply(&mut self.schedule.config) {
                reanchor |= edit_reanchors;
            }
        }
        if reanchor {
            self.schedule.config.last_scheduled_run_at = None;
            self.schedule.config.anchor_date = optimistic_anchor_date(&self.schedule.config, now);
        }
        self.schedule.config.normalize();
        self.schedule.config.updated_at = now.with_timezone(&Utc);
        self.schedule.next_run_at = compute_next_run(&self.schedule.config, now);
        self.schedule.last_error = None;
        self.dispatch_schedule_save(edits)
    }

    fn handle_schedule_saved(
        &mut self,
        revision: u64,
        result: Result<ScheduleStatus, String>,
    ) -> Task<Message> {
        if self.schedule.pending_save {
            let next_edits = if let Ok(status) = result {
                self.schedule.has_loaded = true;
                self.schedule.last_persisted_config = status.config;
                self.schedule.backend = Some(status.backend);
                if !self.schedule.is_clearing_history
                    && self.schedule.save_started_history_rev == self.schedule.history_revision
                {
                    self.schedule.history = status.history;
                }
                self.schedule.eligible_modules = status.eligible_modules;
                std::mem::take(&mut self.schedule.queued_edits)
            } else {
                let mut combined = std::mem::take(&mut self.schedule.in_flight_edits);
                combined.extend(std::mem::take(&mut self.schedule.queued_edits));
                combined
            };
            self.schedule.pending_save = false;
            self.schedule.save_in_flight = true;
            self.schedule.save_status = ScheduleSaveStatus::Saving;
            self.schedule.in_flight_edits = next_edits.clone();
            self.schedule.save_started_history_rev = self.schedule.history_revision;
            return self.spawn_save_schedule_task(next_edits, self.schedule.save_revision);
        }

        if revision != self.schedule.save_revision {
            return Task::none();
        }

        self.schedule.save_in_flight = false;
        match result {
            Ok(status) => {
                self.schedule.in_flight_edits.clear();
                let apply_history = !self.schedule.is_clearing_history
                    && self.schedule.save_started_history_rev == self.schedule.history_revision;
                self.schedule
                    .apply_status_with_history(status, apply_history);
                self.schedule.save_status = ScheduleSaveStatus::Saved;
                if self.schedule.close_after_save {
                    self.schedule.close_after_save = false;
                    if self.phase != AppPhase::Cleaning && !self.schedule.is_running_now {
                        self.show_close_during_clean_modal = false;
                        self.cancel_active_scan();
                        self.cancel_active_analyze();
                        return iced::exit();
                    }
                }
            }
            Err(err) => {
                self.record_schedule_save_error(err);
                self.schedule.close_after_save = false;
                if self.phase != AppPhase::Cleaning && !self.schedule.is_running_now {
                    self.show_close_during_clean_modal = false;
                }
            }
        }
        Task::none()
    }

    fn record_schedule_save_error(&mut self, err: String) {
        self.schedule.pending_retry_edits =
            Some(std::mem::take(&mut self.schedule.in_flight_edits));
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
            || self.schedule.is_loading
            || !self.schedule.has_loaded
            || self.phase == AppPhase::Cleaning
            || self.schedule.save_in_flight
            || self.schedule.is_clearing_history
        {
            return Task::none();
        }
        self.schedule.is_running_now = true;
        self.clear_operation_error();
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
        if self.phase != AppPhase::Cleaning && !self.schedule.close_after_save {
            self.show_close_during_clean_modal = false;
        }
        self.disk_usage = primary_disk_usage().ok().or(self.disk_usage);

        match result {
            Ok(ScheduledRunResult::Executed { entry, dry_run, .. }) => {
                self.record_scheduled_run_entry(entry);
                if !dry_run {
                    return self.invalidate_or_refresh_smart_scan_after_scheduled_clean();
                }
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
                return self.invalidate_or_refresh_smart_scan_after_scheduled_clean();
            }
        }
        Task::none()
    }

    fn invalidate_or_refresh_smart_scan_after_scheduled_clean(&mut self) -> Task<Message> {
        self.selection = CleanupSelection::empty();
        self.show_confirm_modal = false;
        let cancelled_active = self.active_scan_cancel.is_some();
        self.cancel_active_scan();
        if !cancelled_active {
            self.scan_id = self.scan_id.wrapping_add(1);
        }
        if self.phase == AppPhase::Scanning {
            self.phase = AppPhase::Idle;
            self.last_frame = None;
        }
        if !self.schedule.close_after_save && self.phase != AppPhase::Cleaning {
            return self
                .begin_scan("[scan] Refreshing scan after scheduled cleanup...".to_string());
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
        self.schedule.history_revision = self.schedule.history_revision.wrapping_add(1);
    }

    fn handle_schedule_clear_history(&mut self) -> Task<Message> {
        if self.schedule.history.is_empty()
            || self.schedule.is_running_now
            || self.schedule.is_clearing_history
            || self.schedule.is_loading
            || self.schedule.save_in_flight
            || self.schedule.pending_save
        {
            return Task::none();
        }
        self.schedule.is_clearing_history = true;
        self.spawn_clear_schedule_history_task()
    }

    fn handle_schedule_history_cleared(&mut self, result: Result<(), String>) -> Task<Message> {
        self.schedule.is_clearing_history = false;
        match result {
            Ok(()) => {
                self.schedule.history.clear();
                self.schedule.history_revision = self.schedule.history_revision.wrapping_add(1);
                self.clear_operation_error();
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

    fn clear_operation_error(&mut self) {
        self.schedule.last_error = match &self.schedule.save_status {
            ScheduleSaveStatus::Error(save_err) => Some(save_err.clone()),
            _ => None,
        };
    }

    fn dismiss_schedule_error(&mut self) {
        self.schedule.last_error = None;
        self.schedule.pending_retry_edits = None;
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
