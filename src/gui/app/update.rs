use crate::core::cancel::CancelToken;
use crate::core::command::HostPlatform;
use crate::core::format::format_bytes;
use crate::core::selection::CleanupSelection;
use crate::core::types::{CleanReport, ItemSelection};
use crate::gui::state::{
    App, AppPhase, CleanSummary, LogCategory, Message, NavPage, ScanTaskResult,
};
use iced::Task;
use iced::event::Event;
use iced::keyboard::{self, key};
use iced::time::Instant;

const MIN_KEEP_GENERATIONS: isize = 1;
const MAX_KEEP_GENERATIONS: isize = 50;
const MAX_ANIMATION_DT_SECS: f32 = 0.05;
const ANIMATION_SPEED: f32 = 0.85;

impl App {
    pub fn update(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::StartScan => self.handle_start_scan(),
            Message::ScanFinished(id, result) => self.handle_scan_finished(id, result),
            msg @ (Message::ToggleCategory(..)
            | Message::ToggleItem { .. }
            | Message::SelectAllCategory(..)
            | Message::ClearCategory(..)) => self.handle_selection_message(msg),
            Message::AdjustKeepGenerations(delta) => self.handle_adjust_keep(delta),
            Message::AdjustOlderThanDays(days) => self.handle_adjust_age(days),
            Message::OpenCleanModal => self.handle_open_clean_modal(),
            Message::ConfirmClean => self.handle_confirm_clean(),
            Message::CleanFinished(result) => self.handle_clean_finished(result),
            Message::CloseRequested(_id) => self.handle_close_requested(),
            Message::AnimationTick(now) => self.handle_animation_tick(now),
            Message::Event(event) => self.handle_event(event),
            Message::Schedule(msg) => self.handle_schedule_message(msg),
            msg @ (Message::AnalyzerTargetChanged(_)
            | Message::AnalyzerSelectPreset(_)
            | Message::StartAnalyze
            | Message::CancelAnalyze
            | Message::AnalyzerProgress(..)
            | Message::AnalyzerFinished(..)
            | Message::AnalyzerSelectNode(_)
            | Message::AnalyzerNavigateUp
            | Message::AnalyzerSetMetric(_)
            | Message::AnalyzerToggleOneFs(_)
            | Message::AnalyzerSetEntryFilter(_)
            | Message::AnalyzerShowMoreEntries
            | Message::AnalyzerCopyPath(_)
            | Message::AnalyzerRevealPath(_)
            | Message::AnalyzerRevealFinished(..)
            | Message::AnalyzerDismissNotice) => self.handle_analyzer_message(msg),
            other => self.handle_ui_state(other),
        }
    }

    fn handle_ui_state(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::Navigate(page) => return self.handle_navigate(page),
            Message::CancelCleanModal => self.show_confirm_modal = false,
            Message::SetLogFilter(filter) => self.log_filter = filter,
            Message::ClearLogs => self.execution_logs.clear(),
            Message::DismissBanner => self.banner_dismissed = true,
            Message::DismissCloseModal => {
                self.show_close_during_clean_modal = false;
                self.schedule.close_after_save = false;
            }
            Message::ForceClose => {
                self.show_close_during_clean_modal = false;
                self.schedule.close_after_save = false;
                self.cancel_active_scan();
                self.cancel_active_analyze();
                return iced::exit();
            }
            _ => {}
        }
        Task::none()
    }

    fn handle_navigate(&mut self, page: NavPage) -> Task<Message> {
        let entering_scheduled =
            page == NavPage::ScheduledClean && self.active_page != NavPage::ScheduledClean;
        self.active_page = page;
        if entering_scheduled
            && !self.schedule.is_loading
            && !self.schedule.save_in_flight
            && !self.schedule.pending_save
            && !self.schedule.is_running_now
            && !self.schedule.is_clearing_history
        {
            return self.begin_schedule_load();
        }
        Task::none()
    }

    fn handle_selection_message(&mut self, message: Message) -> Task<Message> {
        if self.is_busy() {
            return Task::none();
        }
        match message {
            Message::ToggleCategory(module_id, checked) => {
                self.selection.toggle_category(&module_id, checked);
            }
            Message::ToggleItem {
                module_id,
                item_id,
                checked,
            } => {
                self.selection.toggle_item(&module_id, &item_id, checked);
            }
            Message::SelectAllCategory(module_id) => {
                self.selection.select_all_category(&module_id);
            }
            Message::ClearCategory(module_id) => {
                self.selection.clear_category(&module_id);
            }
            _ => {}
        }
        Task::none()
    }

    pub(super) fn begin_scan(&mut self, log_message: String) -> Task<Message> {
        self.cancel_active_scan();
        self.phase = AppPhase::Scanning;
        self.last_frame = None;
        self.last_error = None;
        let module_count = self.engine.modules().len();
        let mod_noun = if module_count == 1 {
            "module"
        } else {
            "modules"
        };
        self.status_message = format!("Scanning {module_count} active {mod_noun}...");
        self.push_log(LogCategory::Scan, false, log_message);
        let cancel = CancelToken::new();
        self.active_scan_cancel = Some(cancel.clone());
        self.spawn_scan_task(cancel)
    }

    fn scan_log_message(&self) -> String {
        let age_note = match self.older_than_days {
            Some(d) => format!(", min age {d}d"),
            None => String::new(),
        };
        format!(
            "[scan] Starting smart scan (keep newest {}{age_note})...",
            self.keep_generations
        )
    }

    fn handle_start_scan(&mut self) -> Task<Message> {
        if self.is_busy() {
            return Task::none();
        }
        let log_msg = self.scan_log_message();
        self.begin_scan(log_msg)
    }

    fn handle_scan_finished(&mut self, id: u64, result: ScanTaskResult) -> Task<Message> {
        if id != self.scan_id {
            return Task::none();
        }
        self.phase = AppPhase::Idle;
        self.active_scan_cancel = None;
        self.last_frame = None;

        match result {
            ScanTaskResult::Completed(outcome) => {
                self.disk_usage = outcome.disk_usage;
                self.volume_info = outcome.volume_info;
                self.selection = CleanupSelection::from_reports_with_selection(
                    outcome.reports,
                    &ItemSelection::default(),
                );
                let summary = self.selection.summary();
                self.status_message = format!(
                    "Scan complete: ~{} detected, ~{} selected across {} item(s).",
                    format_bytes(summary.total_reclaimable_bytes),
                    format_bytes(summary.selected_bytes),
                    summary.selected_item_count
                );
                self.push_log(
                    LogCategory::Scan,
                    false,
                    format!("[scan] {}", self.status_message),
                );
            }
            ScanTaskResult::Cancelled => {
                self.status_message = "Scan cancelled.".to_string();
                self.push_log(LogCategory::Scan, true, "[scan] Scan cancelled.");
            }
            ScanTaskResult::Failed(err) => {
                self.banner_dismissed = false;
                self.last_error = Some(format!("Scan failed: {err}"));
                self.status_message = format!("Scan failed: {err}");
                self.push_log(
                    LogCategory::Error,
                    false,
                    format!("[error] Scan failed: {err}"),
                );
            }
        }
        Task::none()
    }

    fn handle_adjust_keep(&mut self, delta: isize) -> Task<Message> {
        if self.phase == AppPhase::Cleaning {
            return Task::none();
        }
        let updated = (self.keep_generations as isize + delta)
            .clamp(MIN_KEEP_GENERATIONS, MAX_KEEP_GENERATIONS) as usize;
        if updated != self.keep_generations {
            self.keep_generations = updated;
            let log_msg = self.scan_log_message();
            return self.begin_scan(log_msg);
        }
        Task::none()
    }

    fn handle_adjust_age(&mut self, days: Option<u64>) -> Task<Message> {
        if self.phase == AppPhase::Cleaning {
            return Task::none();
        }
        if self.older_than_days != days {
            self.older_than_days = days;
            let log_msg = self.scan_log_message();
            return self.begin_scan(log_msg);
        }
        Task::none()
    }

    fn handle_open_clean_modal(&mut self) -> Task<Message> {
        if !self.is_busy()
            && !self.schedule.is_running_now
            && self.selection.summary().selected_item_count > 0
        {
            self.show_confirm_modal = true;
        }
        Task::none()
    }

    fn handle_confirm_clean(&mut self) -> Task<Message> {
        self.show_confirm_modal = false;
        let summary = self.selection.summary();
        if self.is_busy() || self.schedule.is_running_now || summary.selected_item_count == 0 {
            return Task::none();
        }
        self.scan_id = self.scan_id.wrapping_add(1);
        self.phase = AppPhase::Cleaning;
        self.last_frame = None;
        self.last_error = None;
        self.banner_dismissed = false;
        self.status_message = if summary.requires_root {
            crate::gui::copy::cleaning_prompt_status(HostPlatform::current()).to_string()
        } else {
            "Cleaning selected items...".to_string()
        };
        self.push_log(
            LogCategory::Clean,
            summary.requires_root,
            format!("[clean] {}", self.status_message),
        );
        self.spawn_clean_task()
    }

    fn handle_clean_finished(&mut self, result: Result<Vec<CleanReport>, String>) -> Task<Message> {
        self.phase = AppPhase::Idle;
        self.show_close_during_clean_modal = false;
        self.last_frame = None;
        self.banner_dismissed = false;

        match result {
            Ok(clean_reports) => {
                let (total_freed, total_errors) = self.record_clean_reports(clean_reports);
                self.last_clean_summary = Some(CleanSummary {
                    bytes_reclaimed: total_freed,
                    errors: total_errors,
                });
                self.status_message = format!(
                    "Clean complete: ~{} reclaimed ({} error(s)).",
                    format_bytes(total_freed),
                    total_errors
                );
                let log_cat = if total_errors > 0 {
                    LogCategory::Error
                } else {
                    LogCategory::Clean
                };
                self.push_log(log_cat, false, format!("[clean] {}", self.status_message));

                // Refresh scan results and disk usage after clean
                self.begin_scan("[scan] Refreshing scan after cleanup...".to_string())
            }
            Err(err) => {
                self.last_error = Some(format!("Clean failed: {err}"));
                self.status_message = format!("Clean failed: {err}");
                self.push_log(
                    LogCategory::Error,
                    false,
                    format!("[error] Clean failed: {err}"),
                );
                Task::none()
            }
        }
    }

    fn handle_close_requested(&mut self) -> Task<Message> {
        if self.phase == AppPhase::Cleaning || self.schedule.is_running_now {
            self.show_close_during_clean_modal = true;
            return Task::none();
        }
        if self.schedule.save_in_flight || self.schedule.pending_save {
            self.schedule.close_after_save = true;
            self.show_close_during_clean_modal = true;
            return Task::none();
        }
        match self.phase {
            AppPhase::Idle => {
                self.cancel_active_analyze();
                iced::exit()
            }
            AppPhase::Scanning => {
                self.cancel_active_scan();
                self.cancel_active_analyze();
                iced::exit()
            }
            AppPhase::Cleaning => Task::none(),
        }
    }

    fn handle_animation_tick(&mut self, now: Instant) -> Task<Message> {
        if self.has_background_activity() {
            if let Some(prev) = self.last_frame {
                let dt = now
                    .duration_since(prev)
                    .as_secs_f32()
                    .min(MAX_ANIMATION_DT_SECS);
                self.anim_phase = (self.anim_phase + dt * ANIMATION_SPEED) % 1.0;
            }
            self.last_frame = Some(now);
        }
        Task::none()
    }

    fn handle_event(&mut self, event: Event) -> Task<Message> {
        if let Event::Keyboard(keyboard::Event::KeyPressed {
            key: keyboard::Key::Named(key::Named::Escape),
            ..
        }) = event
        {
            self.dismiss_active_modal();
        }
        Task::none()
    }
}
