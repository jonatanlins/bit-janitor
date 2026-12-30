use crate::core::Engine;
use crate::core::cancel::CancelToken;
use crate::core::platform::HostCapabilities;
use crate::core::selection::CleanupSelection;
use crate::core::sys::{DiskUsage, VolumeInfo};
use crate::core::types::{CleanReport, ScanReport};
pub use crate::gui::schedule_state::{
    ScheduleMessage, ScheduleRunBanner, ScheduleSaveStatus, ScheduleUiState,
};
use chrono::Local;
use iced::event::Event;
use iced::time::Instant;
use iced::window;
use std::path::PathBuf;
use std::sync::Arc;

pub(crate) const MAX_EXECUTION_LOGS: usize = 2000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NavPage {
    SmartScan,
    ModuleDetail(String),
    ExecutionLogs,
    DiskAnalyzer,
    ScheduledClean,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppPhase {
    Idle,
    Scanning,
    Cleaning,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogCategory {
    Scan,
    Clean,
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogFilter {
    All,
    Scan,
    Clean,
    Errors,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogEntry {
    pub timestamp: String,
    pub category: LogCategory,
    pub is_notice: bool,
    pub message: String,
}

impl LogEntry {
    pub fn matches(&self, filter: LogFilter) -> bool {
        match filter {
            LogFilter::All => true,
            LogFilter::Scan => self.category == LogCategory::Scan,
            LogFilter::Clean => self.category == LogCategory::Clean,
            LogFilter::Errors => self.category == LogCategory::Error,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ScanOutcome {
    pub disk_usage: Option<DiskUsage>,
    pub volume_info: VolumeInfo,
    pub reports: Vec<ScanReport>,
}

#[derive(Debug, Clone)]
pub enum ScanTaskResult {
    Completed(ScanOutcome),
    Cancelled,
    Failed(String),
}

#[derive(Debug, Clone)]
pub struct CleanSummary {
    pub bytes_reclaimed: u64,
    pub errors: usize,
}

#[derive(Debug, Clone)]
pub enum Message {
    Navigate(NavPage),
    StartScan,
    ScanFinished(u64, ScanTaskResult),
    ToggleCategory(String, bool),
    ToggleItem {
        module_id: String,
        item_id: String,
        checked: bool,
    },
    SelectAllCategory(String),
    ClearCategory(String),
    AdjustKeepGenerations(isize),
    AdjustOlderThanDays(Option<u64>),
    OpenCleanModal,
    CancelCleanModal,
    ConfirmClean,
    CleanFinished(Result<Vec<CleanReport>, String>),
    SetLogFilter(LogFilter),
    ClearLogs,
    DismissBanner,
    CloseRequested(window::Id),
    DismissCloseModal,
    ForceClose,
    AnimationTick(Instant),
    Event(Event),
    Schedule(ScheduleMessage),
}

pub struct App {
    pub engine: Arc<Engine>,
    pub capabilities: HostCapabilities,
    pub home_dir: Option<PathBuf>,
    pub active_page: NavPage,
    pub phase: AppPhase,
    pub disk_usage: Option<DiskUsage>,
    pub volume_info: VolumeInfo,
    pub selection: CleanupSelection,
    pub keep_generations: usize,
    pub older_than_days: Option<u64>,
    pub show_confirm_modal: bool,
    pub show_close_during_clean_modal: bool,
    pub active_scan_cancel: Option<CancelToken>,
    pub scan_id: u64,
    pub execution_logs: Vec<LogEntry>,
    pub log_filter: LogFilter,
    pub last_clean_summary: Option<CleanSummary>,
    pub last_error: Option<String>,
    pub banner_dismissed: bool,
    pub status_message: String,
    pub anim_phase: f32,
    pub last_frame: Option<Instant>,
    pub schedule: ScheduleUiState,
}

impl Drop for App {
    fn drop(&mut self) {
        self.cancel_active_scan();
    }
}

impl App {
    pub fn cancel_active_scan(&mut self) {
        if let Some(token) = self.active_scan_cancel.take() {
            token.cancel();
            self.scan_id = self.scan_id.wrapping_add(1);
        }
    }

    pub fn is_busy(&self) -> bool {
        self.phase != AppPhase::Idle
    }

    pub fn module_short_name<'a>(&'a self, module_id: &'a str) -> &'a str {
        self.engine
            .modules()
            .iter()
            .find(|m| m.id() == module_id)
            .map_or(module_id, |m| m.short_name())
    }

    pub fn push_log(&mut self, category: LogCategory, is_notice: bool, message: impl Into<String>) {
        self.execution_logs.push(LogEntry {
            timestamp: Local::now().format("%H:%M:%S").to_string(),
            category,
            is_notice,
            message: message.into(),
        });
        if self.execution_logs.len() > MAX_EXECUTION_LOGS {
            let overflow = self.execution_logs.len() - MAX_EXECUTION_LOGS;
            self.execution_logs.drain(0..overflow);
        }
    }

    pub(crate) fn record_clean_reports(&mut self, clean_reports: Vec<CleanReport>) -> (u64, usize) {
        let mut total_freed = 0u64;
        let mut total_errors = 0usize;

        for report in clean_reports {
            total_freed = total_freed.saturating_add(report.bytes_reclaimed);
            total_errors += report.errors.len();
            for log in report.logs {
                self.push_log(
                    LogCategory::Clean,
                    false,
                    format!("[{}] {}", report.module_id, log),
                );
            }
            for err in report.errors {
                self.push_log(
                    LogCategory::Error,
                    false,
                    format!("[error:{}] {}", report.module_id, err),
                );
            }
        }
        (total_freed, total_errors)
    }

    pub(crate) fn dismiss_active_modal(&mut self) {
        if self.show_close_during_clean_modal {
            self.show_close_during_clean_modal = false;
            self.schedule.close_after_save = false;
        } else if self.show_confirm_modal {
            self.show_confirm_modal = false;
        }
    }
}
