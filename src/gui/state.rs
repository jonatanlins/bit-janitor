use crate::core::Engine;
use crate::core::analyzer::{
    AnalysisReport, AnalyzeProgress, AnalyzerInsight, LargeFileEntry, NodeId, SizeMetric,
};
use crate::core::cancel::CancelToken;
use crate::core::disk_breakdown::DiskBreakdown;
use crate::core::platform::HostCapabilities;
use crate::core::selection::{CleanTier, TieredSelection};
use crate::core::sys::{DiskUsage, VolumeInfo};
use crate::core::types::{CleanReport, ScanReport};
pub use crate::gui::schedule_state::{
    ScheduleMessage, ScheduleRunBanner, ScheduleSaveStatus, ScheduleUiState,
};
use chrono::Local;
use iced::event::Event;
use iced::time::Instant;
use iced::window;
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub(crate) const MAX_EXECUTION_LOGS: usize = 2000;
pub const MAX_VISIBLE_ENTRIES: usize = 200;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NavPage {
    BasicClean,
    AdvancedClean,
    ModuleDetail(CleanTier, String),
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

/// Background disk measurement shown under the basic clean. Independent of [`AppPhase`], so
/// the user can already clean while it runs.
#[derive(Debug, Default)]
pub struct DiskMeasurement {
    pub run_id: u64,
    pub active_cancel: Option<CancelToken>,
    pub result: Option<Result<DiskBreakdown, String>>,
    /// Set when the disk changed or the user asked for a fresh scan.
    pub is_stale: bool,
}

impl DiskMeasurement {
    /// State for a launch that has not measured anything yet.
    pub fn pending() -> Self {
        Self {
            is_stale: true,
            ..Self::default()
        }
    }

    pub fn cancel(&mut self) {
        if let Some(token) = self.active_cancel.take() {
            token.cancel();
            self.run_id = self.run_id.wrapping_add(1);
        }
    }
}

#[derive(Debug, Clone)]
pub struct CleanSummary {
    pub bytes_reclaimed: u64,
    pub errors: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AnalyzerPhase {
    #[default]
    Idle,
    Running,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AnalyzerEntryFilter {
    #[default]
    All,
    DirectoriesOnly,
    FilesOnly,
}

#[derive(Debug, Clone)]
pub enum AnalyzeTaskResult {
    Completed(Arc<AnalysisReport>),
    Cancelled,
    Failed(String),
}

#[derive(Debug, Clone)]
pub struct AnalyzerState {
    pub target_input: String,
    pub phase: AnalyzerPhase,
    pub active_cancel: Option<CancelToken>,
    pub run_id: u64,
    pub metric: SizeMetric,
    pub one_file_system: bool,
    pub entry_filter: AnalyzerEntryFilter,
    pub progress: Option<AnalyzeProgress>,
    pub report: Option<Arc<AnalysisReport>>,
    pub current_node: NodeId,
    pub cached_insights: Vec<AnalyzerInsight>,
    pub cached_sorted_children: Vec<NodeId>,
    pub cached_largest_files: Vec<LargeFileEntry>,
    pub visible_entries_limit: usize,
    pub(crate) cached_direct_dir_count: usize,
    pub(crate) cached_direct_file_count: usize,
    pub last_error: Option<String>,
    pub feedback_notice: Option<String>,
    pub feedback_generation: u64,
}

impl Default for AnalyzerState {
    fn default() -> Self {
        Self {
            target_input: String::new(),
            phase: AnalyzerPhase::Idle,
            active_cancel: None,
            run_id: 0,
            metric: SizeMetric::Allocated,
            one_file_system: true,
            entry_filter: AnalyzerEntryFilter::All,
            progress: None,
            report: None,
            current_node: NodeId::ROOT,
            cached_insights: Vec::new(),
            cached_sorted_children: Vec::new(),
            cached_largest_files: Vec::new(),
            visible_entries_limit: MAX_VISIBLE_ENTRIES,
            cached_direct_dir_count: 0,
            cached_direct_file_count: 0,
            last_error: None,
            feedback_notice: None,
            feedback_generation: 0,
        }
    }
}

impl AnalyzerState {
    /// Initializes analyzer state with `target_input` pre-filled for `home_dir` (or `"/"`).
    pub fn for_home(home_dir: Option<&Path>) -> Self {
        let target_input = home_dir
            .map(|path| path.to_string_lossy().into_owned())
            .unwrap_or_else(|| "/".to_string());
        Self {
            target_input,
            ..Self::default()
        }
    }

    /// Returns `true` while a read-only disk analysis traversal is in flight.
    pub const fn is_running(&self) -> bool {
        matches!(self.phase, AnalyzerPhase::Running)
    }
}

#[derive(Debug, Clone)]
pub enum Message {
    Navigate(NavPage),
    StartScan,
    ScanFinished(u64, ScanTaskResult),
    ToggleCategory(CleanTier, String, bool),
    ToggleItem {
        tier: CleanTier,
        module_id: String,
        item_id: String,
        checked: bool,
    },
    SelectAllCategory(CleanTier, String),
    ClearCategory(CleanTier, String),
    AdjustKeepGenerations(isize),
    AdjustOlderThanDays(Option<u64>),
    DiskMeasured(u64, Result<DiskBreakdown, String>),
    OpenCleanModal(CleanTier),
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
    AnalyzerTargetChanged(String),
    AnalyzerSelectPreset(PathBuf),
    StartAnalyze,
    CancelAnalyze,
    AnalyzerProgress(u64, AnalyzeProgress),
    AnalyzerFinished(u64, AnalyzeTaskResult),
    AnalyzerSelectNode(NodeId),
    AnalyzerNavigateUp,
    AnalyzerSetMetric(SizeMetric),
    AnalyzerToggleOneFs(bool),
    AnalyzerSetEntryFilter(AnalyzerEntryFilter),
    AnalyzerShowMoreEntries,
    AnalyzerCopyPath(PathBuf),
    AnalyzerRevealPath(PathBuf),
    AnalyzerRevealFinished(u64, PathBuf, Result<(), String>),
    AnalyzerDismissNotice,
}

pub struct App {
    pub engine: Arc<Engine>,
    pub capabilities: HostCapabilities,
    pub home_dir: Option<PathBuf>,
    pub active_page: NavPage,
    pub phase: AppPhase,
    pub disk_usage: Option<DiskUsage>,
    pub volume_info: VolumeInfo,
    pub selection: TieredSelection,
    pub disk_measurement: DiskMeasurement,
    pub keep_generations: usize,
    pub older_than_days: Option<u64>,
    /// Tier awaiting confirmation. Only its items are shown and cleaned.
    pub confirm_clean: Option<CleanTier>,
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
    pub analyzer: AnalyzerState,
}

impl Drop for App {
    fn drop(&mut self) {
        self.cancel_active_scan();
        self.cancel_active_analyze();
        self.disk_measurement.cancel();
    }
}

impl App {
    pub fn cancel_active_scan(&mut self) {
        if let Some(token) = self.active_scan_cancel.take() {
            token.cancel();
            self.scan_id = self.scan_id.wrapping_add(1);
        }
    }

    pub fn cancel_active_analyze(&mut self) {
        if let Some(token) = self.analyzer.active_cancel.take() {
            token.cancel();
            self.analyzer.run_id = self.analyzer.run_id.wrapping_add(1);
            self.analyzer.phase = AnalyzerPhase::Idle;
            self.analyzer.progress = None;
        }
    }

    pub fn is_busy(&self) -> bool {
        self.phase != AppPhase::Idle
    }

    pub fn has_background_activity(&self) -> bool {
        self.is_busy() || self.analyzer.is_running()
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
        } else {
            self.confirm_clean = None;
        }
    }
}
