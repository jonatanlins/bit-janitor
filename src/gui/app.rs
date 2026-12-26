use crate::core::Engine;
use crate::core::cancel::CancelToken;
use crate::core::command::{HostPlatform, SystemCommandRunner};
use crate::core::error::CleanerError;
use crate::core::format::format_bytes;
use crate::core::platform::{HostCapabilities, HostPaths};
use crate::core::selection::CleanupSelection;
use crate::core::sys::{DiskUsage, VolumeInfo, primary_disk_usage, primary_volume_info};
use crate::core::types::{CleanContext, CleanReport, RetentionPolicy, ScanContext, ScanReport};
use crate::gui::theme;
use crate::gui::views;
use chrono::Local;
use iced::event::{self, Event};
use iced::keyboard::{self, key};
use iced::time::Instant;
use iced::widget::{container, row, stack};
use iced::{Element, Fill, Subscription, Task, Theme, window};
use std::path::PathBuf;
use std::sync::Arc;

const MAX_EXECUTION_LOGS: usize = 2000;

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
}

impl Drop for App {
    fn drop(&mut self) {
        self.cancel_active_scan();
    }
}

impl App {
    pub fn boot() -> (Self, Task<Message>) {
        let runner = SystemCommandRunner::new();
        let capabilities = HostCapabilities::from_host_env(&runner);
        let engine = Arc::new(Engine::for_capabilities(&capabilities));
        let home_dir = HostPaths::from_host(HostPlatform::current())
            .ok()
            .map(|p| p.home_dir);
        let mut state = Self {
            engine,
            capabilities,
            home_dir,
            active_page: NavPage::SmartScan,
            phase: AppPhase::Idle,
            disk_usage: primary_disk_usage().ok(),
            volume_info: primary_volume_info(),
            selection: CleanupSelection::empty(),
            keep_generations: 5,
            older_than_days: None,
            show_confirm_modal: false,
            show_close_during_clean_modal: false,
            active_scan_cancel: None,
            scan_id: 0,
            execution_logs: Vec::new(),
            log_filter: LogFilter::All,
            last_clean_summary: None,
            last_error: None,
            banner_dismissed: false,
            status_message: "Scanning system...".to_string(),
            anim_phase: 0.0,
            last_frame: None,
        };
        state.push_log(
            LogCategory::Scan,
            false,
            "BitJanitor ready. Starting initial smart scan...",
        );
        (state, Task::done(Message::StartScan))
    }

    pub fn title(&self) -> String {
        "BitJanitor".to_string()
    }

    pub fn theme(&self) -> Theme {
        Theme::Dark
    }

    pub fn subscription(&self) -> Subscription<Message> {
        let events = event::listen().map(Message::Event);
        let close = window::close_requests().map(Message::CloseRequested);
        if self.is_busy() {
            Subscription::batch([events, close, window::frames().map(Message::AnimationTick)])
        } else {
            Subscription::batch([events, close])
        }
    }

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

    fn spawn_scan_task(&mut self, cancel: CancelToken) -> Task<Message> {
        self.scan_id = self.scan_id.wrapping_add(1);
        let scan_id = self.scan_id;
        let engine = Arc::clone(&self.engine);
        let keep = self.keep_generations;
        let older_than_days = self.older_than_days;

        let (tx, rx) = iced::futures::channel::oneshot::channel();
        let spawn_res = std::thread::Builder::new()
            .name("bit-janitor-scan".to_string())
            .spawn(move || {
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let runner = Arc::new(SystemCommandRunner::new().with_cancel(cancel.clone()));
                    let mut ctx = match ScanContext::from_host(runner) {
                        Ok(ctx) => ctx.with_cancel(cancel.clone()),
                        Err(CleanerError::Cancelled) => return ScanTaskResult::Cancelled,
                        Err(e) => return ScanTaskResult::Failed(e.to_string()),
                    };
                    ctx.policy.retention = RetentionPolicy {
                        keep_generations: Some(keep),
                        older_than_days,
                    };
                    let du = primary_disk_usage().ok();
                    let vol = primary_volume_info();
                    match engine.scan_all(&ctx, None) {
                        Ok(reports) => {
                            if cancel.is_cancelled() {
                                ScanTaskResult::Cancelled
                            } else {
                                ScanTaskResult::Completed(ScanOutcome {
                                    disk_usage: du,
                                    volume_info: vol,
                                    reports,
                                })
                            }
                        }
                        Err(CleanerError::Cancelled) => ScanTaskResult::Cancelled,
                        Err(e) => ScanTaskResult::Failed(e.to_string()),
                    }
                }));
                let outcome = match result {
                    Ok(res) => res,
                    Err(_) => ScanTaskResult::Failed("Scan task panicked".to_string()),
                };
                let _ = tx.send(outcome);
            });

        if let Err(err) = spawn_res {
            return Task::done(Message::ScanFinished(
                scan_id,
                ScanTaskResult::Failed(format!("Failed to spawn scan thread: {err}")),
            ));
        }

        Task::perform(
            async move {
                rx.await.unwrap_or_else(|_| {
                    ScanTaskResult::Failed("Scan thread exited unexpectedly".to_string())
                })
            },
            move |res| Message::ScanFinished(scan_id, res),
        )
    }

    fn spawn_clean_task(&self) -> Task<Message> {
        let engine = Arc::clone(&self.engine);
        let keep = self.keep_generations;
        let older_than_days = self.older_than_days;
        let selection = self.selection.to_item_selection();
        let selected_modules: Vec<String> = self
            .selection
            .selected_module_summaries()
            .into_iter()
            .map(|m| m.module_id)
            .collect();

        let (tx, rx) = iced::futures::channel::oneshot::channel();
        let spawn_res = std::thread::Builder::new()
            .name("bit-janitor-clean".to_string())
            .spawn(move || {
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let runner = Arc::new(SystemCommandRunner::new());
                    let mut scan_ctx = ScanContext::from_host(runner).map_err(|e| e.to_string())?;
                    scan_ctx.policy.retention = RetentionPolicy {
                        keep_generations: Some(keep),
                        older_than_days,
                    };
                    let clean_ctx = CleanContext::new(scan_ctx).with_selection(selection);
                    let filter =
                        (!selected_modules.is_empty()).then_some(selected_modules.as_slice());
                    engine
                        .clean_all(&clean_ctx, filter, false)
                        .map_err(|e| e.to_string())
                }));
                let outcome = match result {
                    Ok(res) => res,
                    Err(_) => Err("Clean task panicked".to_string()),
                };
                let _ = tx.send(outcome);
            });

        if let Err(err) = spawn_res {
            return Task::done(Message::CleanFinished(Err(format!(
                "Failed to spawn clean thread: {err}"
            ))));
        }

        Task::perform(
            async move {
                rx.await
                    .unwrap_or_else(|_| Err("Clean thread exited unexpectedly".to_string()))
            },
            Message::CleanFinished,
        )
    }

    pub fn update(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::Navigate(page) => {
                self.active_page = page;
                Task::none()
            }
            Message::StartScan => {
                if self.is_busy() {
                    return Task::none();
                }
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
                let age_note = match self.older_than_days {
                    Some(d) => format!(", min age {d}d"),
                    None => String::new(),
                };
                self.push_log(
                    LogCategory::Scan,
                    false,
                    format!(
                        "[scan] Starting smart scan (keep newest {}{age_note})...",
                        self.keep_generations
                    ),
                );
                let cancel = CancelToken::new();
                self.active_scan_cancel = Some(cancel.clone());
                self.spawn_scan_task(cancel)
            }
            Message::ScanFinished(id, result) => {
                if id != self.scan_id {
                    return Task::none();
                }
                match result {
                    ScanTaskResult::Completed(outcome) => {
                        self.phase = AppPhase::Idle;
                        self.active_scan_cancel = None;
                        self.last_frame = None;
                        self.disk_usage = outcome.disk_usage;
                        self.volume_info = outcome.volume_info;
                        self.selection = CleanupSelection::from_reports(outcome.reports);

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
                        Task::none()
                    }
                    ScanTaskResult::Cancelled => {
                        self.phase = AppPhase::Idle;
                        self.active_scan_cancel = None;
                        self.last_frame = None;
                        self.status_message = "Scan cancelled.".to_string();
                        self.push_log(LogCategory::Scan, true, "[scan] Scan cancelled.");
                        Task::none()
                    }
                    ScanTaskResult::Failed(err) => {
                        self.phase = AppPhase::Idle;
                        self.active_scan_cancel = None;
                        self.last_frame = None;
                        self.banner_dismissed = false;
                        self.last_error = Some(format!("Scan failed: {err}"));
                        self.status_message = format!("Scan failed: {err}");
                        self.push_log(
                            LogCategory::Error,
                            false,
                            format!("[error] Scan failed: {err}"),
                        );
                        Task::none()
                    }
                }
            }
            Message::ToggleCategory(module_id, checked) => {
                if self.is_busy() {
                    return Task::none();
                }
                self.selection.toggle_category(&module_id, checked);
                Task::none()
            }
            Message::ToggleItem {
                module_id,
                item_id,
                checked,
            } => {
                if self.is_busy() {
                    return Task::none();
                }
                self.selection.toggle_item(&module_id, &item_id, checked);
                Task::none()
            }
            Message::SelectAllCategory(module_id) => {
                if self.is_busy() {
                    return Task::none();
                }
                self.selection.select_all_category(&module_id);
                Task::none()
            }
            Message::ClearCategory(module_id) => {
                if self.is_busy() {
                    return Task::none();
                }
                self.selection.clear_category(&module_id);
                Task::none()
            }
            Message::AdjustKeepGenerations(delta) => {
                if self.is_busy() {
                    return Task::none();
                }
                let updated = (self.keep_generations as isize + delta).clamp(1, 50) as usize;
                if updated != self.keep_generations {
                    self.keep_generations = updated;
                    return Task::done(Message::StartScan);
                }
                Task::none()
            }
            Message::AdjustOlderThanDays(days) => {
                if self.is_busy() {
                    return Task::none();
                }
                if self.older_than_days != days {
                    self.older_than_days = days;
                    return Task::done(Message::StartScan);
                }
                Task::none()
            }
            Message::OpenCleanModal => {
                if !self.is_busy() && self.selection.summary().selected_item_count > 0 {
                    self.show_confirm_modal = true;
                }
                Task::none()
            }
            Message::CancelCleanModal => {
                self.show_confirm_modal = false;
                Task::none()
            }
            Message::ConfirmClean => {
                let summary = self.selection.summary();
                if self.is_busy() || summary.selected_item_count == 0 {
                    self.show_confirm_modal = false;
                    return Task::none();
                }
                self.show_confirm_modal = false;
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
            Message::CleanFinished(Ok(clean_reports)) => {
                self.phase = AppPhase::Idle;
                self.show_close_during_clean_modal = false;
                self.last_frame = None;
                self.banner_dismissed = false;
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

                self.last_clean_summary = Some(CleanSummary {
                    bytes_reclaimed: total_freed,
                    errors: total_errors,
                });

                self.status_message = format!(
                    "Clean complete: ~{} reclaimed ({} error(s)).",
                    format_bytes(total_freed),
                    total_errors
                );
                self.push_log(
                    if total_errors > 0 {
                        LogCategory::Error
                    } else {
                        LogCategory::Clean
                    },
                    false,
                    format!("[clean] {}", self.status_message),
                );

                // Refresh scan results and disk usage after clean
                self.phase = AppPhase::Scanning;
                let cancel = CancelToken::new();
                self.active_scan_cancel = Some(cancel.clone());
                self.spawn_scan_task(cancel)
            }
            Message::CleanFinished(Err(err)) => {
                self.phase = AppPhase::Idle;
                self.show_close_during_clean_modal = false;
                self.last_frame = None;
                self.banner_dismissed = false;
                self.last_error = Some(format!("Clean failed: {err}"));
                self.status_message = format!("Clean failed: {err}");
                self.push_log(
                    LogCategory::Error,
                    false,
                    format!("[error] Clean failed: {err}"),
                );
                Task::none()
            }
            Message::SetLogFilter(filter) => {
                self.log_filter = filter;
                Task::none()
            }
            Message::ClearLogs => {
                self.execution_logs.clear();
                Task::none()
            }
            Message::DismissBanner => {
                self.banner_dismissed = true;
                Task::none()
            }
            Message::CloseRequested(_id) => match self.phase {
                AppPhase::Idle => iced::exit(),
                AppPhase::Scanning => {
                    self.cancel_active_scan();
                    iced::exit()
                }
                AppPhase::Cleaning => {
                    self.show_close_during_clean_modal = true;
                    Task::none()
                }
            },
            Message::DismissCloseModal => {
                self.show_close_during_clean_modal = false;
                Task::none()
            }
            Message::ForceClose => {
                self.show_close_during_clean_modal = false;
                self.cancel_active_scan();
                iced::exit()
            }
            Message::AnimationTick(now) => {
                if self.is_busy() {
                    if let Some(prev) = self.last_frame {
                        let dt = now.duration_since(prev).as_secs_f32().min(0.05);
                        self.anim_phase = (self.anim_phase + dt * 0.85) % 1.0;
                    }
                    self.last_frame = Some(now);
                }
                Task::none()
            }
            Message::Event(Event::Keyboard(keyboard::Event::KeyPressed {
                key: keyboard::Key::Named(key::Named::Escape),
                ..
            })) => {
                if self.show_close_during_clean_modal {
                    self.show_close_during_clean_modal = false;
                } else if self.show_confirm_modal {
                    self.show_confirm_modal = false;
                }
                Task::none()
            }
            Message::Event(_) => Task::none(),
        }
    }

    pub fn view(&self) -> Element<'_, Message> {
        let sidebar = views::sidebar::view(self);
        let main_body = match &self.active_page {
            NavPage::SmartScan => views::overview::view(self),
            NavPage::ModuleDetail(id) => views::detail::view(self, id),
            NavPage::ExecutionLogs => views::logs::view(self),
            NavPage::DiskAnalyzer => views::roadmap::disk_analyzer_view(),
            NavPage::ScheduledClean => views::roadmap::scheduled_clean_view(),
        };

        let base = container(
            row![
                sidebar,
                container(main_body)
                    .width(Fill)
                    .height(Fill)
                    .style(theme::canvas_style),
            ]
            .height(Fill)
            .width(Fill),
        )
        .width(Fill)
        .height(Fill)
        .style(theme::canvas_style);

        if self.show_close_during_clean_modal {
            let dialog = views::modal::close_during_clean_view(self);
            stack![
                base,
                iced::widget::opaque(
                    iced::widget::mouse_area(
                        iced::widget::center(iced::widget::opaque(dialog)).style(|_| {
                            container::Style {
                                background: Some(
                                    iced::Color {
                                        a: 0.72,
                                        ..iced::Color::BLACK
                                    }
                                    .into(),
                                ),
                                ..container::Style::default()
                            }
                        })
                    )
                    .on_press(Message::DismissCloseModal)
                )
            ]
            .into()
        } else if self.show_confirm_modal {
            let dialog = views::modal::view(self);
            stack![
                base,
                iced::widget::opaque(
                    iced::widget::mouse_area(
                        iced::widget::center(iced::widget::opaque(dialog)).style(|_| {
                            container::Style {
                                background: Some(
                                    iced::Color {
                                        a: 0.72,
                                        ..iced::Color::BLACK
                                    }
                                    .into(),
                                ),
                                ..container::Style::default()
                            }
                        })
                    )
                    .on_press(Message::CancelCleanModal)
                )
            ]
            .into()
        } else {
            base.into()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_entry_matches_filters_accurately() {
        let scan = LogEntry {
            timestamp: "12:00:00".into(),
            category: LogCategory::Scan,
            is_notice: false,
            message: "[scan] ok".into(),
        };
        let clean = LogEntry {
            timestamp: "12:00:01".into(),
            category: LogCategory::Clean,
            is_notice: true,
            message: "[clean] running".into(),
        };
        let err = LogEntry {
            timestamp: "12:00:02".into(),
            category: LogCategory::Error,
            is_notice: false,
            message: "[error] failed".into(),
        };

        assert!(scan.matches(LogFilter::All));
        assert!(scan.matches(LogFilter::Scan));
        assert!(!scan.matches(LogFilter::Clean));
        assert!(!scan.matches(LogFilter::Errors));

        assert!(clean.matches(LogFilter::All));
        assert!(clean.matches(LogFilter::Clean));
        assert!(!clean.matches(LogFilter::Scan));

        assert!(err.matches(LogFilter::All));
        assert!(err.matches(LogFilter::Errors));
        assert!(!err.matches(LogFilter::Clean));
    }

    #[test]
    fn close_requested_cancels_active_scan_and_confirms_during_clean() {
        let (mut app, _initial_task) = App::boot();

        // Simulate active scan
        let scan_cancel = CancelToken::new();
        app.phase = AppPhase::Scanning;
        app.active_scan_cancel = Some(scan_cancel.clone());
        let _ = app.update(Message::CloseRequested(window::Id::unique()));
        assert!(scan_cancel.is_cancelled());
        assert!(app.active_scan_cancel.is_none());
        assert!(!app.show_close_during_clean_modal);

        // Simulate active clean -> shows confirmation modal instead of closing immediately
        app.phase = AppPhase::Cleaning;
        let _ = app.update(Message::CloseRequested(window::Id::unique()));
        assert!(app.show_close_during_clean_modal);

        let _ = app.update(Message::DismissCloseModal);
        assert!(!app.show_close_during_clean_modal);

        // ForceClose clears modal and cancels any scan token
        let force_cancel = CancelToken::new();
        app.show_close_during_clean_modal = true;
        app.active_scan_cancel = Some(force_cancel.clone());
        let _ = app.update(Message::ForceClose);
        assert!(!app.show_close_during_clean_modal);
        assert!(force_cancel.is_cancelled());
    }

    #[test]
    fn ignores_stale_scan_completions_and_caps_execution_logs() {
        let (mut app, _initial_task) = App::boot();
        app.phase = AppPhase::Scanning;
        app.scan_id = 5;

        // Stale scan result must not clobber phase or last_error
        let _ = app.update(Message::ScanFinished(
            4,
            ScanTaskResult::Failed("stale error".into()),
        ));
        assert_eq!(app.phase, AppPhase::Scanning);
        assert!(app.last_error.is_none());

        // Matching scan_id updates state cleanly
        let _ = app.update(Message::ScanFinished(5, ScanTaskResult::Cancelled));
        assert_eq!(app.phase, AppPhase::Idle);

        // Execution log buffer stays bounded at MAX_EXECUTION_LOGS
        app.execution_logs.clear();
        for idx in 0..(MAX_EXECUTION_LOGS + 25) {
            app.push_log(LogCategory::Scan, false, format!("entry-{idx}"));
        }
        assert_eq!(app.execution_logs.len(), MAX_EXECUTION_LOGS);
        assert_eq!(app.execution_logs.first().unwrap().message, "entry-25");
        assert_eq!(
            app.execution_logs.last().unwrap().message,
            format!("entry-{}", MAX_EXECUTION_LOGS + 24)
        );
    }
}
