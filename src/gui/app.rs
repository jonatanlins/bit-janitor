use crate::core::Engine;
use crate::core::command::{HostPlatform, SystemCommandRunner};
use crate::core::format::format_bytes;
use crate::core::platform::HostCapabilities;
use crate::core::selection::CleanupSelection;
use crate::core::sys::{DiskUsage, primary_disk_usage};
use crate::core::types::{CleanContext, CleanReport, RetentionPolicy, ScanContext, ScanReport};
use crate::gui::theme;
use crate::gui::views;
use iced::event::{self, Event};
use iced::keyboard::{self, key};
use iced::widget::{column, container, row, stack};
use iced::{Element, Fill, Subscription, Task, Theme};
use std::sync::Arc;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NavPage {
    Overview,
    Category(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppPhase {
    Idle,
    Scanning,
    Cleaning,
}

#[derive(Debug, Clone)]
pub struct ScanOutcome {
    pub disk_usage: Option<DiskUsage>,
    pub reports: Vec<ScanReport>,
}

#[derive(Debug, Clone)]
pub struct CleanSummary {
    pub dry_run: bool,
    pub bytes_reclaimed: u64,
    pub errors: usize,
}

#[derive(Debug, Clone)]
pub enum Message {
    Navigate(NavPage),
    StartScan,
    ScanFinished(Result<ScanOutcome, String>),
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
    ToggleDryRun(bool),
    OpenCleanModal,
    CancelCleanModal,
    ConfirmClean,
    CleanFinished(Result<Vec<CleanReport>, String>),
    ToggleLogDrawer,
    ClearLogs,
    Event(Event),
}

pub struct App {
    pub engine: Arc<Engine>,
    pub capabilities: HostCapabilities,
    pub active_page: NavPage,
    pub phase: AppPhase,
    pub disk_usage: Option<DiskUsage>,
    pub selection: CleanupSelection,
    pub keep_generations: usize,
    pub older_than_days: Option<u64>,
    pub dry_run_mode: bool,
    pub show_confirm_modal: bool,
    pub show_log_drawer: bool,
    pub execution_logs: Vec<String>,
    pub last_clean_summary: Option<CleanSummary>,
    pub status_message: String,
}

impl App {
    pub fn boot() -> (Self, Task<Message>) {
        let runner = SystemCommandRunner::new();
        let capabilities = HostCapabilities::from_host_env(&runner);
        let engine = Arc::new(Engine::for_capabilities(&capabilities));
        let state = Self {
            engine,
            capabilities,
            active_page: NavPage::Overview,
            phase: AppPhase::Idle,
            disk_usage: primary_disk_usage().ok(),
            selection: CleanupSelection::empty(),
            keep_generations: 5,
            older_than_days: None,
            dry_run_mode: false,
            show_confirm_modal: false,
            show_log_drawer: false,
            execution_logs: vec!["BitJanitor ready. Starting initial smart scan...".to_string()],
            last_clean_summary: None,
            status_message: "Scanning system...".to_string(),
        };
        (state, Task::done(Message::StartScan))
    }

    pub fn title(&self) -> String {
        "BitJanitor".to_string()
    }

    pub fn theme(&self) -> Theme {
        Theme::Dark
    }

    pub fn subscription(&self) -> Subscription<Message> {
        event::listen().map(Message::Event)
    }

    pub fn is_busy(&self) -> bool {
        self.phase != AppPhase::Idle
    }

    fn spawn_scan_task(&self) -> Task<Message> {
        let engine = Arc::clone(&self.engine);
        let keep = self.keep_generations;
        let older_than_days = self.older_than_days;

        Task::perform(
            async move {
                tokio::task::spawn_blocking(move || {
                    let runner = Arc::new(SystemCommandRunner::new());
                    let mut ctx = ScanContext::from_host(runner).map_err(|e| e.to_string())?;
                    ctx.policy.retention = RetentionPolicy {
                        keep_generations: Some(keep),
                        older_than_days,
                    };
                    let du = primary_disk_usage().ok();
                    let reports = engine.scan_all(&ctx, None).map_err(|e| e.to_string())?;
                    Ok(ScanOutcome {
                        disk_usage: du,
                        reports,
                    })
                })
                .await
                .map_err(|e| format!("Scan task panicked: {e}"))?
            },
            Message::ScanFinished,
        )
    }

    fn spawn_clean_task(&self) -> Task<Message> {
        let engine = Arc::clone(&self.engine);
        let keep = self.keep_generations;
        let older_than_days = self.older_than_days;
        let dry_run = self.dry_run_mode;
        let selection = self.selection.to_item_selection();

        Task::perform(
            async move {
                tokio::task::spawn_blocking(move || {
                    let runner = Arc::new(SystemCommandRunner::new());
                    let mut scan_ctx = ScanContext::from_host(runner).map_err(|e| e.to_string())?;
                    scan_ctx.policy.retention = RetentionPolicy {
                        keep_generations: Some(keep),
                        older_than_days,
                    };
                    let clean_ctx = CleanContext::new(scan_ctx).with_selection(selection);
                    engine
                        .clean_all(&clean_ctx, None, dry_run)
                        .map_err(|e| e.to_string())
                })
                .await
                .map_err(|e| format!("Clean task panicked: {e}"))?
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
                self.execution_logs.push(format!(
                    "[scan] Starting smart scan (keep newest {}{age_note})...",
                    self.keep_generations
                ));
                self.spawn_scan_task()
            }
            Message::ScanFinished(Ok(outcome)) => {
                self.phase = AppPhase::Idle;
                self.disk_usage = outcome.disk_usage;

                self.selection = CleanupSelection::from_reports(outcome.reports);

                let summary = self.selection.summary();
                self.status_message = format!(
                    "Scan complete: ~{} detected, ~{} selected across {} item(s).",
                    format_bytes(summary.total_reclaimable_bytes),
                    format_bytes(summary.selected_bytes),
                    summary.selected_item_count
                );
                self.execution_logs
                    .push(format!("[scan] {}", self.status_message));
                Task::none()
            }
            Message::ScanFinished(Err(err)) => {
                self.phase = AppPhase::Idle;
                self.status_message = format!("Scan failed: {err}");
                self.execution_logs
                    .push(format!("[error] Scan failed: {err}"));
                self.show_log_drawer = true;
                Task::none()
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
            Message::ToggleDryRun(val) => {
                self.dry_run_mode = val;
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
                self.phase = AppPhase::Cleaning;
                self.show_log_drawer = true;
                self.status_message = if self.dry_run_mode {
                    "Running dry-run preview...".to_string()
                } else if summary.requires_root {
                    crate::gui::copy::cleaning_prompt_status(HostPlatform::current()).to_string()
                } else {
                    "Cleaning selected items...".to_string()
                };
                self.execution_logs
                    .push(format!("[clean] {}", self.status_message));
                self.spawn_clean_task()
            }
            Message::CleanFinished(Ok(clean_reports)) => {
                self.phase = AppPhase::Idle;
                let mut total_freed = 0u64;
                let mut total_errors = 0usize;
                let dry_run = clean_reports.first().is_some_and(|r| r.dry_run);

                for report in clean_reports {
                    total_freed = total_freed.saturating_add(report.bytes_reclaimed);
                    total_errors += report.errors.len();
                    for log in report.logs {
                        self.execution_logs
                            .push(format!("[{}] {}", report.module_id, log));
                    }
                    for err in report.errors {
                        self.execution_logs
                            .push(format!("[error:{}] {}", report.module_id, err));
                    }
                }

                self.last_clean_summary = Some(CleanSummary {
                    dry_run,
                    bytes_reclaimed: total_freed,
                    errors: total_errors,
                });

                self.status_message = if dry_run {
                    format!(
                        "Dry-run preview complete: ~{} would be reclaimed.",
                        format_bytes(total_freed)
                    )
                } else {
                    format!(
                        "Clean complete: ~{} reclaimed ({} error(s)).",
                        format_bytes(total_freed),
                        total_errors
                    )
                };

                if !dry_run {
                    // Refresh scan results and disk usage after live clean
                    self.phase = AppPhase::Scanning;
                    return self.spawn_scan_task();
                }
                Task::none()
            }
            Message::CleanFinished(Err(err)) => {
                self.phase = AppPhase::Idle;
                self.status_message = format!("Clean failed: {err}");
                self.execution_logs
                    .push(format!("[error] Clean failed: {err}"));
                self.show_log_drawer = true;
                Task::none()
            }
            Message::ToggleLogDrawer => {
                self.show_log_drawer = !self.show_log_drawer;
                Task::none()
            }
            Message::ClearLogs => {
                self.execution_logs.clear();
                Task::none()
            }
            Message::Event(Event::Keyboard(keyboard::Event::KeyPressed {
                key: keyboard::Key::Named(key::Named::Escape),
                ..
            })) => {
                if self.show_confirm_modal {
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
            NavPage::Overview => views::overview::view(self),
            NavPage::Category(id) => views::detail::view(self, id),
        };

        let mut right_pane = column![main_body].spacing(14).width(Fill).height(Fill);
        if self.show_log_drawer {
            right_pane = right_pane.push(views::logs::view(self));
        }

        let base = container(
            row![
                sidebar,
                container(right_pane)
                    .padding(20)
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

        if self.show_confirm_modal {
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
