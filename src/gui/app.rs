use crate::core::Engine;
use crate::core::command::{HostPlatform, SystemCommandRunner};
use crate::core::format::format_bytes;
use crate::core::platform::HostCapabilities;
use crate::core::sys::{DiskUsage, primary_disk_usage};
use crate::core::types::{
    CleanContext, CleanReport, RetentionPolicy, RiskLevel, ScanContext, ScanReport,
};
use crate::gui::theme;
use crate::gui::views;
use iced::event::{self, Event};
use iced::keyboard::{self, key};
use iced::widget::{column, container, row, stack};
use iced::{Element, Fill, Subscription, Task, Theme};
use std::collections::{HashMap, HashSet};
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
    pub reports: Vec<ScanReport>,
    pub selected_items: HashMap<String, HashSet<String>>,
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
            reports: Vec::new(),
            selected_items: HashMap::new(),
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

    pub fn total_reclaimable_bytes(&self) -> u64 {
        self.reports.iter().map(ScanReport::total_bytes).sum()
    }

    pub fn selected_bytes(&self) -> u64 {
        self.reports
            .iter()
            .map(|r| {
                let empty = HashSet::new();
                let sel = self.selected_items.get(&r.module_id).unwrap_or(&empty);
                r.selected_bytes(sel)
            })
            .sum()
    }

    pub fn selected_item_count(&self) -> usize {
        self.selected_items.values().map(HashSet::len).sum()
    }

    pub fn selected_requires_root(&self) -> bool {
        self.reports.iter().any(|r| {
            let empty = HashSet::new();
            let sel = self.selected_items.get(&r.module_id).unwrap_or(&empty);
            r.requires_root_for(sel)
        })
    }

    pub fn selected_has_caution(&self) -> bool {
        self.reports.iter().any(|r| {
            let empty = HashSet::new();
            let sel = self.selected_items.get(&r.module_id).unwrap_or(&empty);
            r.items
                .iter()
                .any(|item| sel.contains(&item.id) && item.risk_level == RiskLevel::Caution)
        })
    }

    pub fn all_selected_flat(&self) -> HashSet<String> {
        self.selected_items
            .values()
            .flat_map(|s| s.iter().cloned())
            .collect()
    }

    pub fn module_short_name<'a>(&'a self, module_id: &str, fallback: &'a str) -> &'a str {
        self.engine
            .modules()
            .iter()
            .find(|m| m.id() == module_id)
            .map(|m| m.short_name())
            .unwrap_or(fallback)
    }

    pub fn selected_caution_titles(&self) -> Vec<String> {
        let mut titles = Vec::new();
        for report in &self.reports {
            let empty = HashSet::new();
            let sel = self.selected_items.get(&report.module_id).unwrap_or(&empty);
            for item in &report.items {
                if sel.contains(&item.id) && item.risk_level == RiskLevel::Caution {
                    titles.push(item.title.clone());
                }
            }
        }
        titles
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
                    ctx.retention = RetentionPolicy {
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
        let selected = self.all_selected_flat();

        Task::perform(
            async move {
                tokio::task::spawn_blocking(move || {
                    let runner = Arc::new(SystemCommandRunner::new());
                    let mut scan_ctx = ScanContext::from_host(runner).map_err(|e| e.to_string())?;
                    scan_ctx.retention = RetentionPolicy {
                        keep_generations: Some(keep),
                        older_than_days,
                    };
                    let mut clean_ctx = CleanContext::new(scan_ctx);
                    clean_ctx.selected_item_ids = Some(selected);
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

                // Preserve defaults for newly scanned items
                let mut next_selected = HashMap::new();
                for report in &outcome.reports {
                    next_selected.insert(report.module_id.clone(), report.default_selected_ids());
                }
                self.selected_items = next_selected;
                self.reports = outcome.reports;

                let total = self.total_reclaimable_bytes();
                let selected = self.selected_bytes();
                self.status_message = format!(
                    "Scan complete: ~{} detected, ~{} selected across {} item(s).",
                    format_bytes(total),
                    format_bytes(selected),
                    self.selected_item_count()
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
                if let Some(report) = self.reports.iter().find(|r| r.module_id == module_id) {
                    let set = self.selected_items.entry(module_id).or_default();
                    set.clear();
                    if checked {
                        for item in &report.items {
                            if item.risk_level != RiskLevel::Caution {
                                set.insert(item.id.clone());
                            }
                        }
                    }
                }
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
                let set = self.selected_items.entry(module_id).or_default();
                if checked {
                    set.insert(item_id);
                } else {
                    set.remove(&item_id);
                }
                Task::none()
            }
            Message::SelectAllCategory(module_id) => {
                if self.is_busy() {
                    return Task::none();
                }
                if let Some(report) = self.reports.iter().find(|r| r.module_id == module_id) {
                    let set = self.selected_items.entry(module_id).or_default();
                    for item in &report.items {
                        set.insert(item.id.clone());
                    }
                }
                Task::none()
            }
            Message::ClearCategory(module_id) => {
                if self.is_busy() {
                    return Task::none();
                }
                if let Some(set) = self.selected_items.get_mut(&module_id) {
                    set.clear();
                }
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
                if !self.is_busy() && self.selected_item_count() > 0 {
                    self.show_confirm_modal = true;
                }
                Task::none()
            }
            Message::CancelCleanModal => {
                self.show_confirm_modal = false;
                Task::none()
            }
            Message::ConfirmClean => {
                if self.is_busy() || self.selected_item_count() == 0 {
                    self.show_confirm_modal = false;
                    return Task::none();
                }
                self.show_confirm_modal = false;
                self.phase = AppPhase::Cleaning;
                self.show_log_drawer = true;
                self.status_message = if self.dry_run_mode {
                    "Running dry-run preview...".to_string()
                } else if self.selected_requires_root() {
                    HostPlatform::current()
                        .gui_cleaning_prompt_status()
                        .to_string()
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
