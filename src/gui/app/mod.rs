mod analyzer;
mod schedule;
#[cfg(test)]
mod schedule_tests;
#[cfg(test)]
mod tests;
mod update;
mod workers;

use crate::core::Engine;
use crate::core::command::{HostPlatform, SystemCommandRunner};
use crate::core::platform::{HostCapabilities, HostPaths};
use crate::core::selection::TieredSelection;
use crate::core::sys::{primary_disk_usage, primary_volume_info};
use crate::gui::theme;
use crate::gui::views;
use iced::event;
use iced::widget::{column, container, stack};
use iced::{Element, Fill, Subscription, Task, window};
use std::sync::Arc;

pub use crate::gui::state::{
    AnalyzeTaskResult, AnalyzerEntryFilter, AnalyzerPhase, AnalyzerState, App, AppPhase,
    CleanSummary, DiskMeasurement, LogCategory, LogEntry, LogFilter, Message, NavPage, ScanOutcome,
    ScanTaskResult, ScheduleMessage, ScheduleRunBanner, ScheduleSaveStatus, ScheduleUiState,
};

fn modal_overlay<'a>(
    base: Element<'a, Message>,
    dialog: Element<'a, Message>,
    dismiss_message: Message,
) -> Element<'a, Message> {
    stack![
        base,
        iced::widget::opaque(
            iced::widget::mouse_area(iced::widget::center(iced::widget::opaque(dialog)).style(
                |_| {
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
                }
            ))
            .on_press(dismiss_message)
        )
    ]
    .into()
}

impl App {
    pub fn boot() -> (Self, Task<Message>) {
        let runner = SystemCommandRunner::new();
        let capabilities = HostCapabilities::from_host_env(&runner);
        let engine = Arc::new(Engine::for_capabilities(&capabilities));
        let home_dir = HostPaths::from_host(HostPlatform::current())
            .ok()
            .map(|p| p.home_dir);
        let schedule = ScheduleUiState::for_capabilities(&capabilities);
        let analyzer = AnalyzerState::for_home(home_dir.as_deref());
        let mut state = Self {
            engine,
            capabilities,
            home_dir,
            active_page: NavPage::BasicClean,
            phase: AppPhase::Idle,
            disk_usage: primary_disk_usage().ok(),
            volume_info: primary_volume_info(),
            selection: TieredSelection::empty(),
            disk_measurement: DiskMeasurement::pending(),
            keep_generations: 5,
            older_than_days: None,
            confirm_clean: None,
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
            schedule,
            analyzer,
        };
        state.push_log(
            LogCategory::Scan,
            false,
            "BitJanitor ready. Starting initial scan...",
        );
        let load_schedule = state.spawn_load_schedule_task();
        (
            state,
            Task::batch([Task::done(Message::StartScan), load_schedule]),
        )
    }

    pub fn subscription(&self) -> Subscription<Message> {
        let events = event::listen().map(Message::Event);
        let close = window::close_requests().map(Message::CloseRequested);
        if self.has_background_activity() {
            Subscription::batch([events, close, window::frames().map(Message::AnimationTick)])
        } else {
            Subscription::batch([events, close])
        }
    }

    pub fn view(&self) -> Element<'_, Message> {
        let nav = views::nav::view(self);
        let main_body = match &self.active_page {
            NavPage::BasicClean => views::clean::basic::view(self),
            NavPage::AdvancedClean => views::clean::advanced::view(self),
            NavPage::ModuleDetail(tier, id) => views::detail::view(self, *tier, id),
            NavPage::ExecutionLogs => views::logs::view(self),
            NavPage::DiskAnalyzer => views::analyzer::view(self),
            NavPage::ScheduledClean => views::scheduled::view(self),
        };

        let base: Element<'_, Message> = container(
            column![
                nav,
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
        .style(theme::canvas_style)
        .into();

        if self.show_close_during_clean_modal {
            let is_saving_schedule_only = self.schedule.close_after_save
                && self.phase != AppPhase::Cleaning
                && !self.schedule.is_running_now;
            modal_overlay(
                base,
                views::modal::close_during_clean_view(is_saving_schedule_only),
                Message::DismissCloseModal,
            )
        } else if let Some(tier) = self.confirm_clean {
            modal_overlay(
                base,
                views::modal::view(self, tier),
                Message::CancelCleanModal,
            )
        } else {
            base
        }
    }
}
