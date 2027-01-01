mod cadence;
mod hero;
mod history;
mod scope;

use crate::gui::state::{App, AppPhase, Message, ScheduleSaveStatus, ScheduleUiState};
use crate::gui::theme;
use iced::widget::{column, container, row, space, stack, text};
use iced::{Alignment, Color, Element, Fill, FillPortion};

const GAP: f32 = 14.0;

pub fn view(app: &App) -> Element<'_, Message> {
    let mut page = column![].spacing(GAP).width(Fill);
    if let Some(banners) = hero::banners(app) {
        page = page.push(banners);
    }
    let settings = column![cadence::section(app), scope::profile_section(app)]
        .spacing(GAP)
        .width(FillPortion(9));
    page = page
        .push(
            // The settings column decides the height; the card is stacked to match it, because a
            // row inside a scrollable cannot stretch one child to the height of another.
            stack![
                row![space::horizontal().width(FillPortion(5)), settings].spacing(GAP),
                row![
                    container(hero::card(app)).width(FillPortion(5)),
                    space::horizontal().width(FillPortion(9)),
                ]
                .spacing(GAP),
            ],
        )
        .push(scope::options_section(app))
        .push(history::section(app));
    crate::gui::views::components::scroll_area(container(page).padding(24))
        .width(Fill)
        .height(Fill)
        .into()
}

pub(crate) fn can_run_now(app: &App) -> bool {
    let schedule = &app.schedule;
    schedule.has_loaded
        && !schedule.is_loading
        && !schedule.is_running_now
        && app.phase != AppPhase::Cleaning
        && !schedule.save_in_flight
        && !schedule.is_clearing_history
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum IdleScheduleStatus {
    Paused,
    Enabled,
    Active,
    Inactive,
}

pub(crate) fn idle_schedule_status(schedule: &ScheduleUiState) -> IdleScheduleStatus {
    if !schedule.config.enabled {
        return IdleScheduleStatus::Paused;
    }
    match schedule.backend.as_ref() {
        Some(backend) if backend.active => IdleScheduleStatus::Active,
        Some(_) => IdleScheduleStatus::Inactive,
        None => IdleScheduleStatus::Enabled,
    }
}

/// Short note about work in progress, or `None` when the schedule is at rest.
fn activity_label(schedule: &ScheduleUiState) -> Option<&'static str> {
    if schedule.is_running_now {
        return Some("Cleaning now...");
    }
    if schedule.is_loading {
        return Some("Loading...");
    }
    match &schedule.save_status {
        ScheduleSaveStatus::Saving => Some("Saving..."),
        ScheduleSaveStatus::Saved => Some("Saved"),
        ScheduleSaveStatus::Error(_) => Some("Not saved"),
        ScheduleSaveStatus::Idle => None,
    }
}

pub(super) fn muted_pill<'a>(label: impl Into<String>) -> Element<'a, Message> {
    tone_pill(
        label,
        theme::ON_SURFACE_VARIANT,
        theme::SURFACE_CONTAINER_LOW,
        theme::OUTLINE_VARIANT,
    )
}

pub(super) fn tone_pill<'a>(
    label: impl Into<String>,
    fg: Color,
    bg: Color,
    border: Color,
) -> Element<'a, Message> {
    container(
        text(label.into())
            .size(13)
            .font(theme::FONT_SANS_MEDIUM)
            .color(fg),
    )
    .padding([3, 9])
    .style(move |_| theme::pill_badge_style(fg, bg, border))
    .into()
}

fn section_header<'a>(
    title: &'static str,
    trailing: Option<Element<'a, Message>>,
) -> Element<'a, Message> {
    let mut header = row![
        text(title).size(17).font(theme::FONT_SANS_SEMIBOLD),
        space::horizontal(),
    ]
    .spacing(10)
    .align_y(Alignment::Center);
    if let Some(el) = trailing {
        header = header.push(el);
    }
    header.into()
}
