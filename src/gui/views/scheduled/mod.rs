mod cadence;
mod hero;
mod history;
mod scope;

use super::components::top_bar;
use crate::gui::state::{
    App, AppPhase, Message, ScheduleMessage, ScheduleSaveStatus, ScheduleUiState,
};
use crate::gui::{icons, theme};
use iced::widget::{button, column, container, row, scrollable, space, text};
use iced::{Alignment, Color, Element, Fill};

pub fn view(app: &App) -> Element<'_, Message> {
    let body = scrollable(
        container(
            column![
                hero::section(app),
                cadence::section(app),
                scope::section(app),
                history::section(app),
            ]
            .spacing(20)
            .width(Fill),
        )
        .padding(24)
        .width(Fill),
    )
    .width(Fill)
    .height(Fill);

    column![scheduled_top_bar(app), body]
        .width(Fill)
        .height(Fill)
        .into()
}

fn scheduled_top_bar(app: &App) -> Element<'_, Message> {
    let schedule = &app.schedule;
    let can_refresh = !schedule.is_loading
        && !schedule.save_in_flight
        && !schedule.is_running_now
        && !schedule.is_clearing_history;
    let can_run_now = schedule.has_loaded
        && !schedule.is_loading
        && !schedule.is_running_now
        && app.phase != AppPhase::Cleaning
        && !schedule.save_in_flight
        && !schedule.is_clearing_history;

    let refresh_btn = action_button(
        icons::REFRESH,
        "Refresh",
        can_refresh,
        false,
        Message::Schedule(ScheduleMessage::Refresh),
    );
    let run_label = if schedule.is_running_now {
        "Running..."
    } else {
        "Run Now"
    };
    let run_btn = action_button(
        icons::PLAY,
        run_label,
        can_run_now,
        true,
        Message::Schedule(ScheduleMessage::RunNow),
    );

    top_bar(
        row![
            row![
                text("Scheduled Clean")
                    .size(20)
                    .font(theme::FONT_SANS_SEMIBOLD)
                    .color(theme::ON_SURFACE),
                status_pill(app),
            ]
            .spacing(12)
            .align_y(Alignment::Center),
            space::horizontal(),
            row![refresh_btn, run_btn]
                .spacing(10)
                .align_y(Alignment::Center),
        ]
        .align_y(Alignment::Center)
        .width(Fill),
    )
}

fn action_button<'a>(
    svg_bytes: &'static [u8],
    label: &'static str,
    enabled: bool,
    primary: bool,
    msg: Message,
) -> Element<'a, Message> {
    let icon_color = match (primary, enabled) {
        (true, true) => theme::ON_PRIMARY,
        (true, false) => theme::ON_SURFACE_VARIANT,
        (false, true) => theme::ON_SURFACE,
        (false, false) => theme::OUTLINE,
    };
    let content = row![
        icons::icon(svg_bytes, 14.0, icon_color),
        text(label).size(13).font(theme::FONT_SANS_SEMIBOLD),
    ]
    .spacing(6)
    .align_y(Alignment::Center);

    let mut btn = button(content).padding([7, 14]);
    btn = if primary {
        btn.style(theme::primary_button)
    } else {
        btn.style(theme::secondary_button)
    };
    if enabled {
        btn = btn.on_press(msg);
    }
    btn.into()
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

fn status_pill(app: &App) -> Element<'_, Message> {
    let schedule = &app.schedule;
    if schedule.is_running_now {
        return cyan_pill("Running cleanup...");
    }
    if schedule.is_loading {
        return cyan_pill("Loading...");
    }
    match &schedule.save_status {
        ScheduleSaveStatus::Saving => cyan_pill("Saving..."),
        ScheduleSaveStatus::Saved => saved_pill(),
        ScheduleSaveStatus::Error(_) => tone_pill(
            "Save failed",
            theme::ON_ERROR_CONTAINER,
            theme::ERROR_CONTAINER,
            theme::with_alpha(theme::ERROR, 0.35),
            false,
        ),
        ScheduleSaveStatus::Idle => match idle_schedule_status(schedule) {
            IdleScheduleStatus::Active => emerald_pill("Active"),
            IdleScheduleStatus::Inactive => tone_pill(
                "Inactive",
                theme::ON_TERTIARY_CONTAINER,
                theme::TERTIARY_CONTAINER,
                theme::with_alpha(theme::TERTIARY, 0.35),
                false,
            ),
            IdleScheduleStatus::Enabled => cyan_pill("Enabled"),
            IdleScheduleStatus::Paused => muted_pill("Paused"),
        },
    }
}

fn saved_pill<'a>() -> Element<'a, Message> {
    let fg = theme::ON_SECONDARY_CONTAINER;
    let bg = theme::SECONDARY_CONTAINER;
    let border = theme::with_alpha(theme::SECONDARY, 0.35);
    container(
        row![
            icons::icon(icons::CHECK, 12.0, fg),
            text("Auto-saved")
                .size(12)
                .font(theme::FONT_SANS_MEDIUM)
                .color(fg),
        ]
        .spacing(5)
        .align_y(Alignment::Center),
    )
    .padding([4, 10])
    .style(move |_| theme::pill_badge_style(fg, bg, border))
    .into()
}

pub(super) fn cyan_pill<'a>(label: impl Into<String>) -> Element<'a, Message> {
    tone_pill(
        label,
        theme::PRIMARY,
        theme::SURFACE_VARIANT,
        theme::with_alpha(theme::PRIMARY, 0.35),
        false,
    )
}

pub(super) fn emerald_pill<'a>(label: impl Into<String>) -> Element<'a, Message> {
    tone_pill(
        label,
        theme::ON_SECONDARY_CONTAINER,
        theme::SECONDARY_CONTAINER,
        theme::with_alpha(theme::SECONDARY, 0.35),
        false,
    )
}

pub(super) fn muted_pill<'a>(label: impl Into<String>) -> Element<'a, Message> {
    tone_pill(
        label,
        theme::ON_SURFACE_VARIANT,
        theme::SURFACE_CONTAINER_LOW,
        theme::OUTLINE_VARIANT,
        false,
    )
}

pub(super) fn tone_pill<'a>(
    label: impl Into<String>,
    fg: Color,
    bg: Color,
    border: Color,
    mono: bool,
) -> Element<'a, Message> {
    let font = if mono {
        theme::FONT_MONO
    } else {
        theme::FONT_SANS_MEDIUM
    };
    container(text(label.into()).size(11).font(font).color(fg))
        .padding([3, 9])
        .style(move |_| theme::pill_badge_style(fg, bg, border))
        .into()
}

pub(super) fn section_header<'a>(
    svg_bytes: &'static [u8],
    title: &'static str,
    trailing: Option<Element<'a, Message>>,
) -> Element<'a, Message> {
    let mut header = row![
        icons::icon(svg_bytes, 18.0, theme::PRIMARY),
        text(title)
            .size(15)
            .font(theme::FONT_SANS_SEMIBOLD)
            .color(theme::ON_SURFACE),
        space::horizontal(),
    ]
    .spacing(10)
    .align_y(Alignment::Center)
    .width(Fill);

    if let Some(el) = trailing {
        header = header.push(el);
    }
    header.into()
}

pub(super) fn stepper_btn<'a>(
    label: &'static str,
    enabled: bool,
    msg: Message,
) -> Element<'a, Message> {
    let mut btn = button(text(label).size(13).font(theme::FONT_MONO_MEDIUM))
        .width(26)
        .height(26)
        .padding(0)
        .style(theme::secondary_button);
    if enabled {
        btn = btn.on_press(msg);
    }
    btn.into()
}
