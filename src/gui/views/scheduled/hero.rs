use crate::core::format::{format_bytes, format_relative_until};
use crate::core::schedule::{RunOutcome, SchedulerBackendKind};
use crate::gui::state::{
    App, Message, NavPage, ScheduleMessage, ScheduleRunBanner, ScheduleSaveStatus,
};
use crate::gui::views::components::{BannerTone, link_action};
use crate::gui::{icons, theme};
use chrono::{Local, Utc};
use iced::widget::{column, container, row, space, text, toggler};
use iced::{Alignment, Element, Fill};

pub(super) fn banners(app: &App) -> Option<Element<'_, Message>> {
    let mut items: Vec<Element<'_, Message>> = Vec::new();
    if let ScheduleSaveStatus::Error(save_err) = &app.schedule.save_status {
        items.push(save_error_banner(save_err));
    }
    if let Some(err) = &app.schedule.last_error {
        let already_shown_as_save_error = matches!(
            &app.schedule.save_status,
            ScheduleSaveStatus::Error(save_err) if save_err == err
        );
        if !already_shown_as_save_error {
            items.push(operation_error_banner(err));
        }
    }
    if app.schedule.backend_unavailable()
        && let Some(backend) = &app.schedule.backend
    {
        items.push(unavailable_banner(&backend.detail));
    }
    if let Some(banner) = &app.schedule.last_run_banner {
        items.push(run_result_banner(banner));
    }
    (!items.is_empty()).then(|| column(items).spacing(10).into())
}

/// Explains which OS scheduler runs the cleans, or why none can.
fn scheduler_note(app: &App) -> String {
    match &app.schedule.backend {
        None => "Checking the system scheduler".to_string(),
        Some(backend) if backend.backend == SchedulerBackendKind::Unavailable => {
            "No system scheduler found".to_string()
        }
        Some(backend) => match super::idle_schedule_status(&app.schedule) {
            super::IdleScheduleStatus::Inactive => {
                format!("{} is not running yet", backend.backend.label())
            }
            _ => format!("Runs with {}", backend.backend.label()),
        },
    }
}

/// Large lines of the card: when the next clean runs, or that none is planned.
fn next_run_lines(app: &App) -> (&'static str, String, String) {
    if !app.schedule.config.enabled {
        return (
            "Turn it on to clean",
            "Off".to_string(),
            app.schedule.config.cadence_summary(),
        );
    }
    match app.schedule.next_run_at {
        Some(next) => {
            let local = next.with_timezone(&Local);
            (
                "Next clean",
                local.format("%A\n%H:%M").to_string(),
                format!(
                    "{}, {}",
                    local.format("%B %-d"),
                    format_relative_until(next, Utc::now())
                ),
            )
        }
        None => (
            "Next clean",
            "Soon".to_string(),
            app.schedule.config.cadence_summary(),
        ),
    }
}

pub(super) fn card(app: &App) -> Element<'_, Message> {
    let enabled = app.schedule.config.enabled;
    let (ink, muted) = if enabled {
        (theme::ON_PRIMARY, theme::ON_PRIMARY_VARIANT)
    } else {
        (theme::ON_SURFACE, theme::ON_SURFACE_VARIANT)
    };
    let can_toggle = !app.schedule.is_loading && !app.schedule.is_running_now;
    let switch = toggler(enabled)
        .size(32)
        .style(theme::schedule_toggler_style)
        .on_toggle_maybe(
            can_toggle.then_some(|on| Message::Schedule(ScheduleMessage::ToggleEnabled(on))),
        );
    let title = if enabled {
        "Automatic clean is on"
    } else {
        "Automatic clean is off"
    };
    let (label, headline, detail) = next_run_lines(app);
    let status =
        super::activity_label(&app.schedule).map_or_else(|| scheduler_note(app), str::to_string);

    container(column![
        row![
            column![
                text(title).size(18).font(theme::FONT_SANS_SEMIBOLD),
                text(status).size(14).color(muted),
            ]
            .spacing(4)
            .width(Fill),
            switch,
        ]
        .spacing(12),
        space::vertical(),
        column![
            text(label).size(16).color(muted),
            text(headline)
                .size(50)
                .line_height(1.08)
                .font(theme::FONT_SANS_MEDIUM)
                .color(ink),
            text(detail).size(16).color(muted),
        ]
        .spacing(8),
    ])
    .padding(26)
    .width(Fill)
    .height(Fill)
    .style(if enabled {
        theme::accent_card_style
    } else {
        theme::card_style
    })
    .into()
}

fn save_error_banner<'a>(err: &'a str) -> Element<'a, Message> {
    let tone = BannerTone::error();
    let row_el = row![
        icons::icon(icons::WARNING, 16.0, tone.fg),
        text(err).size(15).color(tone.fg).width(Fill),
        link_action(
            "Retry",
            tone.fg,
            Message::Schedule(ScheduleMessage::RetrySave),
        ),
        link_action(
            "Dismiss",
            tone.fg,
            Message::Schedule(ScheduleMessage::DismissError),
        ),
    ]
    .spacing(10)
    .align_y(Alignment::Start)
    .width(Fill);

    container(row_el)
        .padding([10, 14])
        .width(Fill)
        .style(tone.style())
        .into()
}

fn operation_error_banner<'a>(err: &'a str) -> Element<'a, Message> {
    let tone = BannerTone::error();
    let row_el = row![
        icons::icon(icons::WARNING, 16.0, tone.fg),
        text(err).size(15).color(tone.fg).width(Fill),
        link_action(
            "Dismiss",
            tone.fg,
            Message::Schedule(ScheduleMessage::DismissOperationError),
        ),
    ]
    .spacing(10)
    .align_y(Alignment::Start)
    .width(Fill);

    container(row_el)
        .padding([10, 14])
        .width(Fill)
        .style(tone.style())
        .into()
}

fn unavailable_banner(detail: &str) -> Element<'_, Message> {
    let tone = BannerTone::warning();
    let msg = format!(
        "Automatic scheduling unavailable: {detail}. You can still run unattended cleanups manually with Run now."
    );
    container(
        row![
            icons::icon(icons::WARNING, 16.0, tone.fg),
            text(msg).size(15).color(tone.fg).width(Fill),
        ]
        .spacing(10)
        .align_y(Alignment::Start)
        .width(Fill),
    )
    .padding([10, 14])
    .width(Fill)
    .style(tone.style())
    .into()
}

fn run_result_banner(banner: &ScheduleRunBanner) -> Element<'_, Message> {
    let (tone, icon_bytes) = match banner.outcome {
        RunOutcome::Success => (BannerTone::success(), icons::CHECK_CIRCLE),
        RunOutcome::Partial => (BannerTone::warning(), icons::WARNING),
        RunOutcome::Failed => (BannerTone::error(), icons::WARNING),
    };
    let msg = format!(
        "Run now: {} (~{} reclaimed)",
        banner.summary,
        format_bytes(banner.bytes_reclaimed)
    );

    let mut row_el = row![
        icons::icon(icon_bytes, 16.0, tone.fg),
        text(msg).size(15).color(tone.fg).width(Fill),
    ]
    .spacing(10)
    .align_y(Alignment::Start)
    .width(Fill);

    if banner.outcome != RunOutcome::Success {
        row_el = row_el.push(link_action(
            "View Logs",
            tone.fg,
            Message::Navigate(NavPage::ExecutionLogs),
        ));
    }
    row_el = row_el.push(link_action(
        "Dismiss",
        tone.fg,
        Message::Schedule(ScheduleMessage::DismissRunBanner),
    ));

    container(row_el)
        .padding([10, 14])
        .width(Fill)
        .style(tone.style())
        .into()
}
