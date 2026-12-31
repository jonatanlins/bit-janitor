use super::{cyan_pill, emerald_pill, muted_pill, tone_pill};
use crate::core::format::{
    format_bytes, format_relative_ago, format_relative_until, format_timestamp_local,
};
use crate::core::schedule::{BackendStatus, RunOutcome, SchedulerBackendKind};
use crate::gui::state::{
    App, Message, NavPage, ScheduleMessage, ScheduleRunBanner, ScheduleSaveStatus,
};
use crate::gui::views::components::{BannerTone, link_action};
use crate::gui::{icons, theme};
use chrono::Utc;
use iced::widget::{column, container, row, rule, space, text, toggler};
use iced::{Alignment, Element, Fill, FillPortion};

pub(super) fn section(app: &App) -> Element<'_, Message> {
    let mut col = column![hero_card(app)].spacing(12).width(Fill);

    if let ScheduleSaveStatus::Error(save_err) = &app.schedule.save_status {
        col = col.push(save_error_banner(save_err));
    }
    if let Some(err) = &app.schedule.last_error {
        let already_shown_as_save_error = matches!(
            &app.schedule.save_status,
            ScheduleSaveStatus::Error(save_err) if save_err == err
        );
        if !already_shown_as_save_error {
            col = col.push(operation_error_banner(err));
        }
    }
    if app.schedule.backend_unavailable()
        && let Some(backend) = &app.schedule.backend
    {
        col = col.push(unavailable_banner(&backend.detail));
    }
    if let Some(banner) = &app.schedule.last_run_banner {
        col = col.push(run_result_banner(banner));
    }

    col.into()
}

fn hero_card(app: &App) -> Element<'_, Message> {
    let summary_strip = row![next_clean_tile(app), backend_tile(app), last_run_tile(app),]
        .spacing(12)
        .width(Fill);

    container(
        column![master_switch_row(app), rule::horizontal(1), summary_strip]
            .spacing(16)
            .width(Fill),
    )
    .padding(20)
    .width(Fill)
    .style(theme::card_style)
    .into()
}

fn master_switch_row(app: &App) -> Element<'_, Message> {
    let (dot_color, heading) = match super::idle_schedule_status(&app.schedule) {
        super::IdleScheduleStatus::Active => (theme::SECONDARY, "Automatic Cleanup is Active"),
        super::IdleScheduleStatus::Inactive => (
            theme::TERTIARY,
            "Automatic Cleanup is Enabled (Scheduler Inactive)",
        ),
        super::IdleScheduleStatus::Enabled => (theme::PRIMARY, "Automatic Cleanup is Enabled"),
        super::IdleScheduleStatus::Paused => (theme::OUTLINE, "Automatic Cleanup is Paused"),
    };

    let title_col = column![
        text(heading)
            .size(17)
            .font(theme::FONT_SANS_SEMIBOLD)
            .color(theme::ON_SURFACE),
        text(app.schedule.summary_line())
            .size(13)
            .color(theme::ON_SURFACE_VARIANT)
            .width(Fill),
    ]
    .spacing(3)
    .width(Fill);

    row![
        container(space::horizontal())
            .width(10)
            .height(10)
            .style(theme::status_dot_style(dot_color)),
        title_col,
        master_toggle_control(app),
    ]
    .spacing(12)
    .align_y(Alignment::Center)
    .width(Fill)
    .into()
}

fn master_toggle_control(app: &App) -> Element<'_, Message> {
    let enabled = app.schedule.config.enabled;
    let can_toggle = !app.schedule.is_loading && !app.schedule.is_running_now;
    let (label, color) = if enabled {
        ("Enabled", theme::SECONDARY)
    } else {
        ("Paused", theme::ON_SURFACE_VARIANT)
    };
    let mut toggle = toggler(enabled).size(24.0).style(theme::toggler_style);
    if can_toggle {
        toggle = toggle.on_toggle(|val| Message::Schedule(ScheduleMessage::ToggleEnabled(val)));
    }
    row![
        text(label)
            .size(13)
            .font(theme::FONT_SANS_SEMIBOLD)
            .color(color),
        toggle,
    ]
    .spacing(10)
    .align_y(Alignment::Center)
    .into()
}

fn next_clean_tile(app: &App) -> Element<'_, Message> {
    let now = Utc::now();
    let (primary, secondary, sec_color) = if app.schedule.config.enabled {
        match app.schedule.next_run_at {
            Some(next) => (
                format_timestamp_local(next),
                format_relative_until(next, now),
                theme::PRIMARY,
            ),
            None => (
                "Calculating...".to_string(),
                "Syncing schedule".to_string(),
                theme::ON_SURFACE_VARIANT,
            ),
        }
    } else {
        (
            "Paused".to_string(),
            "Enable switch to schedule".to_string(),
            theme::OUTLINE,
        )
    };

    let primary_color = if app.schedule.config.enabled {
        theme::ON_SURFACE
    } else {
        theme::ON_SURFACE_VARIANT
    };

    summary_tile(
        "NEXT CLEAN",
        text(primary)
            .size(13)
            .font(theme::FONT_MONO_MEDIUM)
            .color(primary_color)
            .width(Fill)
            .into(),
        text(secondary)
            .size(12)
            .font(theme::FONT_MONO)
            .color(sec_color)
            .width(Fill)
            .into(),
    )
}

fn backend_tile(app: &App) -> Element<'_, Message> {
    let Some(backend) = &app.schedule.backend else {
        return summary_tile(
            "SYSTEM SCHEDULER",
            text("Detecting...")
                .size(13)
                .font(theme::FONT_MONO_MEDIUM)
                .color(theme::ON_SURFACE_VARIANT)
                .width(Fill)
                .into(),
            text("Checking OS scheduler")
                .size(12)
                .color(theme::OUTLINE)
                .width(Fill)
                .into(),
        );
    };

    let (badge, note) = backend_badge_and_note(backend);
    let primary = column![
        text(backend.backend.label())
            .size(13)
            .font(theme::FONT_SANS_SEMIBOLD)
            .color(theme::ON_SURFACE)
            .width(Fill),
        badge,
    ]
    .spacing(4)
    .width(Fill);

    summary_tile(
        "SYSTEM SCHEDULER",
        primary.into(),
        text(note)
            .size(12)
            .color(theme::ON_SURFACE_VARIANT)
            .width(Fill)
            .into(),
    )
}

fn backend_badge_and_note<'a>(backend: &BackendStatus) -> (Element<'a, Message>, &'static str) {
    if backend.backend == SchedulerBackendKind::Unavailable {
        return (
            tone_pill(
                "Unavailable",
                theme::ON_ERROR_CONTAINER,
                theme::ERROR_CONTAINER,
                theme::with_alpha(theme::ERROR, 0.35),
                false,
            ),
            "No native OS scheduler detected",
        );
    }
    if backend.active {
        (emerald_pill("Active"), "Native background timer active")
    } else if backend.installed {
        (cyan_pill("Installed"), "Timer installed (currently paused)")
    } else {
        (muted_pill("Not installed"), "Ready to register on enable")
    }
}

fn last_run_tile(app: &App) -> Element<'_, Message> {
    let Some(latest) = app.schedule.history.first() else {
        return summary_tile(
            "LAST RUN",
            text("No runs yet")
                .size(13)
                .font(theme::FONT_MONO_MEDIUM)
                .color(theme::ON_SURFACE_VARIANT)
                .into(),
            text("Click Run Now to run one")
                .size(12)
                .color(theme::OUTLINE)
                .into(),
        );
    };

    let outcome_badge = outcome_pill(latest.outcome);
    let reclaimed = text(format_bytes(latest.total_bytes_reclaimed))
        .size(13)
        .font(theme::FONT_MONO_MEDIUM)
        .color(theme::ON_SURFACE);
    let primary_row = row![outcome_badge, reclaimed]
        .spacing(8)
        .align_y(Alignment::Center);

    let secondary = format!(
        "{} · {}",
        format_relative_ago(latest.started_at, Utc::now()),
        latest.trigger.label()
    );

    summary_tile(
        "LAST RUN",
        primary_row.into(),
        text(secondary)
            .size(12)
            .font(theme::FONT_MONO)
            .color(theme::ON_SURFACE_VARIANT)
            .width(Fill)
            .into(),
    )
}

fn summary_tile<'a>(
    label: &'static str,
    primary: Element<'a, Message>,
    secondary: Element<'a, Message>,
) -> Element<'a, Message> {
    container(
        column![
            text(label)
                .size(10)
                .font(theme::FONT_SANS_SEMIBOLD)
                .color(theme::ON_SURFACE_VARIANT),
            primary,
            secondary,
        ]
        .spacing(5)
        .width(Fill),
    )
    .padding([12, 14])
    .width(FillPortion(1))
    .style(theme::subtle_panel_style)
    .into()
}

fn outcome_pill<'a>(outcome: RunOutcome) -> Element<'a, Message> {
    match outcome {
        RunOutcome::Success => emerald_pill(outcome.label()),
        RunOutcome::Partial => tone_pill(
            outcome.label(),
            theme::ON_TERTIARY_CONTAINER,
            theme::TERTIARY_CONTAINER,
            theme::with_alpha(theme::TERTIARY, 0.35),
            false,
        ),
        RunOutcome::Failed => tone_pill(
            outcome.label(),
            theme::ON_ERROR_CONTAINER,
            theme::ERROR_CONTAINER,
            theme::with_alpha(theme::ERROR, 0.35),
            false,
        ),
    }
}

fn save_error_banner<'a>(err: &'a str) -> Element<'a, Message> {
    let tone = BannerTone::error();
    let row_el = row![
        icons::icon(icons::WARNING, 16.0, tone.fg),
        text(err).size(13).color(tone.fg).width(Fill),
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
        text(err).size(13).color(tone.fg).width(Fill),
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
        "Automatic scheduling unavailable: {detail}. You can still run unattended cleanups manually with Run Now."
    );
    container(
        row![
            icons::icon(icons::WARNING, 16.0, tone.fg),
            text(msg).size(13).color(tone.fg).width(Fill),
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
        "Run Now: {} (~{} reclaimed)",
        banner.summary,
        format_bytes(banner.bytes_reclaimed)
    );

    let mut row_el = row![
        icons::icon(icon_bytes, 16.0, tone.fg),
        text(msg).size(13).color(tone.fg).width(Fill),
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
