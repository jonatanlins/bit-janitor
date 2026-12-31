use super::{muted_pill, tone_pill};
use crate::core::format::{
    format_bytes, format_duration_ms, format_relative_ago, format_sample_list,
    format_timestamp_local,
};
use crate::core::schedule::{RunOutcome, ScheduleHistoryEntry, ScheduleProfile};
use crate::gui::state::{App, Message, ScheduleMessage};
use crate::gui::views::components::BannerTone;
use crate::gui::{icons, theme};
use chrono::{DateTime, Utc};
use iced::widget::{button, column, container, row, space, text};
use iced::{Alignment, Color, Element, Fill};

pub(super) fn section(app: &App) -> Element<'_, Message> {
    let body: Element<'_, Message> = if app.schedule.history.is_empty() {
        empty_history_state()
    } else {
        let now = Utc::now();
        let mut entries = column![].spacing(10).width(Fill);
        for entry in &app.schedule.history {
            entries = entries.push(history_entry_card(entry, now));
        }
        entries.into()
    };

    container(column![history_header(app), body].spacing(14).width(Fill))
        .padding(20)
        .width(Fill)
        .style(theme::card_style)
        .into()
}

fn history_header(app: &App) -> Element<'_, Message> {
    let count = app.schedule.history.len();
    let run_noun = if count == 1 { "run" } else { "runs" };
    let count_pill = tone_pill(
        format!("{count} {run_noun}"),
        theme::PRIMARY,
        theme::SURFACE_VARIANT,
        theme::with_alpha(theme::PRIMARY, 0.3),
        true,
    );

    let mut left = row![
        icons::icon(icons::HISTORY, 18.0, theme::PRIMARY),
        text("Cleanup History")
            .size(15)
            .font(theme::FONT_SANS_SEMIBOLD)
            .color(theme::ON_SURFACE),
        count_pill,
    ]
    .spacing(10)
    .align_y(Alignment::Center);

    if count > 0 {
        left = left.push(
            text(format!(
                "· {} total reclaimed",
                format_bytes(app.schedule.total_reclaimed_bytes())
            ))
            .size(12)
            .font(theme::FONT_MONO)
            .color(theme::ON_SURFACE_VARIANT),
        );
    }

    let mut header = row![left, space::horizontal()]
        .align_y(Alignment::Center)
        .width(Fill);
    if count > 0 {
        let enabled = !app.schedule.is_clearing_history
            && !app.schedule.is_running_now
            && !app.schedule.is_loading
            && !app.schedule.save_in_flight
            && !app.schedule.pending_save;
        header = header.push(clear_history_button(
            enabled,
            app.schedule.is_clearing_history,
        ));
    }
    header.into()
}

fn clear_history_button<'a>(enabled: bool, is_clearing: bool) -> Element<'a, Message> {
    let icon_color = if enabled {
        theme::ON_SURFACE
    } else {
        theme::OUTLINE
    };
    let label = if is_clearing {
        "Clearing..."
    } else {
        "Clear History"
    };
    let mut btn = button(
        row![
            icons::icon(icons::DELETE, 13.0, icon_color),
            text(label).size(12).font(theme::FONT_SANS_SEMIBOLD),
        ]
        .spacing(6)
        .align_y(Alignment::Center),
    )
    .padding([5, 12])
    .style(theme::secondary_button);
    if enabled {
        btn = btn.on_press(Message::Schedule(ScheduleMessage::ClearHistory));
    }
    btn.into()
}

fn empty_history_state<'a>() -> Element<'a, Message> {
    container(
        column![
            icons::icon(icons::SCHEDULE, 26.0, theme::OUTLINE),
            text("No scheduled cleanups recorded yet")
                .size(14)
                .font(theme::FONT_SANS_SEMIBOLD)
                .color(theme::ON_SURFACE_VARIANT),
            text("Enable automatic cleanup above or click Run Now to run your first cleanup.")
                .size(12)
                .color(theme::OUTLINE),
        ]
        .spacing(6)
        .align_x(Alignment::Center),
    )
    .padding(28)
    .width(Fill)
    .align_x(Alignment::Center)
    .style(theme::subtle_panel_style)
    .into()
}

fn history_entry_card<'a>(
    entry: &'a ScheduleHistoryEntry,
    now: DateTime<Utc>,
) -> Element<'a, Message> {
    let mut content = column![
        entry_top_row(entry, now),
        text(entry_summary_text(entry))
            .size(12)
            .color(theme::ON_SURFACE_VARIANT)
            .width(Fill),
    ]
    .spacing(6)
    .width(Fill);

    if let Some(error_box) = entry_errors_box(entry) {
        content = content.push(error_box);
    }

    container(content)
        .padding([12, 14])
        .width(Fill)
        .style(theme::subtle_panel_style)
        .into()
}

fn entry_top_row<'a>(entry: &'a ScheduleHistoryEntry, now: DateTime<Utc>) -> Element<'a, Message> {
    let (icon_bytes, fg, bg, border) = outcome_visuals(entry.outcome);
    let profile_label = match entry.profile {
        ScheduleProfile::Safe => "Safe Clean",
        ScheduleProfile::Complete => "Complete Clean",
    };
    let reclaimed_color = if entry.total_bytes_reclaimed > 0 {
        theme::SECONDARY
    } else {
        theme::ON_SURFACE_VARIANT
    };

    let primary_row = row![
        icons::icon(icon_bytes, 16.0, fg),
        tone_pill(entry.outcome.label(), fg, bg, border, false),
        text(format_timestamp_local(entry.started_at))
            .size(13)
            .font(theme::FONT_SANS_MEDIUM)
            .color(theme::ON_SURFACE)
            .width(Fill),
        text(format_bytes(entry.total_bytes_reclaimed))
            .size(13)
            .font(theme::FONT_MONO_MEDIUM)
            .color(reclaimed_color),
        text(format_duration_ms(entry.duration_ms))
            .size(11)
            .font(theme::FONT_MONO)
            .color(theme::OUTLINE),
    ]
    .spacing(8)
    .align_y(Alignment::Center)
    .width(Fill);

    let meta_row = row![
        muted_pill(entry.trigger.label()),
        muted_pill(profile_label),
        text(format_relative_ago(entry.started_at, now))
            .size(11)
            .font(theme::FONT_MONO)
            .color(theme::OUTLINE),
    ]
    .spacing(8)
    .align_y(Alignment::Center)
    .wrap()
    .vertical_spacing(4);

    column![primary_row, meta_row].spacing(6).width(Fill).into()
}

fn outcome_visuals(outcome: RunOutcome) -> (&'static [u8], Color, Color, Color) {
    match outcome {
        RunOutcome::Success => (
            icons::CHECK_CIRCLE,
            theme::ON_SECONDARY_CONTAINER,
            theme::SECONDARY_CONTAINER,
            theme::with_alpha(theme::SECONDARY, 0.35),
        ),
        RunOutcome::Partial => (
            icons::WARNING,
            theme::ON_TERTIARY_CONTAINER,
            theme::TERTIARY_CONTAINER,
            theme::with_alpha(theme::TERTIARY, 0.35),
        ),
        RunOutcome::Failed => (
            icons::WARNING,
            theme::ON_ERROR_CONTAINER,
            theme::ERROR_CONTAINER,
            theme::with_alpha(theme::ERROR, 0.35),
        ),
    }
}

fn entry_summary_text(entry: &ScheduleHistoryEntry) -> String {
    if entry.modules.is_empty() {
        return entry.summary.clone();
    }
    let labels: Vec<String> = entry
        .modules
        .iter()
        .map(|m| format!("{} ({})", m.module_name, format_bytes(m.bytes_reclaimed)))
        .collect();
    format!("{} · {}", entry.summary, format_sample_list(&labels, 4))
}

fn entry_errors_box(entry: &ScheduleHistoryEntry) -> Option<Element<'_, Message>> {
    let mut errors: Vec<&str> = entry.errors.iter().map(String::as_str).collect();
    for m in &entry.modules {
        for err in &m.errors {
            if !errors
                .iter()
                .any(|existing| existing.contains(err.as_str()))
            {
                errors.push(err.as_str());
            }
        }
    }
    if errors.is_empty() {
        return None;
    }

    let tone = BannerTone::error();
    let preview = format_sample_list(&errors, 3);
    Some(
        container(
            row![
                icons::icon(icons::WARNING, 14.0, tone.fg),
                text(preview)
                    .size(11)
                    .font(theme::FONT_MONO)
                    .color(tone.fg)
                    .width(Fill),
            ]
            .spacing(8)
            .align_y(Alignment::Start)
            .width(Fill),
        )
        .padding([6, 10])
        .width(Fill)
        .style(tone.style())
        .into(),
    )
}
