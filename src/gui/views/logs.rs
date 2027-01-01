use super::components::{clean_summary_banner, segmented, top_bar};
use crate::gui::state::{App, LogCategory, LogEntry, LogFilter, Message};
use crate::gui::theme;
use iced::widget::{column, container, row, rule, space, text};
use iced::{Alignment, Element, Fill, Padding};

fn logs_top_bar(app: &App) -> Element<'_, Message> {
    let filters = segmented(
        [
            (LogFilter::All, "All"),
            (LogFilter::Scan, "Scan"),
            (LogFilter::Clean, "Clean"),
            (LogFilter::Errors, "Errors"),
        ]
        .map(|(filter, label)| {
            (
                label,
                app.log_filter == filter,
                Some(Message::SetLogFilter(filter)),
            )
        }),
    );
    top_bar(
        row![
            text("Logs").size(26).font(theme::FONT_SANS_SEMIBOLD),
            space::horizontal(),
            filters,
        ]
        .align_y(Alignment::Center),
    )
}

fn log_entry_row(entry: &LogEntry) -> Element<'_, Message> {
    let (label, fg, bg) = match entry.category {
        LogCategory::Scan => ("Scan", theme::ON_SURFACE_VARIANT, theme::SURFACE_BRIGHT),
        LogCategory::Clean => (
            "Clean",
            theme::ON_SECONDARY_CONTAINER,
            theme::SECONDARY_CONTAINER,
        ),
        LogCategory::Error => ("Error", theme::ON_ERROR_CONTAINER, theme::ERROR_CONTAINER),
    };
    let message_color = if entry.is_notice {
        theme::TERTIARY
    } else {
        theme::ON_SURFACE
    };

    row![
        text(&entry.timestamp)
            .size(14)
            .font(theme::FONT_MONO)
            .color(theme::ON_SURFACE_VARIANT),
        container(
            text(label)
                .size(13)
                .font(theme::FONT_SANS_SEMIBOLD)
                .color(fg)
        )
        .width(66)
        .padding([4, 0])
        .align_x(Alignment::Center)
        .style(move |_| theme::pill_badge_style(fg, bg, bg)),
        text(&entry.message)
            .size(15)
            .color(message_color)
            .width(Fill),
    ]
    .spacing(16)
    .align_y(Alignment::Center)
    .padding([8, 6])
    .width(Fill)
    .into()
}

fn log_content(app: &App) -> Element<'_, Message> {
    let filtered: Vec<_> = app
        .execution_logs
        .iter()
        .filter(|entry| entry.matches(app.log_filter))
        .collect();

    if filtered.is_empty() {
        return container(
            text("No execution log entries to display.")
                .size(15)
                .font(theme::FONT_MONO)
                .color(theme::ON_SURFACE_VARIANT),
        )
        .width(Fill)
        .height(Fill)
        .align_x(Alignment::Center)
        .align_y(Alignment::Center)
        .into();
    }

    let mut rows_col = column![].spacing(4).width(Fill);
    for (idx, entry) in filtered.iter().enumerate() {
        rows_col = rows_col.push(log_entry_row(entry));
        if idx + 1 < filtered.len() {
            rows_col = rows_col.push(rule::horizontal(1));
        }
    }
    crate::gui::views::components::scroll_list(rows_col)
        .width(Fill)
        .height(Fill)
        .into()
}

pub fn view(app: &App) -> Element<'_, Message> {
    let mut body = column![].spacing(16).width(Fill).height(Fill);

    if let Some(summary) = &app.last_clean_summary {
        body = body.push(clean_summary_banner(summary, false));
    }

    let terminal_panel = container(log_content(app))
        .padding([12, 20])
        .width(Fill)
        .height(Fill)
        .style(theme::log_panel_style);

    body = body.push(terminal_panel);

    column![
        logs_top_bar(app),
        container(body)
            .padding(Padding::new(24.0).top(0.0))
            .width(Fill)
            .height(Fill)
    ]
    .width(Fill)
    .height(Fill)
    .into()
}
