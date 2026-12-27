use crate::core::format::format_bytes;
use crate::gui::state::{App, LogCategory, LogFilter, Message};
use crate::gui::{icons, theme};
use iced::widget::{button, column, container, row, rule, scrollable, space, text};
use iced::{Alignment, Element, Fill};

pub fn view(app: &App) -> Element<'_, Message> {
    let entries_badge = container(
        text(format!("{} entries", app.execution_logs.len()))
            .size(12)
            .font(theme::FONT_MONO)
            .color(theme::PRIMARY),
    )
    .padding([4, 10])
    .style(|_| {
        theme::pill_badge_style(
            theme::PRIMARY,
            theme::SURFACE_VARIANT,
            theme::with_alpha(theme::PRIMARY, 0.3),
        )
    });

    let mut filter_pills = row![].spacing(6);
    for (filter, label) in [
        (LogFilter::All, "All"),
        (LogFilter::Scan, "Scan"),
        (LogFilter::Clean, "Clean"),
        (LogFilter::Errors, "Errors"),
    ] {
        let active = app.log_filter == filter;
        filter_pills = filter_pills.push(
            button(text(label).size(12).font(theme::FONT_SANS_SEMIBOLD))
                .padding([5, 14])
                .style(theme::pill_filter_button(active))
                .on_press(Message::SetLogFilter(filter)),
        );
    }

    let clear_btn = button(text("Clear Logs").size(13).font(theme::FONT_SANS_SEMIBOLD))
        .padding([7, 14])
        .style(theme::secondary_button)
        .on_press(Message::ClearLogs);

    let top_bar = container(
        row![
            row![
                text("Execution Logs")
                    .size(20)
                    .font(theme::FONT_SANS_SEMIBOLD)
                    .color(theme::ON_SURFACE),
                entries_badge,
            ]
            .spacing(12)
            .align_y(Alignment::Center),
            space::horizontal(),
            row![filter_pills, clear_btn]
                .spacing(10)
                .align_y(Alignment::Center),
        ]
        .align_y(Alignment::Center)
        .width(Fill),
    )
    .padding([16, 24])
    .width(Fill)
    .style(theme::top_bar_style);

    let mut body = column![].spacing(16).width(Fill).height(Fill);

    if let Some(summary) = &app.last_clean_summary {
        let (fg, bg, border, svg_bytes) = if summary.errors == 0 {
            (
                theme::ON_SECONDARY_CONTAINER,
                theme::SECONDARY_CONTAINER,
                theme::with_alpha(theme::SECONDARY, 0.35),
                icons::CHECK_CIRCLE,
            )
        } else {
            (
                theme::ON_TERTIARY_CONTAINER,
                theme::TERTIARY_CONTAINER,
                theme::with_alpha(theme::TERTIARY, 0.35),
                icons::WARNING,
            )
        };
        let banner = container(
            row![
                icons::icon(svg_bytes, 18.0, fg),
                text(format!(
                    "Last Clean: ~{} reclaimed ({} error(s))",
                    format_bytes(summary.bytes_reclaimed),
                    summary.errors
                ))
                .size(13)
                .color(fg),
            ]
            .spacing(10)
            .align_y(Alignment::Center),
        )
        .padding([10, 14])
        .width(Fill)
        .style(move |_| theme::banner_style(fg, bg, border));

        body = body.push(banner);
    }

    let filtered: Vec<_> = app
        .execution_logs
        .iter()
        .filter(|entry| entry.matches(app.log_filter))
        .collect();

    let log_content: Element<'_, Message> = if filtered.is_empty() {
        container(
            text("No execution log entries to display.")
                .size(13)
                .font(theme::FONT_MONO)
                .color(theme::ON_SURFACE_VARIANT),
        )
        .width(Fill)
        .height(Fill)
        .align_x(Alignment::Center)
        .align_y(Alignment::Center)
        .into()
    } else {
        let mut rows_col = column![].spacing(4).width(Fill);
        for (idx, entry) in filtered.iter().enumerate() {
            let msg_color = if entry.is_notice {
                theme::TERTIARY
            } else {
                match entry.category {
                    LogCategory::Scan => theme::PRIMARY,
                    LogCategory::Clean => theme::SECONDARY,
                    LogCategory::Error => theme::ERROR,
                }
            };

            let row_el = row![
                text(&entry.timestamp)
                    .size(12)
                    .font(theme::FONT_MONO)
                    .color(theme::ON_SURFACE_VARIANT),
                text(&entry.message)
                    .size(13)
                    .font(theme::FONT_MONO_MEDIUM)
                    .color(msg_color),
            ]
            .spacing(16)
            .align_y(Alignment::Start)
            .width(Fill);

            rows_col = rows_col.push(container(row_el).padding([6, 4]).width(Fill));
            if idx + 1 < filtered.len() {
                rows_col = rows_col.push(rule::horizontal(1));
            }
        }
        scrollable(rows_col).width(Fill).height(Fill).into()
    };

    let terminal_panel = container(log_content)
        .padding(16)
        .width(Fill)
        .height(Fill)
        .style(theme::log_panel_style);

    body = body.push(terminal_panel);

    column![
        top_bar,
        container(body).padding(24).width(Fill).height(Fill)
    ]
    .width(Fill)
    .height(Fill)
    .into()
}
