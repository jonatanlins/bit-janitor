mod retention;
mod table;

use super::components::{BannerTone, category_badge, privilege_badge, risk_badge, top_bar};
use crate::core::format::format_bytes;
use crate::core::types::ScanReport;
use crate::gui::state::{App, Message, NavPage};
use crate::gui::{icons, theme};
use iced::widget::{button, column, container, row, space, text};
use iced::{Alignment, Element, Fill};

fn missing_report_view<'a>() -> Element<'a, Message> {
    container(
        column![
            button(
                row![
                    icons::icon(icons::ARROW_LEFT, 14.0, theme::ON_SURFACE),
                    text("Smart Scan").size(13).font(theme::FONT_SANS_MEDIUM),
                ]
                .spacing(6)
                .align_y(Alignment::Center)
            )
            .padding([7, 12])
            .style(theme::secondary_button)
            .on_press(Message::Navigate(NavPage::SmartScan)),
            container(
                text("No scan data yet for this category. Click Rescan on Smart Scan.")
                    .size(14)
                    .color(theme::ON_SURFACE_VARIANT),
            )
            .padding(20)
            .width(Fill)
            .style(theme::card_style),
        ]
        .spacing(16),
    )
    .padding(24)
    .width(Fill)
    .height(Fill)
    .into()
}

fn title_row<'a>(report: &'a ScanReport) -> Element<'a, Message> {
    let back_btn = button(
        row![
            icons::icon(icons::ARROW_LEFT, 14.0, theme::ON_SURFACE),
            text("Smart Scan").size(12).font(theme::FONT_SANS_MEDIUM),
        ]
        .spacing(6)
        .align_y(Alignment::Center),
    )
    .padding([6, 10])
    .style(theme::secondary_button)
    .on_press(Message::Navigate(NavPage::SmartScan));

    let mut row_el = row![
        back_btn,
        text(&report.module_name)
            .size(19)
            .font(theme::FONT_SANS_SEMIBOLD)
            .color(theme::ON_SURFACE),
        category_badge(report.category),
        risk_badge(report.risk_level),
    ]
    .spacing(10)
    .align_y(Alignment::Center);

    if report.requires_root {
        row_el = row_el.push(privilege_badge());
    }
    row_el.into()
}

fn detail_top_bar<'a>(
    app: &'a App,
    report: &'a ScanReport,
    selected_bytes: u64,
) -> Element<'a, Message> {
    let mut select_all_btn = button(text("Select All").size(13).font(theme::FONT_SANS_SEMIBOLD))
        .padding([7, 14])
        .style(theme::secondary_button);
    let mut clear_btn = button(text("Clear").size(13).font(theme::FONT_SANS_SEMIBOLD))
        .padding([7, 14])
        .style(theme::secondary_button);

    if !app.is_busy() && report.available && !report.items.is_empty() {
        select_all_btn =
            select_all_btn.on_press(Message::SelectAllCategory(report.module_id.clone()));
        clear_btn = clear_btn.on_press(Message::ClearCategory(report.module_id.clone()));
    }

    top_bar(
        column![
            row![
                title_row(report),
                space::horizontal(),
                row![
                    text(format!("Selected: ~{}", format_bytes(selected_bytes)))
                        .size(13)
                        .font(theme::FONT_MONO_MEDIUM)
                        .color(theme::PRIMARY),
                    select_all_btn,
                    clear_btn,
                ]
                .spacing(10)
                .align_y(Alignment::Center),
            ]
            .align_y(Alignment::Center)
            .width(Fill),
            text(&report.module_description)
                .size(13)
                .color(theme::ON_SURFACE_VARIANT),
        ]
        .spacing(8)
        .width(Fill),
    )
}

fn warnings_banner<'a>(warnings: &'a [String]) -> Element<'a, Message> {
    let tone = BannerTone::warning();
    let mut warn_col = column![].spacing(4);
    for warning in warnings {
        warn_col = warn_col.push(text(format!("Warning: {warning}")).size(13).color(tone.fg));
    }
    container(
        row![icons::icon(icons::WARNING, 18.0, tone.fg), warn_col]
            .spacing(10)
            .align_y(Alignment::Start),
    )
    .padding([10, 14])
    .width(Fill)
    .style(tone.style())
    .into()
}

pub fn view<'a>(app: &'a App, module_id: &'a str) -> Element<'a, Message> {
    let Some(report) = app.selection.report(module_id) else {
        return missing_report_view();
    };

    let mod_summary = app.selection.module_summary(&report.module_id);
    let selected_bytes = mod_summary.as_ref().map_or(0, |m| m.selected_bytes);
    let selected_count = mod_summary.as_ref().map_or(0, |m| m.selected_count);
    let all_selected = !report.items.is_empty() && selected_count == report.items.len();

    let mut body = column![].spacing(16).width(Fill).height(Fill);

    if report.available
        && let Some(card) = retention::retention_card(app, report.retention_mode)
    {
        body = body.push(card);
    }

    if !report.warnings.is_empty() {
        body = body.push(warnings_banner(&report.warnings));
    }

    body = body.push(table::table_section(app, report, all_selected));

    column![
        detail_top_bar(app, report, selected_bytes),
        container(body).padding(24).width(Fill).height(Fill)
    ]
    .width(Fill)
    .height(Fill)
    .into()
}
