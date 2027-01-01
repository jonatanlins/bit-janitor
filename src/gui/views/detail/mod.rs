mod retention;
mod table;

use super::components::{BannerTone, pill_button, privilege_badge, risk_badge, top_bar};
use super::nav::{tier_label, tier_page};
use crate::core::format::format_bytes;
use crate::core::selection::CleanTier;
use crate::core::types::ScanReport;
use crate::gui::state::{App, Message};
use crate::gui::{icons, theme};
use iced::widget::{button, column, container, row, space, text};
use iced::{Alignment, Element, Fill, Padding};

fn missing_report_view<'a>(tier: CleanTier) -> Element<'a, Message> {
    container(
        column![
            button(
                row![
                    icons::icon(icons::ARROW_LEFT, 14.0, theme::ON_SURFACE),
                    text(tier_label(tier))
                        .size(15)
                        .font(theme::FONT_SANS_MEDIUM),
                ]
                .spacing(6)
                .align_y(Alignment::Center)
            )
            .padding([7, 12])
            .style(theme::secondary_button)
            .on_press(Message::Navigate(tier_page(tier))),
            container(
                text("No scan data yet for this category. Click Rescan.")
                    .size(15)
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

fn title_row<'a>(tier: CleanTier, report: &'a ScanReport) -> Element<'a, Message> {
    let back_btn =
        button(container(icons::icon(icons::ARROW_LEFT, 18.0, theme::ON_SURFACE)).center(Fill))
            .width(44)
            .height(44)
            .padding(0)
            .style(theme::secondary_button)
            .on_press(Message::Navigate(tier_page(tier)));

    let mut title = row![
        back_btn,
        text(&report.module_name)
            .size(26)
            .font(theme::FONT_SANS_SEMIBOLD),
        risk_badge(report.risk_level),
    ]
    .spacing(12)
    .align_y(Alignment::Center);
    if report.requires_root {
        title = title.push(privilege_badge());
    }
    title.into()
}

fn detail_top_bar<'a>(
    app: &'a App,
    tier: CleanTier,
    report: &'a ScanReport,
) -> Element<'a, Message> {
    let editable = !app.is_busy() && report.available && !report.items.is_empty();
    let id = || report.module_id.clone();
    top_bar(
        column![
            row![
                title_row(tier, report),
                space::horizontal(),
                pill_button(
                    None,
                    "Clear",
                    editable.then(|| Message::ClearCategory(tier, id())),
                ),
                pill_button(
                    None,
                    "Select all",
                    editable.then(|| Message::SelectAllCategory(tier, id())),
                ),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
            text(&report.module_description)
                .size(15)
                .color(theme::ON_SURFACE_VARIANT),
        ]
        .spacing(10),
    )
}

/// Total of the whole page, because the clean covers every category selected in it.
fn selection_bar(app: &App, tier: CleanTier) -> Element<'_, Message> {
    let summary = app.selection.get(tier).summary();
    let noun = if summary.selected_item_count == 1 {
        "item"
    } else {
        "items"
    };
    let action = button(
        container(
            text("Review and clean")
                .size(16)
                .font(theme::FONT_SANS_SEMIBOLD),
        )
        .center_y(Fill),
    )
    .height(50)
    .padding([0, 26])
    .style(theme::light_button)
    .on_press_maybe(
        (!app.is_busy() && summary.selected_item_count > 0)
            .then_some(Message::OpenCleanModal(tier)),
    );
    container(
        row![
            text(format!(
                "{} {noun} selected in {}, {}",
                summary.selected_item_count,
                tier_label(tier),
                format_bytes(summary.selected_bytes)
            ))
            .size(16)
            .font(theme::FONT_SANS_SEMIBOLD)
            .width(Fill),
            action,
        ]
        .align_y(Alignment::Center),
    )
    .padding(iced::Padding::new(12.0).left(24.0))
    .style(theme::card_style)
    .into()
}

fn warnings_banner<'a>(warnings: &'a [String]) -> Element<'a, Message> {
    let tone = BannerTone::warning();
    let mut warn_col = column![].spacing(4);
    for warning in warnings {
        warn_col = warn_col.push(text(format!("Warning: {warning}")).size(15).color(tone.fg));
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

pub fn view<'a>(app: &'a App, tier: CleanTier, module_id: &'a str) -> Element<'a, Message> {
    let selection = app.selection.get(tier);
    let Some(report) = selection.report(module_id) else {
        return missing_report_view(tier);
    };

    let mod_summary = selection.module_summary(&report.module_id);
    let selected_count = mod_summary.as_ref().map_or(0, |m| m.selected_count);
    let all_selected = !report.items.is_empty() && selected_count == report.items.len();

    let mut body = column![].spacing(14).width(Fill).height(Fill);

    if report.available
        && let Some(card) = retention::retention_card(app, report.retention_mode)
    {
        body = body.push(card);
    }

    if !report.warnings.is_empty() {
        body = body.push(warnings_banner(&report.warnings));
    }

    body = body.push(table::table_section(app, tier, report, all_selected));

    body = body.push(selection_bar(app, tier));

    column![
        detail_top_bar(app, tier, report),
        container(body)
            .padding(Padding::new(24.0).top(0.0))
            .width(Fill)
            .height(Fill)
    ]
    .width(Fill)
    .height(Fill)
    .into()
}
