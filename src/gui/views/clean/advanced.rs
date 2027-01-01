use super::{
    ACTION_HEIGHT, GAP, PAGE_PADDING, action_label, category_figure, category_icon,
    category_toggle, empty_categories, item_count_label, split_reports, status_banner,
};
use crate::core::format::format_bytes;
use crate::core::selection::CleanTier;
use crate::core::types::ScanReport;
use crate::gui::state::{App, AppPhase, Message, NavPage};
use crate::gui::views::components::{risk_badge, size_figure};
use crate::gui::{icons, theme};
use iced::widget::{button, column, container, row, space, text};
use iced::{Alignment, Element, Fill, FillPortion};

const TIER: CleanTier = CleanTier::Advanced;

fn summary_card(app: &App) -> Element<'_, Message> {
    let summary = app.selection.get(TIER).summary();
    let (action, enabled) = match app.phase {
        AppPhase::Scanning => ("Scanning...", false),
        AppPhase::Cleaning => ("Cleaning...", false),
        AppPhase::Idle => ("Review and clean", summary.selected_item_count > 0),
    };
    let mut content = column![
        text("Selected by you")
            .size(18)
            .font(theme::FONT_SANS_SEMIBOLD),
        space::vertical(),
        size_figure(
            summary.selected_bytes,
            64.0,
            28.0,
            theme::ON_SURFACE,
            theme::ON_SURFACE,
        ),
        text(format!(
            "of {} found. Nothing is selected until you choose it.",
            format_bytes(summary.total_reclaimable_bytes)
        ))
        .size(16)
        .color(theme::ON_SURFACE_VARIANT),
    ]
    .spacing(12);
    if summary.requires_root {
        content = content.push(
            row![
                icons::icon(icons::ADMIN_SHIELD, 18.0, theme::TERTIARY),
                text("Asks for your password once")
                    .size(15)
                    .color(theme::TERTIARY),
            ]
            .spacing(10)
            .align_y(Alignment::Center),
        );
    }
    content = content.push(space::vertical().height(6)).push(
        button(action_label(action))
            .width(Fill)
            .height(ACTION_HEIGHT)
            .style(theme::light_button)
            .on_press_maybe(enabled.then_some(Message::OpenCleanModal(TIER))),
    );
    container(content)
        .padding(26)
        .width(FillPortion(5))
        .height(Fill)
        .style(theme::card_style)
        .into()
}

fn category_card<'a>(app: &'a App, report: &'a ScanReport) -> Element<'a, Message> {
    let selected = app
        .selection
        .get(TIER)
        .module_summary(&report.module_id)
        .map_or(0, |m| m.selected_count);
    let header = row![
        category_icon(&report.module_id),
        text(app.module_short_name(&report.module_id))
            .size(17)
            .font(theme::FONT_SANS_SEMIBOLD),
        risk_badge(report.risk_level),
        space::horizontal(),
        category_toggle(app, TIER, report, selected > 0),
    ]
    .spacing(12)
    .align_y(Alignment::Center);
    let details = button(
        row![
            text(&report.module_description)
                .size(15)
                .color(theme::ON_SURFACE_VARIANT)
                .width(Fill),
            column![
                category_figure(report),
                text(item_count_label(selected, report.items.len()))
                    .size(14)
                    .color(theme::ON_SURFACE_VARIANT),
            ]
            .spacing(6)
            .align_x(Alignment::End),
        ]
        .spacing(24)
        .align_y(Alignment::End),
    )
    .padding(0)
    .width(Fill)
    .style(theme::transparent_card_button)
    .on_press(Message::Navigate(NavPage::ModuleDetail(
        TIER,
        report.module_id.clone(),
    )));
    container(column![header, details].spacing(20))
        .padding([20, 22])
        .width(Fill)
        .style(theme::card_style)
        .into()
}

fn categories(app: &App) -> Element<'_, Message> {
    let (filled, empty) = split_reports(app, TIER);
    let mut list = column![].spacing(GAP).width(Fill);
    for report in filled {
        list = list.push(category_card(app, report));
    }
    if let Some(links) = empty_categories(app, TIER, &empty) {
        list = list.push(links);
    }
    crate::gui::views::components::scroll_list(list)
        .width(FillPortion(9))
        .height(Fill)
        .into()
}

pub fn view(app: &App) -> Element<'_, Message> {
    let mut page = column![].spacing(GAP).padding(PAGE_PADDING);
    if let Some(banner) = status_banner(app) {
        page = page.push(banner);
    }
    page.push(
        row![summary_card(app), categories(app)]
            .spacing(GAP)
            .height(Fill),
    )
    .into()
}
