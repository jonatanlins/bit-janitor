use super::{
    ACTION_HEIGHT, GAP, PAGE_PADDING, action_label, category_figure, category_icon,
    category_toggle, disk, empty_categories, item_count_label, split_reports, status_banner,
};
use crate::core::selection::CleanTier;
use crate::core::types::ScanReport;
use crate::gui::state::{App, AppPhase, Message, NavPage};
use crate::gui::theme;
use crate::gui::views::components::size_figure;
use iced::widget::{button, column, container, row, space, text};
use iced::{Alignment, Element, Fill, FillPortion};

const TIER: CleanTier = CleanTier::Basic;
const CARD_HEIGHT: f32 = 156.0;

fn hero(app: &App) -> Element<'_, Message> {
    let selection = app.selection.get(TIER);
    let summary = selection.summary();
    let scanned = !app.selection.is_empty();
    let has_junk = selection
        .reports()
        .iter()
        .any(|report| !report.items.is_empty());
    let selected_modules = selection.selected_module_summaries();
    let (title, note) = match app.phase {
        AppPhase::Scanning => ("Scanning", "Looking for junk".to_string()),
        AppPhase::Cleaning => ("Cleaning", app.status_message.clone()),
        AppPhase::Idle if !scanned => ("Ready to scan", "No scan results yet".to_string()),
        AppPhase::Idle if !has_junk => ("All clean", "No junk found".to_string()),
        AppPhase::Idle if summary.selected_item_count == 0 => {
            ("Junk found", "Nothing selected".to_string())
        }
        AppPhase::Idle
            if summary.selected_bytes == 0 && selected_modules.iter().any(|m| m.has_estimated) =>
        {
            ("Junk selected", "Size known after cleaning".to_string())
        }
        AppPhase::Idle => {
            let categories = selected_modules.len();
            let noun = if categories == 1 {
                "category"
            } else {
                "categories"
            };
            ("Junk selected", format!("From {categories} {noun}"))
        }
    };
    let (action, message) = match app.phase {
        AppPhase::Scanning => ("Scanning...", None),
        AppPhase::Cleaning => ("Cleaning...", None),
        AppPhase::Idle if !scanned => ("Scan now", Some(Message::StartScan)),
        AppPhase::Idle => (
            "Clean now",
            (summary.selected_item_count > 0).then_some(Message::OpenCleanModal(TIER)),
        ),
    };

    container(
        column![
            text(title).size(18).font(theme::FONT_SANS_SEMIBOLD),
            space::vertical(),
            size_figure(
                summary.selected_bytes,
                72.0,
                30.0,
                theme::ON_PRIMARY,
                theme::ON_PRIMARY,
            ),
            text(note).size(16).color(theme::ON_PRIMARY_VARIANT),
            space::vertical().height(14),
            button(action_label(action))
                .width(Fill)
                .height(ACTION_HEIGHT)
                .style(theme::on_accent_button)
                .on_press_maybe(message),
        ]
        .spacing(12),
    )
    .padding(26)
    .width(FillPortion(5))
    .height(Fill)
    .style(theme::accent_card_style)
    .into()
}

fn category_card<'a>(app: &'a App, report: &'a ScanReport) -> Element<'a, Message> {
    let selected = app
        .selection
        .get(TIER)
        .module_summary(&report.module_id)
        .map_or(0, |m| m.selected_count);
    let details = button(
        column![
            space::vertical(),
            category_figure(report),
            text(item_count_label(selected, report.items.len()))
                .size(14)
                .color(theme::ON_SURFACE_VARIANT),
        ]
        .spacing(6)
        .width(Fill),
    )
    .padding(0)
    .height(Fill)
    .style(theme::transparent_card_button)
    .on_press(Message::Navigate(NavPage::ModuleDetail(
        TIER,
        report.module_id.clone(),
    )));

    container(column![
        row![
            category_icon(&report.module_id),
            text(app.module_short_name(&report.module_id))
                .size(15)
                .font(theme::FONT_SANS_SEMIBOLD)
                .width(Fill),
            category_toggle(app, TIER, report, selected > 0),
        ]
        .spacing(12)
        .align_y(Alignment::Center),
        details,
    ])
    .padding([18, 20])
    .width(Fill)
    .height(CARD_HEIGHT)
    .style(theme::card_style)
    .into()
}

fn categories(app: &App) -> Element<'_, Message> {
    let (filled, empty) = split_reports(app, TIER);
    let mut list = column![].spacing(GAP).width(Fill);
    for pair in filled.chunks(2) {
        let mut line = row![].spacing(GAP);
        for report in pair {
            line = line.push(category_card(app, report));
        }
        list = list.push(line);
    }
    if let Some(links) = empty_categories(app, TIER, &empty) {
        list = list.push(links);
    }
    crate::gui::views::components::scroll_list(list)
        .width(FillPortion(8))
        .height(Fill)
        .into()
}

pub fn view(app: &App) -> Element<'_, Message> {
    let mut page = column![].spacing(GAP).padding(PAGE_PADDING);
    if let Some(banner) = status_banner(app) {
        page = page.push(banner);
    }
    page.push(row![hero(app), categories(app)].spacing(GAP).height(Fill))
        .push(disk::card(app))
        .into()
}
