pub mod advanced;
pub mod basic;
mod disk;

use super::components::{BannerTone, clean_summary_banner, link_action, size_figure};
use crate::core::selection::CleanTier;
use crate::core::types::{RiskLevel, ScanReport};
use crate::gui::state::{App, Message, NavPage};
use crate::gui::{icons, theme};
use iced::widget::{button, container, row, space, text};
use iced::{Alignment, Element, Fill};

const GAP: f32 = 14.0;
const PAGE_PADDING: f32 = 24.0;
const ACTION_HEIGHT: f32 = 58.0;

/// Draws the size of a category, or "Auto" when only its own tool can tell how much it frees.
fn category_figure<'a>(report: &ScanReport) -> Element<'a, Message> {
    if report.total_bytes() == 0 && report.has_estimated() {
        return text("Auto")
            .size(30)
            .line_height(1.0)
            .font(theme::FONT_SANS_MEDIUM)
            .into();
    }
    size_figure(
        report.total_bytes(),
        30.0,
        16.0,
        theme::ON_SURFACE,
        theme::ON_SURFACE_VARIANT,
    )
}

fn category_icon<'a>(module_id: &str) -> Element<'a, Message> {
    container(icons::icon(
        icons::module_icon(module_id),
        18.0,
        theme::ON_SURFACE,
    ))
    .center(40)
    .style(theme::icon_ring_style)
    .into()
}

/// Round toggle for a whole category. High-risk items never follow it, so a category made only of
/// them opens its item list instead.
fn category_toggle<'a>(
    app: &'a App,
    tier: CleanTier,
    report: &'a ScanReport,
    checked: bool,
) -> Element<'a, Message> {
    let mark: Element<'a, Message> = if checked {
        icons::icon(icons::CHECK, 16.0, theme::SURFACE)
    } else {
        space::horizontal().into()
    };
    let only_high_risk = report
        .items
        .iter()
        .all(|item| item.risk_level == RiskLevel::Caution);
    let id = report.module_id.clone();
    let action = if only_high_risk && !checked {
        Message::Navigate(NavPage::ModuleDetail(tier, id))
    } else {
        Message::ToggleCategory(tier, id, !checked)
    };
    button(container(mark).center(Fill))
        .width(40)
        .height(40)
        .padding(0)
        .style(theme::circular_check_button(checked, app.is_busy()))
        .on_press_maybe((!app.is_busy()).then_some(action))
        .into()
}

/// Reports with something to clean, largest first, followed by those without items.
fn split_reports(app: &App, tier: CleanTier) -> (Vec<&ScanReport>, Vec<&ScanReport>) {
    let (mut filled, empty): (Vec<_>, Vec<_>) = app
        .selection
        .get(tier)
        .reports()
        .iter()
        .partition(|report| !report.items.is_empty());
    filled.sort_by_key(|report| std::cmp::Reverse(report.total_bytes()));
    (filled, empty)
}

/// Small links to categories that have nothing to clean, where retention can still be adjusted.
fn empty_categories<'a>(
    app: &'a App,
    tier: CleanTier,
    reports: &[&'a ScanReport],
) -> Option<Element<'a, Message>> {
    if reports.is_empty() {
        return None;
    }
    let mut links = row![
        container(
            text("Nothing to clean")
                .size(14)
                .color(theme::ON_SURFACE_VARIANT)
        )
        .padding([8, 6])
    ]
    .spacing(8)
    .align_y(Alignment::Center);
    for report in reports {
        links = links.push(
            button(text(app.module_short_name(&report.module_id)).size(14))
                .padding([8, 14])
                .style(theme::nav_button(false))
                .on_press(Message::Navigate(NavPage::ModuleDetail(
                    tier,
                    report.module_id.clone(),
                ))),
        );
    }
    Some(links.wrap().into())
}

fn item_count_label(selected: usize, total: usize) -> String {
    let noun = if total == 1 { "item" } else { "items" };
    if selected == 0 || selected == total {
        format!("{total} {noun}")
    } else {
        format!("{selected} of {total} {noun}")
    }
}

fn status_banner(app: &App) -> Option<Element<'_, Message>> {
    if app.banner_dismissed {
        return None;
    }
    if let Some(err) = &app.last_error {
        let tone = BannerTone::error();
        return Some(
            container(
                row![
                    icons::icon(icons::WARNING, 18.0, tone.fg),
                    text(err).size(15).color(tone.fg).width(Fill),
                    link_action(
                        "View logs",
                        tone.fg,
                        Message::Navigate(NavPage::ExecutionLogs)
                    ),
                    link_action("Dismiss", tone.fg, Message::DismissBanner),
                ]
                .spacing(10)
                .align_y(Alignment::Center),
            )
            .padding([10, 18])
            .style(tone.style())
            .into(),
        );
    }
    app.last_clean_summary
        .as_ref()
        .map(|summary| clean_summary_banner(summary, true))
}

fn action_label<'a>(label: &'static str) -> Element<'a, Message> {
    container(text(label).size(17).font(theme::FONT_SANS_SEMIBOLD))
        .center(Fill)
        .into()
}
