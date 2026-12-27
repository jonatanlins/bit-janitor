mod card;
mod hero;

pub use super::components::{category_badge, privilege_badge, risk_badge};

use super::components::top_bar;
use crate::gui::state::{App, AppPhase, Message};
use crate::gui::theme;
use iced::widget::{button, column, container, responsive, row, scrollable, space, text};
use iced::{Alignment, Element, Fill, FillPortion};

fn overview_top_bar(app: &App) -> Element<'_, Message> {
    let os_pill = container(
        text(crate::gui::copy::sidebar_subtitle(&app.capabilities))
            .size(12)
            .font(theme::FONT_SANS_MEDIUM)
            .color(theme::ON_SURFACE_VARIANT),
    )
    .padding([4, 10])
    .style(|_| {
        theme::pill_badge_style(
            theme::ON_SURFACE_VARIANT,
            theme::SURFACE_CONTAINER,
            theme::OUTLINE_VARIANT,
        )
    });

    let rescan_label = if app.phase == AppPhase::Scanning {
        "Scanning..."
    } else {
        "Rescan"
    };
    let mut rescan_btn = button(text(rescan_label).size(13).font(theme::FONT_SANS_SEMIBOLD))
        .padding([7, 14])
        .style(theme::secondary_button);
    if !app.is_busy() {
        rescan_btn = rescan_btn.on_press(Message::StartScan);
    }

    top_bar(
        row![
            row![
                text("Smart Scan")
                    .size(20)
                    .font(theme::FONT_SANS_SEMIBOLD)
                    .color(theme::ON_SURFACE),
                os_pill,
            ]
            .spacing(12)
            .align_y(Alignment::Center),
            space::horizontal(),
            rescan_btn,
        ]
        .align_y(Alignment::Center)
        .width(Fill),
    )
}

fn grid_column_count(width: f32) -> usize {
    if width >= 960.0 {
        4
    } else if width >= 680.0 {
        3
    } else if width >= 440.0 {
        2
    } else {
        1
    }
}

fn grid_section(app: &App) -> Element<'_, Message> {
    if app.selection.is_empty() {
        let empty_msg = if app.phase == AppPhase::Scanning {
            "Running smart scan to inspect system storage..."
        } else {
            "No scan results loaded. Click Rescan to inspect active cleaner modules."
        };
        return container(text(empty_msg).size(14).color(theme::ON_SURFACE_VARIANT))
            .padding(24)
            .width(Fill)
            .align_x(Alignment::Center)
            .style(theme::card_style)
            .into();
    }

    let max_module_bytes = app
        .selection
        .reports()
        .iter()
        .filter(|r| r.available)
        .map(|r| r.total_bytes())
        .max()
        .unwrap_or(0);

    responsive(move |size| {
        let cols = grid_column_count(size.width);
        let reports = app.selection.reports();
        let mut rows_col = column![].spacing(16).width(Fill);
        for chunk in reports.chunks(cols) {
            let mut r = row![].spacing(16).width(Fill);
            for report in chunk {
                r = r.push(card::module_card(app, report, max_module_bytes));
            }
            for _ in chunk.len()..cols {
                r = r.push(space::horizontal().width(FillPortion(1)));
            }
            rows_col = rows_col.push(r);
        }
        rows_col.into()
    })
    .into()
}

pub fn view(app: &App) -> Element<'_, Message> {
    let main_scroll = scrollable(
        container(
            column![hero::hero_section(app), grid_section(app)]
                .spacing(24)
                .width(Fill),
        )
        .padding(24)
        .width(Fill),
    )
    .width(Fill)
    .height(Fill);

    column![overview_top_bar(app), main_scroll]
        .width(Fill)
        .height(Fill)
        .into()
}
