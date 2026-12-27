mod analyzer;
mod scheduled;

pub use analyzer::disk_analyzer_view;
pub use scheduled::scheduled_clean_view;

use super::components::{primary_pill, top_bar};
use crate::gui::state::Message;
use crate::gui::{icons, theme};
use iced::widget::{container, row, text};
use iced::{Alignment, Element, Fill};

pub(super) fn roadmap_top_bar<'a>(title: &'static str) -> Element<'a, Message> {
    top_bar(
        row![
            text(title)
                .size(20)
                .font(theme::FONT_SANS_SEMIBOLD)
                .color(theme::ON_SURFACE),
            primary_pill("Coming Soon", false),
        ]
        .spacing(12)
        .align_y(Alignment::Center)
        .width(Fill),
    )
}

pub(super) fn hero_icon_box<'a>(svg_bytes: &'static [u8]) -> Element<'a, Message> {
    container(icons::icon(svg_bytes, 20.0, theme::PRIMARY))
        .width(40)
        .height(40)
        .align_x(Alignment::Center)
        .align_y(Alignment::Center)
        .style(|_| {
            theme::banner_style(
                theme::PRIMARY,
                theme::SURFACE_VARIANT,
                theme::with_alpha(theme::PRIMARY, 0.3),
            )
        })
        .into()
}
