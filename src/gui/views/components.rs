use crate::core::command::HostPlatform;
use crate::core::types::{ModuleCategory, RiskLevel};
use crate::gui::state::Message;
use crate::gui::theme;
use iced::Element;
use iced::widget::{container, text};

pub fn category_badge<'a>(category: ModuleCategory) -> Element<'a, Message> {
    container(
        text(category.label())
            .size(11)
            .font(theme::FONT_SANS_MEDIUM)
            .color(theme::ON_SURFACE_VARIANT),
    )
    .padding([3, 9])
    .style(|_| {
        theme::pill_badge_style(
            theme::ON_SURFACE_VARIANT,
            theme::SURFACE_CONTAINER_LOW,
            theme::OUTLINE_VARIANT,
        )
    })
    .into()
}

pub fn risk_badge<'a>(risk: RiskLevel) -> Element<'a, Message> {
    let (fg, bg, border) = theme::risk_colors(risk);
    container(
        text(risk.to_string())
            .size(11)
            .font(theme::FONT_SANS_MEDIUM)
            .color(fg),
    )
    .padding([3, 9])
    .style(move |_| theme::pill_badge_style(fg, bg, border))
    .into()
}

pub fn privilege_badge<'a>() -> Element<'a, Message> {
    container(
        text(crate::gui::copy::privilege_badge(HostPlatform::current()))
            .size(11)
            .font(theme::FONT_MONO)
            .color(theme::PRIMARY),
    )
    .padding([3, 9])
    .style(|_| {
        theme::pill_badge_style(
            theme::PRIMARY,
            theme::SURFACE_VARIANT,
            theme::with_alpha(theme::PRIMARY, 0.35),
        )
    })
    .into()
}
