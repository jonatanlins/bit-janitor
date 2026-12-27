use crate::core::command::HostPlatform;
use crate::core::types::{ModuleCategory, RiskLevel};
use crate::gui::state::Message;
use crate::gui::{icons, theme};
use iced::widget::{container, text};
use iced::{Color, Element, Fill, Theme};

#[derive(Debug, Clone, Copy)]
pub struct BannerTone {
    pub fg: Color,
    pub bg: Color,
    pub border: Color,
}

impl BannerTone {
    pub fn error() -> Self {
        Self {
            fg: theme::ON_ERROR_CONTAINER,
            bg: theme::ERROR_CONTAINER,
            border: theme::with_alpha(theme::ERROR, 0.35),
        }
    }

    pub fn warning() -> Self {
        Self {
            fg: theme::ON_TERTIARY_CONTAINER,
            bg: theme::TERTIARY_CONTAINER,
            border: theme::with_alpha(theme::TERTIARY, 0.35),
        }
    }

    pub fn success() -> Self {
        Self {
            fg: theme::ON_SECONDARY_CONTAINER,
            bg: theme::SECONDARY_CONTAINER,
            border: theme::with_alpha(theme::SECONDARY, 0.35),
        }
    }

    pub fn style(self) -> impl Fn(&Theme) -> container::Style {
        move |_| theme::banner_style(self.fg, self.bg, self.border)
    }
}

pub fn clean_summary_tone(errors: usize) -> (BannerTone, &'static [u8]) {
    if errors == 0 {
        (BannerTone::success(), icons::CHECK_CIRCLE)
    } else {
        (BannerTone::warning(), icons::WARNING)
    }
}

pub fn top_bar<'a>(content: impl Into<Element<'a, Message>>) -> Element<'a, Message> {
    container(content)
        .padding([16, 24])
        .width(Fill)
        .style(theme::top_bar_style)
        .into()
}

pub fn primary_pill<'a>(label: impl Into<String>, mono: bool) -> Element<'a, Message> {
    let font = if mono {
        theme::FONT_MONO
    } else {
        theme::FONT_SANS_MEDIUM
    };
    container(text(label.into()).size(12).font(font).color(theme::PRIMARY))
        .padding([4, 10])
        .style(|_| {
            theme::pill_badge_style(
                theme::PRIMARY,
                theme::SURFACE_VARIANT,
                theme::with_alpha(theme::PRIMARY, 0.3),
            )
        })
        .into()
}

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
