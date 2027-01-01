use crate::core::command::HostPlatform;
use crate::core::format::format_bytes;
use crate::core::types::RiskLevel;
use crate::gui::state::{CleanSummary, Message, NavPage};
use crate::gui::{icons, theme};
use iced::widget::scrollable::{Direction, Scrollbar};
use iced::widget::text::Wrapping;
use iced::widget::{Scrollable, button, container, row, scrollable, space, text};
use iced::{Alignment, Color, Element, Fill, Font, Theme};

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

pub fn link_action<'a>(label: &'static str, color: Color, msg: Message) -> Element<'a, Message> {
    button(
        text(label)
            .size(14)
            .font(theme::FONT_SANS_SEMIBOLD)
            .color(color),
    )
    .padding([2, 6])
    .style(theme::transparent_card_button)
    .on_press(msg)
    .into()
}

pub fn clean_summary_banner<'a>(
    summary: &CleanSummary,
    show_actions: bool,
) -> Element<'a, Message> {
    let (tone, svg_bytes) = clean_summary_tone(summary.errors);
    let mut banner_row = row![
        icons::icon(svg_bytes, if show_actions { 16.0 } else { 18.0 }, tone.fg),
        text(format!(
            "Last Clean: ~{} reclaimed ({} error(s))",
            format_bytes(summary.bytes_reclaimed),
            summary.errors
        ))
        .size(15)
        .color(tone.fg),
    ]
    .spacing(10)
    .align_y(Alignment::Center);

    if show_actions {
        banner_row = banner_row.push(space::horizontal());
        if summary.errors > 0 {
            banner_row = banner_row.push(link_action(
                "View Logs",
                tone.fg,
                Message::Navigate(NavPage::ExecutionLogs),
            ));
        }
        banner_row = banner_row.push(link_action("Dismiss", tone.fg, Message::DismissBanner));
    }

    let padding = if show_actions { [8, 14] } else { [10, 14] };
    let mut card = container(banner_row).padding(padding).style(tone.style());
    if !show_actions {
        card = card.width(Fill);
    }
    card.into()
}

pub fn top_bar<'a>(content: impl Into<Element<'a, Message>>) -> Element<'a, Message> {
    container(content)
        .padding([14, 24])
        .width(Fill)
        .style(theme::top_bar_style)
        .into()
}

const fn risk_label(risk: RiskLevel) -> &'static str {
    match risk {
        RiskLevel::Safe => "Low risk",
        RiskLevel::Moderate => "Medium risk",
        RiskLevel::Caution => "High risk",
    }
}

pub fn risk_badge<'a>(risk: RiskLevel) -> Element<'a, Message> {
    let (fg, bg, border) = theme::risk_colors(risk);
    container(
        text(risk_label(risk))
            .size(13)
            .font(theme::FONT_SANS_MEDIUM)
            .wrapping(Wrapping::None)
            .color(fg),
    )
    .padding([3, 9])
    .style(move |_| theme::pill_badge_style(fg, bg, border))
    .into()
}

pub fn privilege_badge<'a>() -> Element<'a, Message> {
    container(
        text(crate::gui::copy::privilege_badge(HostPlatform::current()))
            .size(13)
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

/// Draws a byte total with the number large and the unit small.
pub fn size_figure<'a>(
    bytes: u64,
    number_size: f32,
    unit_size: f32,
    number_color: Color,
    unit_color: Color,
) -> Element<'a, Message> {
    let formatted = format_bytes(bytes);
    let (number, unit) = formatted
        .split_once(' ')
        .map_or((formatted.clone(), String::new()), |(n, u)| {
            (n.to_string(), u.to_string())
        });
    let figure = |value: String, size: f32, font: Font, color: Color| {
        text(value)
            .size(size)
            .line_height(1.0)
            .font(font)
            .color(color)
    };
    // The unit sits on the number's baseline: descenders take about a fifth of the line.
    let baseline_offset = (number_size - unit_size) * 0.14;
    row![
        figure(number, number_size, theme::FONT_SANS_MEDIUM, number_color),
        container(figure(unit, unit_size, theme::FONT_SANS_MEDIUM, unit_color))
            .padding(iced::Padding::ZERO.bottom(baseline_offset)),
    ]
    .spacing(unit_size * 0.25)
    .align_y(Alignment::End)
    .into()
}

/// Pill button with an optional leading icon.
pub fn pill_button<'a>(
    svg_bytes: Option<&'static [u8]>,
    label: &'static str,
    message: Option<Message>,
) -> Element<'a, Message> {
    let icon_color = if message.is_some() {
        theme::ON_SURFACE
    } else {
        theme::OUTLINE
    };
    let mut content = row![].spacing(8).align_y(Alignment::Center);
    if let Some(bytes) = svg_bytes {
        content = content.push(icons::icon(bytes, 16.0, icon_color));
    }
    button(content.push(text(label).size(15).font(theme::FONT_SANS_MEDIUM)))
        .padding([10, 18])
        .style(theme::secondary_button)
        .on_press_maybe(message)
        .into()
}

/// Vertical scroll area with a thin scroller on a transparent track.
pub fn scroll_area<'a>(content: impl Into<Element<'a, Message>>) -> Scrollable<'a, Message> {
    let bar = Scrollbar::new().width(6).scroller_width(6).margin(2);
    scrollable(content)
        .direction(Direction::Vertical(bar))
        .style(theme::scrollable_style)
}

/// Like [`scroll_area`], but keeps the content clear of the scroller while it is visible.
pub fn scroll_list<'a>(content: impl Into<Element<'a, Message>>) -> Scrollable<'a, Message> {
    scroll_area(content).spacing(6)
}

/// Joined pills where one option is active. Options without a message are disabled.
pub fn segmented<'a, T>(
    options: impl IntoIterator<Item = (T, bool, Option<Message>)>,
) -> Element<'a, Message>
where
    T: Into<String>,
{
    let mut pills = row![].spacing(4).align_y(Alignment::Center);
    for (label, active, message) in options {
        pills = pills.push(
            button(text(label.into()).size(14).font(theme::FONT_SANS_MEDIUM))
                .padding([8, 15])
                .style(theme::segment_button(active))
                .on_press_maybe(message),
        );
    }
    container(pills)
        .padding(4)
        .style(theme::stepper_pill_style)
        .into()
}

/// Round minus or plus button of a stepper.
pub fn stepper_button<'a>(label: &'static str, message: Option<Message>) -> Element<'a, Message> {
    button(container(text(label).size(17).line_height(1.0)).center(Fill))
        .width(34)
        .height(34)
        .padding(0)
        .style(theme::secondary_button)
        .on_press_maybe(message)
        .into()
}

/// Value between minus and plus buttons.
pub fn stepper<'a>(
    value: impl Into<String>,
    decrease: Option<Message>,
    increase: Option<Message>,
) -> Element<'a, Message> {
    container(
        row![
            stepper_button("-", decrease),
            text(value.into()).size(15).font(theme::FONT_SANS_SEMIBOLD),
            stepper_button("+", increase),
        ]
        .spacing(10)
        .align_y(Alignment::Center),
    )
    .padding(4)
    .style(theme::stepper_pill_style)
    .into()
}
