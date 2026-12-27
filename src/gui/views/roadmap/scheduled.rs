use super::{hero_icon_box, roadmap_top_bar};
use crate::gui::state::Message;
use crate::gui::{icons, theme};
use iced::widget::{column, container, row, rule, scrollable, space, text};
use iced::{Alignment, Element, Fill, FillPortion};

pub fn scheduled_clean_view<'a>() -> Element<'a, Message> {
    let preview_row = row![card_cadence(), card_guardrails(), card_notifications()].spacing(16);
    let body = scrollable(
        column![scheduled_hero_card(), preview_row]
            .spacing(20)
            .width(Fill),
    )
    .width(Fill)
    .height(Fill);

    column![
        roadmap_top_bar("Scheduled Clean"),
        container(body).padding(24).width(Fill).height(Fill)
    ]
    .width(Fill)
    .height(Fill)
    .into()
}

fn scheduled_hero_card<'a>() -> Element<'a, Message> {
    let cli_box = container(
        row![
            icons::icon(icons::TERMINAL, 18.0, theme::PRIMARY),
            text("Available today via CLI: bit-janitor clean --yes --keep 5")
                .size(13)
                .font(theme::FONT_MONO_MEDIUM)
                .color(theme::ON_SURFACE),
        ]
        .spacing(10)
        .align_y(Alignment::Center),
    )
    .padding(14)
    .width(Fill)
    .style(theme::log_panel_style);

    container(
        column![
            row![
                hero_icon_box(icons::SCHEDULE),
                column![
                    text("Automated Background Maintenance")
                        .size(18)
                        .font(theme::FONT_SANS_SEMIBOLD)
                        .color(theme::ON_SURFACE),
                    text("Planned native scheduling via systemd user timers on Linux / NixOS and launchd agents on macOS.")
                        .size(14)
                        .color(theme::ON_SURFACE_VARIANT),
                ]
                .spacing(4),
            ]
            .spacing(14)
            .align_y(Alignment::Start),
            cli_box,
        ]
        .spacing(16),
    )
    .padding(22)
    .width(Fill)
    .style(theme::card_style)
    .into()
}

fn card_cadence<'a>() -> Element<'a, Message> {
    container(
        column![
            row![
                text("Schedule Cadence")
                    .size(13)
                    .font(theme::FONT_SANS_SEMIBOLD)
                    .color(theme::ON_SURFACE_VARIANT),
                space::horizontal(),
                icons::icon(icons::EVENT_REPEAT, 18.0, theme::OUTLINE),
            ]
            .align_y(Alignment::Center),
            row![
                preview_pill("Weekly", true),
                preview_pill("Bi-weekly", false),
                preview_pill("Monthly", false),
            ]
            .spacing(6),
            space::vertical(),
            column![
                text("Execution Window").size(12).color(theme::OUTLINE),
                container(
                    text("Sundays at 03:00")
                        .size(12)
                        .font(theme::FONT_MONO)
                        .color(theme::ON_SURFACE_VARIANT),
                )
                .padding([6, 10])
                .width(Fill)
                .style(theme::stepper_pill_style),
            ]
            .spacing(6),
        ]
        .spacing(14)
        .height(Fill),
    )
    .padding(16)
    .width(FillPortion(1))
    .height(190)
    .style(theme::module_card_style(false, true))
    .into()
}

fn card_guardrails<'a>() -> Element<'a, Message> {
    container(
        column![
            row![
                text("Safety Guardrails")
                    .size(13)
                    .font(theme::FONT_SANS_SEMIBOLD)
                    .color(theme::ON_SURFACE_VARIANT),
                space::horizontal(),
                icons::icon(icons::VERIFIED_USER, 18.0, theme::OUTLINE),
            ]
            .align_y(Alignment::Center),
            column![
                text("• Safe-risk modules only")
                    .size(13)
                    .color(theme::ON_SURFACE_VARIANT),
                text("• Never prompt for root in background")
                    .size(13)
                    .color(theme::ON_SURFACE_VARIANT),
                text("• Respect retention policy: Keep newest 5")
                    .size(13)
                    .color(theme::ON_SURFACE_VARIANT),
            ]
            .spacing(8),
            space::vertical(),
        ]
        .spacing(14)
        .height(Fill),
    )
    .padding(16)
    .width(FillPortion(1))
    .height(190)
    .style(theme::module_card_style(false, true))
    .into()
}

fn card_notifications<'a>() -> Element<'a, Message> {
    container(
        column![
            row![
                text("Notifications")
                    .size(13)
                    .font(theme::FONT_SANS_SEMIBOLD)
                    .color(theme::ON_SURFACE_VARIANT),
                space::horizontal(),
                icons::icon(icons::NOTIFICATIONS, 18.0, theme::OUTLINE),
            ]
            .align_y(Alignment::Center),
            text("• Desktop notification after cleanup")
                .size(13)
                .color(theme::ON_SURFACE_VARIANT),
            space::vertical(),
            rule::horizontal(1),
            text("Preview only — configuration locked")
                .size(12)
                .font(theme::FONT_MONO)
                .color(theme::OUTLINE),
        ]
        .spacing(12)
        .height(Fill),
    )
    .padding(16)
    .width(FillPortion(1))
    .height(190)
    .style(theme::module_card_style(false, true))
    .into()
}

fn preview_pill<'a>(label: &'static str, active: bool) -> Element<'a, Message> {
    let (fg, bg, border) = if active {
        (
            theme::PRIMARY,
            theme::SURFACE_VARIANT,
            theme::with_alpha(theme::PRIMARY, 0.4),
        )
    } else {
        (
            theme::ON_SURFACE_VARIANT,
            theme::SURFACE_CONTAINER_LOW,
            theme::OUTLINE_VARIANT,
        )
    };
    container(text(label).size(11).font(theme::FONT_SANS_MEDIUM).color(fg))
        .padding([4, 10])
        .style(move |_| theme::pill_badge_style(fg, bg, border))
        .into()
}
