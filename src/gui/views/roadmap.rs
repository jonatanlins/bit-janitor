use crate::gui::state::Message;
use crate::gui::{icons, theme};
use iced::widget::{column, container, row, rule, scrollable, space, text};
use iced::{Alignment, Element, Fill, FillPortion};

pub fn scheduled_clean_view<'a>() -> Element<'a, Message> {
    let badge = container(
        text("Coming Soon")
            .size(12)
            .font(theme::FONT_SANS_MEDIUM)
            .color(theme::PRIMARY),
    )
    .padding([4, 10])
    .style(|_| {
        theme::pill_badge_style(
            theme::PRIMARY,
            theme::SURFACE_VARIANT,
            theme::with_alpha(theme::PRIMARY, 0.3),
        )
    });

    let top_bar = container(
        row![
            text("Scheduled Clean")
                .size(20)
                .font(theme::FONT_SANS_SEMIBOLD)
                .color(theme::ON_SURFACE),
            badge,
        ]
        .spacing(12)
        .align_y(Alignment::Center)
        .width(Fill),
    )
    .padding([16, 24])
    .width(Fill)
    .style(theme::top_bar_style);

    let hero_icon = container(icons::icon(icons::SCHEDULE, 20.0, theme::PRIMARY))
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
        });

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

    let hero_card = container(
        column![
            row![
                hero_icon,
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
    .style(theme::card_style);

    let card_cadence = container(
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
    .style(theme::module_card_style(false, true));

    let card_guardrails = container(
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
    .style(theme::module_card_style(false, true));

    let card_notifications = container(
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
    .style(theme::module_card_style(false, true));

    let preview_row = row![card_cadence, card_guardrails, card_notifications].spacing(16);

    let body = scrollable(column![hero_card, preview_row].spacing(20).width(Fill))
        .width(Fill)
        .height(Fill);

    column![
        top_bar,
        container(body).padding(24).width(Fill).height(Fill)
    ]
    .width(Fill)
    .height(Fill)
    .into()
}

pub fn disk_analyzer_view<'a>() -> Element<'a, Message> {
    let badge = container(
        text("Coming Soon")
            .size(12)
            .font(theme::FONT_SANS_MEDIUM)
            .color(theme::PRIMARY),
    )
    .padding([4, 10])
    .style(|_| {
        theme::pill_badge_style(
            theme::PRIMARY,
            theme::SURFACE_VARIANT,
            theme::with_alpha(theme::PRIMARY, 0.3),
        )
    });

    let top_bar = container(
        row![
            text("Disk Space & Large File Analyzer")
                .size(20)
                .font(theme::FONT_SANS_SEMIBOLD)
                .color(theme::ON_SURFACE),
            badge,
        ]
        .spacing(12)
        .align_y(Alignment::Center)
        .width(Fill),
    )
    .padding([16, 24])
    .width(Fill)
    .style(theme::top_bar_style);

    let hero_icon = container(icons::icon(icons::DONUT_LARGE, 20.0, theme::PRIMARY))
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
        });

    let info_banner = container(
        row![
            icons::icon(icons::VERIFIED_USER, 18.0, theme::PRIMARY),
            text("Safety First: Future analyzer integration will strictly honor BitJanitor's path guards (never touching /nix/store, package databases, or container storage directly).")
                .size(13)
                .color(theme::ON_SURFACE_VARIANT),
        ]
        .spacing(10)
        .align_y(Alignment::Center),
    )
    .padding(12)
    .width(Fill)
    .style(theme::stepper_pill_style);

    let hero_card = container(
        column![
            row![
                hero_icon,
                column![
                    text("Read-Only Storage Breakdown & Large Artifact Discovery")
                        .size(18)
                        .font(theme::FONT_SANS_SEMIBOLD)
                        .color(theme::ON_SURFACE),
                    text("Planned interactive home-directory indexer for surfacing oversized build directories, archives, and stale caches.")
                        .size(14)
                        .color(theme::ON_SURFACE_VARIANT),
                ]
                .spacing(4),
            ]
            .spacing(14)
            .align_y(Alignment::Start),
            info_banner,
        ]
        .spacing(16),
    )
    .padding(22)
    .width(Fill)
    .style(theme::card_style);

    let preview_cards = row![
        analyzer_preview_card(
            "Directory Tree Breakdown",
            "Top $HOME consumers with proportional ring gauges."
        ),
        analyzer_preview_card(
            "Large Artifact Filters",
            "Filter by Archives & ISOs, Build Directories, or Dotfiles."
        ),
        analyzer_preview_card(
            "Read-Only Inspection",
            "Inspect paths safely before delegating cleanup to modules."
        ),
    ]
    .spacing(16);

    let body = scrollable(column![hero_card, preview_cards].spacing(20).width(Fill))
        .width(Fill)
        .height(Fill);

    column![
        top_bar,
        container(body).padding(24).width(Fill).height(Fill)
    ]
    .width(Fill)
    .height(Fill)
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

fn analyzer_preview_card<'a>(title: &'static str, desc: &'static str) -> Element<'a, Message> {
    container(
        column![
            text(title)
                .size(14)
                .font(theme::FONT_SANS_SEMIBOLD)
                .color(theme::ON_SURFACE_VARIANT),
            text(desc).size(13).color(theme::OUTLINE),
            space::vertical(),
            rule::horizontal(1),
            text("Preview only — coming in a future release")
                .size(11)
                .font(theme::FONT_MONO)
                .color(theme::OUTLINE),
        ]
        .spacing(10)
        .height(Fill),
    )
    .padding(16)
    .width(FillPortion(1))
    .height(160)
    .style(theme::module_card_style(false, true))
    .into()
}
