use super::{roadmap_hero_card, roadmap_page};
use crate::gui::state::Message;
use crate::gui::{icons, theme};
use iced::widget::{column, container, row, rule, space, text};
use iced::{Alignment, Element, Fill, FillPortion};

pub fn disk_analyzer_view<'a>() -> Element<'a, Message> {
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

    roadmap_page(
        "Disk Space & Large File Analyzer",
        analyzer_hero_card(),
        preview_cards.into(),
    )
}

fn analyzer_hero_card<'a>() -> Element<'a, Message> {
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

    roadmap_hero_card(
        icons::DONUT_LARGE,
        "Read-Only Storage Breakdown & Large Artifact Discovery",
        "Planned interactive home-directory indexer for surfacing oversized build directories, archives, and stale caches.",
        info_banner.into(),
    )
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
