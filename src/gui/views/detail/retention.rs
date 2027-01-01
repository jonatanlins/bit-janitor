use crate::core::types::{RetentionMode, RetentionUnit};
use crate::gui::state::{App, AppPhase, Message};
use crate::gui::views::components::{segmented, stepper};
use crate::gui::{icons, theme};
use iced::widget::{container, row, space, text};
use iced::{Alignment, Element, Fill};

const MIN_KEEP_COUNT: usize = 1;
const MAX_KEEP_COUNT: usize = 50;

const AGE_PRESETS: &[(Option<u64>, &str)] = &[
    (None, "Any age"),
    (Some(7), "7 days"),
    (Some(14), "14 days"),
    (Some(30), "30 days"),
    (Some(90), "90 days"),
];

pub(super) fn retention_card<'a>(
    app: &'a App,
    mode: RetentionMode,
) -> Option<Element<'a, Message>> {
    match mode {
        RetentionMode::GenerationsAndAge { unit } => Some(generations_and_age_card(app, unit)),
        RetentionMode::PackageVersions => Some(package_versions_card(app)),
        RetentionMode::None => None,
    }
}

fn keep_stepper<'a>(app: &'a App, label: String) -> Element<'a, Message> {
    let editable = app.phase != AppPhase::Cleaning;
    let step = |allowed: bool, delta| {
        (editable && allowed).then_some(Message::AdjustKeepGenerations(delta))
    };
    stepper(
        label,
        step(app.keep_generations > MIN_KEEP_COUNT, -1),
        step(app.keep_generations < MAX_KEEP_COUNT, 1),
    )
}

fn age_preset_buttons<'a>(app: &'a App) -> Element<'a, Message> {
    let editable = app.phase != AppPhase::Cleaning;
    segmented(AGE_PRESETS.iter().map(|&(preset, label)| {
        (
            label,
            app.older_than_days == preset,
            editable.then_some(Message::AdjustOlderThanDays(preset)),
        )
    }))
}

fn protection_badge<'a>(note: &'static str) -> Element<'a, Message> {
    row![
        icons::icon(icons::VERIFIED_USER, 16.0, theme::SECONDARY),
        text(note)
            .size(15)
            .font(theme::FONT_SANS_MEDIUM)
            .color(theme::SECONDARY),
    ]
    .spacing(6)
    .align_y(Alignment::Center)
    .into()
}

fn generations_and_age_card<'a>(app: &'a App, unit: RetentionUnit) -> Element<'a, Message> {
    let stepper = keep_stepper(
        app,
        format!("{} {}", app.keep_generations, unit.plural_label()),
    );
    let protection_note = match unit {
        RetentionUnit::Generations => "Active one is protected",
        RetentionUnit::Snapshots => "Active and important ones are protected",
    };

    container(
        row![
            row![
                text("Keep the newest")
                    .size(15)
                    .font(theme::FONT_SANS_MEDIUM)
                    .color(theme::ON_SURFACE_VARIANT),
                stepper,
            ]
            .spacing(8)
            .align_y(Alignment::Center),
            row![
                text("Older than")
                    .size(15)
                    .font(theme::FONT_SANS_MEDIUM)
                    .color(theme::ON_SURFACE_VARIANT),
                age_preset_buttons(app),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
            space::horizontal(),
            protection_badge(protection_note),
        ]
        .spacing(16)
        .align_y(Alignment::Center)
        .width(Fill),
    )
    .padding([14, 20])
    .width(Fill)
    .style(theme::card_style)
    .into()
}

fn package_versions_card<'a>(app: &'a App) -> Element<'a, Message> {
    let stepper = keep_stepper(app, format!("{} cached versions", app.keep_generations));
    container(
        row![
            text("Keep the newest")
                .size(15)
                .font(theme::FONT_SANS_MEDIUM)
                .color(theme::ON_SURFACE_VARIANT),
            stepper,
            space::horizontal(),
            protection_badge("Installed versions are protected"),
        ]
        .spacing(12)
        .align_y(Alignment::Center)
        .width(Fill),
    )
    .padding([14, 20])
    .width(Fill)
    .style(theme::card_style)
    .into()
}
