use crate::core::types::{RetentionMode, RetentionUnit};
use crate::gui::state::{App, AppPhase, Message};
use crate::gui::{icons, theme};
use iced::widget::{button, container, row, space, text};
use iced::{Alignment, Element, Fill};

const MIN_KEEP_COUNT: usize = 1;
const MAX_KEEP_COUNT: usize = 50;

const AGE_PRESETS: &[(Option<u64>, &str)] = &[
    (None, "Off"),
    (Some(7), "7d"),
    (Some(14), "14d"),
    (Some(30), "30d"),
    (Some(90), "90d"),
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

fn stepper_button<'a>(label: &'static str, enabled: bool, msg: Message) -> Element<'a, Message> {
    let mut btn = button(text(label).size(13).font(theme::FONT_MONO_MEDIUM))
        .width(26)
        .height(26)
        .padding(0)
        .style(theme::secondary_button);
    if enabled {
        btn = btn.on_press(msg);
    }
    btn.into()
}

fn keep_stepper<'a>(app: &'a App, label: String) -> Element<'a, Message> {
    let cleaning = app.phase == AppPhase::Cleaning;
    let minus_btn = stepper_button(
        "-",
        !cleaning && app.keep_generations > MIN_KEEP_COUNT,
        Message::AdjustKeepGenerations(-1),
    );
    let plus_btn = stepper_button(
        "+",
        !cleaning && app.keep_generations < MAX_KEEP_COUNT,
        Message::AdjustKeepGenerations(1),
    );

    container(
        row![
            minus_btn,
            text(label)
                .size(12)
                .font(theme::FONT_MONO)
                .color(theme::ON_SURFACE),
            plus_btn,
        ]
        .spacing(8)
        .align_y(Alignment::Center),
    )
    .padding([4, 6])
    .style(theme::stepper_pill_style)
    .into()
}

fn age_preset_buttons<'a>(app: &'a App) -> Element<'a, Message> {
    let cleaning = app.phase == AppPhase::Cleaning;
    let mut buttons = row![].spacing(6);
    for &(preset, label) in AGE_PRESETS {
        let active = app.older_than_days == preset;
        let mut btn = button(text(label).size(12).font(theme::FONT_SANS_MEDIUM))
            .padding([4, 10])
            .style(theme::pill_filter_button(active));
        if !cleaning {
            btn = btn.on_press(Message::AdjustOlderThanDays(preset));
        }
        buttons = buttons.push(btn);
    }
    buttons.into()
}

fn protection_badge<'a>(note: &'static str) -> Element<'a, Message> {
    row![
        icons::icon(icons::VERIFIED_USER, 16.0, theme::SECONDARY),
        text(note)
            .size(12)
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
        format!(
            "Keep newest {} {}",
            app.keep_generations,
            unit.plural_label()
        ),
    );
    let protection_note = match unit {
        RetentionUnit::Generations => "Active generation is always protected",
        RetentionUnit::Snapshots => "#0, active, default & important snapshots always protected",
    };

    container(
        row![
            row![
                text("Retention policy:")
                    .size(12)
                    .font(theme::FONT_SANS_MEDIUM)
                    .color(theme::ON_SURFACE_VARIANT),
                stepper,
            ]
            .spacing(8)
            .align_y(Alignment::Center),
            row![
                text("Min age:")
                    .size(12)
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
    .padding(14)
    .width(Fill)
    .style(theme::card_style)
    .into()
}

fn package_versions_card<'a>(app: &'a App) -> Element<'a, Message> {
    let stepper = keep_stepper(
        app,
        format!("Keep newest {} cached version(s)", app.keep_generations),
    );
    container(
        row![
            text("Retention policy:")
                .size(12)
                .font(theme::FONT_SANS_MEDIUM)
                .color(theme::ON_SURFACE_VARIANT),
            stepper,
            space::horizontal(),
            protection_badge("Installed versions are preserved via paccache"),
        ]
        .spacing(12)
        .align_y(Alignment::Center)
        .width(Fill),
    )
    .padding(14)
    .width(Fill)
    .style(theme::card_style)
    .into()
}
