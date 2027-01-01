use super::{muted_pill, section_header};
use crate::core::command::HostPlatform;
use crate::core::schedule::{EligibleModuleInfo, ScheduleProfile};
use crate::core::types::{OptInKind, RiskLevel};
use crate::gui::state::{App, Message, ScheduleMessage};
use crate::gui::views::components::{risk_badge, segmented, stepper};
use crate::gui::{icons, theme};
use iced::widget::{Column, button, checkbox, column, container, row, space, text};
use iced::{Alignment, Element, Fill, FillPortion};

const MIN_KEEP_COUNT: usize = 1;
const MAX_KEEP_COUNT: usize = 50;

const AGE_PRESETS: &[(Option<u64>, &str)] = &[
    (None, "Any age"),
    (Some(7), "7 days"),
    (Some(14), "14 days"),
    (Some(30), "30 days"),
    (Some(90), "90 days"),
];

struct ProfileCardSpec {
    profile: ScheduleProfile,
    title: &'static str,
    risk: RiskLevel,
    description: &'static str,
}

fn card<'a>(body: Column<'a, Message>) -> Element<'a, Message> {
    container(body.spacing(16))
        .padding([20, 24])
        .width(Fill)
        .style(theme::card_style)
        .into()
}

pub(super) fn profile_section(app: &App) -> Element<'_, Message> {
    card(column![
        section_header("What to clean", None),
        profile_cards_row(app),
    ])
}

pub(super) fn options_section(app: &App) -> Element<'_, Message> {
    let active = app.schedule.active_module_count();
    let total = app.schedule.eligible_modules.len();
    let count = text(format!("{active} of {total} on"))
        .size(15)
        .color(theme::ON_SURFACE_VARIANT);
    let mut body = column![
        section_header("Categories", Some(count.into())),
        modules_section(app),
    ];
    if let Some(retention) = retention_row(app) {
        body = body.push(retention);
    }
    if let Some(opt_ins) = opt_ins_section(app) {
        body = body.push(opt_ins);
    }
    card(body.push(safety_footer()))
}

fn profile_cards_row(app: &App) -> Element<'_, Message> {
    let current = app.schedule.config.profile;
    let interactive = !app.schedule.is_loading && !app.schedule.is_running_now;

    let safe_card = profile_card(
        current == ScheduleProfile::Safe,
        interactive,
        ProfileCardSpec {
            profile: ScheduleProfile::Safe,
            title: "Safe",
            risk: RiskLevel::Safe,
            description: "Caches, temporary files, and unused Nix store paths. Keeps the trash, containers, and generations.",
        },
    );
    let complete_card = profile_card(
        current == ScheduleProfile::Complete,
        interactive,
        ProfileCardSpec {
            profile: ScheduleProfile::Complete,
            title: "Complete",
            risk: RiskLevel::Moderate,
            description: "Also empties the trash and removes unused container images, old Nix build links, and old Home Manager generations.",
        },
    );

    row![safe_card, complete_card]
        .spacing(12)
        .width(Fill)
        .into()
}

fn profile_card<'a>(
    selected: bool,
    interactive: bool,
    spec: ProfileCardSpec,
) -> Element<'a, Message> {
    let radio_content: Element<'a, Message> = if selected {
        icons::icon(icons::CHECK, 14.0, theme::ON_PRIMARY)
    } else {
        space::horizontal().into()
    };
    let radio = container(radio_content)
        .width(24)
        .height(24)
        .align_x(Alignment::Center)
        .align_y(Alignment::Center)
        .style(theme::radio_dot_style(selected));

    let header = row![
        radio,
        text(spec.title)
            .size(15)
            .font(theme::FONT_SANS_SEMIBOLD)
            .color(theme::ON_SURFACE),
        space::horizontal(),
        risk_badge(spec.risk),
    ]
    .spacing(8)
    .align_y(Alignment::Center)
    .width(Fill);

    let mut card = button(
        column![
            header,
            text(spec.description)
                .size(14)
                .color(theme::ON_SURFACE_VARIANT)
                .width(Fill),
        ]
        .spacing(8)
        .width(Fill),
    )
    .padding([18, 20])
    .width(FillPortion(1))
    .style(theme::profile_card_button(selected));

    if interactive {
        card = card.on_press(Message::Schedule(ScheduleMessage::SetProfile(spec.profile)));
    }
    card.into()
}

fn retention_row(app: &App) -> Option<Element<'_, Message>> {
    let has_generations = app.capabilities.has_nix
        || app
            .schedule
            .eligible_modules
            .iter()
            .any(|m| m.id == "generations");
    if !has_generations {
        return None;
    }

    let interactive = !app.schedule.is_loading && !app.schedule.is_running_now;
    let keep = app.schedule.config.retention.keep_generations.unwrap_or(5);

    let controls = row![
        labeled_control("Keep the newest", keep_stepper(keep, interactive)),
        labeled_control("Older than", age_preset_buttons(app, interactive)),
    ]
    .spacing(16)
    .align_y(Alignment::Center)
    .wrap()
    .vertical_spacing(10);

    let mut content = column![controls].spacing(8).width(Fill);
    if app.schedule.config.profile == ScheduleProfile::Safe {
        content = content.push(
            text("Only used by the Complete clean")
                .size(13)
                .color(theme::OUTLINE)
                .width(Fill),
        );
    }

    Some(
        container(content)
            .padding([10, 14])
            .width(Fill)
            .style(theme::subtle_panel_style)
            .into(),
    )
}

fn labeled_control<'a>(label: &'static str, control: Element<'a, Message>) -> Element<'a, Message> {
    row![
        text(label)
            .size(14)
            .font(theme::FONT_SANS_MEDIUM)
            .color(theme::ON_SURFACE_VARIANT),
        control,
    ]
    .spacing(8)
    .align_y(Alignment::Center)
    .into()
}

fn keep_stepper<'a>(keep: usize, interactive: bool) -> Element<'a, Message> {
    let step = |allowed: bool, delta| {
        (interactive && allowed).then_some(Message::Schedule(
            ScheduleMessage::AdjustKeepGenerations(delta),
        ))
    };
    stepper(
        format!("{keep} generations"),
        step(keep > MIN_KEEP_COUNT, -1),
        step(keep < MAX_KEEP_COUNT, 1),
    )
}

fn custom_age_label(current: Option<u64>) -> Option<String> {
    let days = current?;
    if AGE_PRESETS.iter().any(|&(preset, _)| preset == current) {
        None
    } else {
        Some(if days == 1 {
            "1 day".to_string()
        } else {
            format!("{days} days")
        })
    }
}

fn age_preset_buttons(app: &App, interactive: bool) -> Element<'_, Message> {
    let current = app.schedule.config.retention.older_than_days;
    let presets = AGE_PRESETS.iter().map(|&(preset, label)| {
        (
            label.to_string(),
            current == preset,
            interactive.then_some(Message::Schedule(ScheduleMessage::SetOlderThanDays(preset))),
        )
    });
    segmented(presets.chain(custom_age_label(current).map(|label| (label, true, None))))
}

fn opt_ins_section(app: &App) -> Option<Element<'_, Message>> {
    let is_complete = app.schedule.config.profile == ScheduleProfile::Complete;
    let has_containers = app
        .schedule
        .eligible_modules
        .iter()
        .any(|m| m.id == "containers");
    let has_xcode = app.capabilities.platform == HostPlatform::MacOs && app.capabilities.has_xcode;

    let mut items: Vec<(OptInKind, &'static str, RiskLevel)> = Vec::new();
    if app.capabilities.has_nix {
        items.push((
            OptInKind::NixStoreOptimise,
            "Optimise Nix store (hard-link deduplication)",
            RiskLevel::Safe,
        ));
    }
    if is_complete && (has_containers || app.schedule.has_opt_in(OptInKind::ContainerVolumes)) {
        items.push((
            OptInKind::ContainerVolumes,
            "Include unused container volumes",
            RiskLevel::Caution,
        ));
    }
    if is_complete && (has_xcode || app.schedule.has_opt_in(OptInKind::XcodeArchives)) {
        items.push((
            OptInKind::XcodeArchives,
            "Include Xcode archives",
            RiskLevel::Caution,
        ));
    }

    if items.is_empty() {
        return None;
    }

    let interactive = !app.schedule.is_loading && !app.schedule.is_running_now;
    let mut chips = row![].spacing(12).align_y(Alignment::Center);
    for (kind, label, risk) in items {
        chips = chips.push(opt_in_item(app, kind, label, risk, interactive));
    }

    Some(
        column![
            text("Extras")
                .size(14)
                .font(theme::FONT_SANS_MEDIUM)
                .color(theme::ON_SURFACE_VARIANT),
            chips.wrap().vertical_spacing(8),
        ]
        .spacing(8)
        .width(Fill)
        .into(),
    )
}

fn opt_in_item<'a>(
    app: &'a App,
    kind: OptInKind,
    label: &'static str,
    risk: RiskLevel,
    interactive: bool,
) -> Element<'a, Message> {
    let enabled = app.schedule.has_opt_in(kind);
    let mut cb = checkbox(enabled)
        .label(label)
        .text_size(15)
        .style(theme::checkbox_style);
    if interactive {
        cb = cb.on_toggle(move |val| {
            Message::Schedule(ScheduleMessage::ToggleOptIn { kind, enabled: val })
        });
    }

    container(
        row![cb, risk_badge(risk)]
            .spacing(8)
            .align_y(Alignment::Center),
    )
    .padding([7, 11])
    .style(theme::subtle_panel_style)
    .into()
}

fn modules_section(app: &App) -> Element<'_, Message> {
    let modules = &app.schedule.eligible_modules;
    if modules.is_empty() {
        return text("No eligible unprivileged modules detected on this host.")
            .size(15)
            .color(theme::ON_SURFACE_VARIANT)
            .into();
    }

    let mut grid = column![].spacing(10).width(Fill);

    for chunk in modules.chunks(2) {
        let mut r = row![].spacing(10).width(Fill);
        for module in chunk {
            r = r.push(module_chip(app, module));
        }
        if chunk.len() == 1 {
            r = r.push(space::horizontal().width(FillPortion(1)));
        }
        grid = grid.push(r);
    }

    grid.into()
}

fn module_chip<'a>(app: &'a App, module: &'a EligibleModuleInfo) -> Element<'a, Message> {
    let eligible_in_profile = app.schedule.is_module_eligible_for_profile(module);
    let active = eligible_in_profile && !app.schedule.is_module_excluded(&module.id);

    let mut cb = checkbox(active).style(theme::checkbox_style);
    if eligible_in_profile && !app.schedule.is_loading && !app.schedule.is_running_now {
        let id = module.id.clone();
        cb = cb.on_toggle(move |val| {
            Message::Schedule(ScheduleMessage::ToggleModule {
                module_id: id.clone(),
                included: val,
            })
        });
    }

    let (name_color, icon_color) = if active {
        (theme::ON_SURFACE, theme::PRIMARY)
    } else {
        (theme::ON_SURFACE_VARIANT, theme::OUTLINE)
    };
    let meta = module_chip_meta(module, eligible_in_profile, name_color);

    container(
        row![
            cb,
            icons::icon(icons::module_icon(&module.id), 16.0, icon_color),
            meta,
        ]
        .spacing(10)
        .align_y(Alignment::Center)
        .width(Fill),
    )
    .padding([9, 12])
    .width(FillPortion(1))
    .style(theme::subtle_panel_style)
    .into()
}

fn module_chip_meta<'a>(
    module: &'a EligibleModuleInfo,
    eligible_in_profile: bool,
    name_color: iced::Color,
) -> Element<'a, Message> {
    let mut badges = row![risk_badge(module.risk_level)]
        .spacing(6)
        .align_y(Alignment::Center);
    if !eligible_in_profile {
        badges = badges.push(muted_pill("Complete only"));
    } else if module.has_partial_root_items {
        badges = badges.push(muted_pill("User items only"));
    }

    column![
        text(&module.short_name)
            .size(15)
            .font(theme::FONT_SANS_MEDIUM)
            .color(name_color)
            .width(Fill),
        badges.wrap().vertical_spacing(4),
    ]
    .spacing(4)
    .width(Fill)
    .into()
}

fn safety_footer<'a>() -> Element<'a, Message> {
    row![
        icons::icon(icons::VERIFIED_USER, 15.0, theme::SECONDARY),
        text("Scheduled cleans never ask for a password. System items that need one stay in Basic clean and Advanced clean.")
            .size(14)
            .color(theme::ON_SURFACE_VARIANT)
            .width(Fill),
    ]
    .spacing(8)
    .align_y(Alignment::Start)
    .width(Fill)
    .into()
}

#[cfg(test)]
mod tests {
    use super::custom_age_label;

    #[test]
    fn custom_age_label_none_for_presets_and_off() {
        assert_eq!(custom_age_label(None), None);
        assert_eq!(custom_age_label(Some(7)), None);
        assert_eq!(custom_age_label(Some(14)), None);
        assert_eq!(custom_age_label(Some(30)), None);
        assert_eq!(custom_age_label(Some(90)), None);
    }

    #[test]
    fn custom_age_label_formats_non_preset_days() {
        assert_eq!(custom_age_label(Some(60)).as_deref(), Some("60 days"));
        assert_eq!(custom_age_label(Some(1)).as_deref(), Some("1 day"));
        assert_eq!(custom_age_label(Some(365)).as_deref(), Some("365 days"));
    }
}
