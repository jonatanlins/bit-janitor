use crate::core::format::format_bytes;
use crate::core::types::{RetentionMode, RetentionUnit};
use crate::gui::app::{App, Message, NavPage};
use crate::gui::theme;
use crate::gui::views::overview::{category_badge, privilege_badge, risk_badge};
use iced::widget::{button, checkbox, column, container, row, scrollable, space, text};
use iced::{Alignment, Element, Fill};
use std::collections::HashSet;

pub fn view<'a>(app: &'a App, module_id: &'a str) -> Element<'a, Message> {
    let busy = app.is_busy();
    let Some(report) = app.reports.iter().find(|r| r.module_id == module_id) else {
        return container(
            column![
                button(text("<- Overview").size(13))
                    .padding([8, 12])
                    .style(theme::secondary_button)
                    .on_press(Message::Navigate(NavPage::Overview)),
                text("No scan data yet for this category. Click Smart Scan.")
                    .size(14)
                    .color(theme::TEXT_MUTED),
            ]
            .spacing(12),
        )
        .padding(16)
        .width(Fill)
        .style(theme::card_style)
        .into();
    };

    let empty = HashSet::new();
    let selected_set = app.selected_items.get(&report.module_id).unwrap_or(&empty);
    let selected_bytes = report.selected_bytes(selected_set);

    let back_btn = button(text("<- Overview").size(13))
        .padding([8, 12])
        .style(theme::secondary_button)
        .on_press(Message::Navigate(NavPage::Overview));

    let mod_id_all = report.module_id.clone();
    let mod_id_clear = report.module_id.clone();
    let mut select_all_btn = button(text("Select All").size(12))
        .padding([7, 12])
        .style(theme::secondary_button);
    let mut clear_btn = button(text("Clear").size(12))
        .padding([7, 12])
        .style(theme::secondary_button);
    if !busy && report.available && !report.items.is_empty() {
        select_all_btn = select_all_btn.on_press(Message::SelectAllCategory(mod_id_all));
        clear_btn = clear_btn.on_press(Message::ClearCategory(mod_id_clear));
    }

    let mut header_col = column![
        row![
            back_btn,
            text(&report.module_name)
                .size(20)
                .color(theme::TEXT_PRIMARY),
            category_badge(report.category),
            risk_badge(report.risk_level),
            space::horizontal(),
            text(format!("Selected: ~{}", format_bytes(selected_bytes)))
                .size(14)
                .color(theme::ACCENT_BLUE),
            select_all_btn,
            clear_btn,
        ]
        .spacing(10)
        .align_y(Alignment::Center)
        .width(Fill),
        text(&report.module_description)
            .size(13)
            .color(theme::TEXT_MUTED),
    ]
    .spacing(10);

    if report.available {
        match report.retention_mode {
            RetentionMode::GenerationsAndAge { unit } => {
                let mut minus_btn = button(text("-").size(13))
                    .padding([4, 10])
                    .style(theme::secondary_button);
                let mut plus_btn = button(text("+").size(13))
                    .padding([4, 10])
                    .style(theme::secondary_button);
                if !busy {
                    minus_btn = minus_btn.on_press(Message::AdjustKeepGenerations(-1));
                    plus_btn = plus_btn.on_press(Message::AdjustKeepGenerations(1));
                }

                let protection_note = match unit {
                    RetentionUnit::Generations => "(Active generation is always protected)",
                    RetentionUnit::Snapshots => {
                        "(#0, active, default & important snapshots always protected)"
                    }
                };

                let mut age_buttons = row![].spacing(4);
                for (preset, label) in [
                    (None, "Off"),
                    (Some(7), "7d"),
                    (Some(14), "14d"),
                    (Some(30), "30d"),
                    (Some(90), "90d"),
                ] {
                    let active = app.older_than_days == preset;
                    let mut btn = button(text(label).size(11))
                        .padding([4, 8])
                        .style(if active {
                            theme::primary_button
                        } else {
                            theme::secondary_button
                        });
                    if !busy {
                        btn = btn.on_press(Message::AdjustOlderThanDays(preset));
                    }
                    age_buttons = age_buttons.push(btn);
                }

                header_col = header_col.push(
                    row![
                        text("Retention policy:").size(12).color(theme::TEXT_MUTED),
                        minus_btn,
                        text(format!(
                            "Keep newest {} {}",
                            app.keep_generations,
                            unit.plural_label()
                        ))
                        .size(13)
                        .color(theme::TEXT_PRIMARY),
                        plus_btn,
                        text("Min age:").size(12).color(theme::TEXT_MUTED),
                        age_buttons,
                        text(protection_note).size(12).color(theme::RISK_SAFE_FG),
                    ]
                    .spacing(8)
                    .align_y(Alignment::Center),
                );
            }
            RetentionMode::PackageVersions => {
                let mut minus_btn = button(text("-").size(13))
                    .padding([4, 10])
                    .style(theme::secondary_button);
                let mut plus_btn = button(text("+").size(13))
                    .padding([4, 10])
                    .style(theme::secondary_button);
                if !busy {
                    minus_btn = minus_btn.on_press(Message::AdjustKeepGenerations(-1));
                    plus_btn = plus_btn.on_press(Message::AdjustKeepGenerations(1));
                }

                header_col = header_col.push(
                    row![
                        text("Retention policy:").size(12).color(theme::TEXT_MUTED),
                        minus_btn,
                        text(format!(
                            "Keep newest {} cached version(s)",
                            app.keep_generations
                        ))
                        .size(13)
                        .color(theme::TEXT_PRIMARY),
                        plus_btn,
                        text("(Installed versions are preserved via paccache)")
                            .size(12)
                            .color(theme::RISK_SAFE_FG),
                    ]
                    .spacing(8)
                    .align_y(Alignment::Center),
                );
            }
            RetentionMode::None => {}
        }
    }

    if !report.warnings.is_empty() {
        let mut warn_col = column![].spacing(4);
        for warning in &report.warnings {
            warn_col = warn_col.push(
                text(format!("Warning: {warning}"))
                    .size(12)
                    .color(theme::RISK_MODERATE_FG),
            );
        }
        header_col =
            header_col.push(container(warn_col).padding([8, 12]).width(Fill).style(|_| {
                theme::badge_container_style(
                    theme::RISK_MODERATE_FG,
                    theme::RISK_MODERATE_BG,
                    theme::RISK_MODERATE_BORDER,
                )
            }));
    }

    let header_card = container(header_col)
        .padding(16)
        .width(Fill)
        .style(theme::card_style);

    let mut list_col = column![].spacing(8);
    if !report.available {
        list_col = list_col.push(
            container(
                text(
                    report
                        .unavailable_reason
                        .as_deref()
                        .unwrap_or("This category is not available on this system."),
                )
                .size(14)
                .color(theme::TEXT_MUTED),
            )
            .padding(18)
            .width(Fill)
            .style(theme::item_row_style),
        );
    } else if report.items.is_empty() {
        list_col = list_col.push(
            container(
                text("No cleanable items detected in this category.")
                    .size(14)
                    .color(theme::TEXT_MUTED),
            )
            .padding(18)
            .width(Fill)
            .style(theme::item_row_style),
        );
    } else {
        for item in &report.items {
            let checked = selected_set.contains(&item.id);
            let m_id = report.module_id.clone();
            let i_id = item.id.clone();

            let mut cb = checkbox(checked);
            if !busy {
                cb = cb.on_toggle(move |val| Message::ToggleItem {
                    module_id: m_id.clone(),
                    item_id: i_id.clone(),
                    checked: val,
                });
            }

            let mut pills = row![risk_badge(item.risk_level)].spacing(6);
            if item.requires_root {
                pills = pills.push(privilege_badge());
            }

            let size_label = if item.size_bytes == 0 && item.size_estimated {
                "Auto".to_string()
            } else if item.size_estimated {
                format!("~{}", format_bytes(item.size_bytes))
            } else {
                format_bytes(item.size_bytes)
            };

            let item_row = container(
                row![
                    cb,
                    column![
                        row![text(&item.title).size(14).color(theme::TEXT_PRIMARY), pills,]
                            .spacing(8)
                            .align_y(Alignment::Center),
                        text(&item.description).size(12).color(theme::TEXT_MUTED),
                    ]
                    .spacing(4)
                    .width(Fill),
                    text(size_label).size(14).color(theme::TEXT_PRIMARY),
                ]
                .spacing(12)
                .align_y(Alignment::Center)
                .width(Fill),
            )
            .padding(12)
            .width(Fill)
            .style(theme::item_row_style);

            list_col = list_col.push(item_row);
        }
    }

    column![header_card, scrollable(list_col).height(Fill)]
        .spacing(14)
        .width(Fill)
        .height(Fill)
        .into()
}
