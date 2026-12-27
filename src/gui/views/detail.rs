use crate::core::format::format_bytes;
use crate::core::types::{RetentionMode, RetentionUnit};
use crate::gui::copy::shorten_home_path;
use crate::gui::state::{App, Message, NavPage};
use crate::gui::views::components::{category_badge, privilege_badge, risk_badge};
use crate::gui::{icons, theme};
use iced::widget::{button, checkbox, column, container, row, rule, scrollable, space, text};
use iced::{Alignment, Element, Fill, FillPortion};

pub fn view<'a>(app: &'a App, module_id: &'a str) -> Element<'a, Message> {
    let busy = app.is_busy();
    let Some(report) = app.selection.report(module_id) else {
        return container(
            column![
                button(
                    row![
                        icons::icon(icons::ARROW_LEFT, 14.0, theme::ON_SURFACE),
                        text("Smart Scan").size(13).font(theme::FONT_SANS_MEDIUM),
                    ]
                    .spacing(6)
                    .align_y(Alignment::Center)
                )
                .padding([7, 12])
                .style(theme::secondary_button)
                .on_press(Message::Navigate(NavPage::SmartScan)),
                container(
                    text("No scan data yet for this category. Click Rescan on Smart Scan.")
                        .size(14)
                        .color(theme::ON_SURFACE_VARIANT),
                )
                .padding(20)
                .width(Fill)
                .style(theme::card_style),
            ]
            .spacing(16),
        )
        .padding(24)
        .width(Fill)
        .height(Fill)
        .into();
    };

    let mod_summary = app.selection.module_summary(&report.module_id);
    let selected_bytes = mod_summary.as_ref().map_or(0, |m| m.selected_bytes);
    let selected_count = mod_summary.as_ref().map_or(0, |m| m.selected_count);
    let all_selected = !report.items.is_empty() && selected_count == report.items.len();

    let back_btn = button(
        row![
            icons::icon(icons::ARROW_LEFT, 14.0, theme::ON_SURFACE),
            text("Smart Scan").size(12).font(theme::FONT_SANS_MEDIUM),
        ]
        .spacing(6)
        .align_y(Alignment::Center),
    )
    .padding([6, 10])
    .style(theme::secondary_button)
    .on_press(Message::Navigate(NavPage::SmartScan));

    let mod_id_all = report.module_id.clone();
    let mod_id_clear = report.module_id.clone();
    let mut select_all_btn = button(text("Select All").size(13).font(theme::FONT_SANS_SEMIBOLD))
        .padding([7, 14])
        .style(theme::secondary_button);
    let mut clear_btn = button(text("Clear").size(13).font(theme::FONT_SANS_SEMIBOLD))
        .padding([7, 14])
        .style(theme::secondary_button);

    if !busy && report.available && !report.items.is_empty() {
        select_all_btn = select_all_btn.on_press(Message::SelectAllCategory(mod_id_all.clone()));
        clear_btn = clear_btn.on_press(Message::ClearCategory(mod_id_clear.clone()));
    }

    let mut title_row = row![
        back_btn,
        text(&report.module_name)
            .size(19)
            .font(theme::FONT_SANS_SEMIBOLD)
            .color(theme::ON_SURFACE),
        category_badge(report.category),
        risk_badge(report.risk_level),
    ]
    .spacing(10)
    .align_y(Alignment::Center);

    if report.requires_root {
        title_row = title_row.push(privilege_badge());
    }

    let top_bar = container(
        column![
            row![
                title_row,
                space::horizontal(),
                row![
                    text(format!("Selected: ~{}", format_bytes(selected_bytes)))
                        .size(13)
                        .font(theme::FONT_MONO_MEDIUM)
                        .color(theme::PRIMARY),
                    select_all_btn,
                    clear_btn,
                ]
                .spacing(10)
                .align_y(Alignment::Center),
            ]
            .align_y(Alignment::Center)
            .width(Fill),
            text(&report.module_description)
                .size(13)
                .color(theme::ON_SURFACE_VARIANT),
        ]
        .spacing(8)
        .width(Fill),
    )
    .padding([16, 24])
    .width(Fill)
    .style(theme::top_bar_style);

    let mut body = column![].spacing(16).width(Fill).height(Fill);

    if report.available {
        match report.retention_mode {
            RetentionMode::GenerationsAndAge { unit } => {
                let mut minus_btn = button(text("-").size(13).font(theme::FONT_MONO_MEDIUM))
                    .width(26)
                    .height(26)
                    .padding(0)
                    .style(theme::secondary_button);
                let mut plus_btn = button(text("+").size(13).font(theme::FONT_MONO_MEDIUM))
                    .width(26)
                    .height(26)
                    .padding(0)
                    .style(theme::secondary_button);
                if !busy && app.keep_generations > 1 {
                    minus_btn = minus_btn.on_press(Message::AdjustKeepGenerations(-1));
                }
                if !busy && app.keep_generations < 50 {
                    plus_btn = plus_btn.on_press(Message::AdjustKeepGenerations(1));
                }

                let stepper = container(
                    row![
                        minus_btn,
                        text(format!(
                            "Keep newest {} {}",
                            app.keep_generations,
                            unit.plural_label()
                        ))
                        .size(12)
                        .font(theme::FONT_MONO)
                        .color(theme::ON_SURFACE),
                        plus_btn,
                    ]
                    .spacing(8)
                    .align_y(Alignment::Center),
                )
                .padding([4, 6])
                .style(theme::stepper_pill_style);

                let mut age_buttons = row![].spacing(6);
                for (preset, label) in [
                    (None, "Off"),
                    (Some(7), "7d"),
                    (Some(14), "14d"),
                    (Some(30), "30d"),
                    (Some(90), "90d"),
                ] {
                    let active = app.older_than_days == preset;
                    let mut btn = button(text(label).size(12).font(theme::FONT_SANS_MEDIUM))
                        .padding([4, 10])
                        .style(theme::pill_filter_button(active));
                    if !busy {
                        btn = btn.on_press(Message::AdjustOlderThanDays(preset));
                    }
                    age_buttons = age_buttons.push(btn);
                }

                let protection_note = match unit {
                    RetentionUnit::Generations => "Active generation is always protected",
                    RetentionUnit::Snapshots => {
                        "#0, active, default & important snapshots always protected"
                    }
                };

                body = body.push(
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
                                age_buttons,
                            ]
                            .spacing(8)
                            .align_y(Alignment::Center),
                            space::horizontal(),
                            row![
                                icons::icon(icons::VERIFIED_USER, 16.0, theme::SECONDARY),
                                text(protection_note)
                                    .size(12)
                                    .font(theme::FONT_SANS_MEDIUM)
                                    .color(theme::SECONDARY),
                            ]
                            .spacing(6)
                            .align_y(Alignment::Center),
                        ]
                        .spacing(16)
                        .align_y(Alignment::Center)
                        .width(Fill),
                    )
                    .padding(14)
                    .width(Fill)
                    .style(theme::card_style),
                );
            }
            RetentionMode::PackageVersions => {
                let mut minus_btn = button(text("-").size(13).font(theme::FONT_MONO_MEDIUM))
                    .width(26)
                    .height(26)
                    .padding(0)
                    .style(theme::secondary_button);
                let mut plus_btn = button(text("+").size(13).font(theme::FONT_MONO_MEDIUM))
                    .width(26)
                    .height(26)
                    .padding(0)
                    .style(theme::secondary_button);
                if !busy && app.keep_generations > 1 {
                    minus_btn = minus_btn.on_press(Message::AdjustKeepGenerations(-1));
                }
                if !busy && app.keep_generations < 50 {
                    plus_btn = plus_btn.on_press(Message::AdjustKeepGenerations(1));
                }

                let stepper = container(
                    row![
                        minus_btn,
                        text(format!(
                            "Keep newest {} cached version(s)",
                            app.keep_generations
                        ))
                        .size(12)
                        .font(theme::FONT_MONO)
                        .color(theme::ON_SURFACE),
                        plus_btn,
                    ]
                    .spacing(8)
                    .align_y(Alignment::Center),
                )
                .padding([4, 6])
                .style(theme::stepper_pill_style);

                body = body.push(
                    container(
                        row![
                            text("Retention policy:")
                                .size(12)
                                .font(theme::FONT_SANS_MEDIUM)
                                .color(theme::ON_SURFACE_VARIANT),
                            stepper,
                            space::horizontal(),
                            row![
                                icons::icon(icons::VERIFIED_USER, 16.0, theme::SECONDARY),
                                text("Installed versions are preserved via paccache")
                                    .size(12)
                                    .font(theme::FONT_SANS_MEDIUM)
                                    .color(theme::SECONDARY),
                            ]
                            .spacing(6)
                            .align_y(Alignment::Center),
                        ]
                        .spacing(12)
                        .align_y(Alignment::Center)
                        .width(Fill),
                    )
                    .padding(14)
                    .width(Fill)
                    .style(theme::card_style),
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
                    .size(13)
                    .color(theme::ON_TERTIARY_CONTAINER),
            );
        }
        body = body.push(
            container(
                row![
                    icons::icon(icons::WARNING, 18.0, theme::ON_TERTIARY_CONTAINER),
                    warn_col,
                ]
                .spacing(10)
                .align_y(Alignment::Start),
            )
            .padding([10, 14])
            .width(Fill)
            .style(|_| {
                theme::banner_style(
                    theme::ON_TERTIARY_CONTAINER,
                    theme::TERTIARY_CONTAINER,
                    theme::with_alpha(theme::TERTIARY, 0.35),
                )
            }),
        );
    }

    let table_section: Element<'_, Message> = if !report.available {
        container(
            text(
                report
                    .unavailable_reason
                    .as_deref()
                    .unwrap_or("This category is not available on this system."),
            )
            .size(14)
            .color(theme::ON_SURFACE_VARIANT),
        )
        .padding(20)
        .width(Fill)
        .style(theme::card_style)
        .into()
    } else if report.items.is_empty() {
        container(
            text("No cleanable items detected in this category.")
                .size(14)
                .color(theme::ON_SURFACE_VARIANT),
        )
        .padding(20)
        .width(Fill)
        .style(theme::card_style)
        .into()
    } else {
        let mut master_cb = checkbox(all_selected).style(theme::checkbox_style);
        if !busy {
            master_cb = master_cb.on_toggle(move |checked| {
                if checked {
                    Message::SelectAllCategory(mod_id_all.clone())
                } else {
                    Message::ClearCategory(mod_id_clear.clone())
                }
            });
        }

        let header_row = container(
            row![
                container(master_cb).width(36).align_x(Alignment::Start),
                text("Item")
                    .size(12)
                    .font(theme::FONT_SANS_SEMIBOLD)
                    .color(theme::ON_SURFACE_VARIANT)
                    .width(FillPortion(3)),
                text("Target / Path")
                    .size(12)
                    .font(theme::FONT_SANS_SEMIBOLD)
                    .color(theme::ON_SURFACE_VARIANT)
                    .width(FillPortion(4)),
                text("Safety & Scope")
                    .size(12)
                    .font(theme::FONT_SANS_SEMIBOLD)
                    .color(theme::ON_SURFACE_VARIANT)
                    .width(165),
                container(
                    text("Size")
                        .size(12)
                        .font(theme::FONT_SANS_SEMIBOLD)
                        .color(theme::ON_SURFACE_VARIANT),
                )
                .width(95)
                .align_x(Alignment::End),
            ]
            .spacing(12)
            .align_y(Alignment::Center)
            .width(Fill),
        )
        .padding([10, 16])
        .width(Fill)
        .style(theme::table_header_style);

        let mut rows_col = column![].width(Fill);
        for (idx, item) in report.items.iter().enumerate() {
            let checked = app.selection.is_item_selected(&report.module_id, &item.id);
            let m_id = report.module_id.clone();
            let i_id = item.id.clone();

            let mut cb = checkbox(checked).style(theme::checkbox_style);
            if !busy {
                cb = cb.on_toggle(move |val| Message::ToggleItem {
                    module_id: m_id.clone(),
                    item_id: i_id.clone(),
                    checked: val,
                });
            }

            let mut title_col = column![
                text(&item.title)
                    .size(14)
                    .font(theme::FONT_SANS_MEDIUM)
                    .color(theme::ON_SURFACE),
            ]
            .spacing(2)
            .width(FillPortion(3));

            let target_el: Element<'_, Message> = if let Some(path) = &item.path {
                let path_str = shorten_home_path(path, app.home_dir.as_deref());
                if !item.description.is_empty() && item.description != path_str {
                    title_col = title_col.push(
                        text(&item.description)
                            .size(12)
                            .color(theme::ON_SURFACE_VARIANT),
                    );
                }
                text(path_str)
                    .size(12)
                    .font(theme::FONT_MONO)
                    .color(theme::ON_SURFACE_VARIANT)
                    .width(FillPortion(4))
                    .into()
            } else {
                text(&item.description)
                    .size(12)
                    .color(theme::ON_SURFACE_VARIANT)
                    .width(FillPortion(4))
                    .into()
            };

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

            let row_el = container(
                row![
                    container(cb).width(36).align_x(Alignment::Start),
                    title_col,
                    target_el,
                    container(pills).width(165),
                    container(
                        text(size_label)
                            .size(13)
                            .font(theme::FONT_MONO_MEDIUM)
                            .color(if checked {
                                theme::PRIMARY
                            } else {
                                theme::ON_SURFACE
                            }),
                    )
                    .width(95)
                    .align_x(Alignment::End),
                ]
                .spacing(12)
                .align_y(Alignment::Center)
                .width(Fill),
            )
            .padding([12, 16])
            .width(Fill)
            .style(theme::table_row_style(checked));

            rows_col = rows_col.push(row_el);
            if idx + 1 < report.items.len() {
                rows_col = rows_col.push(rule::horizontal(1));
            }
        }

        container(
            column![header_row, scrollable(rows_col).width(Fill).height(Fill)]
                .width(Fill)
                .height(Fill),
        )
        .width(Fill)
        .height(Fill)
        .style(theme::table_container_style)
        .into()
    };

    body = body.push(table_section);

    column![
        top_bar,
        container(body).padding(24).width(Fill).height(Fill)
    ]
    .width(Fill)
    .height(Fill)
    .into()
}
