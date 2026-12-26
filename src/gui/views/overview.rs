use crate::core::command::HostPlatform;
use crate::core::format::format_bytes;
use crate::core::types::{ModuleCategory, RiskLevel};
use crate::gui::app::{App, AppPhase, Message, NavPage};
use crate::gui::widgets::ring;
use crate::gui::{icons, theme};
use iced::widget::{
    button, column, container, responsive, row, rule, scrollable, space, stack, text,
};
use iced::{Alignment, Element, Fill, FillPortion};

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

fn module_card<'a>(
    app: &'a App,
    report: &'a crate::core::types::ScanReport,
    max_module_bytes: u64,
) -> Element<'a, Message> {
    let busy = app.is_busy();
    let mod_summary = app.selection.module_summary(&report.module_id);
    let selected_in_mod = mod_summary.as_ref().map_or(0, |m| m.selected_count);
    let total_in_mod = report.items.len();
    let category_checked = selected_in_mod > 0;
    let selected_mod_bytes = mod_summary.as_ref().map_or(0, |m| m.selected_bytes);
    let total_mod_bytes = report.total_bytes();
    let mod_requires_root = report.requires_root;
    let mod_has_estimated = mod_summary.as_ref().is_some_and(|m| m.has_estimated);

    let mod_id_for_toggle = report.module_id.clone();
    let mod_id_for_inspect = report.module_id.clone();

    let check_disabled = busy || !report.available || total_in_mod == 0;
    let non_caution_count = report
        .items
        .iter()
        .filter(|i| i.risk_level != RiskLevel::Caution)
        .count();
    let check_icon: Element<'a, Message> = if category_checked {
        icons::icon(icons::CHECK, 12.0, theme::ON_PRIMARY)
    } else {
        space::horizontal().into()
    };
    let mut toggle_btn = button(
        container(check_icon)
            .width(Fill)
            .height(Fill)
            .align_x(Alignment::Center)
            .align_y(Alignment::Center),
    )
    .width(22)
    .height(22)
    .padding(0)
    .style(theme::circular_check_button(
        category_checked,
        check_disabled,
    ));
    if !check_disabled {
        if !category_checked && non_caution_count == 0 {
            toggle_btn =
                toggle_btn.on_press(Message::Navigate(NavPage::ModuleDetail(mod_id_for_toggle)));
        } else {
            toggle_btn = toggle_btn.on_press(Message::ToggleCategory(
                mod_id_for_toggle,
                !category_checked,
            ));
        }
    }

    let mut badges = row![risk_badge(report.risk_level)].spacing(6);
    if mod_requires_root {
        badges = badges.push(privilege_badge());
    }

    let top_row = row![toggle_btn, space::horizontal(), badges]
        .align_y(Alignment::Center)
        .width(Fill);

    let display_bytes = if selected_in_mod > 0 {
        selected_mod_bytes
    } else {
        total_mod_bytes
    };

    let gauge_ratio = if !report.available || total_in_mod == 0 {
        0.0
    } else if total_mod_bytes == 0 || max_module_bytes == 0 {
        if mod_has_estimated { 0.12 } else { 0.0 }
    } else {
        (total_mod_bytes as f32 / max_module_bytes as f32).clamp(0.12, 1.0)
    };

    let accent = if !report.available || total_in_mod == 0 {
        theme::ON_SURFACE_VARIANT
    } else {
        theme::risk_accent_color(report.risk_level)
    };
    let track_color = if !report.available || total_in_mod == 0 {
        theme::OUTLINE
    } else {
        theme::OUTLINE_VARIANT
    };

    let gauge = stack![
        ring::module_gauge(gauge_ratio, accent, track_color, 64.0),
        container(icons::icon(
            icons::module_icon(&report.module_id),
            22.0,
            accent
        ))
        .width(64)
        .height(64)
        .align_x(Alignment::Center)
        .align_y(Alignment::Center),
    ];

    let size_text = if !report.available {
        "N/A".to_string()
    } else if display_bytes == 0 && mod_has_estimated && total_in_mod > 0 {
        "Auto".to_string()
    } else if mod_has_estimated && display_bytes > 0 {
        format!("~{}", format_bytes(display_bytes))
    } else {
        format_bytes(display_bytes)
    };

    let center_block = column![
        gauge,
        column![
            text(app.module_short_name(&report.module_id))
                .size(13)
                .font(theme::FONT_SANS_SEMIBOLD)
                .color(theme::ON_SURFACE),
            text(size_text)
                .size(13)
                .font(theme::FONT_MONO_MEDIUM)
                .color(accent),
        ]
        .spacing(2)
        .align_x(Alignment::Center),
    ]
    .spacing(8)
    .align_x(Alignment::Center)
    .width(Fill);

    let footer_left = if !report.available {
        "Unavailable".to_string()
    } else if total_in_mod == 0 {
        "Clean".to_string()
    } else {
        format!("{selected_in_mod}/{total_in_mod} selected")
    };

    let footer_row = row![
        text(footer_left)
            .size(11)
            .font(theme::FONT_MONO)
            .color(theme::ON_SURFACE_VARIANT),
        space::horizontal(),
        row![
            text(report.category.label())
                .size(11)
                .font(theme::FONT_SANS_MEDIUM)
                .color(theme::ON_SURFACE_VARIANT),
            icons::icon(icons::CHEVRON_RIGHT, 14.0, theme::ON_SURFACE_VARIANT),
        ]
        .spacing(2)
        .align_y(Alignment::Center),
    ]
    .align_y(Alignment::Center)
    .width(Fill);

    let inspect_area = button(
        column![
            center_block,
            space::vertical(),
            rule::horizontal(1),
            footer_row
        ]
        .spacing(8)
        .width(Fill)
        .height(Fill),
    )
    .padding(0)
    .width(Fill)
    .height(Fill)
    .style(theme::transparent_card_button)
    .on_press(Message::Navigate(NavPage::ModuleDetail(mod_id_for_inspect)));

    let dimmed = !report.available || total_in_mod == 0;
    container(column![top_row, inspect_area].spacing(10).height(Fill))
        .padding(14)
        .width(FillPortion(1))
        .height(218)
        .style(theme::module_card_style(category_checked, dimmed))
        .into()
}

pub fn view(app: &App) -> Element<'_, Message> {
    let busy = app.is_busy();
    let summary = app.selection.summary();
    let selected_bytes = summary.selected_bytes;
    let selected_count = summary.selected_item_count;

    let os_pill = container(
        text(crate::gui::copy::sidebar_subtitle(&app.capabilities))
            .size(12)
            .font(theme::FONT_SANS_MEDIUM)
            .color(theme::ON_SURFACE_VARIANT),
    )
    .padding([4, 10])
    .style(|_| {
        theme::pill_badge_style(
            theme::ON_SURFACE_VARIANT,
            theme::SURFACE_CONTAINER,
            theme::OUTLINE_VARIANT,
        )
    });

    let rescan_label = if app.phase == AppPhase::Scanning {
        "Scanning..."
    } else {
        "Rescan"
    };
    let mut rescan_btn = button(text(rescan_label).size(13).font(theme::FONT_SANS_SEMIBOLD))
        .padding([7, 14])
        .style(theme::secondary_button);
    if !busy {
        rescan_btn = rescan_btn.on_press(Message::StartScan);
    }

    let top_bar = container(
        row![
            row![
                text("Smart Scan")
                    .size(20)
                    .font(theme::FONT_SANS_SEMIBOLD)
                    .color(theme::ON_SURFACE),
                os_pill,
            ]
            .spacing(12)
            .align_y(Alignment::Center),
            space::horizontal(),
            rescan_btn,
        ]
        .align_y(Alignment::Center)
        .width(Fill),
    )
    .padding([16, 24])
    .width(Fill)
    .style(theme::top_bar_style);

    // Hero Centerpiece
    let (hero_primary_text, hero_cta_text) = match app.phase {
        AppPhase::Scanning => ("Scanning...".to_string(), "SCANNING SYSTEM"),
        AppPhase::Cleaning => ("Cleaning...".to_string(), "CLEANING TARGETS"),
        AppPhase::Idle => {
            if app.selection.is_empty() {
                ("Ready".to_string(), "SMART SCAN")
            } else if selected_count > 0 {
                (
                    format!("~{}", format_bytes(selected_bytes)),
                    "CLEAN SELECTED",
                )
            } else {
                ("0 B".to_string(), "SELECT MODULES")
            }
        }
    };

    let hero_overlay = container(
        column![
            text(hero_primary_text)
                .size(if app.is_busy() { 24 } else { 32 })
                .font(theme::FONT_SANS_BOLD)
                .color(theme::ON_SURFACE),
            text(hero_cta_text)
                .size(12)
                .font(theme::FONT_SANS_SEMIBOLD)
                .color(if selected_count > 0 || app.is_busy() {
                    theme::PRIMARY
                } else {
                    theme::ON_SURFACE_VARIANT
                }),
        ]
        .spacing(4)
        .align_x(Alignment::Center),
    )
    .width(256)
    .height(256)
    .align_x(Alignment::Center)
    .align_y(Alignment::Center);

    let hero_visual = stack![
        ring::hero_ring(busy, selected_count > 0, app.anim_phase, 256.0),
        hero_overlay,
    ];

    let mut hero_btn = button(hero_visual)
        .width(256)
        .height(256)
        .padding(0)
        .style(theme::hero_ring_button);

    if !busy {
        if selected_count > 0 {
            hero_btn = hero_btn.on_press(Message::OpenCleanModal);
        } else if app.selection.is_empty() {
            hero_btn = hero_btn.on_press(Message::StartScan);
        }
    }

    let hero_subtitle = if busy {
        app.status_message.clone()
    } else if app.selection.is_empty() {
        "No scan results loaded. Click Smart Scan or Rescan to inspect.".to_string()
    } else {
        format!(
            "Selected: {selected_count} item(s){}",
            if summary.requires_root {
                crate::gui::copy::privilege_required_suffix(HostPlatform::current())
            } else {
                ""
            }
        )
    };

    let mut hero_section = column![
        hero_btn,
        text(hero_subtitle)
            .size(12)
            .font(theme::FONT_MONO)
            .color(theme::ON_SURFACE_VARIANT),
    ]
    .spacing(10)
    .align_x(Alignment::Center)
    .width(Fill);

    if !app.banner_dismissed {
        if let Some(err) = &app.last_error {
            hero_section = hero_section.push(
                container(
                    row![
                        icons::icon(icons::WARNING, 16.0, theme::ON_ERROR_CONTAINER),
                        text(err).size(13).color(theme::ON_ERROR_CONTAINER),
                        space::horizontal(),
                        button(
                            text("View Logs")
                                .size(12)
                                .font(theme::FONT_SANS_SEMIBOLD)
                                .color(theme::ON_ERROR_CONTAINER)
                        )
                        .padding([2, 6])
                        .style(theme::link_text_button)
                        .on_press(Message::Navigate(NavPage::ExecutionLogs)),
                        button(
                            text("Dismiss")
                                .size(12)
                                .font(theme::FONT_SANS_SEMIBOLD)
                                .color(theme::ON_ERROR_CONTAINER)
                        )
                        .padding([2, 6])
                        .style(theme::link_text_button)
                        .on_press(Message::DismissBanner),
                    ]
                    .spacing(10)
                    .align_y(Alignment::Center),
                )
                .padding([8, 14])
                .style(|_| {
                    theme::banner_style(
                        theme::ON_ERROR_CONTAINER,
                        theme::ERROR_CONTAINER,
                        theme::with_alpha(theme::ERROR, 0.35),
                    )
                }),
            );
        } else if let Some(clean_sum) = &app.last_clean_summary {
            let (fg, bg, border, svg_bytes) = if clean_sum.errors == 0 {
                (
                    theme::ON_SECONDARY_CONTAINER,
                    theme::SECONDARY_CONTAINER,
                    theme::with_alpha(theme::SECONDARY, 0.35),
                    icons::CHECK_CIRCLE,
                )
            } else {
                (
                    theme::ON_TERTIARY_CONTAINER,
                    theme::TERTIARY_CONTAINER,
                    theme::with_alpha(theme::TERTIARY, 0.35),
                    icons::WARNING,
                )
            };
            let mut banner_row = row![
                icons::icon(svg_bytes, 16.0, fg),
                text(format!(
                    "Last Clean: ~{} reclaimed ({} error(s))",
                    format_bytes(clean_sum.bytes_reclaimed),
                    clean_sum.errors
                ))
                .size(13)
                .color(fg),
                space::horizontal(),
            ]
            .spacing(10)
            .align_y(Alignment::Center);
            if clean_sum.errors > 0 {
                banner_row = banner_row.push(
                    button(
                        text("View Logs")
                            .size(12)
                            .font(theme::FONT_SANS_SEMIBOLD)
                            .color(fg),
                    )
                    .padding([2, 6])
                    .style(theme::link_text_button)
                    .on_press(Message::Navigate(NavPage::ExecutionLogs)),
                );
            }
            banner_row = banner_row.push(
                button(
                    text("Dismiss")
                        .size(12)
                        .font(theme::FONT_SANS_SEMIBOLD)
                        .color(fg),
                )
                .padding([2, 6])
                .style(theme::link_text_button)
                .on_press(Message::DismissBanner),
            );
            hero_section = hero_section.push(
                container(banner_row)
                    .padding([8, 14])
                    .style(move |_| theme::banner_style(fg, bg, border)),
            );
        }
    }

    let grid_section: Element<'_, Message> = if app.selection.is_empty() {
        let empty_msg = if app.phase == AppPhase::Scanning {
            "Running smart scan to inspect system storage..."
        } else {
            "No scan results loaded. Click Rescan to inspect active cleaner modules."
        };
        container(text(empty_msg).size(14).color(theme::ON_SURFACE_VARIANT))
            .padding(24)
            .width(Fill)
            .align_x(Alignment::Center)
            .style(theme::card_style)
            .into()
    } else {
        let max_module_bytes = app
            .selection
            .reports()
            .iter()
            .filter(|r| r.available)
            .map(|r| r.total_bytes())
            .max()
            .unwrap_or(0);

        responsive(move |size| {
            let cols = if size.width >= 960.0 {
                4
            } else if size.width >= 680.0 {
                3
            } else if size.width >= 440.0 {
                2
            } else {
                1
            };

            let reports = app.selection.reports();
            let mut rows_col = column![].spacing(16).width(Fill);
            for chunk in reports.chunks(cols) {
                let mut r = row![].spacing(16).width(Fill);
                for report in chunk {
                    r = r.push(module_card(app, report, max_module_bytes));
                }
                for _ in chunk.len()..cols {
                    r = r.push(space::horizontal().width(FillPortion(1)));
                }
                rows_col = rows_col.push(r);
            }
            rows_col.into()
        })
        .into()
    };

    let main_scroll = scrollable(
        container(column![hero_section, grid_section].spacing(24).width(Fill))
            .padding(24)
            .width(Fill),
    )
    .width(Fill)
    .height(Fill);

    column![top_bar, main_scroll]
        .width(Fill)
        .height(Fill)
        .into()
}
