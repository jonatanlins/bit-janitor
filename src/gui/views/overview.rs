use crate::core::command::HostPlatform;
use crate::core::format::format_bytes;
use crate::core::sys::primary_disk_label;
use crate::core::types::{ModuleCategory, RiskLevel};
use crate::gui::app::{App, AppPhase, Message, NavPage};
use crate::gui::theme;
use iced::widget::{
    button, checkbox, column, container, progress_bar, row, scrollable, space, text,
};
use iced::{Alignment, Element, Fill};

pub fn category_badge<'a>(category: ModuleCategory) -> Element<'a, Message> {
    container(
        text(category.label())
            .size(11)
            .color(theme::CATEGORY_BADGE_FG),
    )
    .padding([3, 8])
    .style(|_| {
        theme::badge_container_style(
            theme::CATEGORY_BADGE_FG,
            theme::CATEGORY_BADGE_BG,
            theme::CATEGORY_BADGE_BORDER,
        )
    })
    .into()
}

pub fn risk_badge<'a>(risk: RiskLevel) -> Element<'a, Message> {
    let (fg, bg, border) = theme::risk_colors(risk);
    container(text(risk.to_string()).size(11).color(fg))
        .padding([3, 8])
        .style(move |_| theme::badge_container_style(fg, bg, border))
        .into()
}

pub fn privilege_badge<'a>() -> Element<'a, Message> {
    container(
        text(crate::gui::copy::privilege_badge(HostPlatform::current()))
            .size(11)
            .color(theme::ACCENT_BLUE),
    )
    .padding([3, 8])
    .style(|_| {
        theme::badge_container_style(
            theme::ACCENT_BLUE,
            theme::ACCENT_BLUE_TINT,
            theme::ACCENT_BLUE,
        )
    })
    .into()
}

pub fn view(app: &App) -> Element<'_, Message> {
    let busy = app.is_busy();
    let summary = app.selection.summary();
    let total_bytes = summary.total_reclaimable_bytes;
    let selected_bytes = summary.selected_bytes;
    let selected_count = summary.selected_item_count;

    let scan_label = if app.phase == AppPhase::Scanning {
        "Scanning..."
    } else {
        "Smart Scan"
    };
    let clean_label = if app.phase == AppPhase::Cleaning {
        "Cleaning..."
    } else if app.dry_run_mode {
        "Preview Clean"
    } else {
        "Clean Selected"
    };

    let mut scan_btn = button(text(scan_label).size(14))
        .padding([10, 18])
        .style(theme::secondary_button);
    if !busy {
        scan_btn = scan_btn.on_press(Message::StartScan);
    }

    let mut clean_btn = button(text(clean_label).size(14))
        .padding([10, 18])
        .style(theme::primary_button);
    if !busy && selected_count > 0 {
        clean_btn = clean_btn.on_press(Message::OpenCleanModal);
    }

    let disk_section: Element<'_, Message> = if let Some(du) = app.disk_usage {
        column![
            row![
                text(primary_disk_label()).size(12).color(theme::TEXT_MUTED),
                space::horizontal(),
                text(format!(
                    "{} used / {} ({:.1}% — {} free)",
                    format_bytes(du.used_bytes),
                    format_bytes(du.total_bytes),
                    du.used_percent(),
                    format_bytes(du.available_bytes)
                ))
                .size(12)
                .color(theme::TEXT_MUTED),
            ]
            .width(Fill),
            progress_bar(0.0..=100.0, du.used_percent())
                .girth(10)
                .style(theme::disk_bar_style),
        ]
        .spacing(6)
        .into()
    } else {
        text("System disk usage unavailable")
            .size(12)
            .color(theme::TEXT_MUTED)
            .into()
    };

    let mut hero_col = column![
        row![
            column![
                text("Reclaimable Space").size(13).color(theme::TEXT_MUTED),
                text(format!("~{}", format_bytes(total_bytes)))
                    .size(30)
                    .color(theme::TEXT_PRIMARY),
                text(format!(
                    "Selected: ~{} across {} item(s){}",
                    format_bytes(selected_bytes),
                    selected_count,
                    if summary.requires_root {
                        crate::gui::copy::privilege_required_suffix(HostPlatform::current())
                    } else {
                        ""
                    }
                ))
                .size(13)
                .color(theme::TEXT_MUTED),
            ]
            .spacing(4),
            space::horizontal(),
            row![scan_btn, clean_btn]
                .spacing(10)
                .align_y(Alignment::Center),
        ]
        .align_y(Alignment::Center)
        .width(Fill),
        disk_section,
        text(&app.status_message).size(12).color(theme::ACCENT_BLUE),
    ]
    .spacing(12);

    if let Some(summary) = &app.last_clean_summary {
        let banner_text = if summary.dry_run {
            format!(
                "Last Dry-Run: ~{} would be reclaimed.",
                format_bytes(summary.bytes_reclaimed)
            )
        } else {
            format!(
                "Last Clean: ~{} reclaimed ({} error(s)).",
                format_bytes(summary.bytes_reclaimed),
                summary.errors
            )
        };
        hero_col = hero_col.push(
            container(text(banner_text).size(12).color(theme::RISK_SAFE_FG))
                .padding([6, 10])
                .style(|_| {
                    theme::badge_container_style(
                        theme::RISK_SAFE_FG,
                        theme::RISK_SAFE_BG,
                        theme::RISK_SAFE_BORDER,
                    )
                }),
        );
    }

    let hero_card = container(hero_col)
        .padding(18)
        .width(Fill)
        .style(theme::card_style);

    let mut cards = column![].spacing(12);
    if app.selection.is_empty() {
        cards = cards.push(
            container(
                text("Running scan or click Smart Scan to inspect system storage...")
                    .size(14)
                    .color(theme::TEXT_MUTED),
            )
            .padding(20)
            .width(Fill)
            .style(theme::card_style),
        );
    } else {
        for report in app.selection.reports() {
            let mod_summary = app.selection.module_summary(&report.module_id);
            let selected_in_mod = mod_summary.as_ref().map_or(0, |m| m.selected_count);
            let total_in_mod = report.items.len();
            let category_checked = selected_in_mod > 0;
            let selected_mod_bytes = mod_summary.as_ref().map_or(0, |m| m.selected_bytes);
            let mod_requires_root = mod_summary.as_ref().is_some_and(|m| m.requires_root);
            let mod_has_estimated = mod_summary.as_ref().is_some_and(|m| m.has_estimated);
            let mod_id_for_toggle = report.module_id.clone();
            let mod_id_for_inspect = report.module_id.clone();

            let mut toggle = checkbox(category_checked);
            if !busy && report.available && total_in_mod > 0 {
                toggle = toggle
                    .on_toggle(move |val| Message::ToggleCategory(mod_id_for_toggle.clone(), val));
            }

            let mut badges = row![
                category_badge(report.category),
                risk_badge(report.risk_level)
            ]
            .spacing(6);
            if mod_requires_root {
                badges = badges.push(privilege_badge());
            }

            let status_sub = if !report.available {
                report
                    .unavailable_reason
                    .clone()
                    .unwrap_or_else(|| "Unavailable".to_string())
            } else if total_in_mod == 0 {
                "Clean — nothing to remove".to_string()
            } else {
                format!("{selected_in_mod}/{total_in_mod} item(s) selected")
            };

            let size_text = if !report.available {
                "N/A".to_string()
            } else if mod_has_estimated && selected_mod_bytes > 0 {
                format!("~{}", format_bytes(selected_mod_bytes))
            } else {
                format_bytes(selected_mod_bytes)
            };

            let inspect_btn = button(text("Inspect").size(13))
                .padding([7, 14])
                .style(theme::secondary_button)
                .on_press(Message::Navigate(NavPage::Category(mod_id_for_inspect)));

            let card = container(
                row![
                    toggle,
                    column![
                        row![
                            text(&report.module_name)
                                .size(15)
                                .color(theme::TEXT_PRIMARY),
                            badges,
                        ]
                        .spacing(8)
                        .align_y(Alignment::Center),
                        text(&report.module_description)
                            .size(12)
                            .color(theme::TEXT_MUTED),
                        text(status_sub).size(12).color(if report.available {
                            theme::ACCENT_BLUE
                        } else {
                            theme::TEXT_MUTED
                        }),
                    ]
                    .spacing(4)
                    .width(Fill),
                    column![
                        text(size_text).size(16).color(theme::TEXT_PRIMARY),
                        inspect_btn,
                    ]
                    .spacing(6)
                    .align_x(Alignment::End),
                ]
                .spacing(14)
                .align_y(Alignment::Center)
                .width(Fill),
            )
            .padding(16)
            .width(Fill)
            .style(theme::card_style);

            cards = cards.push(card);
        }
    }

    column![hero_card, scrollable(cards).height(Fill)]
        .spacing(16)
        .width(Fill)
        .height(Fill)
        .into()
}
