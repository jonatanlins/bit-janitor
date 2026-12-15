use crate::core::command::HostPlatform;
use crate::core::format::format_bytes;
use crate::gui::app::{App, Message};
use crate::gui::theme;
use iced::widget::{button, column, container, row, rule, space, text};
use iced::{Alignment, Element, Fill};

pub fn view(app: &App) -> Element<'_, Message> {
    let summary = app.selection.summary();
    let total_bytes = summary.selected_bytes;
    let total_items = summary.selected_item_count;
    let needs_root = summary.requires_root;
    let has_caution = summary.has_caution;

    let title = if app.dry_run_mode {
        "Confirm Dry-Run Preview"
    } else {
        "Confirm Cleanup"
    };

    let mut breakdown = column![].spacing(6);
    for mod_summary in app.selection.selected_module_summaries() {
        breakdown = breakdown.push(
            row![
                text(format!(
                    "{} ({} item(s))",
                    mod_summary.module_name, mod_summary.selected_count
                ))
                .size(13)
                .color(theme::TEXT_PRIMARY),
                space::horizontal(),
                text(format!("~{}", format_bytes(mod_summary.selected_bytes)))
                    .size(13)
                    .color(theme::ACCENT_BLUE),
            ]
            .width(Fill),
        );
    }

    let mut notices = column![].spacing(8);

    if app.dry_run_mode {
        notices = notices.push(
            container(
                text("Dry-Run mode is enabled: no files will be deleted and no privilege escalation prompt will occur.")
                    .size(12)
                    .color(theme::RISK_SAFE_FG),
            )
            .padding(10)
            .width(Fill)
            .style(|_| {
                theme::badge_container_style(
                    theme::RISK_SAFE_FG,
                    theme::RISK_SAFE_BG,
                    theme::RISK_SAFE_BORDER,
                )
            }),
        );
    } else if needs_root {
        notices = notices.push(
            container(
                text(crate::gui::copy::privilege_modal_notice(
                    HostPlatform::current(),
                ))
                .size(12)
                .color(theme::RISK_MODERATE_FG),
            )
            .padding(10)
            .width(Fill)
            .style(|_| {
                theme::badge_container_style(
                    theme::RISK_MODERATE_FG,
                    theme::RISK_MODERATE_BG,
                    theme::RISK_MODERATE_BORDER,
                )
            }),
        );
    }

    if has_caution {
        let caution_titles = &summary.caution_titles;
        let preview_items: Vec<&str> = caution_titles.iter().take(3).map(String::as_str).collect();
        let extra = caution_titles.len().saturating_sub(3);
        let caution_copy = if preview_items.is_empty() {
            "Caution: One or more Caution-level items are selected and cannot be recovered once removed."
                .to_string()
        } else if extra > 0 {
            format!(
                "Caution: Caution-level items selected ({}, +{extra} more). Review carefully before confirming.",
                preview_items.join(", ")
            )
        } else {
            format!(
                "Caution: Caution-level items selected ({}). Review carefully before confirming.",
                preview_items.join(", ")
            )
        };

        notices = notices.push(
            container(text(caution_copy).size(12).color(theme::RISK_CAUTION_FG))
                .padding(10)
                .width(Fill)
                .style(|_| {
                    theme::badge_container_style(
                        theme::RISK_CAUTION_FG,
                        theme::RISK_CAUTION_BG,
                        theme::RISK_CAUTION_BORDER,
                    )
                }),
        );
    }

    let confirm_text = if app.dry_run_mode {
        "Run Dry-Run"
    } else {
        "Clean Now"
    };

    let confirm_btn = button(text(confirm_text).size(14))
        .padding([9, 18])
        .style(if app.dry_run_mode {
            theme::primary_button
        } else {
            theme::danger_button
        })
        .on_press(Message::ConfirmClean);

    let cancel_btn = button(text("Cancel").size(14))
        .padding([9, 18])
        .style(theme::secondary_button)
        .on_press(Message::CancelCleanModal);

    container(
        column![
            text(title).size(20).color(theme::TEXT_PRIMARY),
            text(format!(
                "{total_items} item(s) selected · ~{} estimated space to free",
                format_bytes(total_bytes)
            ))
            .size(13)
            .color(theme::TEXT_MUTED),
            rule::horizontal(1),
            breakdown,
            notices,
            row![space::horizontal(), cancel_btn, confirm_btn]
                .spacing(10)
                .align_y(Alignment::Center)
                .width(Fill),
        ]
        .spacing(14),
    )
    .width(520)
    .padding(22)
    .style(theme::modal_card_style)
    .into()
}
