use crate::core::command::HostPlatform;
use crate::core::format::format_bytes;
use crate::gui::state::{App, Message};
use crate::gui::{icons, theme};
use iced::widget::{button, column, container, row, rule, scrollable, space, text};
use iced::{Alignment, Element, Fill};

pub fn view(app: &App) -> Element<'_, Message> {
    let summary = app.selection.summary();
    let total_bytes = summary.selected_bytes;
    let total_items = summary.selected_item_count;
    let needs_root = summary.requires_root;
    let has_caution = summary.has_caution;

    let mut breakdown = column![].spacing(8);
    for mod_summary in app.selection.selected_module_summaries() {
        let item_noun = if mod_summary.selected_count == 1 {
            "item"
        } else {
            "items"
        };
        breakdown = breakdown.push(
            row![
                text(format!(
                    "{} ({} {item_noun})",
                    mod_summary.module_name, mod_summary.selected_count
                ))
                .size(14)
                .color(theme::ON_SURFACE),
                space::horizontal(),
                text(format!("~{}", format_bytes(mod_summary.selected_bytes)))
                    .size(13)
                    .font(theme::FONT_MONO_MEDIUM)
                    .color(theme::PRIMARY),
            ]
            .align_y(Alignment::Center)
            .width(Fill),
        );
    }

    let breakdown_scroll = container(scrollable(breakdown).width(Fill))
        .max_height(220.0)
        .width(Fill);

    let mut notices = column![].spacing(8);

    if needs_root {
        notices = notices.push(
            container(
                row![
                    icons::icon(icons::ADMIN_SHIELD, 18.0, theme::ON_TERTIARY_CONTAINER),
                    text(crate::gui::copy::privilege_modal_notice(
                        HostPlatform::current(),
                    ))
                    .size(13)
                    .color(theme::ON_TERTIARY_CONTAINER),
                ]
                .spacing(10)
                .align_y(Alignment::Start),
            )
            .padding(10)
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
            container(
                row![
                    icons::icon(icons::WARNING, 18.0, theme::ON_ERROR_CONTAINER),
                    text(caution_copy).size(13).color(theme::ON_ERROR_CONTAINER),
                ]
                .spacing(10)
                .align_y(Alignment::Start),
            )
            .padding(10)
            .width(Fill)
            .style(|_| {
                theme::banner_style(
                    theme::ON_ERROR_CONTAINER,
                    theme::ERROR_CONTAINER,
                    theme::with_alpha(theme::ERROR, 0.35),
                )
            }),
        );
    }

    let confirm_btn = button(text("Clean Now").size(13).font(theme::FONT_SANS_SEMIBOLD))
        .padding([8, 18])
        .style(theme::danger_button)
        .on_press(Message::ConfirmClean);

    let cancel_btn = button(text("Cancel").size(13).font(theme::FONT_SANS_SEMIBOLD))
        .padding([8, 18])
        .style(theme::secondary_button)
        .on_press(Message::CancelCleanModal);

    container(
        column![
            column![
                text("Confirm Cleanup")
                    .size(20)
                    .font(theme::FONT_SANS_SEMIBOLD)
                    .color(theme::ON_SURFACE),
                text(format!(
                    "{total_items} item(s) selected · ~{} estimated space to free",
                    format_bytes(total_bytes)
                ))
                .size(13)
                .color(theme::ON_SURFACE_VARIANT),
            ]
            .spacing(4),
            rule::horizontal(1),
            breakdown_scroll,
            notices,
            row![space::horizontal(), cancel_btn, confirm_btn]
                .spacing(10)
                .align_y(Alignment::Center)
                .width(Fill),
        ]
        .spacing(16),
    )
    .width(520)
    .padding(24)
    .style(theme::modal_card_style)
    .into()
}

pub fn close_during_clean_view(_app: &App) -> Element<'_, Message> {
    let notice = container(
        row![
            icons::icon(icons::WARNING, 18.0, theme::ON_TERTIARY_CONTAINER),
            text(
                "Active privileged or filesystem cleanup operations will not be cancelled and may finish in the background or leave caches partially cleared."
            )
            .size(13)
            .color(theme::ON_TERTIARY_CONTAINER),
        ]
        .spacing(10)
        .align_y(Alignment::Start),
    )
    .padding(10)
    .width(Fill)
    .style(|_| {
        theme::banner_style(
            theme::ON_TERTIARY_CONTAINER,
            theme::TERTIARY_CONTAINER,
            theme::with_alpha(theme::TERTIARY, 0.35),
        )
    });

    let keep_btn = button(
        text("Keep Waiting")
            .size(13)
            .font(theme::FONT_SANS_SEMIBOLD),
    )
    .padding([8, 18])
    .style(theme::secondary_button)
    .on_press(Message::DismissCloseModal);

    let force_btn = button(
        text("Close Anyway")
            .size(13)
            .font(theme::FONT_SANS_SEMIBOLD),
    )
    .padding([8, 18])
    .style(theme::danger_button)
    .on_press(Message::ForceClose);

    container(
        column![
            column![
                text("Cleanup in Progress")
                    .size(20)
                    .font(theme::FONT_SANS_SEMIBOLD)
                    .color(theme::ON_SURFACE),
                text("Closing now will not cancel active cleanup tasks.")
                    .size(13)
                    .color(theme::ON_SURFACE_VARIANT),
            ]
            .spacing(4),
            rule::horizontal(1),
            notice,
            row![space::horizontal(), keep_btn, force_btn]
                .spacing(10)
                .align_y(Alignment::Center)
                .width(Fill),
        ]
        .spacing(16),
    )
    .width(480)
    .padding(24)
    .style(theme::modal_card_style)
    .into()
}
