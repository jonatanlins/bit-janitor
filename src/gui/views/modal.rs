use super::components::BannerTone;
use crate::core::command::HostPlatform;
use crate::core::format::format_bytes;
use crate::core::selection::SelectionSummary;
use crate::gui::state::{App, Message};
use crate::gui::{icons, theme};
use iced::widget::{button, column, container, row, rule, scrollable, space, text};
use iced::{Alignment, Element, Fill};

fn modal_notice_banner<'a>(
    icon_bytes: &'static [u8],
    message: impl Into<String>,
    tone: BannerTone,
) -> Element<'a, Message> {
    container(
        row![
            icons::icon(icon_bytes, 18.0, tone.fg),
            text(message.into()).size(13).color(tone.fg),
        ]
        .spacing(10)
        .align_y(Alignment::Start),
    )
    .padding(10)
    .width(Fill)
    .style(tone.style())
    .into()
}

fn caution_notice_text(caution_titles: &[String]) -> String {
    let preview_items: Vec<&str> = caution_titles.iter().take(3).map(String::as_str).collect();
    let extra = caution_titles.len().saturating_sub(3);
    if preview_items.is_empty() {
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
    }
}

fn breakdown_scroll(app: &App) -> Element<'_, Message> {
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

    container(scrollable(breakdown).width(Fill))
        .max_height(220.0)
        .width(Fill)
        .into()
}

fn cleanup_notices<'a>(summary: &SelectionSummary) -> Element<'a, Message> {
    let mut notices = column![].spacing(8);
    if summary.requires_root {
        notices = notices.push(modal_notice_banner(
            icons::ADMIN_SHIELD,
            crate::gui::copy::privilege_modal_notice(HostPlatform::current()),
            BannerTone::warning(),
        ));
    }
    if summary.has_caution {
        notices = notices.push(modal_notice_banner(
            icons::WARNING,
            caution_notice_text(&summary.caution_titles),
            BannerTone::error(),
        ));
    }
    notices.into()
}

pub fn view(app: &App) -> Element<'_, Message> {
    let summary = app.selection.summary();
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
                    "{} item(s) selected · ~{} estimated space to free",
                    summary.selected_item_count,
                    format_bytes(summary.selected_bytes)
                ))
                .size(13)
                .color(theme::ON_SURFACE_VARIANT),
            ]
            .spacing(4),
            rule::horizontal(1),
            breakdown_scroll(app),
            cleanup_notices(&summary),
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

pub fn close_during_clean_view<'a>(is_saving_schedule_only: bool) -> Element<'a, Message> {
    let (title, subtitle, notice_text) = if is_saving_schedule_only {
        (
            "Saving Schedule Changes",
            "BitJanitor will close automatically once your schedule edits finish saving.",
            "Closing now may drop queued schedule edits or leave the OS scheduler out of sync with schedule.json.",
        )
    } else {
        (
            "Cleanup in Progress",
            "Closing now will not cancel active cleanup tasks.",
            "Active privileged or filesystem cleanup operations will not be cancelled and may finish in the background or leave caches partially cleared.",
        )
    };
    let notice = modal_notice_banner(icons::WARNING, notice_text, BannerTone::warning());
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
                text(title)
                    .size(20)
                    .font(theme::FONT_SANS_SEMIBOLD)
                    .color(theme::ON_SURFACE),
                text(subtitle).size(13).color(theme::ON_SURFACE_VARIANT),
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
