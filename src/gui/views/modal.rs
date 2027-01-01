use super::components::BannerTone;
use crate::core::command::HostPlatform;
use crate::core::format::format_bytes;
use crate::core::selection::{CleanTier, CleanupSelection, SelectionSummary};
use crate::gui::state::{App, Message};
use crate::gui::{icons, theme};
use iced::widget::{button, column, container, row, rule, space, text};
use iced::{Alignment, Element, Fill, Theme};

fn modal_notice_banner<'a>(
    icon_bytes: &'static [u8],
    message: impl Into<String>,
    tone: BannerTone,
) -> Element<'a, Message> {
    container(
        row![
            icons::icon(icon_bytes, 18.0, tone.fg),
            text(message.into()).size(15).color(tone.fg),
        ]
        .spacing(10)
        .align_y(Alignment::Start),
    )
    .padding([12, 16])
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

fn breakdown_scroll<'a>(app: &'a App, selection: &'a CleanupSelection) -> Element<'a, Message> {
    let mut breakdown = column![];
    for category in selection.selected_module_summaries() {
        let noun = if category.selected_count == 1 {
            "item"
        } else {
            "items"
        };
        let size = if category.selected_bytes == 0 && category.has_estimated {
            "Auto".to_string()
        } else {
            format_bytes(category.selected_bytes)
        };
        breakdown = breakdown.push(rule::horizontal(1)).push(
            row![
                icons::icon(
                    icons::module_icon(&category.module_id),
                    20.0,
                    theme::ON_SURFACE
                ),
                text(app.module_short_name(&category.module_id).to_string())
                    .size(15)
                    .font(theme::FONT_SANS_SEMIBOLD),
                text(format!("{} {noun}", category.selected_count))
                    .size(15)
                    .color(theme::ON_SURFACE_VARIANT),
                space::horizontal(),
                text(size).size(15).font(theme::FONT_SANS_SEMIBOLD),
            ]
            .spacing(14)
            .padding([13, 0])
            .align_y(Alignment::Center),
        );
    }

    container(crate::gui::views::components::scroll_list(breakdown).width(Fill))
        .max_height(260.0)
        .width(Fill)
        .into()
}

fn dialog_button<'a>(
    label: &'static str,
    style: fn(&Theme, button::Status) -> button::Style,
    message: Message,
) -> Element<'a, Message> {
    button(container(text(label).size(16).font(theme::FONT_SANS_SEMIBOLD)).center(Fill))
        .width(Fill)
        .height(54)
        .style(style)
        .on_press(message)
        .into()
}

fn dialog<'a>(
    title: String,
    subtitle: &'static str,
    body: Element<'a, Message>,
    actions: [Element<'a, Message>; 2],
) -> Element<'a, Message> {
    let [dismiss, confirm] = actions;
    container(
        column![
            column![
                text(title).size(28).font(theme::FONT_SANS_SEMIBOLD),
                text(subtitle).size(16).color(theme::ON_SURFACE_VARIANT),
            ]
            .spacing(6),
            body,
            row![dismiss, confirm].spacing(10),
        ]
        .spacing(20),
    )
    .width(540)
    .padding(30)
    .style(theme::modal_card_style)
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

pub fn view(app: &App, tier: CleanTier) -> Element<'_, Message> {
    let selection = app.selection.get(tier);
    let summary = selection.summary();
    let confirm_style = if summary.has_caution {
        theme::danger_button
    } else {
        theme::primary_button
    };
    let title = if summary.selected_bytes == 0 {
        "Clean selected items?".to_string()
    } else {
        format!("Clean {}?", format_bytes(summary.selected_bytes))
    };
    dialog(
        title,
        "This cannot be undone.",
        column![breakdown_scroll(app, selection), cleanup_notices(&summary)]
            .spacing(14)
            .into(),
        [
            dialog_button("Cancel", theme::secondary_button, Message::CancelCleanModal),
            dialog_button("Clean now", confirm_style, Message::ConfirmClean),
        ],
    )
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
    dialog(
        title.to_string(),
        subtitle,
        notice,
        [
            dialog_button(
                "Keep waiting",
                theme::secondary_button,
                Message::DismissCloseModal,
            ),
            dialog_button("Close anyway", theme::danger_button, Message::ForceClose),
        ],
    )
}
