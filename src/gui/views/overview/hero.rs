use crate::core::command::HostPlatform;
use crate::core::format::format_bytes;
use crate::core::selection::SelectionSummary;
use crate::gui::state::{App, AppPhase, CleanSummary, Message, NavPage};
use crate::gui::views::components::{BannerTone, clean_summary_tone};
use crate::gui::widgets::ring;
use crate::gui::{icons, theme};
use iced::widget::{button, column, container, row, space, stack, text};
use iced::{Alignment, Color, Element, Fill};

fn hero_labels(app: &App, summary: &SelectionSummary) -> (String, &'static str) {
    match app.phase {
        AppPhase::Scanning => ("Scanning...".to_string(), "SCANNING SYSTEM"),
        AppPhase::Cleaning => ("Cleaning...".to_string(), "CLEANING TARGETS"),
        AppPhase::Idle => {
            if app.selection.is_empty() {
                ("Ready".to_string(), "SMART SCAN")
            } else if summary.selected_item_count > 0 {
                (
                    format!("~{}", format_bytes(summary.selected_bytes)),
                    "CLEAN SELECTED",
                )
            } else {
                ("0 B".to_string(), "SELECT MODULES")
            }
        }
    }
}

fn hero_button<'a>(app: &'a App, summary: &SelectionSummary) -> Element<'a, Message> {
    let busy = app.is_busy();
    let selected_count = summary.selected_item_count;
    let (primary_text, cta_text) = hero_labels(app, summary);

    let overlay = container(
        column![
            text(primary_text)
                .size(if busy { 24 } else { 32 })
                .font(theme::FONT_SANS_BOLD)
                .color(theme::ON_SURFACE),
            text(cta_text)
                .size(12)
                .font(theme::FONT_SANS_SEMIBOLD)
                .color(if selected_count > 0 || busy {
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

    let visual = stack![
        ring::hero_ring(busy, selected_count > 0, app.anim_phase, 256.0),
        overlay,
    ];

    let mut btn = button(visual)
        .width(256)
        .height(256)
        .padding(0)
        .style(theme::hero_ring_button);

    if !busy {
        if selected_count > 0 {
            btn = btn.on_press(Message::OpenCleanModal);
        } else if app.selection.is_empty() {
            btn = btn.on_press(Message::StartScan);
        }
    }
    btn.into()
}

fn hero_subtitle(app: &App, summary: &SelectionSummary) -> String {
    if app.is_busy() {
        app.status_message.clone()
    } else if app.selection.is_empty() {
        "No scan results loaded. Click Smart Scan or Rescan to inspect.".to_string()
    } else {
        let suffix = if summary.requires_root {
            crate::gui::copy::privilege_required_suffix(HostPlatform::current())
        } else {
            ""
        };
        format!("Selected: {} item(s){suffix}", summary.selected_item_count)
    }
}

fn link_action<'a>(label: &'static str, fg: Color, message: Message) -> Element<'a, Message> {
    button(
        text(label)
            .size(12)
            .font(theme::FONT_SANS_SEMIBOLD)
            .color(fg),
    )
    .padding([2, 6])
    .style(theme::link_text_button)
    .on_press(message)
    .into()
}

fn error_banner(err: &str) -> Element<'_, Message> {
    let tone = BannerTone::error();
    container(
        row![
            icons::icon(icons::WARNING, 16.0, tone.fg),
            text(err).size(13).color(tone.fg),
            space::horizontal(),
            link_action(
                "View Logs",
                tone.fg,
                Message::Navigate(NavPage::ExecutionLogs)
            ),
            link_action("Dismiss", tone.fg, Message::DismissBanner),
        ]
        .spacing(10)
        .align_y(Alignment::Center),
    )
    .padding([8, 14])
    .style(tone.style())
    .into()
}

fn last_clean_banner(clean_sum: &CleanSummary) -> Element<'_, Message> {
    let (tone, svg_bytes) = clean_summary_tone(clean_sum.errors);
    let mut banner_row = row![
        icons::icon(svg_bytes, 16.0, tone.fg),
        text(format!(
            "Last Clean: ~{} reclaimed ({} error(s))",
            format_bytes(clean_sum.bytes_reclaimed),
            clean_sum.errors
        ))
        .size(13)
        .color(tone.fg),
        space::horizontal(),
    ]
    .spacing(10)
    .align_y(Alignment::Center);

    if clean_sum.errors > 0 {
        banner_row = banner_row.push(link_action(
            "View Logs",
            tone.fg,
            Message::Navigate(NavPage::ExecutionLogs),
        ));
    }
    banner_row = banner_row.push(link_action("Dismiss", tone.fg, Message::DismissBanner));

    container(banner_row)
        .padding([8, 14])
        .style(tone.style())
        .into()
}

pub(super) fn hero_section(app: &App) -> Element<'_, Message> {
    let summary = app.selection.summary();
    let mut section = column![
        hero_button(app, &summary),
        text(hero_subtitle(app, &summary))
            .size(12)
            .font(theme::FONT_MONO)
            .color(theme::ON_SURFACE_VARIANT),
    ]
    .spacing(10)
    .align_x(Alignment::Center)
    .width(Fill);

    if !app.banner_dismissed {
        if let Some(err) = &app.last_error {
            section = section.push(error_banner(err));
        } else if let Some(clean_sum) = &app.last_clean_summary {
            section = section.push(last_clean_banner(clean_sum));
        }
    }

    section.into()
}
