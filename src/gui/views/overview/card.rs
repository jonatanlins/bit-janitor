use crate::core::format::format_bytes;
use crate::core::types::{RiskLevel, ScanReport};
use crate::gui::state::{App, Message, NavPage};
use crate::gui::views::components::{privilege_badge, risk_badge};
use crate::gui::widgets::ring;
use crate::gui::{icons, theme};
use iced::widget::{button, column, container, row, rule, space, stack, text};
use iced::{Alignment, Color, Element, Fill, FillPortion};

struct CardMetrics {
    selected_in_mod: usize,
    total_in_mod: usize,
    category_checked: bool,
    selected_mod_bytes: u64,
    total_mod_bytes: u64,
    has_estimated: bool,
    dimmed: bool,
}

impl CardMetrics {
    fn for_report(app: &App, report: &ScanReport) -> Self {
        let mod_summary = app.selection.module_summary(&report.module_id);
        let selected_in_mod = mod_summary.as_ref().map_or(0, |m| m.selected_count);
        let total_in_mod = report.items.len();
        Self {
            selected_in_mod,
            total_in_mod,
            category_checked: selected_in_mod > 0,
            selected_mod_bytes: mod_summary.as_ref().map_or(0, |m| m.selected_bytes),
            total_mod_bytes: report.total_bytes(),
            has_estimated: mod_summary.as_ref().is_some_and(|m| m.has_estimated),
            dimmed: !report.available || total_in_mod == 0,
        }
    }

    fn gauge_ratio(&self, max_module_bytes: u64) -> f32 {
        if self.dimmed {
            0.0
        } else if self.total_mod_bytes == 0 || max_module_bytes == 0 {
            if self.has_estimated { 0.12 } else { 0.0 }
        } else {
            (self.total_mod_bytes as f32 / max_module_bytes as f32).clamp(0.12, 1.0)
        }
    }

    fn size_label(&self, available: bool) -> String {
        let display_bytes = if self.selected_in_mod > 0 {
            self.selected_mod_bytes
        } else {
            self.total_mod_bytes
        };
        if !available {
            "N/A".to_string()
        } else if display_bytes == 0 && self.has_estimated && self.total_in_mod > 0 {
            "Auto".to_string()
        } else if self.has_estimated && display_bytes > 0 {
            format!("~{}", format_bytes(display_bytes))
        } else {
            format_bytes(display_bytes)
        }
    }

    fn footer_label(&self, available: bool) -> String {
        if !available {
            "Unavailable".to_string()
        } else if self.total_in_mod == 0 {
            "Clean".to_string()
        } else {
            format!("{}/{} selected", self.selected_in_mod, self.total_in_mod)
        }
    }
}

fn card_top_row<'a>(
    app: &'a App,
    report: &'a ScanReport,
    metrics: &CardMetrics,
) -> Element<'a, Message> {
    let check_disabled = app.is_busy() || metrics.dimmed;
    let non_caution_count = report
        .items
        .iter()
        .filter(|i| i.risk_level != RiskLevel::Caution)
        .count();
    let check_icon: Element<'a, Message> = if metrics.category_checked {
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
        metrics.category_checked,
        check_disabled,
    ));

    if !check_disabled {
        let mod_id = report.module_id.clone();
        toggle_btn = if !metrics.category_checked && non_caution_count == 0 {
            toggle_btn.on_press(Message::Navigate(NavPage::ModuleDetail(mod_id)))
        } else {
            toggle_btn.on_press(Message::ToggleCategory(mod_id, !metrics.category_checked))
        };
    }

    let mut badges = row![risk_badge(report.risk_level)].spacing(6);
    if report.requires_root {
        badges = badges.push(privilege_badge());
    }

    row![toggle_btn, space::horizontal(), badges]
        .align_y(Alignment::Center)
        .width(Fill)
        .into()
}

fn card_center_block<'a>(
    app: &'a App,
    report: &'a ScanReport,
    metrics: &CardMetrics,
    max_module_bytes: u64,
) -> Element<'a, Message> {
    let accent: Color = if metrics.dimmed {
        theme::ON_SURFACE_VARIANT
    } else {
        theme::risk_accent_color(report.risk_level)
    };
    let track_color = if metrics.dimmed {
        theme::OUTLINE
    } else {
        theme::OUTLINE_VARIANT
    };

    let gauge = stack![
        ring::module_gauge(
            metrics.gauge_ratio(max_module_bytes),
            accent,
            track_color,
            64.0
        ),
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

    column![
        gauge,
        column![
            text(app.module_short_name(&report.module_id))
                .size(13)
                .font(theme::FONT_SANS_SEMIBOLD)
                .color(theme::ON_SURFACE),
            text(metrics.size_label(report.available))
                .size(13)
                .font(theme::FONT_MONO_MEDIUM)
                .color(accent),
        ]
        .spacing(2)
        .align_x(Alignment::Center),
    ]
    .spacing(8)
    .align_x(Alignment::Center)
    .width(Fill)
    .into()
}

fn card_footer_row<'a>(report: &'a ScanReport, metrics: &CardMetrics) -> Element<'a, Message> {
    row![
        text(metrics.footer_label(report.available))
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
    .width(Fill)
    .into()
}

pub(super) fn module_card<'a>(
    app: &'a App,
    report: &'a ScanReport,
    max_module_bytes: u64,
) -> Element<'a, Message> {
    let metrics = CardMetrics::for_report(app, report);
    let inspect_area = button(
        column![
            card_center_block(app, report, &metrics, max_module_bytes),
            space::vertical(),
            rule::horizontal(1),
            card_footer_row(report, &metrics),
        ]
        .spacing(8)
        .width(Fill)
        .height(Fill),
    )
    .padding(0)
    .width(Fill)
    .height(Fill)
    .style(theme::transparent_card_button)
    .on_press(Message::Navigate(NavPage::ModuleDetail(
        report.module_id.clone(),
    )));

    container(
        column![card_top_row(app, report, &metrics), inspect_area]
            .spacing(10)
            .height(Fill),
    )
    .padding(14)
    .width(FillPortion(1))
    .height(218)
    .style(theme::module_card_style(
        metrics.category_checked,
        metrics.dimmed,
    ))
    .into()
}
