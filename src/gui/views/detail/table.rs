use crate::core::format::format_bytes;
use crate::core::types::{ScanItem, ScanReport};
use crate::gui::copy::shorten_home_path;
use crate::gui::state::{App, Message};
use crate::gui::theme;
use crate::gui::views::components::{privilege_badge, risk_badge};
use iced::widget::{checkbox, column, container, row, rule, scrollable, text};
use iced::{Alignment, Element, Fill, FillPortion};

fn empty_state_card<'a>(message: &'a str) -> Element<'a, Message> {
    container(text(message).size(14).color(theme::ON_SURFACE_VARIANT))
        .padding(20)
        .width(Fill)
        .style(theme::card_style)
        .into()
}

fn table_header<'a>(
    report: &'a ScanReport,
    all_selected: bool,
    busy: bool,
) -> Element<'a, Message> {
    let mod_id_all = report.module_id.clone();
    let mod_id_clear = report.module_id.clone();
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

    container(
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
    .style(theme::table_header_style)
    .into()
}

fn item_size_label(item: &ScanItem) -> String {
    if item.size_bytes == 0 && item.size_estimated {
        "Auto".to_string()
    } else if item.size_estimated {
        format!("~{}", format_bytes(item.size_bytes))
    } else {
        format_bytes(item.size_bytes)
    }
}

fn item_title_and_target<'a>(
    app: &'a App,
    item: &'a ScanItem,
) -> (Element<'a, Message>, Element<'a, Message>) {
    let mut title_col = column![
        text(&item.title)
            .size(14)
            .font(theme::FONT_SANS_MEDIUM)
            .color(theme::ON_SURFACE),
    ]
    .spacing(2)
    .width(FillPortion(3));

    let target_el: Element<'a, Message> = if let Some(path) = &item.path {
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

    (title_col.into(), target_el)
}

fn table_item_row<'a>(
    app: &'a App,
    module_id: &'a str,
    item: &'a ScanItem,
) -> Element<'a, Message> {
    let checked = app.selection.is_item_selected(module_id, &item.id);
    let mut cb = checkbox(checked).style(theme::checkbox_style);
    if !app.is_busy() {
        let m_id = module_id.to_string();
        let i_id = item.id.clone();
        cb = cb.on_toggle(move |val| Message::ToggleItem {
            module_id: m_id.clone(),
            item_id: i_id.clone(),
            checked: val,
        });
    }

    let (title_el, target_el) = item_title_and_target(app, item);
    let mut pills = row![risk_badge(item.risk_level)].spacing(6);
    if item.requires_root {
        pills = pills.push(privilege_badge());
    }

    let size_color = if checked {
        theme::PRIMARY
    } else {
        theme::ON_SURFACE
    };

    container(
        row![
            container(cb).width(36).align_x(Alignment::Start),
            title_el,
            target_el,
            container(pills).width(165),
            container(
                text(item_size_label(item))
                    .size(13)
                    .font(theme::FONT_MONO_MEDIUM)
                    .color(size_color),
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
    .style(theme::table_row_style(checked))
    .into()
}

pub(super) fn table_section<'a>(
    app: &'a App,
    report: &'a ScanReport,
    all_selected: bool,
) -> Element<'a, Message> {
    if !report.available {
        return empty_state_card(
            report
                .unavailable_reason
                .as_deref()
                .unwrap_or("This category is not available on this system."),
        );
    }
    if report.items.is_empty() {
        return empty_state_card("No cleanable items detected in this category.");
    }

    let header_row = table_header(report, all_selected, app.is_busy());
    let mut rows_col = column![].width(Fill);
    for (idx, item) in report.items.iter().enumerate() {
        rows_col = rows_col.push(table_item_row(app, &report.module_id, item));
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
}
