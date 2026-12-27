use crate::core::format::format_bytes;
use crate::core::sys::primary_disk_label;
use crate::gui::state::{App, Message, NavPage};
use crate::gui::{icons, theme};
use iced::widget::{button, column, container, progress_bar, row, space, text};
use iced::{Alignment, Element, Fill};

fn nav_item<'a>(
    label: &'static str,
    svg_bytes: &'static [u8],
    active: bool,
    badge: Option<(String, bool)>,
    target: NavPage,
) -> Element<'a, Message> {
    let icon_color = if active {
        theme::PRIMARY
    } else {
        theme::ON_SURFACE_VARIANT
    };

    let leading = row![
        icons::icon(svg_bytes, 18.0, icon_color),
        text(label).size(13).font(theme::FONT_SANS_SEMIBOLD),
    ]
    .spacing(8)
    .align_y(Alignment::Center);

    let mut content = row![leading, space::horizontal()]
        .align_y(Alignment::Center)
        .width(Fill);

    if let Some((badge_text, highlight)) = badge {
        let fg = if highlight {
            theme::PRIMARY
        } else {
            theme::ON_SURFACE_VARIANT
        };
        let pill = container(text(badge_text).size(11).font(theme::FONT_MONO).color(fg))
            .padding([2, 6])
            .style(move |_| {
                theme::pill_badge_style(fg, theme::SURFACE_CONTAINER, theme::OUTLINE_VARIANT)
            });
        content = content.push(pill);
    }

    button(content)
        .width(Fill)
        .padding([9, 10])
        .style(theme::nav_button(active))
        .on_press(Message::Navigate(target))
        .into()
}

pub fn view(app: &App) -> Element<'_, Message> {
    let brand_icon = container(icons::icon(icons::BRAND_CLEAN, 18.0, theme::ON_PRIMARY))
        .width(32)
        .height(32)
        .align_x(Alignment::Center)
        .align_y(Alignment::Center)
        .style(theme::brand_icon_box_style);

    let brand_header = row![
        brand_icon,
        column![
            text("BitJanitor")
                .size(14)
                .font(theme::FONT_SANS_SEMIBOLD)
                .color(theme::ON_SURFACE),
            text(format!("v{}", env!("CARGO_PKG_VERSION")))
                .size(11)
                .font(theme::FONT_MONO)
                .color(theme::ON_SURFACE_VARIANT),
        ]
        .spacing(1),
    ]
    .spacing(10)
    .align_y(Alignment::Center);

    let smart_scan_active = matches!(
        app.active_page,
        NavPage::SmartScan | NavPage::ModuleDetail(_)
    );
    let logs_active = app.active_page == NavPage::ExecutionLogs;
    let analyzer_active = app.active_page == NavPage::DiskAnalyzer;
    let scheduled_active = app.active_page == NavPage::ScheduledClean;

    let nav_items = column![
        nav_item(
            "Smart Scan",
            icons::RADAR,
            smart_scan_active,
            None,
            NavPage::SmartScan,
        ),
        nav_item(
            "Execution Logs",
            icons::TERMINAL,
            logs_active,
            Some((app.execution_logs.len().to_string(), logs_active)),
            NavPage::ExecutionLogs,
        ),
        nav_item(
            "Disk Analyzer",
            icons::DONUT_LARGE,
            analyzer_active,
            Some(("Soon".to_string(), analyzer_active)),
            NavPage::DiskAnalyzer,
        ),
        nav_item(
            "Scheduled Clean",
            icons::SCHEDULE,
            scheduled_active,
            Some(("Soon".to_string(), scheduled_active)),
            NavPage::ScheduledClean,
        ),
    ]
    .spacing(4);

    let mut volume_col = column![
        row![
            text(primary_disk_label())
                .size(12)
                .font(theme::FONT_SANS_SEMIBOLD)
                .color(theme::ON_SURFACE),
            space::horizontal(),
            container(space::horizontal())
                .width(8)
                .height(8)
                .style(theme::status_dot_style(theme::SECONDARY)),
        ]
        .align_y(Alignment::Center)
        .width(Fill),
    ]
    .spacing(6);

    if let Some(vol_label) = app.volume_info.display_label() {
        volume_col = volume_col.push(
            text(vol_label)
                .size(11)
                .font(theme::FONT_MONO)
                .color(theme::ON_SURFACE_VARIANT),
        );
    }

    if let Some(du) = app.disk_usage {
        volume_col = volume_col
            .push(
                progress_bar(0.0..=100.0, du.used_percent())
                    .girth(6)
                    .style(theme::disk_bar_style),
            )
            .push(
                text(format!(
                    "{} free / {}",
                    format_bytes(du.available_bytes),
                    format_bytes(du.total_bytes)
                ))
                .size(11)
                .font(theme::FONT_MONO)
                .color(theme::PRIMARY),
            );
    } else {
        volume_col = volume_col.push(
            text("Disk usage unavailable")
                .size(11)
                .font(theme::FONT_MONO)
                .color(theme::ON_SURFACE_VARIANT),
        );
    }

    let volume_card = container(volume_col)
        .padding(12)
        .width(Fill)
        .style(theme::volume_card_style);

    let content = column![
        container(brand_header).padding([4, 6]),
        nav_items,
        space::vertical(),
        volume_card,
    ]
    .spacing(20)
    .width(Fill)
    .height(Fill);

    container(content)
        .width(224)
        .height(Fill)
        .padding([16, 12])
        .style(theme::sidebar_style)
        .into()
}
