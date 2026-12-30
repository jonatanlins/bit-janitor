use crate::core::format::format_bytes;
use crate::core::sys::primary_disk_label;
use crate::gui::state::{App, Message, NavPage};
use crate::gui::{icons, theme};
use iced::widget::{button, column, container, progress_bar, row, space, text};
use iced::{Alignment, Element, Fill};

#[derive(Debug, Clone, Copy)]
enum NavBadgeTone {
    Muted,
    Primary,
    Success,
}

struct NavItemSpec {
    label: &'static str,
    svg_bytes: &'static [u8],
    active: bool,
    badge: Option<(String, NavBadgeTone)>,
    target: NavPage,
}

fn nav_item<'a>(spec: NavItemSpec) -> Element<'a, Message> {
    let icon_color = if spec.active {
        theme::PRIMARY
    } else {
        theme::ON_SURFACE_VARIANT
    };

    let leading = row![
        icons::icon(spec.svg_bytes, 18.0, icon_color),
        text(spec.label).size(13).font(theme::FONT_SANS_SEMIBOLD),
    ]
    .spacing(8)
    .align_y(Alignment::Center);

    let mut content = row![leading, space::horizontal()]
        .align_y(Alignment::Center)
        .width(Fill);

    if let Some((badge_text, tone)) = spec.badge {
        let (fg, bg, border) = match tone {
            NavBadgeTone::Muted => (
                theme::ON_SURFACE_VARIANT,
                theme::SURFACE_CONTAINER,
                theme::OUTLINE_VARIANT,
            ),
            NavBadgeTone::Primary => (
                theme::PRIMARY,
                theme::SURFACE_CONTAINER,
                theme::OUTLINE_VARIANT,
            ),
            NavBadgeTone::Success => (
                theme::ON_SECONDARY_CONTAINER,
                theme::SECONDARY_CONTAINER,
                theme::with_alpha(theme::SECONDARY, 0.4),
            ),
        };
        let pill = container(text(badge_text).size(11).font(theme::FONT_MONO).color(fg))
            .padding([2, 6])
            .style(move |_| theme::pill_badge_style(fg, bg, border));
        content = content.push(pill);
    }

    button(content)
        .width(Fill)
        .padding([9, 10])
        .style(theme::nav_button(spec.active))
        .on_press(Message::Navigate(spec.target))
        .into()
}

fn brand_header<'a>() -> Element<'a, Message> {
    let brand_icon = container(icons::icon(icons::BRAND_CLEAN, 18.0, theme::ON_PRIMARY))
        .width(32)
        .height(32)
        .align_x(Alignment::Center)
        .align_y(Alignment::Center)
        .style(theme::brand_icon_box_style);

    row![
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
    .align_y(Alignment::Center)
    .into()
}

fn badge_tone_for_active(active: bool) -> NavBadgeTone {
    if active {
        NavBadgeTone::Primary
    } else {
        NavBadgeTone::Muted
    }
}

fn nav_items(app: &App) -> Element<'_, Message> {
    let smart_scan_active = matches!(
        app.active_page,
        NavPage::SmartScan | NavPage::ModuleDetail(_)
    );
    let logs_active = app.active_page == NavPage::ExecutionLogs;
    let analyzer_active = app.active_page == NavPage::DiskAnalyzer;
    let scheduled_active = app.active_page == NavPage::ScheduledClean;
    let scheduled_badge = app
        .schedule
        .config
        .enabled
        .then(|| ("On".to_string(), NavBadgeTone::Success));

    column![
        nav_item(NavItemSpec {
            label: "Smart Scan",
            svg_bytes: icons::RADAR,
            active: smart_scan_active,
            badge: None,
            target: NavPage::SmartScan,
        }),
        nav_item(NavItemSpec {
            label: "Execution Logs",
            svg_bytes: icons::TERMINAL,
            active: logs_active,
            badge: Some((
                app.execution_logs.len().to_string(),
                badge_tone_for_active(logs_active),
            )),
            target: NavPage::ExecutionLogs,
        }),
        nav_item(NavItemSpec {
            label: "Disk Analyzer",
            svg_bytes: icons::DONUT_LARGE,
            active: analyzer_active,
            badge: Some(("Soon".to_string(), badge_tone_for_active(analyzer_active))),
            target: NavPage::DiskAnalyzer,
        }),
        nav_item(NavItemSpec {
            label: "Scheduled Clean",
            svg_bytes: icons::SCHEDULE,
            active: scheduled_active,
            badge: scheduled_badge,
            target: NavPage::ScheduledClean,
        }),
    ]
    .spacing(4)
    .into()
}

fn volume_card(app: &App) -> Element<'_, Message> {
    let header = row![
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
    .width(Fill);

    let mut volume_col = column![header].spacing(6);

    if let Some(vol_label) = app.volume_info.display_label() {
        volume_col = volume_col.push(
            text(vol_label)
                .size(11)
                .font(theme::FONT_MONO)
                .color(theme::ON_SURFACE_VARIANT),
        );
    }

    volume_col = volume_col.push(disk_usage_summary(app.disk_usage));

    container(volume_col)
        .padding(12)
        .width(Fill)
        .style(theme::card_style)
        .into()
}

fn disk_usage_summary<'a>(disk_usage: Option<crate::core::sys::DiskUsage>) -> Element<'a, Message> {
    if let Some(du) = disk_usage {
        column![
            progress_bar(0.0..=100.0, du.used_percent())
                .girth(6)
                .style(theme::disk_bar_style),
            text(format!(
                "{} free / {}",
                format_bytes(du.available_bytes),
                format_bytes(du.total_bytes)
            ))
            .size(11)
            .font(theme::FONT_MONO)
            .color(theme::PRIMARY),
        ]
        .spacing(6)
        .into()
    } else {
        text("Disk usage unavailable")
            .size(11)
            .font(theme::FONT_MONO)
            .color(theme::ON_SURFACE_VARIANT)
            .into()
    }
}

pub fn view(app: &App) -> Element<'_, Message> {
    let content = column![
        container(brand_header()).padding([4, 6]),
        nav_items(app),
        space::vertical(),
        volume_card(app),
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
