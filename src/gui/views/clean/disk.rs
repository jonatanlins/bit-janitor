use crate::core::format::format_bytes;
use crate::gui::state::{App, Message};
use crate::gui::theme;
use crate::gui::widgets::disk_bars::{BarGroup, disk_bars};
use iced::widget::{column, container, row, space, text};
use iced::{Alignment, Color, Element, Fill};

struct Part {
    label: &'static str,
    bytes: u64,
    /// `None` marks free space.
    color: Option<Color>,
}

fn known_parts(app: &App) -> Vec<Part> {
    let part = |label, bytes, color| Part {
        label,
        bytes,
        color,
    };
    match (&app.disk_measurement.result, app.disk_usage) {
        (Some(Ok(disk)), _) => vec![
            part("Personal", disk.personal_bytes, Some(theme::VIOLET)),
            part("Apps", disk.app_bytes, Some(theme::ON_SURFACE)),
            part("System", disk.system_bytes, Some(theme::OUTLINE)),
            part("Junk", disk.junk_bytes, Some(theme::PRIMARY)),
            part("Free", disk.free_bytes, None),
        ],
        (_, Some(usage)) => vec![
            part(
                "Used",
                usage.total_bytes.saturating_sub(usage.available_bytes),
                Some(theme::OUTLINE),
            ),
            part("Free", usage.available_bytes, None),
        ],
        (_, None) => Vec::new(),
    }
}

fn caption(app: &App, parts: &[Part]) -> String {
    match &app.disk_measurement.result {
        None => "Measuring what uses your disk...".to_string(),
        Some(Err(err)) => format!("Could not measure personal files and apps: {err}"),
        Some(Ok(_)) => {
            let total: u64 = parts.iter().map(|p| p.bytes).sum();
            let free: u64 = parts
                .iter()
                .filter(|p| p.color.is_none())
                .map(|p| p.bytes)
                .sum();
            format!("{} free of {}", format_bytes(free), format_bytes(total))
        }
    }
}

fn legend_entry<'a>(part: &Part) -> Element<'a, Message> {
    let color = part.color.unwrap_or(theme::SURFACE_CONTAINER_HIGHEST);
    row![
        container(space::horizontal())
            .width(14)
            .height(14)
            .style(theme::status_dot_style(color)),
        text(part.label).size(15).color(theme::ON_SURFACE_VARIANT),
        text(format_bytes(part.bytes))
            .size(15)
            .font(theme::FONT_SANS_SEMIBOLD),
    ]
    .spacing(8)
    .align_y(Alignment::Center)
    .into()
}

pub(super) fn card(app: &App) -> Element<'_, Message> {
    let parts = known_parts(app);
    let mut legend = row![].width(Fill);
    for (idx, part) in parts.iter().enumerate() {
        if idx > 0 {
            legend = legend.push(space::horizontal());
        }
        legend = legend.push(legend_entry(part));
    }
    let groups = parts
        .iter()
        .map(|part| BarGroup {
            bytes: part.bytes,
            color: part.color,
        })
        .collect();

    container(
        column![
            row![
                text("Disk").size(16).font(theme::FONT_SANS_SEMIBOLD),
                space::horizontal(),
                text(caption(app, &parts))
                    .size(15)
                    .color(theme::ON_SURFACE_VARIANT),
            ],
            disk_bars(groups, 66.0),
            legend,
        ]
        .spacing(16),
    )
    .padding([20, 24])
    .width(Fill)
    .style(theme::card_style)
    .into()
}
