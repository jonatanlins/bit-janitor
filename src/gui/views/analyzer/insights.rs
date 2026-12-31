use crate::core::analyzer::{AnalyzerInsight, InsightKind, NodeId};
use crate::core::format::format_bytes;
use crate::gui::state::{App, Message};
use crate::gui::{icons, theme};
use iced::widget::{button, column, container, row, space, text};
use iced::{Alignment, Color, Element, Fill};

pub(super) const INSIGHTS_SUBTITLE: &str =
    "Observational space-distribution facts for the focused directory.";

fn insight_accent(kind: InsightKind) -> (Color, &'static [u8]) {
    match kind {
        InsightKind::UnreadablePaths => (theme::TERTIARY, icons::WARNING),
        InsightKind::DominantEntry | InsightKind::TopConcentration => {
            (theme::PRIMARY, icons::DONUT_LARGE)
        }
        InsightKind::CategoryFootprint => (theme::SECONDARY, icons::FOLDER),
        InsightKind::LargeSingleFile => (theme::PRIMARY, icons::DESCRIPTION),
    }
}

fn insight_header<'a>(
    insight: &'a AnalyzerInsight,
    accent: Color,
    svg_bytes: &'static [u8],
) -> Element<'a, Message> {
    let mut header = row![
        icons::icon(svg_bytes, 16.0, accent),
        text(&insight.title)
            .size(13)
            .font(theme::FONT_SANS_SEMIBOLD)
            .color(theme::ON_SURFACE),
    ]
    .spacing(8)
    .align_y(Alignment::Center);

    if let Some(cat) = insight.category {
        header = header.push(
            container(
                text(cat.label())
                    .size(11)
                    .font(theme::FONT_SANS_MEDIUM)
                    .color(theme::ON_SURFACE_VARIANT),
            )
            .padding([2, 8])
            .style(|_| {
                theme::pill_badge_style(
                    theme::ON_SURFACE_VARIANT,
                    theme::SURFACE_CONTAINER,
                    theme::OUTLINE_VARIANT,
                )
            }),
        );
    }

    header.into()
}

fn insight_trailing<'a>(
    insight: &AnalyzerInsight,
    accent: Color,
    current_node: NodeId,
) -> Element<'a, Message> {
    let mut right = row![].spacing(10).align_y(Alignment::Center);
    if insight.bytes > 0 {
        right = right.push(
            text(format!(
                "{} ({:.1}%)",
                format_bytes(insight.bytes),
                insight.share_of_focus_pct
            ))
            .size(12)
            .font(theme::FONT_MONO_MEDIUM)
            .color(accent),
        );
    }
    if let Some(target) = insight.target_node.filter(|&id| id != current_node) {
        right = right.push(
            button(
                row![
                    text("Inspect").size(12).font(theme::FONT_SANS_SEMIBOLD),
                    icons::icon(icons::CHEVRON_RIGHT, 12.0, theme::ON_SURFACE),
                ]
                .spacing(4)
                .align_y(Alignment::Center),
            )
            .padding([5, 10])
            .style(theme::secondary_button)
            .on_press(Message::AnalyzerSelectNode(target)),
        );
    }
    right.into()
}

fn insight_card<'a>(insight: &'a AnalyzerInsight, current_node: NodeId) -> Element<'a, Message> {
    let (accent, svg_bytes) = insight_accent(insight.kind);
    let left = column![
        insight_header(insight, accent, svg_bytes),
        text(&insight.detail)
            .size(12)
            .color(theme::ON_SURFACE_VARIANT),
    ]
    .spacing(4)
    .width(Fill);

    container(
        row![left, insight_trailing(insight, accent, current_node)]
            .spacing(14)
            .align_y(Alignment::Center)
            .width(Fill),
    )
    .padding([12, 14])
    .width(Fill)
    .style(theme::stepper_pill_style)
    .into()
}

pub(super) fn insights_section(app: &App) -> Option<Element<'_, Message>> {
    let insights = &app.analyzer.cached_insights;
    if insights.is_empty() {
        return None;
    }

    let badge = container(
        text("Observational")
            .size(11)
            .font(theme::FONT_SANS_MEDIUM)
            .color(theme::PRIMARY),
    )
    .padding([3, 9])
    .style(|_| {
        theme::pill_badge_style(
            theme::PRIMARY,
            theme::SURFACE_VARIANT,
            theme::with_alpha(theme::PRIMARY, 0.3),
        )
    });

    let header = row![
        text("Space Insights")
            .size(15)
            .font(theme::FONT_SANS_SEMIBOLD)
            .color(theme::ON_SURFACE),
        badge,
        space::horizontal(),
        text(INSIGHTS_SUBTITLE)
            .size(12)
            .color(theme::ON_SURFACE_VARIANT),
    ]
    .spacing(10)
    .align_y(Alignment::Center)
    .width(Fill);

    let mut cards = column![].spacing(8).width(Fill);
    for insight in insights {
        cards = cards.push(insight_card(insight, app.analyzer.current_node));
    }

    Some(
        container(column![header, cards].spacing(12).width(Fill))
            .padding(18)
            .width(Fill)
            .style(theme::card_style)
            .into(),
    )
}
