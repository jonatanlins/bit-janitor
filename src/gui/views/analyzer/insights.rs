use crate::core::analyzer::{AnalyzerInsight, InsightKind, NodeId};
use crate::gui::state::{App, Message};
use crate::gui::views::components::{pill_button, size_figure};
use crate::gui::{icons, theme};
use iced::widget::{column, container, row, text};
use iced::{Alignment, Color, Element, Fill};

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

fn insight_card<'a>(insight: &'a AnalyzerInsight, current_node: NodeId) -> Element<'a, Message> {
    let (accent, svg_bytes) = insight_accent(insight.kind);
    let mut content = column![
        row![
            container(icons::icon(svg_bytes, 18.0, accent))
                .center(40)
                .style(theme::icon_ring_style),
            text(&insight.title)
                .size(15)
                .font(theme::FONT_SANS_SEMIBOLD)
                .width(Fill),
        ]
        .spacing(12)
        .align_y(Alignment::Center),
    ]
    .spacing(12);
    if insight.bytes > 0 {
        content = content.push(size_figure(
            insight.bytes,
            30.0,
            16.0,
            theme::ON_SURFACE,
            theme::ON_SURFACE_VARIANT,
        ));
    }
    content = content.push(
        text(&insight.detail)
            .size(14)
            .color(theme::ON_SURFACE_VARIANT),
    );
    if let Some(target) = insight.target_node.filter(|&id| id != current_node) {
        content = content.push(pill_button(
            None,
            "Open",
            Some(Message::AnalyzerSelectNode(target)),
        ));
    }
    container(content)
        .padding([18, 20])
        .width(Fill)
        .style(theme::card_style)
        .into()
}

pub(super) fn insights_column(app: &App) -> Option<Element<'_, Message>> {
    let insights = &app.analyzer.cached_insights;
    (!insights.is_empty()).then(|| {
        column(
            insights
                .iter()
                .map(|insight| insight_card(insight, app.analyzer.current_node)),
        )
        .spacing(super::GAP)
        .into()
    })
}
