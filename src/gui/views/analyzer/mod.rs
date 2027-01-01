mod controls;
mod insights;
mod summary;
mod table;
#[cfg(test)]
mod tests;

use crate::core::analyzer::{AnalysisReport, AnalyzerNode};
use crate::gui::state::{App, Message};
use iced::widget::{column, container, row};
use iced::{Element, Fill, FillPortion};

const GAP: f32 = 14.0;

pub(crate) use controls::primary_action_label;

pub(super) const READ_ONLY_EMPTY_CALLOUT: &str = "Read-Only Boundary: BitJanitor inspects filesystem metadata without altering files on disk. Use Copy Path or Reveal to inspect directories manually in your file manager.";

pub(super) fn focused_node<'a>(app: &App, report: &'a AnalysisReport) -> &'a AnalyzerNode {
    report
        .tree
        .node(app.analyzer.current_node)
        .unwrap_or_else(|| report.tree.root())
}

fn report_body<'a>(app: &'a App, report: &'a AnalysisReport) -> Element<'a, Message> {
    let entries = table::entries_section(app, report);
    let breakdown: Element<'a, Message> = match insights::insights_column(app) {
        Some(insights) => row![
            container(entries).width(FillPortion(13)),
            container(insights).width(FillPortion(5)),
        ]
        .spacing(GAP)
        .into(),
        None => entries,
    };
    let mut sections = column![summary::report_summary_section(app, report), breakdown]
        .spacing(GAP)
        .width(Fill);
    if let Some(largest_el) = table::largest_files_section(app, report) {
        sections = sections.push(largest_el);
    }
    sections.into()
}

pub fn view(app: &App) -> Element<'_, Message> {
    let mut body = column![controls::target_controls(app)]
        .spacing(GAP)
        .width(Fill);

    if let Some(banners) = summary::status_banners(app) {
        body = body.push(banners);
    }

    if app.analyzer.is_running() {
        body = body.push(summary::scanning_card(app));
    } else if let Some(report) = &app.analyzer.report {
        body = body.push(report_body(app, report));
    } else {
        body = body.push(summary::empty_state_card());
    }

    crate::gui::views::components::scroll_area(container(body).padding(24).width(Fill))
        .width(Fill)
        .height(Fill)
        .into()
}
