mod controls;
mod insights;
mod summary;
mod table;
#[cfg(test)]
mod tests;

use crate::core::analyzer::{AnalysisReport, AnalyzerNode};
use crate::gui::state::{App, Message};
use iced::widget::{column, container, scrollable};
use iced::{Element, Fill};

pub(super) const READ_ONLY_EMPTY_CALLOUT: &str = "Read-Only Boundary: BitJanitor inspects filesystem metadata without altering files on disk. Use Copy Path or Reveal to inspect directories manually in your file manager.";

pub(super) fn focused_node<'a>(app: &App, report: &'a AnalysisReport) -> &'a AnalyzerNode {
    report
        .tree
        .node(app.analyzer.current_node)
        .unwrap_or_else(|| report.tree.root())
}

fn report_body<'a>(app: &'a App, report: &'a AnalysisReport) -> Element<'a, Message> {
    let mut sections = column![
        controls::breadcrumb_bar(app, report),
        summary::report_summary_section(app, report),
    ]
    .spacing(16)
    .width(Fill);

    if let Some(insights_el) = insights::insights_section(app) {
        sections = sections.push(insights_el);
    }

    sections = sections.push(table::entries_section(app, report));

    if let Some(largest_el) = table::largest_files_section(app, report) {
        sections = sections.push(largest_el);
    }

    sections.into()
}

pub fn view(app: &App) -> Element<'_, Message> {
    let mut body = column![controls::target_controls_card(app)]
        .spacing(16)
        .width(Fill);

    if let Some(banners) = summary::status_banners(app) {
        body = body.push(banners);
    }

    if app.analyzer.is_running() {
        body = body.push(summary::scanning_card(app));
    } else if let Some(report) = &app.analyzer.report {
        body = body.push(report_body(app, report));
    } else {
        body = body.push(summary::empty_state_card(app));
    }

    let scroll = scrollable(container(body).padding(24).width(Fill))
        .width(Fill)
        .height(Fill);

    column![controls::top_bar_section(app), scroll]
        .width(Fill)
        .height(Fill)
        .into()
}
