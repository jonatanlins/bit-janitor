use super::{READ_ONLY_EMPTY_CALLOUT, focused_node};
use crate::core::analyzer::{AnalysisReport, AnalysisTree, AnalyzerNode, NodeId, SizeMetric};
use crate::core::format::format_bytes;
use crate::gui::copy::shorten_home_path;
use crate::gui::state::{App, Message};
use crate::gui::views::components::{BannerTone, link_action, size_figure};
use crate::gui::widgets::breakdown::{BreakdownSegment, breakdown_bar};
use crate::gui::widgets::ring::hero_ring;
use crate::gui::{icons, theme};
use iced::widget::{button, column, container, row, space, text};
use iced::{Alignment, Color, Element, Fill};

pub(super) const EMPTY_STATE_TITLE: &str = "Inspect Storage Distribution";
pub(super) const EMPTY_STATE_SUBTITLE: &str = "Measure directory sizes, compare allocated vs apparent bytes, and drill down instantly without re-scanning.";

const TOP_BREAKDOWN_SLICES: usize = 5;

#[derive(Debug, Clone)]
pub(super) struct BreakdownLegendItem {
    pub label: String,
    pub share_pct: f64,
    pub color: Color,
}

fn dismissible_banner<'a>(
    tone: BannerTone,
    svg_bytes: &'static [u8],
    message: &'a str,
) -> Element<'a, Message> {
    container(
        row![
            icons::icon(svg_bytes, 16.0, tone.fg),
            text(message).size(15).color(tone.fg),
            space::horizontal(),
            link_action("Dismiss", tone.fg, Message::AnalyzerDismissNotice),
        ]
        .spacing(10)
        .align_y(Alignment::Center)
        .width(Fill),
    )
    .padding([9, 14])
    .width(Fill)
    .style(tone.style())
    .into()
}

pub(super) fn status_banners(app: &App) -> Option<Element<'_, Message>> {
    let mut stack_col = column![].spacing(8).width(Fill);
    let mut has_any = false;

    if let Some(err) = &app.analyzer.last_error {
        stack_col = stack_col.push(dismissible_banner(BannerTone::error(), icons::WARNING, err));
        has_any = true;
    }
    if let Some(notice) = &app.analyzer.feedback_notice {
        stack_col = stack_col.push(dismissible_banner(
            BannerTone::success(),
            icons::CHECK_CIRCLE,
            notice,
        ));
        has_any = true;
    }

    has_any.then(|| stack_col.into())
}

pub(super) fn empty_state_card<'a>() -> Element<'a, Message> {
    container(
        column![
            container(icons::icon(icons::DONUT_LARGE, 34.0, theme::PRIMARY))
                .center(84)
                .style(theme::icon_ring_style),
            text(EMPTY_STATE_TITLE)
                .size(26)
                .font(theme::FONT_SANS_SEMIBOLD),
            text(EMPTY_STATE_SUBTITLE)
                .size(16)
                .color(theme::ON_SURFACE_VARIANT),
            button(text("Analyze").size(16).font(theme::FONT_SANS_SEMIBOLD))
                .padding([15, 34])
                .style(theme::primary_button)
                .on_press(Message::StartAnalyze),
            text(READ_ONLY_EMPTY_CALLOUT)
                .size(15)
                .color(theme::ON_SURFACE_VARIANT),
        ]
        .spacing(20)
        .align_x(Alignment::Center),
    )
    .padding([72, 40])
    .center_x(Fill)
    .style(theme::card_style)
    .into()
}

fn scanning_status_lines(app: &App) -> (String, String) {
    let metric = app.analyzer.metric;
    match &app.analyzer.progress {
        Some(progress) => {
            let unreadable = if progress.unreadable_entries > 0 {
                format!(" · {} unreadable", progress.unreadable_entries)
            } else {
                String::new()
            };
            let stats = format!(
                "{} · {} files · {} folders{unreadable}",
                format_bytes(progress.scanned_bytes(metric)),
                progress.scanned_files,
                progress.scanned_dirs
            );
            let path = shorten_home_path(&progress.current_path, app.home_dir.as_deref());
            (stats, path)
        }
        None => (
            "Initializing directory traversal...".to_string(),
            app.analyzer.target_input.clone(),
        ),
    }
}

pub(super) fn scanning_card(app: &App) -> Element<'_, Message> {
    let (stats_line, path_line) = scanning_status_lines(app);
    container(
        row![
            hero_ring(true, false, app.anim_phase, 76.0),
            column![
                text("Analyzing")
                    .size(17)
                    .font(theme::FONT_SANS_SEMIBOLD)
                    .color(theme::ON_SURFACE),
                text(stats_line).size(15).color(theme::ON_SURFACE),
                text(path_line)
                    .size(14)
                    .font(theme::FONT_MONO)
                    .color(theme::ON_SURFACE_VARIANT),
            ]
            .spacing(5)
            .width(Fill),
        ]
        .spacing(18)
        .align_y(Alignment::Center)
        .width(Fill),
    )
    .padding(26)
    .width(Fill)
    .style(theme::card_style)
    .into()
}

/// Facts about the focused folder in one line, starting with its other size metric.
fn summary_facts(report: &AnalysisReport, focused: &AnalyzerNode, metric: SizeMetric) -> String {
    let other = metric.other();
    let mut facts = vec![
        format!(
            "{} {}",
            other.short_label(),
            format_bytes(focused.size(other))
        ),
        format!("{} files", focused.file_count),
        format!("{} folders", focused.dir_count),
    ];
    if focused.id != report.tree.root_id() {
        let root_bytes = report.tree.root().size(metric);
        facts.push(format!(
            "{:.1}% of everything analyzed",
            AnalysisTree::share_pct(focused.size(metric), root_bytes)
        ));
    }
    if let Some(disk) = report.disk_usage {
        facts.push(format!(
            "{} free on this disk",
            format_bytes(disk.available_bytes)
        ));
    }
    facts.join("  ·  ")
}

fn push_breakdown_slice(
    segments: &mut Vec<BreakdownSegment>,
    legend: &mut Vec<BreakdownLegendItem>,
    label: String,
    bytes: u64,
    total: u64,
    color: Color,
) {
    let pct = AnalysisTree::share_pct(bytes, total);
    segments.push(BreakdownSegment {
        ratio: (pct / 100.0) as f32,
        color,
    });
    legend.push(BreakdownLegendItem {
        label,
        share_pct: pct,
        color,
    });
}

/// Computes proportional breakdown slices and legend entries for `focused` using cached child order.
pub(super) fn build_breakdown_slices(
    report: &AnalysisReport,
    focused: &AnalyzerNode,
    sorted_children: &[NodeId],
    metric: SizeMetric,
) -> (Vec<BreakdownSegment>, Vec<BreakdownLegendItem>) {
    let total = focused.size(metric);
    if total == 0 {
        return (Vec::new(), Vec::new());
    }

    let mut segments = Vec::new();
    let mut legend = Vec::new();
    let mut top_sum = 0u64;

    for (idx, child) in sorted_children
        .iter()
        .filter_map(|&id| report.tree.node(id))
        .take(TOP_BREAKDOWN_SLICES)
        .enumerate()
    {
        let bytes = child.size(metric);
        if bytes == 0 {
            continue;
        }
        top_sum = top_sum.saturating_add(bytes);
        push_breakdown_slice(
            &mut segments,
            &mut legend,
            child.name.clone(),
            bytes,
            total,
            theme::ANALYZER_SEGMENTS[idx],
        );
    }

    let remainder = total.saturating_sub(top_sum);
    if remainder > 0 {
        push_breakdown_slice(
            &mut segments,
            &mut legend,
            "Other".to_string(),
            remainder,
            total,
            theme::ANALYZER_SEGMENTS[TOP_BREAKDOWN_SLICES],
        );
    }

    (segments, legend)
}

fn breakdown_legend_row<'a>(legend: &[BreakdownLegendItem]) -> Element<'a, Message> {
    let mut items = row![].spacing(16).align_y(Alignment::Center);
    for item in legend {
        items = items.push(
            row![
                container(space::horizontal())
                    .width(14)
                    .height(14)
                    .style(theme::status_dot_style(item.color)),
                text(item.label.clone())
                    .size(14)
                    .font(theme::FONT_SANS_MEDIUM)
                    .color(theme::ON_SURFACE),
                text(format!("{:.1}%", item.share_pct))
                    .size(14)
                    .color(theme::ON_SURFACE_VARIANT),
            ]
            .spacing(6)
            .align_y(Alignment::Center),
        );
    }
    items.wrap().into()
}

pub(super) fn skipped_mounts_note(count: u64, one_file_system: bool) -> String {
    if one_file_system {
        format!("{count} mount point(s) on other filesystems skipped")
    } else {
        format!("{count} virtual/system mount point(s) skipped")
    }
}

fn collect_disclosure_notes(report: &AnalysisReport, focused: &AnalyzerNode) -> Vec<String> {
    let mut notes = Vec::new();
    let is_root = focused.id == report.tree.root_id();

    if focused.unreadable_count > 0 {
        notes.push(format!(
            "{} unreadable path(s) skipped",
            focused.unreadable_count
        ));
    }
    if focused.truncated || (is_root && report.summary.truncated) {
        notes.push("Deepest branches aggregated at node cap (totals remain exact)".to_string());
    }
    if is_root && report.summary.skipped_other_fs_count > 0 {
        notes.push(skipped_mounts_note(
            report.summary.skipped_other_fs_count,
            report.one_file_system,
        ));
    }
    if is_root && report.summary.hardlink_duplicates_skipped > 0 {
        notes.push(format!(
            "{} duplicate hardlink(s) counted once",
            report.summary.hardlink_duplicates_skipped
        ));
    }
    notes
}

fn disclosures_strip<'a>(
    report: &AnalysisReport,
    focused: &AnalyzerNode,
) -> Option<Element<'a, Message>> {
    let notes = collect_disclosure_notes(report, focused);
    if notes.is_empty() {
        return None;
    }

    let tone = if focused.unreadable_count > 0 || focused.truncated {
        BannerTone::warning()
    } else {
        BannerTone {
            fg: theme::ON_SURFACE_VARIANT,
            bg: theme::SURFACE_CONTAINER_LOW,
            border: theme::OUTLINE_VARIANT,
        }
    };
    let icon_bytes = if focused.unreadable_count > 0 {
        icons::WARNING
    } else {
        icons::INFO
    };

    Some(
        container(
            row![
                icons::icon(icon_bytes, 15.0, tone.fg),
                text(notes.join(" · ")).size(14).color(tone.fg),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
        )
        .padding([8, 12])
        .width(Fill)
        .style(tone.style())
        .into(),
    )
}

pub(super) fn report_summary_section<'a>(
    app: &'a App,
    report: &'a AnalysisReport,
) -> Element<'a, Message> {
    let focused = focused_node(app, report);
    let metric = app.analyzer.metric;
    let (segments, legend) = build_breakdown_slices(
        report,
        focused,
        &app.analyzer.cached_sorted_children,
        metric,
    );

    let mut content = column![
        super::controls::breadcrumb_bar(app, report),
        row![
            size_figure(
                focused.size(metric),
                52.0,
                24.0,
                theme::ON_SURFACE,
                theme::ON_SURFACE,
            ),
            text(summary_facts(report, focused, metric))
                .size(15)
                .color(theme::ON_SURFACE_VARIANT)
                .width(Fill)
                .align_x(Alignment::End),
        ]
        .spacing(24)
        .align_y(Alignment::End),
        breakdown_bar(segments, 42.0),
    ]
    .spacing(18)
    .width(Fill);

    if !legend.is_empty() {
        content = content.push(breakdown_legend_row(&legend));
    }
    if let Some(disclosure) = disclosures_strip(report, focused) {
        content = content.push(disclosure);
    }

    container(content)
        .padding([20, 24])
        .width(Fill)
        .style(theme::card_style)
        .into()
}
