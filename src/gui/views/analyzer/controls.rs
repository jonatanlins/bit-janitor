use crate::core::analyzer::{AnalysisReport, AnalyzerNode, NodeId, SizeMetric};
use crate::core::sys::primary_disk_path;
use crate::gui::copy::shorten_home_path;
use crate::gui::state::{App, Message};
use crate::gui::views::components::{pill_button, segmented};
use crate::gui::{icons, theme};
use iced::widget::{button, checkbox, column, container, row, space, text, text_input};
use iced::{Alignment, Element, Fill};
use std::path::{Path, PathBuf};

pub(super) const READ_ONLY_NOTICE: &str = "Read-only: nothing on this page changes your files.";

const MAX_VISIBLE_CRUMBS: usize = 4;
const TRAILING_VISIBLE_CRUMBS: usize = 3;
const MAX_CRUMB_LABEL_CHARS: usize = 24;

pub(super) fn read_only_badge<'a>() -> Element<'a, Message> {
    container(
        row![
            icons::icon(icons::VERIFIED_USER, 15.0, theme::ON_SECONDARY_CONTAINER),
            text("Read-only")
                .size(14)
                .font(theme::FONT_SANS_SEMIBOLD)
                .color(theme::ON_SECONDARY_CONTAINER),
        ]
        .spacing(5)
        .align_y(Alignment::Center),
    )
    .padding([4, 10])
    .style(|_| {
        theme::pill_badge_style(
            theme::ON_SECONDARY_CONTAINER,
            theme::SECONDARY_CONTAINER,
            theme::with_alpha(theme::SECONDARY, 0.35),
        )
    })
    .into()
}

pub(crate) fn primary_action_label(app: &App) -> &'static str {
    if app.analyzer.is_running() {
        return "Analyzing...";
    }
    let same_root = app.analyzer.report.as_ref().is_some_and(|report| {
        app.analyzer
            .resolve_target_path(app.home_dir.as_deref())
            .ok()
            .as_deref()
            == Some(report.root_path.as_path())
    });
    if same_root { "Rescan" } else { "Analyze" }
}

fn target_input_row(app: &App) -> Element<'_, Message> {
    let running = app.analyzer.is_running();
    let resolved = app
        .analyzer
        .resolve_target_path(app.home_dir.as_deref())
        .ok();
    let preset = |label: &'static str, path: PathBuf| {
        (
            label,
            resolved.as_deref() == Some(path.as_path()),
            (!running).then_some(Message::AnalyzerSelectPreset(path)),
        )
    };
    let home = app.home_dir.clone().map(|path| preset("Home", path));
    let presets = segmented(
        home.into_iter()
            .chain([preset("Whole disk", primary_disk_path().to_path_buf())]),
    );
    let metrics = segmented([SizeMetric::Allocated, SizeMetric::Apparent].map(|metric| {
        (
            metric.short_label(),
            app.analyzer.metric == metric,
            Some(Message::AnalyzerSetMetric(metric)),
        )
    }));

    let mut path_input = text_input(
        "Enter directory path (e.g. ~ or /var/log)...",
        &app.analyzer.target_input,
    )
    .font(theme::FONT_MONO)
    .size(15)
    .padding([12, 20])
    .width(Fill)
    .style(theme::text_input_style);

    if !running {
        path_input = path_input
            .on_input(Message::AnalyzerTargetChanged)
            .on_submit(Message::StartAnalyze);
    }

    row![presets, path_input, metrics]
        .spacing(12)
        .align_y(Alignment::Center)
        .width(Fill)
        .into()
}

fn scope_row(app: &App) -> Element<'_, Message> {
    let mut same_fs_cb = checkbox(app.analyzer.one_file_system)
        .label("Stay on same filesystem")
        .size(22)
        .text_size(15)
        .style(theme::checkbox_style);
    if !app.analyzer.is_running() {
        same_fs_cb = same_fs_cb.on_toggle(Message::AnalyzerToggleOneFs);
    }

    let scope_changed = app
        .analyzer
        .report
        .as_ref()
        .is_some_and(|r| r.one_file_system != app.analyzer.one_file_system);

    let mut controls = row![same_fs_cb, space::horizontal()]
        .spacing(16)
        .align_y(Alignment::Center)
        .width(Fill);
    if scope_changed {
        controls = controls.push(
            text("Rescan to apply")
                .size(13)
                .font(theme::FONT_MONO)
                .color(theme::TERTIARY),
        );
    }

    controls.push(read_only_notice()).into()
}

fn read_only_notice<'a>() -> Element<'a, Message> {
    text(READ_ONLY_NOTICE)
        .size(14)
        .color(theme::ON_SURFACE_VARIANT)
        .into()
}

pub(super) fn target_controls(app: &App) -> Element<'_, Message> {
    column![target_input_row(app), scope_row(app)]
        .spacing(12)
        .width(Fill)
        .into()
}

pub(super) fn collapse_breadcrumbs(crumbs: &[NodeId]) -> (Vec<NodeId>, bool) {
    if crumbs.len() <= MAX_VISIBLE_CRUMBS {
        return (crumbs.to_vec(), false);
    }
    let mut visible = Vec::with_capacity(1 + TRAILING_VISIBLE_CRUMBS);
    visible.push(crumbs[0]);
    let tail_start = crumbs.len().saturating_sub(TRAILING_VISIBLE_CRUMBS);
    visible.extend_from_slice(&crumbs[tail_start..]);
    (visible, true)
}

fn truncate_crumb_label(label: String) -> String {
    if label.chars().count() <= MAX_CRUMB_LABEL_CHARS {
        return label;
    }
    let prefix: String = label
        .chars()
        .take(MAX_CRUMB_LABEL_CHARS.saturating_sub(3))
        .collect();
    format!("{prefix}...")
}

fn crumb_label(node: &AnalyzerNode, is_root: bool, home_dir: Option<&Path>) -> String {
    let raw = if is_root {
        shorten_home_path(&node.path, home_dir)
    } else {
        node.name.clone()
    };
    truncate_crumb_label(raw)
}

fn breadcrumb_trail<'a>(app: &'a App, report: &'a AnalysisReport) -> Element<'a, Message> {
    let raw_crumbs = report.tree.breadcrumbs(app.analyzer.current_node);
    let (visible, collapsed) = collapse_breadcrumbs(&raw_crumbs);
    let last_idx = visible.len().saturating_sub(1);
    let mut trail = row![].spacing(4).align_y(Alignment::Center);

    for (idx, &node_id) in visible.iter().enumerate() {
        let Some(node) = report.tree.node(node_id) else {
            continue;
        };
        if idx > 0 {
            trail = trail.push(icons::icon(icons::CHEVRON_RIGHT, 12.0, theme::OUTLINE));
            if collapsed && idx == 1 {
                trail = trail
                    .push(
                        text("...")
                            .size(14)
                            .font(theme::FONT_MONO)
                            .color(theme::ON_SURFACE_VARIANT),
                    )
                    .push(icons::icon(icons::CHEVRON_RIGHT, 12.0, theme::OUTLINE));
            }
        }
        let is_current = idx == last_idx;
        let label = crumb_label(node, idx == 0, app.home_dir.as_deref());
        let mut btn = button(text(label).size(14).font(theme::FONT_SANS_MEDIUM))
            .padding([4, 8])
            .style(theme::breadcrumb_button(is_current));
        if !is_current {
            btn = btn.on_press(Message::AnalyzerSelectNode(node_id));
        }
        trail = trail.push(btn);
    }

    trail.into()
}

pub(super) fn breadcrumb_bar<'a>(app: &'a App, report: &'a AnalysisReport) -> Element<'a, Message> {
    let focused = super::focused_node(app, report);
    row![
        pill_button(
            Some(icons::ARROW_UP),
            "Up",
            focused
                .parent
                .is_some()
                .then_some(Message::AnalyzerNavigateUp),
        ),
        container(breadcrumb_trail(app, report))
            .width(Fill)
            .clip(true),
        read_only_badge(),
        pill_button(
            Some(icons::COPY),
            "Copy path",
            Some(Message::AnalyzerCopyPath(focused.path.clone())),
        ),
        pill_button(
            Some(icons::EXTERNAL_LINK),
            "Open folder",
            Some(Message::AnalyzerRevealPath(focused.path.clone())),
        ),
    ]
    .spacing(8)
    .align_y(Alignment::Center)
    .into()
}
