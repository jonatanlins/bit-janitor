use crate::core::analyzer::{AnalysisReport, AnalyzerNode, NodeId, SizeMetric};
use crate::core::sys::primary_disk_path;
use crate::gui::copy::shorten_home_path;
use crate::gui::state::{App, Message};
use crate::gui::views::components::top_bar;
use crate::gui::{icons, theme};
use iced::widget::{button, checkbox, column, container, row, space, text, text_input};
use iced::{Alignment, Element, Fill};
use std::path::{Path, PathBuf};

pub(super) const READ_ONLY_NOTICE: &str = "Strictly read-only inspection. BitJanitor never modifies files here; inspect paths manually in your file manager.";

const MAX_VISIBLE_CRUMBS: usize = 4;
const TRAILING_VISIBLE_CRUMBS: usize = 3;
const MAX_CRUMB_LABEL_CHARS: usize = 24;

fn read_only_badge<'a>() -> Element<'a, Message> {
    container(
        row![
            icons::icon(icons::VERIFIED_USER, 13.0, theme::ON_SECONDARY_CONTAINER),
            text("Read-Only")
                .size(12)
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

pub(super) fn primary_action_label(app: &App) -> &'static str {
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
    if same_root { "Re-analyze" } else { "Analyze" }
}

fn top_bar_actions(app: &App) -> Element<'_, Message> {
    let running = app.analyzer.is_running();
    let mut actions = row![].spacing(10).align_y(Alignment::Center);

    if running {
        actions = actions.push(
            button(text("Cancel").size(13).font(theme::FONT_SANS_SEMIBOLD))
                .padding([7, 14])
                .style(theme::secondary_button)
                .on_press(Message::CancelAnalyze),
        );
    }

    let mut analyze_btn = button(
        text(primary_action_label(app))
            .size(13)
            .font(theme::FONT_SANS_SEMIBOLD),
    )
    .padding([7, 16])
    .style(theme::primary_button);
    if !running {
        analyze_btn = analyze_btn.on_press(Message::StartAnalyze);
    }

    actions.push(analyze_btn).into()
}

pub(super) fn top_bar_section(app: &App) -> Element<'_, Message> {
    top_bar(
        row![
            row![
                text("Disk Analyzer")
                    .size(20)
                    .font(theme::FONT_SANS_SEMIBOLD)
                    .color(theme::ON_SURFACE),
                read_only_badge(),
            ]
            .spacing(12)
            .align_y(Alignment::Center),
            space::horizontal(),
            top_bar_actions(app),
        ]
        .align_y(Alignment::Center)
        .width(Fill),
    )
}

fn volume_preset_label() -> &'static str {
    #[cfg(target_os = "macos")]
    {
        if primary_disk_path() == Path::new("/System/Volumes/Data") {
            return "Data Volume";
        }
    }
    "Root (/)"
}

fn preset_pill<'a>(
    label: &'static str,
    svg_bytes: &'static [u8],
    path: PathBuf,
    active: bool,
    running: bool,
) -> Element<'a, Message> {
    let icon_color = if active {
        theme::ON_PRIMARY
    } else {
        theme::ON_SURFACE_VARIANT
    };
    let mut btn = button(
        row![
            icons::icon(svg_bytes, 14.0, icon_color),
            text(label).size(12).font(theme::FONT_SANS_SEMIBOLD),
        ]
        .spacing(6)
        .align_y(Alignment::Center),
    )
    .padding([6, 12])
    .style(theme::pill_filter_button(active));

    if !running {
        btn = btn.on_press(Message::AnalyzerSelectPreset(path));
    }
    btn.into()
}

fn target_input_row(app: &App) -> Element<'_, Message> {
    let running = app.analyzer.is_running();
    let resolved = app
        .analyzer
        .resolve_target_path(app.home_dir.as_deref())
        .ok();
    let volume_path = primary_disk_path().to_path_buf();

    let mut presets = row![].spacing(8).align_y(Alignment::Center);
    if let Some(home) = &app.home_dir {
        let active = resolved.as_deref() == Some(home.as_path());
        presets = presets.push(preset_pill(
            "Home (~)",
            icons::FOLDER,
            home.clone(),
            active,
            running,
        ));
    }
    let vol_active = resolved.as_deref() == Some(volume_path.as_path());
    presets = presets.push(preset_pill(
        volume_preset_label(),
        icons::HARD_DRIVE,
        volume_path,
        vol_active,
        running,
    ));

    let mut path_input = text_input(
        "Enter directory path (e.g. ~ or /var/log)...",
        &app.analyzer.target_input,
    )
    .font(theme::FONT_MONO)
    .size(13)
    .padding([8, 12])
    .width(Fill)
    .style(theme::text_input_style);

    if !running {
        path_input = path_input
            .on_input(Message::AnalyzerTargetChanged)
            .on_submit(Message::StartAnalyze);
    }

    row![presets, path_input]
        .spacing(12)
        .align_y(Alignment::Center)
        .width(Fill)
        .into()
}

fn metric_toggle_group(active_metric: SizeMetric) -> Element<'static, Message> {
    let mut pills = row![
        text("Metric")
            .size(12)
            .font(theme::FONT_SANS_MEDIUM)
            .color(theme::ON_SURFACE_VARIANT),
    ]
    .spacing(8)
    .align_y(Alignment::Center);

    for metric in [SizeMetric::Allocated, SizeMetric::Apparent] {
        let active = active_metric == metric;
        pills = pills.push(
            button(
                text(metric.short_label())
                    .size(12)
                    .font(theme::FONT_SANS_SEMIBOLD),
            )
            .padding([5, 12])
            .style(theme::pill_filter_button(active))
            .on_press(Message::AnalyzerSetMetric(metric)),
        );
    }
    pills.into()
}

fn metric_and_scope_row(app: &App) -> Element<'_, Message> {
    let mut same_fs_cb = checkbox(app.analyzer.one_file_system)
        .label("Stay on same filesystem")
        .size(16)
        .text_size(12)
        .style(theme::checkbox_style);
    if !app.analyzer.is_running() {
        same_fs_cb = same_fs_cb.on_toggle(Message::AnalyzerToggleOneFs);
    }

    let scope_changed = app
        .analyzer
        .report
        .as_ref()
        .is_some_and(|r| r.one_file_system != app.analyzer.one_file_system);

    let mut controls = row![metric_toggle_group(app.analyzer.metric), same_fs_cb]
        .spacing(16)
        .align_y(Alignment::Center)
        .width(Fill);
    if scope_changed {
        controls = controls.push(
            text("Re-analyze to apply")
                .size(11)
                .font(theme::FONT_MONO)
                .color(theme::TERTIARY),
        );
    }

    controls.into()
}

fn read_only_notice_row<'a>() -> Element<'a, Message> {
    row![
        icons::icon(icons::INFO, 14.0, theme::ON_SURFACE_VARIANT),
        text(READ_ONLY_NOTICE)
            .size(11)
            .color(theme::ON_SURFACE_VARIANT),
    ]
    .spacing(6)
    .align_y(Alignment::Center)
    .width(Fill)
    .into()
}

pub(super) fn target_controls_card(app: &App) -> Element<'_, Message> {
    container(
        column![
            target_input_row(app),
            metric_and_scope_row(app),
            read_only_notice_row(),
        ]
        .spacing(10)
        .width(Fill),
    )
    .padding(16)
    .width(Fill)
    .style(theme::card_style)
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
                            .size(12)
                            .font(theme::FONT_MONO)
                            .color(theme::ON_SURFACE_VARIANT),
                    )
                    .push(icons::icon(icons::CHEVRON_RIGHT, 12.0, theme::OUTLINE));
            }
        }
        let is_current = idx == last_idx;
        let label = crumb_label(node, idx == 0, app.home_dir.as_deref());
        let mut btn = button(text(label).size(12).font(theme::FONT_MONO_MEDIUM))
            .padding([4, 8])
            .style(theme::breadcrumb_button(is_current));
        if !is_current {
            btn = btn.on_press(Message::AnalyzerSelectNode(node_id));
        }
        trail = trail.push(btn);
    }

    trail.into()
}

fn location_action_button<'a>(
    svg_bytes: &'static [u8],
    label: &'static str,
    message: Message,
) -> Element<'a, Message> {
    button(
        row![
            icons::icon(svg_bytes, 13.0, theme::ON_SURFACE),
            text(label).size(12).font(theme::FONT_SANS_MEDIUM),
        ]
        .spacing(5)
        .align_y(Alignment::Center),
    )
    .padding([6, 10])
    .style(theme::secondary_button)
    .on_press(message)
    .into()
}

fn up_nav_button<'a>(can_up: bool) -> Element<'a, Message> {
    let icon_color = if can_up {
        theme::ON_SURFACE
    } else {
        theme::OUTLINE
    };
    let mut btn = button(
        row![
            icons::icon(icons::ARROW_UP, 14.0, icon_color),
            text("Up").size(12).font(theme::FONT_SANS_SEMIBOLD),
        ]
        .spacing(5)
        .align_y(Alignment::Center),
    )
    .padding([6, 10])
    .style(theme::secondary_button);
    if can_up {
        btn = btn.on_press(Message::AnalyzerNavigateUp);
    }
    btn.into()
}

pub(super) fn breadcrumb_bar<'a>(app: &'a App, report: &'a AnalysisReport) -> Element<'a, Message> {
    let focused = report
        .tree
        .node(app.analyzer.current_node)
        .unwrap_or_else(|| report.tree.root());

    let copy_btn = location_action_button(
        icons::COPY,
        "Copy Path",
        Message::AnalyzerCopyPath(focused.path.clone()),
    );
    let reveal_btn = location_action_button(
        icons::EXTERNAL_LINK,
        "Reveal",
        Message::AnalyzerRevealPath(focused.path.clone()),
    );

    container(
        row![
            up_nav_button(focused.parent.is_some()),
            container(breadcrumb_trail(app, report))
                .width(Fill)
                .clip(true),
            row![copy_btn, reveal_btn]
                .spacing(8)
                .align_y(Alignment::Center),
        ]
        .spacing(12)
        .align_y(Alignment::Center)
        .width(Fill),
    )
    .padding([10, 14])
    .width(Fill)
    .style(theme::card_style)
    .into()
}
