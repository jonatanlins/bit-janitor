use crate::core::analyzer::{
    AnalysisReport, AnalysisTree, AnalyzerNode, FootprintCategory, LargeFileEntry, SizeMetric,
};
use crate::core::format::format_bytes;
use crate::gui::copy::shorten_home_path;
use crate::gui::state::{AnalyzerEntryFilter, App, Message};
use crate::gui::{icons, theme};
use iced::widget::{button, column, container, progress_bar, row, rule, space, text};
use iced::{Alignment, Color, Element, Fill, FillPortion};
use std::path::PathBuf;

pub(super) const LARGEST_FILES_SUBTITLE: &str =
    "Largest individual files discovered within the focused subtree.";

const MAX_LARGEST_FILES_SHOWN: usize = 8;

fn rank_color(rank: usize) -> Color {
    if rank < 5 {
        theme::ANALYZER_SEGMENTS[rank]
    } else {
        theme::OUTLINE
    }
}

fn filter_pills(active_filter: AnalyzerEntryFilter) -> Element<'static, Message> {
    let mut pills = row![].spacing(6).align_y(Alignment::Center);
    for (filter, label) in [
        (AnalyzerEntryFilter::All, "All"),
        (AnalyzerEntryFilter::DirectoriesOnly, "Folders"),
        (AnalyzerEntryFilter::FilesOnly, "Files"),
    ] {
        let active = active_filter == filter;
        pills = pills.push(
            button(text(label).size(12).font(theme::FONT_SANS_SEMIBOLD))
                .padding([5, 12])
                .style(theme::pill_filter_button(active))
                .on_press(Message::AnalyzerSetEntryFilter(filter)),
        );
    }
    pills.into()
}

fn entries_table_header() -> Element<'static, Message> {
    container(
        row![
            text("Entry")
                .size(12)
                .font(theme::FONT_SANS_SEMIBOLD)
                .color(theme::ON_SURFACE_VARIANT)
                .width(FillPortion(4)),
            text("Share")
                .size(12)
                .font(theme::FONT_SANS_SEMIBOLD)
                .color(theme::ON_SURFACE_VARIANT)
                .width(165),
            container(
                text("Contents")
                    .size(12)
                    .font(theme::FONT_SANS_SEMIBOLD)
                    .color(theme::ON_SURFACE_VARIANT),
            )
            .width(120)
            .align_x(Alignment::End),
            container(
                text("Size")
                    .size(12)
                    .font(theme::FONT_SANS_SEMIBOLD)
                    .color(theme::ON_SURFACE_VARIANT),
            )
            .width(100)
            .align_x(Alignment::End),
            container(
                text("Actions")
                    .size(12)
                    .font(theme::FONT_SANS_SEMIBOLD)
                    .color(theme::ON_SURFACE_VARIANT),
            )
            .width(72)
            .align_x(Alignment::End),
        ]
        .spacing(12)
        .align_y(Alignment::Center)
        .width(Fill),
    )
    .padding([10, 16])
    .width(Fill)
    .style(theme::table_header_style)
    .into()
}

fn category_pill(category: FootprintCategory) -> Element<'static, Message> {
    container(
        text(category.label())
            .size(10)
            .font(theme::FONT_SANS_MEDIUM)
            .color(theme::ON_SURFACE_VARIANT),
    )
    .padding([2, 7])
    .style(|_| {
        theme::pill_badge_style(
            theme::ON_SURFACE_VARIANT,
            theme::SURFACE_CONTAINER_LOW,
            theme::OUTLINE_VARIANT,
        )
    })
    .into()
}

fn entry_name_cell<'a>(node: &'a AnalyzerNode, bar_color: Color) -> Element<'a, Message> {
    let icon_bytes = if node.is_dir() {
        icons::FOLDER
    } else {
        icons::DESCRIPTION
    };
    let icon_color = if node.is_dir() {
        bar_color
    } else {
        theme::ON_SURFACE_VARIANT
    };

    let mut label_row = row![
        icons::icon(icon_bytes, 16.0, icon_color),
        text(&node.name)
            .size(13)
            .font(if node.is_dir() {
                theme::FONT_SANS_MEDIUM
            } else {
                theme::FONT_SANS_REGULAR
            })
            .color(theme::ON_SURFACE),
    ]
    .spacing(8)
    .align_y(Alignment::Center);

    if let Some(cat) = node.category {
        label_row = label_row.push(category_pill(cat));
    }

    if node.is_dir() {
        label_row = label_row.push(space::horizontal()).push(icons::icon(
            icons::CHEVRON_RIGHT,
            13.0,
            theme::OUTLINE,
        ));
        button(label_row.width(Fill))
            .padding([5, 8])
            .width(FillPortion(4))
            .style(theme::table_row_button)
            .on_press(Message::AnalyzerSelectNode(node.id))
            .into()
    } else {
        container(label_row)
            .padding([5, 8])
            .width(FillPortion(4))
            .into()
    }
}

fn path_action_buttons(path: PathBuf) -> Element<'static, Message> {
    let copy_btn = button(icons::icon(icons::COPY, 14.0, theme::ON_SURFACE_VARIANT))
        .padding([5, 7])
        .style(theme::subtle_icon_button)
        .on_press(Message::AnalyzerCopyPath(path.clone()));
    let reveal_btn = button(icons::icon(
        icons::EXTERNAL_LINK,
        14.0,
        theme::ON_SURFACE_VARIANT,
    ))
    .padding([5, 7])
    .style(theme::subtle_icon_button)
    .on_press(Message::AnalyzerRevealPath(path));

    row![copy_btn, reveal_btn]
        .spacing(4)
        .align_y(Alignment::Center)
        .into()
}

fn format_contents_label(node: &AnalyzerNode) -> String {
    if !node.is_dir() {
        return "File".to_string();
    }
    if node.dir_count == 0 {
        format!("{} files", node.file_count)
    } else {
        format!("{}f · {}d", node.file_count, node.dir_count)
    }
}

fn share_cell(share_pct: f64, bar_color: Color) -> Element<'static, Message> {
    row![
        progress_bar(0.0..=100.0, share_pct as f32)
            .girth(6)
            .style(theme::share_bar_style(bar_color)),
        container(
            text(format!("{share_pct:.1}%"))
                .size(11)
                .font(theme::FONT_MONO)
                .color(theme::ON_SURFACE_VARIANT),
        )
        .width(44)
        .align_x(Alignment::End),
    ]
    .spacing(8)
    .align_y(Alignment::Center)
    .width(165)
    .into()
}

fn entry_row<'a>(
    node: &'a AnalyzerNode,
    focus_bytes: u64,
    metric: SizeMetric,
    bar_color: Color,
) -> Element<'a, Message> {
    let bytes = node.size(metric);
    let share_pct = AnalysisTree::share_pct(bytes, focus_bytes);

    container(
        row![
            entry_name_cell(node, bar_color),
            share_cell(share_pct, bar_color),
            container(
                text(format_contents_label(node))
                    .size(12)
                    .font(theme::FONT_MONO)
                    .color(theme::ON_SURFACE_VARIANT),
            )
            .width(120)
            .align_x(Alignment::End),
            container(
                text(format_bytes(bytes))
                    .size(13)
                    .font(theme::FONT_MONO_MEDIUM)
                    .color(theme::ON_SURFACE),
            )
            .width(100)
            .align_x(Alignment::End),
            container(path_action_buttons(node.path.clone()))
                .width(72)
                .align_x(Alignment::End),
        ]
        .spacing(12)
        .align_y(Alignment::Center)
        .width(Fill),
    )
    .padding([8, 16])
    .width(Fill)
    .style(theme::table_row_style(false))
    .into()
}

pub(super) fn omitted_footer_text(focused: &AnalyzerNode, metric: SizeMetric) -> String {
    let omitted_bytes = focused.omitted_bytes(metric);
    let pct = AnalysisTree::share_pct(omitted_bytes, focused.size(metric));
    let item_label = if focused.truncated {
        "omitted files and overflowed subtrees"
    } else {
        "smaller direct file(s)"
    };
    format!(
        "+ {} {item_label} totaling {} ({pct:.1}%) folded into directory totals.",
        focused.omitted_file_count,
        format_bytes(omitted_bytes)
    )
}

fn omitted_files_footer(focused: &AnalyzerNode, metric: SizeMetric) -> Element<'static, Message> {
    container(
        row![
            icons::icon(icons::INFO, 14.0, theme::ON_SURFACE_VARIANT),
            text(omitted_footer_text(focused, metric))
                .size(12)
                .font(theme::FONT_MONO)
                .color(theme::ON_SURFACE_VARIANT),
        ]
        .spacing(8)
        .align_y(Alignment::Center),
    )
    .padding([10, 16])
    .width(Fill)
    .style(theme::table_header_style)
    .into()
}

fn pagination_footer(shown: usize, total: usize) -> Element<'static, Message> {
    container(
        row![
            text(format!(
                "Showing {shown} of {total} entries (sorted by size)"
            ))
            .size(12)
            .font(theme::FONT_MONO)
            .color(theme::ON_SURFACE_VARIANT),
            space::horizontal(),
            button(text("Show more").size(12).font(theme::FONT_SANS_SEMIBOLD))
                .padding([5, 12])
                .style(theme::secondary_button)
                .on_press(Message::AnalyzerShowMoreEntries),
        ]
        .spacing(12)
        .align_y(Alignment::Center)
        .width(Fill),
    )
    .padding([10, 16])
    .width(Fill)
    .style(theme::table_header_style)
    .into()
}

fn matches_filter(node: &AnalyzerNode, filter: AnalyzerEntryFilter) -> bool {
    match filter {
        AnalyzerEntryFilter::All => true,
        AnalyzerEntryFilter::DirectoriesOnly => node.is_dir(),
        AnalyzerEntryFilter::FilesOnly => !node.is_dir(),
    }
}

fn empty_filter_message(filter: AnalyzerEntryFilter) -> &'static str {
    match filter {
        AnalyzerEntryFilter::All => "This directory contains no readable entries.",
        AnalyzerEntryFilter::DirectoriesOnly => "No subdirectories in this directory.",
        AnalyzerEntryFilter::FilesOnly => "No retained direct files in this directory.",
    }
}

fn entries_toolbar<'a>(entry_count: usize, filter: AnalyzerEntryFilter) -> Element<'a, Message> {
    container(
        row![
            text("Directory Breakdown")
                .size(15)
                .font(theme::FONT_SANS_SEMIBOLD)
                .color(theme::ON_SURFACE),
            text(format!("{entry_count} entries"))
                .size(12)
                .font(theme::FONT_MONO)
                .color(theme::ON_SURFACE_VARIANT),
            space::horizontal(),
            filter_pills(filter),
        ]
        .spacing(10)
        .align_y(Alignment::Center)
        .width(Fill),
    )
    .padding([14, 16])
    .width(Fill)
    .into()
}

fn entries_rows<'a>(
    focused: &AnalyzerNode,
    filtered: &[(usize, &'a AnalyzerNode)],
    metric: SizeMetric,
    filter: AnalyzerEntryFilter,
) -> Element<'a, Message> {
    if filtered.is_empty() {
        return container(
            text(empty_filter_message(filter))
                .size(13)
                .color(theme::ON_SURFACE_VARIANT),
        )
        .padding(20)
        .width(Fill)
        .into();
    }

    let focus_bytes = focused.size(metric);
    let mut rows_col = column![].width(Fill);
    for (pos, (rank, node)) in filtered.iter().enumerate() {
        rows_col = rows_col.push(entry_row(node, focus_bytes, metric, rank_color(*rank)));
        if pos + 1 < filtered.len() {
            rows_col = rows_col.push(rule::horizontal(1));
        }
    }
    rows_col.into()
}

pub(super) fn entries_section<'a>(
    app: &'a App,
    report: &'a AnalysisReport,
) -> Element<'a, Message> {
    let focused = report
        .tree
        .node(app.analyzer.current_node)
        .unwrap_or_else(|| report.tree.root());
    let metric = app.analyzer.metric;
    let filter = app.analyzer.entry_filter;
    let total_filtered = app.analyzer.filtered_entry_count();
    let visible: Vec<(usize, &AnalyzerNode)> = app
        .analyzer
        .cached_sorted_children
        .iter()
        .enumerate()
        .filter_map(|(rank, &id)| {
            let node = report.tree.node(id)?;
            matches_filter(node, filter).then_some((rank, node))
        })
        .take(app.analyzer.visible_entries_limit)
        .collect();

    let mut card_col = column![
        entries_toolbar(total_filtered, filter),
        entries_table_header(),
        entries_rows(focused, &visible, metric, filter),
    ]
    .width(Fill);

    if visible.len() < total_filtered {
        card_col = card_col
            .push(rule::horizontal(1))
            .push(pagination_footer(visible.len(), total_filtered));
    }

    let show_omitted = focused.omitted_file_count > 0
        && (focused.truncated || filter != AnalyzerEntryFilter::DirectoriesOnly);
    if show_omitted {
        card_col = card_col
            .push(rule::horizontal(1))
            .push(omitted_files_footer(focused, metric));
    }

    container(card_col)
        .width(Fill)
        .style(theme::card_style)
        .into()
}

fn largest_file_left<'a>(app: &'a App, entry: &'a LargeFileEntry) -> Element<'a, Message> {
    let display_path = shorten_home_path(&entry.path, app.home_dir.as_deref());
    let mut title_row = row![
        icons::icon(icons::DESCRIPTION, 15.0, theme::ON_SURFACE_VARIANT),
        text(&entry.name)
            .size(13)
            .font(theme::FONT_SANS_MEDIUM)
            .color(theme::ON_SURFACE),
    ]
    .spacing(8)
    .align_y(Alignment::Center);
    if let Some(cat) = entry.category {
        title_row = title_row.push(category_pill(cat));
    }

    column![
        title_row,
        text(display_path)
            .size(11)
            .font(theme::FONT_MONO)
            .color(theme::ON_SURFACE_VARIANT),
    ]
    .spacing(2)
    .width(Fill)
    .into()
}

fn largest_file_row<'a>(
    app: &'a App,
    entry: &'a LargeFileEntry,
    focus_bytes: u64,
) -> Element<'a, Message> {
    let bytes = entry.size(app.analyzer.metric);
    let share_pct = AnalysisTree::share_pct(bytes, focus_bytes);

    let mut right = row![
        text(format!("{} ({share_pct:.1}%)", format_bytes(bytes)))
            .size(12)
            .font(theme::FONT_MONO_MEDIUM)
            .color(theme::PRIMARY),
    ]
    .spacing(10)
    .align_y(Alignment::Center);

    if entry.parent_id != app.analyzer.current_node {
        right = right.push(
            button(
                text("Focus Folder")
                    .size(11)
                    .font(theme::FONT_SANS_SEMIBOLD),
            )
            .padding([4, 9])
            .style(theme::secondary_button)
            .on_press(Message::AnalyzerSelectNode(entry.parent_id)),
        );
    }
    right = right.push(path_action_buttons(entry.path.clone()));

    container(
        row![largest_file_left(app, entry), right]
            .spacing(12)
            .align_y(Alignment::Center)
            .width(Fill),
    )
    .padding([10, 16])
    .width(Fill)
    .style(theme::table_row_style(false))
    .into()
}

fn largest_files_header() -> Element<'static, Message> {
    container(
        row![
            text("Largest Individual Files")
                .size(15)
                .font(theme::FONT_SANS_SEMIBOLD)
                .color(theme::ON_SURFACE),
            space::horizontal(),
            text(LARGEST_FILES_SUBTITLE)
                .size(12)
                .color(theme::ON_SURFACE_VARIANT),
        ]
        .align_y(Alignment::Center)
        .width(Fill),
    )
    .padding([14, 16])
    .width(Fill)
    .into()
}

pub(super) fn largest_files_section<'a>(
    app: &'a App,
    report: &'a AnalysisReport,
) -> Option<Element<'a, Message>> {
    let files = &app.analyzer.cached_largest_files;
    if files.is_empty() {
        return None;
    }

    let shown = &files[..files.len().min(MAX_LARGEST_FILES_SHOWN)];
    let focus_bytes = super::focused_node(app, report).size(app.analyzer.metric);

    let mut rows_col = column![].width(Fill);
    for (idx, entry) in shown.iter().enumerate() {
        rows_col = rows_col.push(largest_file_row(app, entry, focus_bytes));
        if idx + 1 < shown.len() {
            rows_col = rows_col.push(rule::horizontal(1));
        }
    }

    Some(
        container(column![largest_files_header(), rule::horizontal(1), rows_col].width(Fill))
            .width(Fill)
            .style(theme::card_style)
            .into(),
    )
}
