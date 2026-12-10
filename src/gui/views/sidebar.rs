use crate::core::command::HostPlatform;
use crate::core::format::format_bytes;
use crate::gui::app::{App, Message, NavPage};
use crate::gui::theme;
use iced::widget::{button, checkbox, column, container, row, rule, scrollable, space, text};
use iced::{Alignment, Element, Fill};

pub fn view(app: &App) -> Element<'_, Message> {
    let header = column![
        text("BitJanitor").size(22).color(theme::TEXT_PRIMARY),
        text(HostPlatform::current().sidebar_subtitle())
            .size(12)
            .color(theme::TEXT_MUTED),
    ]
    .spacing(2);

    let overview_active = app.active_page == NavPage::Overview;
    let total_badge = if app.reports.is_empty() {
        "—".to_string()
    } else {
        format_bytes(app.total_reclaimable_bytes())
    };

    let overview_btn = button(
        row![
            text("Overview").size(14),
            space::horizontal(),
            text(total_badge).size(12).color(if overview_active {
                theme::ACCENT_BLUE
            } else {
                theme::TEXT_MUTED
            }),
        ]
        .align_y(Alignment::Center)
        .width(Fill),
    )
    .width(Fill)
    .padding([10, 12])
    .style(theme::nav_button(overview_active))
    .on_press(Message::Navigate(NavPage::Overview));

    let mut category_list = column![].spacing(6);
    for module in app.engine.modules() {
        let mod_id = module.id().to_string();
        let active = app.active_page == NavPage::Category(mod_id.clone());
        let report = app.reports.iter().find(|r| r.module_id == mod_id);
        let size_label = match report {
            Some(r) if !r.available => "N/A".to_string(),
            Some(r) => format_bytes(r.total_bytes()),
            None => "—".to_string(),
        };

        let short_name = match module.id() {
            "generations" => "Generations",
            "nix_store" => "Nix Store & Roots",
            "containers" => "Containers",
            "dev_caches" => "Dev Caches",
            "system_temp" => "Logs & Temp",
            "trash" => "User Trash",
            _ => module.name(),
        };

        let btn = button(
            row![
                text(short_name).size(13),
                space::horizontal(),
                text(size_label).size(12).color(if active {
                    theme::ACCENT_BLUE
                } else {
                    theme::TEXT_MUTED
                }),
            ]
            .align_y(Alignment::Center)
            .width(Fill),
        )
        .width(Fill)
        .padding([9, 12])
        .style(theme::nav_button(active))
        .on_press(Message::Navigate(NavPage::Category(mod_id)));

        category_list = category_list.push(btn);
    }

    let dry_run_toggle = checkbox(app.dry_run_mode)
        .label("Dry-Run Preview")
        .text_size(13)
        .on_toggle(Message::ToggleDryRun);

    let log_label = if app.show_log_drawer {
        format!("Hide Logs ({})", app.execution_logs.len())
    } else {
        format!("Execution Logs ({})", app.execution_logs.len())
    };
    let log_btn = button(text(log_label).size(13))
        .width(Fill)
        .padding([8, 12])
        .style(theme::secondary_button)
        .on_press(Message::ToggleLogDrawer);

    let content = column![
        header,
        rule::horizontal(1),
        overview_btn,
        text("CATEGORIES").size(11).color(theme::TEXT_MUTED),
        scrollable(category_list).height(Fill),
        rule::horizontal(1),
        dry_run_toggle,
        log_btn,
    ]
    .spacing(12)
    .width(Fill)
    .height(Fill);

    container(content)
        .width(260)
        .height(Fill)
        .padding(16)
        .style(theme::sidebar_style)
        .into()
}
