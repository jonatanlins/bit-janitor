use crate::gui::app::{App, Message};
use crate::gui::theme;
use iced::widget::{button, column, container, row, scrollable, space, text};
use iced::{Alignment, Element, Fill, Font};

pub fn view(app: &App) -> Element<'_, Message> {
    let mut lines = column![].spacing(4);
    if app.execution_logs.is_empty() {
        lines = lines.push(
            text("No log entries yet.")
                .size(12)
                .font(Font::MONOSPACE)
                .color(theme::TEXT_MUTED),
        );
    } else {
        for entry in &app.execution_logs {
            lines = lines.push(
                text(entry)
                    .size(12)
                    .font(Font::MONOSPACE)
                    .color(theme::TEXT_PRIMARY),
            );
        }
    }

    container(
        column![
            row![
                text("Execution Log").size(13).color(theme::TEXT_PRIMARY),
                space::horizontal(),
                button(text("Clear").size(11))
                    .padding([4, 10])
                    .style(theme::secondary_button)
                    .on_press(Message::ClearLogs),
                button(text("Hide").size(11))
                    .padding([4, 10])
                    .style(theme::secondary_button)
                    .on_press(Message::ToggleLogDrawer),
            ]
            .spacing(8)
            .align_y(Alignment::Center)
            .width(Fill),
            scrollable(lines).height(130).width(Fill),
        ]
        .spacing(8),
    )
    .padding(12)
    .width(Fill)
    .style(theme::log_drawer_style)
    .into()
}
