use crate::core::selection::CleanTier;
use crate::gui::state::{App, AppPhase, Message, NavPage, ScheduleMessage};
use crate::gui::views::{analyzer, scheduled};
use crate::gui::{icons, theme};
use iced::widget::{button, container, row, space, text, tooltip};
use iced::{Alignment, Element, Fill};

const PILL_HEIGHT: f32 = 46.0;

pub fn tier_page(tier: CleanTier) -> NavPage {
    match tier {
        CleanTier::Basic => NavPage::BasicClean,
        CleanTier::Advanced => NavPage::AdvancedClean,
    }
}

pub const fn tier_label(tier: CleanTier) -> &'static str {
    match tier {
        CleanTier::Basic => "Basic clean",
        CleanTier::Advanced => "Advanced clean",
    }
}

fn nav_pill<'a>(
    label: &'static str,
    svg_bytes: &'static [u8],
    active: bool,
    target: NavPage,
) -> Element<'a, Message> {
    let mut content = row![].spacing(8).align_y(Alignment::Center);
    if active {
        content = content.push(icons::icon(svg_bytes, 18.0, theme::ON_PRIMARY));
    }
    content = content.push(text(label).size(15).font(if active {
        theme::FONT_SANS_SEMIBOLD
    } else {
        theme::FONT_SANS_MEDIUM
    }));
    button(container(content).center_y(Fill))
        .height(PILL_HEIGHT)
        .padding([0, 18])
        .style(theme::nav_button(active))
        .on_press(Message::Navigate(target))
        .into()
}

fn brand<'a>() -> Element<'a, Message> {
    let mark = container(icons::icon(icons::BRAND_CLEAN, 20.0, theme::PRIMARY))
        .center(PILL_HEIGHT)
        .style(|_| {
            theme::pill_badge_style(
                theme::PRIMARY,
                theme::SURFACE_CONTAINER,
                theme::SURFACE_CONTAINER,
            )
        });
    let version = container(text(concat!("BitJanitor ", env!("CARGO_PKG_VERSION"))).size(13))
        .padding([6, 12])
        .style(|_| {
            theme::pill_badge_style(
                theme::ON_SURFACE,
                theme::SURFACE_BRIGHT,
                theme::SURFACE_BRIGHT,
            )
        });
    tooltip(mark, version, tooltip::Position::Bottom).into()
}

fn action_button<'a>(
    svg_bytes: &'static [u8],
    label: &'static str,
    message: Option<Message>,
) -> Element<'a, Message> {
    let color = if message.is_some() {
        theme::ON_SURFACE
    } else {
        theme::OUTLINE
    };
    button(
        container(
            row![
                icons::icon(svg_bytes, 18.0, color),
                text(label).size(15).font(theme::FONT_SANS_MEDIUM),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
        )
        .center_y(Fill),
    )
    .height(PILL_HEIGHT)
    .padding([0, 18])
    .style(theme::secondary_button)
    .on_press_maybe(message)
    .into()
}

/// Main action of the open page.
fn page_action(app: &App) -> Element<'_, Message> {
    match &app.active_page {
        NavPage::BasicClean | NavPage::AdvancedClean | NavPage::ModuleDetail(..) => {
            let label = if app.phase == AppPhase::Scanning {
                "Scanning..."
            } else {
                "Rescan"
            };
            action_button(
                icons::REFRESH,
                label,
                (!app.is_busy()).then_some(Message::StartScan),
            )
        }
        NavPage::DiskAnalyzer if app.analyzer.is_running() => {
            action_button(icons::CLOSE, "Cancel", Some(Message::CancelAnalyze))
        }
        NavPage::DiskAnalyzer => action_button(
            icons::REFRESH,
            analyzer::primary_action_label(app),
            Some(Message::StartAnalyze),
        ),
        NavPage::ScheduledClean => {
            let label = if app.schedule.is_running_now {
                "Running..."
            } else {
                "Run now"
            };
            action_button(
                icons::PLAY,
                label,
                scheduled::can_run_now(app).then_some(Message::Schedule(ScheduleMessage::RunNow)),
            )
        }
        NavPage::ExecutionLogs => action_button(
            icons::DELETE,
            "Clear logs",
            (!app.execution_logs.is_empty()).then_some(Message::ClearLogs),
        ),
    }
}

pub fn view(app: &App) -> Element<'_, Message> {
    let active = match &app.active_page {
        NavPage::ModuleDetail(tier, _) => tier_page(*tier),
        page => page.clone(),
    };
    let mut bar = row![brand()].spacing(8).align_y(Alignment::Center);
    for (label, svg_bytes, page) in [
        (
            tier_label(CleanTier::Basic),
            icons::BRAND_CLEAN,
            NavPage::BasicClean,
        ),
        (
            tier_label(CleanTier::Advanced),
            icons::WARNING,
            NavPage::AdvancedClean,
        ),
        ("Disk analyzer", icons::DONUT_LARGE, NavPage::DiskAnalyzer),
        ("Schedule", icons::SCHEDULE, NavPage::ScheduledClean),
        ("Logs", icons::TERMINAL, NavPage::ExecutionLogs),
    ] {
        bar = bar.push(nav_pill(label, svg_bytes, active == page, page));
    }
    bar = bar.push(space::horizontal()).push(page_action(app));
    container(bar.width(Fill))
        .padding(iced::Padding::new(24.0).bottom(0.0))
        .width(Fill)
        .into()
}
