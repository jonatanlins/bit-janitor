use crate::core::schedule::{ScheduleFrequency, TimeOfDay, Weekday};
use crate::gui::state::{App, Message, ScheduleMessage};
use crate::gui::theme;
use crate::gui::views::components::stepper;
use iced::widget::{button, column, container, row, text};
use iced::{Alignment, Element, Fill};

const TIME_PRESETS: &[(TimeOfDay, &str)] = &[
    (TimeOfDay { hour: 3, minute: 0 }, "03:00"),
    (TimeOfDay { hour: 9, minute: 0 }, "09:00"),
    (
        TimeOfDay {
            hour: 13,
            minute: 0,
        },
        "13:00",
    ),
    (
        TimeOfDay {
            hour: 21,
            minute: 0,
        },
        "21:00",
    ),
];

pub(super) fn section(app: &App) -> Element<'_, Message> {
    let mut body = column![super::section_header("When", None), frequency_row(app)].spacing(16);
    if let Some(day_picker) = day_picker_row(app) {
        body = body.push(day_picker);
    }
    container(body.push(time_row(app)))
        .padding([20, 24])
        .width(Fill)
        .style(theme::card_style)
        .into()
}

fn frequency_row(app: &App) -> Element<'_, Message> {
    let current = app.schedule.config.frequency;
    let interactive = !app.schedule.is_loading && !app.schedule.is_running_now;

    let mut pills = row![].spacing(8).align_y(Alignment::Center);
    for &freq in ScheduleFrequency::all() {
        let active = current == freq;
        let mut btn = button(text(freq.label()).size(14).font(theme::FONT_SANS_MEDIUM))
            .padding([9, 16])
            .style(theme::pill_filter_button(active));
        if interactive {
            btn = btn.on_press(Message::Schedule(ScheduleMessage::SetFrequency(freq)));
        }
        pills = pills.push(btn);
    }

    column![field_label("Repeat"), pills.wrap().vertical_spacing(8),]
        .spacing(8)
        .width(Fill)
        .into()
}

fn day_picker_row(app: &App) -> Option<Element<'_, Message>> {
    match app.schedule.config.frequency {
        ScheduleFrequency::Weekly => Some(weekday_row(app)),
        ScheduleFrequency::Monthly => Some(month_day_row(app)),
        ScheduleFrequency::Daily
        | ScheduleFrequency::Every2Days
        | ScheduleFrequency::Every3Days => None,
    }
}

fn weekday_row(app: &App) -> Element<'_, Message> {
    let current = app.schedule.config.weekday;
    let interactive = !app.schedule.is_loading && !app.schedule.is_running_now;

    let mut pills = row![].spacing(6).align_y(Alignment::Center);
    for &day in Weekday::all() {
        let active = current == day;
        let mut btn = button(
            text(day.short_label())
                .size(14)
                .font(theme::FONT_SANS_MEDIUM),
        )
        .padding([9, 15])
        .style(theme::pill_filter_button(active));
        if interactive {
            btn = btn.on_press(Message::Schedule(ScheduleMessage::SetWeekday(day)));
        }
        pills = pills.push(btn);
    }

    column![field_label("Day of week"), pills.wrap().vertical_spacing(6),]
        .spacing(8)
        .width(Fill)
        .into()
}

fn month_day_row(app: &App) -> Element<'_, Message> {
    let day = app.schedule.config.day_of_month;
    let interactive = !app.schedule.is_loading && !app.schedule.is_running_now;

    let step = |allowed: bool, delta| {
        (interactive && allowed)
            .then_some(Message::Schedule(ScheduleMessage::AdjustDayOfMonth(delta)))
    };
    let day_stepper = stepper(
        format_ordinal_day(day),
        step(day > 1, -1),
        step(day < 28, 1),
    );

    column![
        field_label("Day of month"),
        row![
            day_stepper,
            text("Days 1 to 28 exist in every month")
                .size(14)
                .color(theme::ON_SURFACE_VARIANT),
        ]
        .spacing(12)
        .align_y(Alignment::Center)
        .wrap()
        .vertical_spacing(6),
    ]
    .spacing(8)
    .width(Fill)
    .into()
}

fn time_row(app: &App) -> Element<'_, Message> {
    let current = app.schedule.config.time;
    let interactive = !app.schedule.is_loading && !app.schedule.is_running_now;

    let mut controls = row![].spacing(8).align_y(Alignment::Center);
    for &(preset, label) in TIME_PRESETS {
        let active = current == preset;
        let mut btn = button(text(label).size(14).font(theme::FONT_SANS_MEDIUM))
            .padding([9, 15])
            .style(theme::pill_filter_button(active));
        if interactive {
            btn = btn.on_press(Message::Schedule(ScheduleMessage::SetTime(preset)));
        }
        controls = controls.push(btn);
    }

    controls = controls.push(time_stepper(current, interactive));

    column![
        field_label("Local time"),
        controls.wrap().vertical_spacing(8),
    ]
    .spacing(8)
    .width(Fill)
    .into()
}

fn time_stepper<'a>(time: TimeOfDay, interactive: bool) -> Element<'a, Message> {
    let hour = |delta| interactive.then_some(Message::Schedule(ScheduleMessage::AdjustHour(delta)));
    let minute =
        |delta| interactive.then_some(Message::Schedule(ScheduleMessage::AdjustMinute(delta)));
    row![
        stepper(format!("{:02} h", time.hour), hour(-1), hour(1)),
        stepper(format!("{:02} min", time.minute), minute(-15), minute(15)),
    ]
    .spacing(8)
    .into()
}

fn field_label<'a>(label: &'static str) -> Element<'a, Message> {
    text(label)
        .size(14)
        .font(theme::FONT_SANS_MEDIUM)
        .color(theme::ON_SURFACE_VARIANT)
        .into()
}

fn format_ordinal_day(day: u8) -> String {
    let suffix = match day % 100 {
        11..=13 => "th",
        _ => match day % 10 {
            1 => "st",
            2 => "nd",
            3 => "rd",
            _ => "th",
        },
    };
    format!("{day}{suffix}")
}
