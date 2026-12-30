use super::{section_header, stepper_btn, tone_pill};
use crate::core::schedule::{ScheduleFrequency, TimeOfDay, Weekday};
use crate::gui::state::{App, Message, ScheduleMessage};
use crate::gui::{icons, theme};
use iced::widget::{button, column, container, row, rule, text};
use iced::{Alignment, Element, Fill};

const TIME_PRESETS: &[(TimeOfDay, &str)] = &[
    (TimeOfDay { hour: 3, minute: 0 }, "03:00 · Night"),
    (TimeOfDay { hour: 9, minute: 0 }, "09:00 · Morning"),
    (
        TimeOfDay {
            hour: 13,
            minute: 0,
        },
        "13:00 · Midday",
    ),
    (
        TimeOfDay {
            hour: 21,
            minute: 0,
        },
        "21:00 · Evening",
    ),
];

pub(super) fn section(app: &App) -> Element<'_, Message> {
    let preview = tone_pill(
        app.schedule.config.cadence_summary(),
        theme::PRIMARY,
        theme::SURFACE_VARIANT,
        theme::with_alpha(theme::PRIMARY, 0.3),
        true,
    );

    let mut body = column![
        section_header(icons::EVENT_REPEAT, "Schedule Frequency", Some(preview)),
        frequency_row(app),
    ]
    .spacing(16)
    .width(Fill);

    if let Some(day_picker) = day_picker_row(app) {
        body = body.push(day_picker);
    }

    body = body.push(rule::horizontal(1)).push(time_row(app));

    container(body)
        .padding(20)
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
        let mut btn = button(text(freq.label()).size(12).font(theme::FONT_SANS_SEMIBOLD))
            .padding([6, 14])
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
                .size(12)
                .font(theme::FONT_SANS_SEMIBOLD),
        )
        .padding([6, 12])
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

    let stepper = container(
        row![
            stepper_btn(
                "-",
                interactive && day > 1,
                Message::Schedule(ScheduleMessage::AdjustDayOfMonth(-1)),
            ),
            text(format_ordinal_day(day))
                .size(13)
                .font(theme::FONT_MONO_MEDIUM)
                .color(theme::ON_SURFACE),
            stepper_btn(
                "+",
                interactive && day < 28,
                Message::Schedule(ScheduleMessage::AdjustDayOfMonth(1)),
            ),
        ]
        .spacing(10)
        .align_y(Alignment::Center),
    )
    .padding([4, 6])
    .style(theme::stepper_pill_style);

    column![
        field_label("Day of month"),
        row![
            stepper,
            text("Days 1–28 ensure reliable runs every month")
                .size(12)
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
        let mut btn = button(text(label).size(12).font(theme::FONT_SANS_MEDIUM))
            .padding([6, 12])
            .style(theme::pill_filter_button(active));
        if interactive {
            btn = btn.on_press(Message::Schedule(ScheduleMessage::SetTime(preset)));
        }
        controls = controls.push(btn);
    }

    controls = controls
        .push(time_stepper(current, interactive))
        .push(text("Local time").size(11).color(theme::OUTLINE));

    column![
        field_label("Time of day"),
        controls.wrap().vertical_spacing(8),
    ]
    .spacing(8)
    .width(Fill)
    .into()
}

fn time_stepper<'a>(time: TimeOfDay, interactive: bool) -> Element<'a, Message> {
    container(
        row![
            stepper_btn(
                "-",
                interactive,
                Message::Schedule(ScheduleMessage::AdjustHour(-1)),
            ),
            text(format!("{:02}", time.hour))
                .size(13)
                .font(theme::FONT_MONO_MEDIUM)
                .color(theme::ON_SURFACE),
            stepper_btn(
                "+",
                interactive,
                Message::Schedule(ScheduleMessage::AdjustHour(1)),
            ),
            text(":")
                .size(13)
                .font(theme::FONT_MONO_MEDIUM)
                .color(theme::ON_SURFACE_VARIANT),
            stepper_btn(
                "-",
                interactive,
                Message::Schedule(ScheduleMessage::AdjustMinute(-15)),
            ),
            text(format!("{:02}", time.minute))
                .size(13)
                .font(theme::FONT_MONO_MEDIUM)
                .color(theme::ON_SURFACE),
            stepper_btn(
                "+",
                interactive,
                Message::Schedule(ScheduleMessage::AdjustMinute(15)),
            ),
        ]
        .spacing(6)
        .align_y(Alignment::Center),
    )
    .padding([4, 8])
    .style(theme::stepper_pill_style)
    .into()
}

fn field_label<'a>(label: &'static str) -> Element<'a, Message> {
    text(label)
        .size(12)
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
