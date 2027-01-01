use super::palette::*;
use super::{RADIUS_INNER, RADIUS_PILL};
use iced::widget::{button, checkbox, progress_bar, scrollable, text_input, toggler};
use iced::{Border, Color, Shadow, Theme, Vector, border};

pub fn primary_button(_theme: &Theme, status: button::Status) -> button::Style {
    let bg = match status {
        button::Status::Hovered | button::Status::Pressed => PRIMARY_CONTAINER,
        button::Status::Disabled => SURFACE_CONTAINER_HIGHEST,
        button::Status::Active => PRIMARY,
    };
    let fg = match status {
        button::Status::Disabled => ON_SURFACE_VARIANT,
        _ => ON_PRIMARY,
    };
    button::Style {
        background: Some(bg.into()),
        text_color: fg,
        border: Border {
            color: Color::TRANSPARENT,
            width: 0.0,
            radius: RADIUS_PILL.into(),
        },
        ..button::Style::default()
    }
}

pub fn secondary_button(_theme: &Theme, status: button::Status) -> button::Style {
    let bg = match status {
        button::Status::Hovered | button::Status::Pressed => SURFACE_CONTAINER_HIGHEST,
        button::Status::Disabled => SURFACE_CONTAINER,
        button::Status::Active => SURFACE_BRIGHT,
    };
    let fg = match status {
        button::Status::Disabled => OUTLINE,
        _ => ON_SURFACE,
    };
    button::Style {
        background: Some(bg.into()),
        text_color: fg,
        border: Border {
            color: Color::TRANSPARENT,
            width: 0.0,
            radius: RADIUS_PILL.into(),
        },
        ..button::Style::default()
    }
}

pub fn danger_button(_theme: &Theme, status: button::Status) -> button::Style {
    let bg = match status {
        button::Status::Hovered | button::Status::Pressed => with_alpha(ERROR, 0.88),
        button::Status::Disabled => ERROR_CONTAINER,
        button::Status::Active => ERROR,
    };
    let fg = match status {
        button::Status::Disabled => ON_SURFACE_VARIANT,
        _ => ON_ERROR,
    };
    button::Style {
        background: Some(bg.into()),
        text_color: fg,
        border: Border {
            color: Color::TRANSPARENT,
            width: 0.0,
            radius: RADIUS_PILL.into(),
        },
        ..button::Style::default()
    }
}

pub fn nav_button(active: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |theme, status| {
        if active {
            primary_button(theme, status)
        } else {
            button::Style {
                text_color: ON_SURFACE_VARIANT,
                ..secondary_button(theme, status)
            }
        }
    }
}

/// Light button for actions that should stand out without the accent color.
pub fn light_button(_theme: &Theme, status: button::Status) -> button::Style {
    let (bg, fg) = match status {
        button::Status::Disabled => (SURFACE_BRIGHT, OUTLINE),
        button::Status::Hovered | button::Status::Pressed => {
            (Color::from_rgb8(0xDD, 0xDD, 0xDD), SURFACE)
        }
        button::Status::Active => (ON_SURFACE, SURFACE),
    };
    button::Style {
        background: Some(bg.into()),
        text_color: fg,
        border: Border::default().rounded(RADIUS_PILL),
        ..button::Style::default()
    }
}

/// Dark button placed on a [`PRIMARY`] surface.
pub fn on_accent_button(_theme: &Theme, status: button::Status) -> button::Style {
    let (bg, fg) = match status {
        button::Status::Disabled => (with_alpha(ON_PRIMARY, 0.25), ON_PRIMARY_VARIANT),
        button::Status::Hovered | button::Status::Pressed => {
            (Color::from_rgb8(0x2E, 0x36, 0x10), ON_SURFACE)
        }
        button::Status::Active => (ON_PRIMARY, ON_SURFACE),
    };
    button::Style {
        background: Some(bg.into()),
        text_color: fg,
        border: Border::default().rounded(RADIUS_PILL),
        ..button::Style::default()
    }
}

pub fn pill_filter_button(active: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_theme, status| {
        let bg = if active {
            PRIMARY
        } else if matches!(status, button::Status::Hovered | button::Status::Pressed) {
            SURFACE_CONTAINER_HIGHEST
        } else {
            SURFACE_BRIGHT
        };
        button::Style {
            background: Some(bg.into()),
            text_color: if active {
                ON_PRIMARY
            } else {
                ON_SURFACE_VARIANT
            },
            border: Border::default().rounded(RADIUS_PILL),
            ..button::Style::default()
        }
    }
}

/// Option inside a segmented control; the control itself draws the track.
pub fn segment_button(active: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |theme, status| {
        let filled = pill_filter_button(active)(theme, status);
        let hovered = matches!(status, button::Status::Hovered | button::Status::Pressed);
        button::Style {
            background: (active || hovered).then_some(filled.background).flatten(),
            ..filled
        }
    }
}

pub fn circular_check_button(
    checked: bool,
    disabled: bool,
) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_theme, status| {
        let bg = if checked {
            if disabled {
                SURFACE_CONTAINER_HIGHEST
            } else if matches!(status, button::Status::Hovered | button::Status::Pressed) {
                with_alpha(ON_SURFACE, 0.85)
            } else {
                ON_SURFACE
            }
        } else if matches!(status, button::Status::Hovered | button::Status::Pressed) && !disabled {
            SURFACE_BRIGHT
        } else {
            Color::TRANSPARENT
        };
        button::Style {
            background: Some(bg.into()),
            text_color: if checked { SURFACE } else { OUTLINE },
            border: Border {
                color: if checked { Color::TRANSPARENT } else { OUTLINE },
                width: 1.5,
                radius: RADIUS_PILL.into(),
            },
            ..button::Style::default()
        }
    }
}

pub fn transparent_card_button(_theme: &Theme, _status: button::Status) -> button::Style {
    button::Style {
        background: None,
        text_color: ON_SURFACE,
        border: Border::default(),
        ..button::Style::default()
    }
}

pub fn share_bar_style(fill_color: Color) -> impl Fn(&Theme) -> progress_bar::Style {
    move |_theme| progress_bar::Style {
        background: SURFACE_CONTAINER_LOW.into(),
        bar: fill_color.into(),
        border: Border {
            color: Color::TRANSPARENT,
            width: 0.0,
            radius: RADIUS_PILL.into(),
        },
    }
}

pub fn text_input_style(_theme: &Theme, status: text_input::Status) -> text_input::Style {
    let border_color = match status {
        text_input::Status::Focused { .. } => PRIMARY,
        text_input::Status::Hovered => OUTLINE,
        text_input::Status::Active | text_input::Status::Disabled => OUTLINE_VARIANT,
    };
    text_input::Style {
        background: SURFACE_CONTAINER_LOW.into(),
        border: Border {
            color: border_color,
            width: 1.0,
            radius: RADIUS_PILL.into(),
        },
        icon: ON_SURFACE_VARIANT,
        placeholder: OUTLINE,
        value: ON_SURFACE,
        selection: SURFACE_VARIANT,
    }
}

pub fn table_row_button(_theme: &Theme, status: button::Status) -> button::Style {
    let bg = match status {
        button::Status::Hovered | button::Status::Pressed => with_alpha(SURFACE_BRIGHT, 0.72),
        button::Status::Active | button::Status::Disabled => Color::TRANSPARENT,
    };
    button::Style {
        background: Some(bg.into()),
        text_color: ON_SURFACE,
        border: Border {
            color: Color::TRANSPARENT,
            width: 0.0,
            radius: 12.0.into(),
        },
        ..button::Style::default()
    }
}

pub fn breadcrumb_button(active: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_theme, status| {
        let hovered = matches!(status, button::Status::Hovered | button::Status::Pressed);
        let bg = if active {
            SURFACE_VARIANT
        } else if hovered {
            SURFACE_BRIGHT
        } else {
            Color::TRANSPARENT
        };
        let fg = if active || hovered {
            PRIMARY
        } else {
            ON_SURFACE_VARIANT
        };
        button::Style {
            background: Some(bg.into()),
            text_color: fg,
            border: Border {
                color: if active {
                    with_alpha(PRIMARY, 0.35)
                } else {
                    Color::TRANSPARENT
                },
                width: if active { 1.0 } else { 0.0 },
                radius: 12.0.into(),
            },
            ..button::Style::default()
        }
    }
}

pub fn subtle_icon_button(_theme: &Theme, status: button::Status) -> button::Style {
    let bg = match status {
        button::Status::Hovered | button::Status::Pressed => SURFACE_BRIGHT,
        button::Status::Active | button::Status::Disabled => Color::TRANSPARENT,
    };
    button::Style {
        background: Some(bg.into()),
        text_color: ON_SURFACE_VARIANT,
        border: Border {
            color: Color::TRANSPARENT,
            width: 0.0,
            radius: 12.0.into(),
        },
        ..button::Style::default()
    }
}

pub fn checkbox_style(_theme: &Theme, status: checkbox::Status) -> checkbox::Style {
    let (is_checked, is_hovered) = match status {
        checkbox::Status::Active { is_checked } => (is_checked, false),
        checkbox::Status::Hovered { is_checked } => (is_checked, true),
        checkbox::Status::Disabled { is_checked } => (is_checked, false),
    };
    checkbox::Style {
        background: if is_checked {
            PRIMARY.into()
        } else if is_hovered {
            SURFACE_BRIGHT.into()
        } else {
            Color::TRANSPARENT.into()
        },
        icon_color: ON_PRIMARY,
        border: Border {
            color: if is_checked { PRIMARY } else { OUTLINE },
            width: 1.5,
            radius: 7.0.into(),
        },
        text_color: Some(ON_SURFACE),
    }
}

pub fn toggler_style(_theme: &Theme, status: toggler::Status) -> toggler::Style {
    let (bg, fg, border_color, border_width) = match status {
        toggler::Status::Active { is_toggled: true } => {
            (SECONDARY, ON_SURFACE, with_alpha(SECONDARY, 0.7), 1.0)
        }
        toggler::Status::Hovered { is_toggled: true } => (
            with_alpha(SECONDARY, 0.88),
            ON_SURFACE,
            with_alpha(SECONDARY, 0.9),
            1.0,
        ),
        toggler::Status::Disabled { is_toggled: true } => (
            SECONDARY_CONTAINER,
            ON_SURFACE_VARIANT,
            OUTLINE_VARIANT,
            1.0,
        ),
        toggler::Status::Active { is_toggled: false } => {
            (SURFACE_CONTAINER_LOW, ON_SURFACE_VARIANT, OUTLINE, 1.0)
        }
        toggler::Status::Hovered { is_toggled: false } => {
            (SURFACE_BRIGHT, ON_SURFACE, with_alpha(PRIMARY, 0.6), 1.0)
        }
        toggler::Status::Disabled { is_toggled: false } => {
            (SURFACE_CONTAINER_LOW, OUTLINE, OUTLINE_VARIANT, 1.0)
        }
    };

    toggler::Style {
        background: bg.into(),
        background_border_width: border_width,
        background_border_color: border_color,
        foreground: fg.into(),
        foreground_border_width: 0.0,
        foreground_border_color: Color::TRANSPARENT,
        text_color: Some(ON_SURFACE),
        border_radius: None,
        padding_ratio: 0.14,
    }
}

/// Toggler for the schedule card, which turns [`PRIMARY`] when the toggler is on.
pub fn schedule_toggler_style(theme: &Theme, status: toggler::Status) -> toggler::Style {
    match status {
        toggler::Status::Active { is_toggled: true }
        | toggler::Status::Hovered { is_toggled: true }
        | toggler::Status::Disabled { is_toggled: true } => toggler::Style {
            background: ON_PRIMARY.into(),
            background_border_width: 0.0,
            foreground: PRIMARY.into(),
            ..toggler_style(theme, status)
        },
        _ => toggler_style(theme, status),
    }
}

pub fn scrollable_style(theme: &Theme, status: scrollable::Status) -> scrollable::Style {
    let scroller = match status {
        scrollable::Status::Dragged { .. } => OUTLINE,
        _ => OUTLINE_VARIANT,
    };
    let base = scrollable::default(theme, status);
    let rail = scrollable::Rail {
        background: None,
        border: Border::default(),
        scroller: scrollable::Scroller {
            background: scroller.into(),
            border: border::rounded(RADIUS_PILL),
        },
    };
    scrollable::Style {
        vertical_rail: rail,
        horizontal_rail: rail,
        gap: None,
        ..base
    }
}

pub fn profile_card_button(selected: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_theme, status| {
        let hovered = matches!(status, button::Status::Hovered | button::Status::Pressed);
        let bg = if selected {
            SURFACE_VARIANT
        } else if hovered {
            SURFACE_BRIGHT
        } else {
            SURFACE_CONTAINER_LOW
        };
        let border_color = if selected {
            PRIMARY
        } else if hovered {
            with_alpha(PRIMARY, 0.45)
        } else {
            OUTLINE_VARIANT
        };
        let shadow = if selected {
            Shadow {
                color: with_alpha(PRIMARY, 0.12),
                offset: Vector::new(0.0, 2.0),
                blur_radius: 12.0,
            }
        } else {
            Shadow::default()
        };
        button::Style {
            background: Some(bg.into()),
            text_color: ON_SURFACE,
            border: Border {
                color: border_color,
                width: if selected { 1.5 } else { 1.0 },
                radius: RADIUS_INNER.into(),
            },
            shadow,
            ..button::Style::default()
        }
    }
}
