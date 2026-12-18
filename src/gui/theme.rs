use crate::core::types::RiskLevel;
use iced::font::{self, Family, Weight};
use iced::widget::{button, checkbox, container, progress_bar};
use iced::{Border, Color, Font, Shadow, Theme, Vector};

// BitJanitor Midnight Utility System — Dark Mode Palette
pub const SURFACE: Color = Color::from_rgb8(0x15, 0x19, 0x2B);
pub const SURFACE_DIM: Color = Color::from_rgb8(0x10, 0x14, 0x23);
pub const SURFACE_CONTAINER_LOW: Color = Color::from_rgb8(0x1B, 0x21, 0x38);
pub const SURFACE_CONTAINER: Color = Color::from_rgb8(0x21, 0x28, 0x42);
pub const SURFACE_BRIGHT: Color = Color::from_rgb8(0x2A, 0x33, 0x52);
pub const SURFACE_CONTAINER_HIGHEST: Color = Color::from_rgb8(0x33, 0x3E, 0x63);
pub const SURFACE_VARIANT: Color = Color::from_rgb8(0x1E, 0x3A, 0x5F);

pub const OUTLINE: Color = Color::from_rgb8(0x64, 0x74, 0x8B);
pub const OUTLINE_VARIANT: Color = Color::from_rgb8(0x2E, 0x38, 0x59);

pub const ON_SURFACE: Color = Color::from_rgb8(0xF1, 0xF5, 0xF9);
pub const ON_SURFACE_VARIANT: Color = Color::from_rgb8(0x95, 0xA4, 0xB8);

pub const PRIMARY: Color = Color::from_rgb8(0x38, 0xBD, 0xF8);
pub const ON_PRIMARY: Color = Color::from_rgb8(0x08, 0x2F, 0x49);
pub const PRIMARY_CONTAINER: Color = Color::from_rgb8(0x02, 0x84, 0xC7);

pub const SECONDARY: Color = Color::from_rgb8(0x34, 0xD3, 0x99);
pub const SECONDARY_CONTAINER: Color = Color::from_rgb8(0x06, 0x4E, 0x3B);
pub const ON_SECONDARY_CONTAINER: Color = Color::from_rgb8(0xA7, 0xF3, 0xD0);

pub const TERTIARY: Color = Color::from_rgb8(0xFB, 0xBF, 0x24);
pub const TERTIARY_CONTAINER: Color = Color::from_rgb8(0x78, 0x35, 0x0F);
pub const ON_TERTIARY_CONTAINER: Color = Color::from_rgb8(0xFD, 0xE6, 0x8A);

pub const ERROR: Color = Color::from_rgb8(0xF8, 0x71, 0x71);
pub const ON_ERROR: Color = Color::from_rgb8(0x45, 0x0A, 0x0A);
pub const ERROR_CONTAINER: Color = Color::from_rgb8(0x7F, 0x1D, 0x1D);
pub const ON_ERROR_CONTAINER: Color = Color::from_rgb8(0xFE, 0xCA, 0xCA);

// Typography helpers (system sans + Font::MONOSPACE)
pub const FONT_SANS_MEDIUM: Font = Font {
    weight: Weight::Medium,
    ..Font::DEFAULT
};
pub const FONT_SANS_SEMIBOLD: Font = Font {
    weight: Weight::Semibold,
    ..Font::DEFAULT
};
pub const FONT_SANS_BOLD: Font = Font {
    weight: Weight::Bold,
    ..Font::DEFAULT
};
pub const FONT_MONO: Font = Font::MONOSPACE;
pub const FONT_MONO_MEDIUM: Font = Font {
    family: Family::Monospace,
    weight: Weight::Medium,
    stretch: font::Stretch::Normal,
    style: font::Style::Normal,
};
pub const FONT_MONO_SEMIBOLD: Font = Font {
    family: Family::Monospace,
    weight: Weight::Semibold,
    stretch: font::Stretch::Normal,
    style: font::Style::Normal,
};

pub fn with_alpha(color: Color, alpha: f32) -> Color {
    Color { a: alpha, ..color }
}

pub fn canvas_style(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(SURFACE.into()),
        text_color: Some(ON_SURFACE),
        ..container::Style::default()
    }
}

pub fn sidebar_style(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(SURFACE_CONTAINER_LOW.into()),
        text_color: Some(ON_SURFACE),
        border: Border {
            color: OUTLINE_VARIANT,
            width: 1.0,
            radius: 0.0.into(),
        },
        ..container::Style::default()
    }
}

pub fn top_bar_style(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(SURFACE.into()),
        text_color: Some(ON_SURFACE),
        border: Border {
            color: OUTLINE_VARIANT,
            width: 1.0,
            radius: 0.0.into(),
        },
        ..container::Style::default()
    }
}

pub fn volume_card_style(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(SURFACE_CONTAINER.into()),
        text_color: Some(ON_SURFACE),
        border: Border {
            color: OUTLINE_VARIANT,
            width: 1.0,
            radius: 12.0.into(),
        },
        ..container::Style::default()
    }
}

pub fn card_style(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(SURFACE_CONTAINER.into()),
        text_color: Some(ON_SURFACE),
        border: Border {
            color: OUTLINE_VARIANT,
            width: 1.0,
            radius: 12.0.into(),
        },
        ..container::Style::default()
    }
}

pub fn module_card_style(selected: bool, dimmed: bool) -> impl Fn(&Theme) -> container::Style {
    move |_theme| {
        let border_color = if selected {
            with_alpha(PRIMARY, 0.72)
        } else {
            OUTLINE_VARIANT
        };
        let shadow = if selected {
            Shadow {
                color: with_alpha(PRIMARY, 0.14),
                offset: Vector::new(0.0, 4.0),
                blur_radius: 16.0,
            }
        } else {
            Shadow::default()
        };
        let bg = if dimmed && !selected {
            SURFACE_CONTAINER_LOW
        } else {
            SURFACE_CONTAINER
        };
        container::Style {
            background: Some(bg.into()),
            text_color: Some(if dimmed && !selected {
                ON_SURFACE_VARIANT
            } else {
                ON_SURFACE
            }),
            border: Border {
                color: border_color,
                width: 1.0,
                radius: 12.0.into(),
            },
            shadow,
            ..container::Style::default()
        }
    }
}

pub fn table_container_style(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(SURFACE_CONTAINER.into()),
        text_color: Some(ON_SURFACE),
        border: Border {
            color: OUTLINE_VARIANT,
            width: 1.0,
            radius: 12.0.into(),
        },
        ..container::Style::default()
    }
}

pub fn table_header_style(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(SURFACE_CONTAINER_LOW.into()),
        text_color: Some(ON_SURFACE_VARIANT),
        border: Border {
            color: OUTLINE_VARIANT,
            width: 1.0,
            radius: 0.0.into(),
        },
        ..container::Style::default()
    }
}

pub fn table_row_style(selected: bool) -> impl Fn(&Theme) -> container::Style {
    move |_theme| container::Style {
        background: Some(if selected {
            SURFACE_VARIANT.into()
        } else {
            SURFACE_CONTAINER.into()
        }),
        text_color: Some(ON_SURFACE),
        ..container::Style::default()
    }
}

pub fn stepper_pill_style(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(SURFACE_CONTAINER_LOW.into()),
        text_color: Some(ON_SURFACE),
        border: Border {
            color: OUTLINE_VARIANT,
            width: 1.0,
            radius: 8.0.into(),
        },
        ..container::Style::default()
    }
}

pub fn log_panel_style(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(SURFACE_DIM.into()),
        text_color: Some(ON_SURFACE),
        border: Border {
            color: OUTLINE_VARIANT,
            width: 1.0,
            radius: 12.0.into(),
        },
        ..container::Style::default()
    }
}

pub fn modal_card_style(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(SURFACE_CONTAINER_LOW.into()),
        text_color: Some(ON_SURFACE),
        border: Border {
            color: PRIMARY,
            width: 1.0,
            radius: 12.0.into(),
        },
        shadow: Shadow {
            color: with_alpha(Color::BLACK, 0.55),
            offset: Vector::new(0.0, 12.0),
            blur_radius: 32.0,
        },
        ..container::Style::default()
    }
}

pub fn pill_badge_style(fg: Color, bg: Color, border_color: Color) -> container::Style {
    container::Style {
        background: Some(bg.into()),
        text_color: Some(fg),
        border: Border {
            color: border_color,
            width: 1.0,
            radius: 9999.0.into(),
        },
        ..container::Style::default()
    }
}

pub fn banner_style(fg: Color, bg: Color, border_color: Color) -> container::Style {
    container::Style {
        background: Some(bg.into()),
        text_color: Some(fg),
        border: Border {
            color: border_color,
            width: 1.0,
            radius: 8.0.into(),
        },
        ..container::Style::default()
    }
}

pub fn brand_icon_box_style(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(PRIMARY.into()),
        text_color: Some(ON_PRIMARY),
        border: Border {
            color: Color::TRANSPARENT,
            width: 0.0,
            radius: 8.0.into(),
        },
        ..container::Style::default()
    }
}

pub fn status_dot_style(color: Color) -> impl Fn(&Theme) -> container::Style {
    move |_theme| container::Style {
        background: Some(color.into()),
        border: Border {
            color: Color::TRANSPARENT,
            width: 0.0,
            radius: 9999.0.into(),
        },
        ..container::Style::default()
    }
}

pub fn risk_colors(risk: RiskLevel) -> (Color, Color, Color) {
    match risk {
        RiskLevel::Safe => (
            ON_SECONDARY_CONTAINER,
            SECONDARY_CONTAINER,
            with_alpha(SECONDARY, 0.35),
        ),
        RiskLevel::Moderate => (
            ON_TERTIARY_CONTAINER,
            TERTIARY_CONTAINER,
            with_alpha(TERTIARY, 0.35),
        ),
        RiskLevel::Caution => (ON_ERROR_CONTAINER, ERROR_CONTAINER, with_alpha(ERROR, 0.35)),
    }
}

pub fn risk_accent_color(risk: RiskLevel) -> Color {
    match risk {
        RiskLevel::Safe => SECONDARY,
        RiskLevel::Moderate => TERTIARY,
        RiskLevel::Caution => ERROR,
    }
}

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
            radius: 8.0.into(),
        },
        ..button::Style::default()
    }
}

pub fn secondary_button(_theme: &Theme, status: button::Status) -> button::Style {
    let bg = match status {
        button::Status::Hovered | button::Status::Pressed => SURFACE_BRIGHT,
        button::Status::Disabled => SURFACE_CONTAINER_LOW,
        button::Status::Active => SURFACE_CONTAINER,
    };
    let fg = match status {
        button::Status::Disabled => OUTLINE,
        _ => ON_SURFACE,
    };
    button::Style {
        background: Some(bg.into()),
        text_color: fg,
        border: Border {
            color: OUTLINE_VARIANT,
            width: 1.0,
            radius: 8.0.into(),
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
            radius: 8.0.into(),
        },
        ..button::Style::default()
    }
}

pub fn nav_button(active: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_theme, status| {
        let bg = if active {
            SURFACE_VARIANT
        } else if matches!(status, button::Status::Hovered | button::Status::Pressed) {
            SURFACE_CONTAINER
        } else {
            Color::TRANSPARENT
        };
        let border_color = if active {
            with_alpha(PRIMARY, 0.45)
        } else {
            Color::TRANSPARENT
        };
        let text_color = if active {
            PRIMARY
        } else if matches!(status, button::Status::Hovered | button::Status::Pressed) {
            ON_SURFACE
        } else {
            ON_SURFACE_VARIANT
        };
        button::Style {
            background: Some(bg.into()),
            text_color,
            border: Border {
                color: border_color,
                width: if active { 1.0 } else { 0.0 },
                radius: 8.0.into(),
            },
            ..button::Style::default()
        }
    }
}

pub fn pill_filter_button(active: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_theme, status| {
        let bg = if active {
            PRIMARY
        } else if matches!(status, button::Status::Hovered | button::Status::Pressed) {
            SURFACE_BRIGHT
        } else {
            SURFACE_CONTAINER_LOW
        };
        button::Style {
            background: Some(bg.into()),
            text_color: if active {
                ON_PRIMARY
            } else {
                ON_SURFACE_VARIANT
            },
            border: Border {
                color: if active {
                    Color::TRANSPARENT
                } else {
                    OUTLINE_VARIANT
                },
                width: if active { 0.0 } else { 1.0 },
                radius: 9999.0.into(),
            },
            ..button::Style::default()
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
                PRIMARY_CONTAINER
            } else {
                PRIMARY
            }
        } else if matches!(status, button::Status::Hovered | button::Status::Pressed) && !disabled {
            SURFACE_BRIGHT
        } else {
            SURFACE_CONTAINER_LOW
        };
        button::Style {
            background: Some(bg.into()),
            text_color: if checked { ON_PRIMARY } else { OUTLINE },
            border: Border {
                color: if checked { PRIMARY } else { OUTLINE },
                width: 1.5,
                radius: 9999.0.into(),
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

pub fn hero_ring_button(_theme: &Theme, status: button::Status) -> button::Style {
    let bg = match status {
        button::Status::Hovered | button::Status::Pressed => with_alpha(SURFACE_BRIGHT, 0.25),
        _ => Color::TRANSPARENT,
    };
    button::Style {
        background: Some(bg.into()),
        text_color: ON_SURFACE,
        border: Border {
            color: Color::TRANSPARENT,
            width: 0.0,
            radius: 9999.0.into(),
        },
        ..button::Style::default()
    }
}

pub fn link_text_button(_theme: &Theme, _status: button::Status) -> button::Style {
    button::Style {
        background: None,
        text_color: ON_SURFACE,
        border: Border::default(),
        ..button::Style::default()
    }
}

pub fn disk_bar_style(_theme: &Theme) -> progress_bar::Style {
    progress_bar::Style {
        background: SURFACE_CONTAINER_LOW.into(),
        bar: PRIMARY.into(),
        border: Border {
            color: Color::TRANSPARENT,
            width: 0.0,
            radius: 9999.0.into(),
        },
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
            radius: 5.0.into(),
        },
        text_color: Some(ON_SURFACE),
    }
}
