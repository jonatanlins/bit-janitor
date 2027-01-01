use super::palette::*;
use super::{RADIUS_CARD, RADIUS_INNER, RADIUS_PILL};
use iced::widget::container;
use iced::{Border, Color, Shadow, Theme, Vector};

pub fn canvas_style(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(SURFACE.into()),
        text_color: Some(ON_SURFACE),
        ..container::Style::default()
    }
}

pub fn top_bar_style(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(SURFACE.into()),
        text_color: Some(ON_SURFACE),
        border: Border {
            color: Color::TRANSPARENT,
            width: 0.0,
            radius: 0.0.into(),
        },
        ..container::Style::default()
    }
}

pub fn card_style(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(SURFACE_CONTAINER.into()),
        text_color: Some(ON_SURFACE),
        border: Border {
            color: Color::TRANSPARENT,
            width: 0.0,
            radius: RADIUS_CARD.into(),
        },
        ..container::Style::default()
    }
}

pub fn table_header_style(_theme: &Theme) -> container::Style {
    container::Style {
        background: None,
        text_color: Some(ON_SURFACE_VARIANT),
        border: Border {
            color: OUTLINE_VARIANT,
            width: 0.0,
            radius: 0.0.into(),
        },
        ..container::Style::default()
    }
}

pub fn table_row_style(selected: bool) -> impl Fn(&Theme) -> container::Style {
    move |_theme| container::Style {
        background: Some(if selected {
            with_alpha(SURFACE_BRIGHT, 0.4).into()
        } else {
            Color::TRANSPARENT.into()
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
            color: Color::TRANSPARENT,
            width: 0.0,
            radius: RADIUS_PILL.into(),
        },
        ..container::Style::default()
    }
}

pub fn log_panel_style(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(SURFACE_CONTAINER.into()),
        text_color: Some(ON_SURFACE),
        border: Border {
            color: Color::TRANSPARENT,
            width: 0.0,
            radius: RADIUS_CARD.into(),
        },
        ..container::Style::default()
    }
}

pub fn modal_card_style(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(SURFACE_CONTAINER.into()),
        text_color: Some(ON_SURFACE),
        border: Border {
            color: Color::TRANSPARENT,
            width: 0.0,
            radius: RADIUS_CARD.into(),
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

/// Full-color card for the main figure of a page.
pub fn accent_card_style(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(PRIMARY.into()),
        text_color: Some(ON_PRIMARY),
        border: Border::default().rounded(RADIUS_CARD),
        ..container::Style::default()
    }
}

/// Outlined circle behind a category icon.
pub fn icon_ring_style(_theme: &Theme) -> container::Style {
    container::Style {
        border: Border::default()
            .rounded(9999.0)
            .width(1.0)
            .color(SURFACE_CONTAINER_HIGHEST),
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
            radius: RADIUS_INNER.into(),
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

pub fn subtle_panel_style(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(SURFACE_CONTAINER_LOW.into()),
        text_color: Some(ON_SURFACE),
        border: Border {
            color: Color::TRANSPARENT,
            width: 0.0,
            radius: RADIUS_INNER.into(),
        },
        ..container::Style::default()
    }
}

pub fn radio_dot_style(selected: bool) -> impl Fn(&Theme) -> container::Style {
    move |_theme| container::Style {
        background: Some(if selected {
            PRIMARY.into()
        } else {
            Color::TRANSPARENT.into()
        }),
        text_color: Some(if selected { ON_PRIMARY } else { OUTLINE }),
        border: Border {
            color: if selected { PRIMARY } else { OUTLINE },
            width: 1.5,
            radius: 9999.0.into(),
        },
        ..container::Style::default()
    }
}
