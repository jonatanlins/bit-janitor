use crate::core::types::RiskLevel;
use iced::widget::{button, container, progress_bar};
use iced::{Border, Color, Theme};

pub const BG_CANVAS: Color = Color::from_rgb(0.059, 0.067, 0.090); // #0F1117
pub const BG_SIDEBAR: Color = Color::from_rgb(0.082, 0.094, 0.133); // #151822
pub const BG_CARD: Color = Color::from_rgb(0.106, 0.122, 0.173); // #1B1F2C
pub const BG_CARD_ALT: Color = Color::from_rgb(0.133, 0.153, 0.216); // #222737
pub const BORDER_SUBTLE: Color = Color::from_rgb(0.157, 0.180, 0.251); // #282E40

pub const TEXT_PRIMARY: Color = Color::from_rgb(0.886, 0.910, 0.941); // #E2E8F0
pub const TEXT_MUTED: Color = Color::from_rgb(0.580, 0.639, 0.722); // #94A3B8

pub const ACCENT_BLUE: Color = Color::from_rgb(0.424, 0.620, 0.973); // #6C9EF8
pub const ACCENT_BLUE_HOVER: Color = Color::from_rgb(0.498, 0.690, 0.980);
pub const ACCENT_BLUE_TINT: Color = Color::from_rgb(0.118, 0.165, 0.267);

pub const RISK_SAFE_FG: Color = Color::from_rgb(0.204, 0.827, 0.600); // #34D399
pub const RISK_SAFE_BG: Color = Color::from_rgb(0.071, 0.192, 0.157);
pub const RISK_SAFE_BORDER: Color = Color::from_rgb(0.133, 0.353, 0.282);

pub const RISK_MODERATE_FG: Color = Color::from_rgb(0.984, 0.749, 0.141); // #FBBF24
pub const RISK_MODERATE_BG: Color = Color::from_rgb(0.200, 0.157, 0.078);
pub const RISK_MODERATE_BORDER: Color = Color::from_rgb(0.400, 0.302, 0.118);

pub const RISK_CAUTION_FG: Color = Color::from_rgb(0.973, 0.443, 0.443); // #F87171
pub const RISK_CAUTION_BG: Color = Color::from_rgb(0.220, 0.098, 0.114);
pub const RISK_CAUTION_BORDER: Color = Color::from_rgb(0.431, 0.161, 0.196);

pub const CATEGORY_BADGE_FG: Color = TEXT_MUTED;
pub const CATEGORY_BADGE_BG: Color = BG_CARD_ALT;
pub const CATEGORY_BADGE_BORDER: Color = BORDER_SUBTLE;

pub fn canvas_style(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(BG_CANVAS.into()),
        text_color: Some(TEXT_PRIMARY),
        ..container::Style::default()
    }
}

pub fn sidebar_style(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(BG_SIDEBAR.into()),
        text_color: Some(TEXT_PRIMARY),
        border: Border {
            color: BORDER_SUBTLE,
            width: 1.0,
            radius: 0.0.into(),
        },
        ..container::Style::default()
    }
}

pub fn card_style(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(BG_CARD.into()),
        text_color: Some(TEXT_PRIMARY),
        border: Border {
            color: BORDER_SUBTLE,
            width: 1.0,
            radius: 12.0.into(),
        },
        ..container::Style::default()
    }
}

pub fn item_row_style(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(BG_CARD_ALT.into()),
        text_color: Some(TEXT_PRIMARY),
        border: Border {
            color: BORDER_SUBTLE,
            width: 1.0,
            radius: 8.0.into(),
        },
        ..container::Style::default()
    }
}

pub fn modal_card_style(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(BG_SIDEBAR.into()),
        text_color: Some(TEXT_PRIMARY),
        border: Border {
            color: ACCENT_BLUE,
            width: 1.0,
            radius: 14.0.into(),
        },
        ..container::Style::default()
    }
}

pub fn log_drawer_style(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(BG_SIDEBAR.into()),
        text_color: Some(TEXT_PRIMARY),
        border: Border {
            color: BORDER_SUBTLE,
            width: 1.0,
            radius: 10.0.into(),
        },
        ..container::Style::default()
    }
}

pub fn badge_container_style(fg: Color, bg: Color, border_color: Color) -> container::Style {
    container::Style {
        background: Some(bg.into()),
        text_color: Some(fg),
        border: Border {
            color: border_color,
            width: 1.0,
            radius: 6.0.into(),
        },
        ..container::Style::default()
    }
}

pub fn risk_colors(risk: RiskLevel) -> (Color, Color, Color) {
    match risk {
        RiskLevel::Safe => (RISK_SAFE_FG, RISK_SAFE_BG, RISK_SAFE_BORDER),
        RiskLevel::Moderate => (RISK_MODERATE_FG, RISK_MODERATE_BG, RISK_MODERATE_BORDER),
        RiskLevel::Caution => (RISK_CAUTION_FG, RISK_CAUTION_BG, RISK_CAUTION_BORDER),
    }
}

pub fn primary_button(_theme: &Theme, status: button::Status) -> button::Style {
    let bg = match status {
        button::Status::Hovered | button::Status::Pressed => ACCENT_BLUE_HOVER,
        button::Status::Disabled => Color::from_rgb(0.22, 0.27, 0.36),
        button::Status::Active => ACCENT_BLUE,
    };
    let fg = match status {
        button::Status::Disabled => TEXT_MUTED,
        _ => Color::from_rgb(0.05, 0.07, 0.11),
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
        button::Status::Hovered | button::Status::Pressed => Color::from_rgb(0.18, 0.21, 0.29),
        _ => BG_CARD_ALT,
    };
    button::Style {
        background: Some(bg.into()),
        text_color: TEXT_PRIMARY,
        border: Border {
            color: BORDER_SUBTLE,
            width: 1.0,
            radius: 8.0.into(),
        },
        ..button::Style::default()
    }
}

pub fn danger_button(_theme: &Theme, status: button::Status) -> button::Style {
    let bg = match status {
        button::Status::Hovered | button::Status::Pressed => Color::from_rgb(0.98, 0.36, 0.36),
        button::Status::Disabled => Color::from_rgb(0.28, 0.17, 0.18),
        button::Status::Active => Color::from_rgb(0.88, 0.29, 0.29),
    };
    let fg = match status {
        button::Status::Disabled => TEXT_MUTED,
        _ => Color::WHITE,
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
            ACCENT_BLUE_TINT
        } else if matches!(status, button::Status::Hovered | button::Status::Pressed) {
            BG_CARD_ALT
        } else {
            Color::TRANSPARENT
        };
        let border_color = if active {
            ACCENT_BLUE
        } else {
            Color::TRANSPARENT
        };
        button::Style {
            background: Some(bg.into()),
            text_color: if active { ACCENT_BLUE } else { TEXT_PRIMARY },
            border: Border {
                color: border_color,
                width: if active { 1.0 } else { 0.0 },
                radius: 8.0.into(),
            },
            ..button::Style::default()
        }
    }
}

pub fn disk_bar_style(_theme: &Theme) -> progress_bar::Style {
    progress_bar::Style {
        background: BG_CARD_ALT.into(),
        bar: ACCENT_BLUE.into(),
        border: Border {
            color: BORDER_SUBTLE,
            width: 1.0,
            radius: 5.0.into(),
        },
    }
}
