use crate::core::types::RiskLevel;
use iced::Color;

// Neutral dark surfaces with one lime accent. Violet marks personal files in disk charts.
pub const SURFACE: Color = Color::from_rgb8(0x1B, 0x1B, 0x1B);
pub const SURFACE_DIM: Color = Color::from_rgb8(0x22, 0x22, 0x22);
pub const SURFACE_CONTAINER_LOW: Color = Color::from_rgb8(0x22, 0x22, 0x22);
pub const SURFACE_CONTAINER: Color = Color::from_rgb8(0x29, 0x29, 0x29);
pub const SURFACE_BRIGHT: Color = Color::from_rgb8(0x36, 0x36, 0x36);
pub const SURFACE_CONTAINER_HIGHEST: Color = Color::from_rgb8(0x40, 0x40, 0x40);
pub const SURFACE_VARIANT: Color = Color::from_rgb8(0x33, 0x3C, 0x1D);

pub const OUTLINE: Color = Color::from_rgb8(0x7A, 0x7A, 0x7A);
pub const OUTLINE_VARIANT: Color = Color::from_rgb8(0x38, 0x38, 0x38);

pub const ON_SURFACE: Color = Color::from_rgb8(0xFF, 0xFF, 0xFF);
pub const ON_SURFACE_VARIANT: Color = Color::from_rgb8(0xB4, 0xB4, 0xB4);

pub const PRIMARY: Color = Color::from_rgb8(0xD6, 0xFB, 0x6B);
pub const ON_PRIMARY: Color = Color::from_rgb8(0x16, 0x1A, 0x08);
pub const PRIMARY_CONTAINER: Color = Color::from_rgb8(0xC3, 0xE8, 0x5A);

/// Secondary text on a [`PRIMARY`] surface.
pub const ON_PRIMARY_VARIANT: Color = Color::from_rgb8(0x4B, 0x5A, 0x1C);

pub const VIOLET: Color = Color::from_rgb8(0xA1, 0x8C, 0xFF);

pub const SECONDARY: Color = Color::from_rgb8(0xD6, 0xFB, 0x6B);
pub const SECONDARY_CONTAINER: Color = Color::from_rgb8(0x33, 0x3C, 0x1D);
pub const ON_SECONDARY_CONTAINER: Color = Color::from_rgb8(0xD6, 0xFB, 0x6B);

pub const TERTIARY: Color = Color::from_rgb8(0xFF, 0xD2, 0x7A);
pub const TERTIARY_CONTAINER: Color = Color::from_rgb8(0x40, 0x35, 0x1A);
pub const ON_TERTIARY_CONTAINER: Color = Color::from_rgb8(0xFF, 0xD2, 0x7A);

pub const ERROR: Color = Color::from_rgb8(0xFF, 0x8A, 0x78);
pub const ON_ERROR: Color = Color::from_rgb8(0x2B, 0x0B, 0x07);
pub const ERROR_CONTAINER: Color = Color::from_rgb8(0x48, 0x23, 0x1F);
pub const ON_ERROR_CONTAINER: Color = Color::from_rgb8(0xFF, 0xA7, 0x98);

/// Palette slices for the Disk Analyzer segmented breakdown bar and ranked entry swatches.
pub const ANALYZER_SEGMENTS: [Color; 6] = [
    VIOLET,
    PRIMARY,
    ON_SURFACE,
    Color::from_rgb8(0xFF, 0x9D, 0x5C),
    Color::from_rgb8(0x5C, 0xC8, 0xFF),
    OUTLINE,
];

pub fn with_alpha(color: Color, alpha: f32) -> Color {
    Color { a: alpha, ..color }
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
