use crate::core::types::RiskLevel;
use iced::Color;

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

/// Palette slices for the Disk Analyzer segmented breakdown bar and ranked entry swatches.
pub const ANALYZER_SEGMENTS: [Color; 6] = [
    PRIMARY,
    SECONDARY,
    TERTIARY,
    Color::from_rgb8(0xA7, 0x8B, 0xFA),
    Color::from_rgb8(0xFB, 0x71, 0x85),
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
