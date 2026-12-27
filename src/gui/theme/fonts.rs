use iced::Font;
use iced::font::{self, Family, Weight};

// Bundled static OpenType fonts (IBM Plex Sans + IBM Plex Mono, SIL OFL-1.1).
// Bundling explicit static weight faces prevents Iced 0.14 / cosmic-text 0.15
// from falling back to arbitrary non-Latin system fonts (rendering tofu boxes)
// on hosts where generic sans-serif/monospace fonts are variable fonts or lack
// static Medium/SemiBold/Bold weights.
pub const FONT_SANS_FAMILY: &str = "IBM Plex Sans";
pub const FONT_MONO_FAMILY: &str = "IBM Plex Mono";

pub const BUNDLED_FONTS: &[&[u8]] = &[
    include_bytes!("../../../assets/fonts/IBMPlexSans-Regular.otf"),
    include_bytes!("../../../assets/fonts/IBMPlexSans-Medium.otf"),
    include_bytes!("../../../assets/fonts/IBMPlexSans-SemiBold.otf"),
    include_bytes!("../../../assets/fonts/IBMPlexSans-Bold.otf"),
    include_bytes!("../../../assets/fonts/IBMPlexMono-Regular.otf"),
    include_bytes!("../../../assets/fonts/IBMPlexMono-Medium.otf"),
    include_bytes!("../../../assets/fonts/IBMPlexMono-SemiBold.otf"),
];

pub const FONT_SANS_REGULAR: Font = Font {
    family: Family::Name(FONT_SANS_FAMILY),
    weight: Weight::Normal,
    stretch: font::Stretch::Normal,
    style: font::Style::Normal,
};
pub const FONT_SANS_MEDIUM: Font = Font {
    weight: Weight::Medium,
    ..FONT_SANS_REGULAR
};
pub const FONT_SANS_SEMIBOLD: Font = Font {
    weight: Weight::Semibold,
    ..FONT_SANS_REGULAR
};
pub const FONT_SANS_BOLD: Font = Font {
    weight: Weight::Bold,
    ..FONT_SANS_REGULAR
};
pub const FONT_MONO: Font = Font {
    family: Family::Name(FONT_MONO_FAMILY),
    weight: Weight::Normal,
    stretch: font::Stretch::Normal,
    style: font::Style::Normal,
};
pub const FONT_MONO_MEDIUM: Font = Font {
    weight: Weight::Medium,
    ..FONT_MONO
};
pub const FONT_MONO_SEMIBOLD: Font = Font {
    weight: Weight::Semibold,
    ..FONT_MONO
};
