use super::*;
use iced::font::{Family, Weight};

#[test]
fn bundled_fonts_are_valid_opentype_binaries() {
    assert_eq!(BUNDLED_FONTS.len(), 7);
    for (idx, bytes) in BUNDLED_FONTS.iter().enumerate() {
        assert!(
            bytes.len() > 1024,
            "bundled font #{idx} unexpectedly small ({} bytes)",
            bytes.len()
        );
        let magic = &bytes[..4];
        assert!(
            magic == b"OTTO" || magic == [0x00, 0x01, 0x00, 0x00],
            "bundled font #{idx} has invalid OpenType/TrueType magic: {magic:?}"
        );
    }
}

#[test]
fn theme_fonts_bind_explicit_bundled_families_for_all_weights() {
    assert_eq!(FONT_SANS_REGULAR.family, Family::Name(FONT_SANS_FAMILY));
    assert_eq!(FONT_SANS_REGULAR.weight, Weight::Normal);
    assert_eq!(FONT_SANS_MEDIUM.family, Family::Name(FONT_SANS_FAMILY));
    assert_eq!(FONT_SANS_MEDIUM.weight, Weight::Medium);
    assert_eq!(FONT_SANS_SEMIBOLD.family, Family::Name(FONT_SANS_FAMILY));
    assert_eq!(FONT_SANS_SEMIBOLD.weight, Weight::Semibold);
    assert_eq!(FONT_SANS_BOLD.family, Family::Name(FONT_SANS_FAMILY));
    assert_eq!(FONT_SANS_BOLD.weight, Weight::Bold);

    assert_eq!(FONT_MONO.family, Family::Name(FONT_MONO_FAMILY));
    assert_eq!(FONT_MONO.weight, Weight::Normal);
    assert_eq!(FONT_MONO_MEDIUM.family, Family::Name(FONT_MONO_FAMILY));
    assert_eq!(FONT_MONO_MEDIUM.weight, Weight::Medium);
    assert_eq!(FONT_MONO_SEMIBOLD.family, Family::Name(FONT_MONO_FAMILY));
    assert_eq!(FONT_MONO_SEMIBOLD.weight, Weight::Semibold);
}
