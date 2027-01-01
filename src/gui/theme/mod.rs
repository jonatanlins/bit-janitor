mod containers;
mod controls;
mod fonts;
mod palette;
#[cfg(test)]
mod tests;

/// Corner radius of page-level cards and dialogs.
pub const RADIUS_CARD: f32 = 28.0;
/// Corner radius of panels nested inside a card.
pub const RADIUS_INNER: f32 = 18.0;
/// Fully rounded ends for buttons, inputs, and badges.
pub const RADIUS_PILL: f32 = 9999.0;

pub use containers::*;
pub use controls::*;
pub use fonts::*;
pub use palette::*;
