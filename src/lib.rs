pub mod cli;
pub mod core;
#[cfg(feature = "gui")]
pub mod gui;

/// Version shown to users. The Nix flake sets `BIT_JANITOR_VERSION` at build time to
/// append the commit (e.g. `0.5.0+b515f30`); other builds use the Cargo version.
pub const VERSION: &str = match option_env!("BIT_JANITOR_VERSION") {
    Some(version) => version,
    None => env!("CARGO_PKG_VERSION"),
};
