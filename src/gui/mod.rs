pub mod app;
pub mod copy;
pub mod icons;
pub mod theme;
pub mod views;
pub mod widgets;

use app::App;
use iced::{Size, window};

/// Launches the native Iced GUI application.
pub fn run() -> iced::Result {
    iced::application(App::boot, App::update, App::view)
        .title(App::title)
        .theme(App::theme)
        .subscription(App::subscription)
        .exit_on_close_request(false)
        .window(window::Settings {
            size: Size::new(1240.0, 840.0),
            min_size: Some(Size::new(900.0, 620.0)),
            ..window::Settings::default()
        })
        .centered()
        .run()
}
