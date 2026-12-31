pub mod app;
pub mod copy;
pub mod icons;
pub mod schedule_state;
pub mod state;
pub mod theme;
pub mod views;
pub mod widgets;

use app::App;
use iced::{Size, window};

/// Launches the native Iced GUI application.
pub fn run() -> iced::Result {
    let mut app = iced::application(App::boot, App::update, App::view)
        .title("BitJanitor")
        .theme(|_: &App| iced::Theme::Dark)
        .subscription(App::subscription)
        .default_font(theme::FONT_SANS_REGULAR)
        .exit_on_close_request(false)
        .window(window::Settings {
            size: Size::new(1240.0, 840.0),
            min_size: Some(Size::new(900.0, 620.0)),
            ..window::Settings::default()
        })
        .centered();

    for font_bytes in theme::BUNDLED_FONTS {
        app = app.font(*font_bytes);
    }

    app.run()
}
