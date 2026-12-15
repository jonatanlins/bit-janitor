pub mod app;
pub mod copy;
pub mod theme;
pub mod views;

use app::App;

/// Launches the native Iced GUI application.
pub fn run() -> iced::Result {
    iced::application(App::boot, App::update, App::view)
        .title(App::title)
        .theme(App::theme)
        .subscription(App::subscription)
        .window_size((1140.0, 740.0))
        .centered()
        .run()
}
