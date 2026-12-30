use bit_janitor::cli::{self, Cli};
use clap::Parser;
use std::process;

fn main() {
    let parsed = Cli::parse();

    match parsed.command {
        Some(command) => {
            if let Err(err) = cli::run(command) {
                eprintln!("Error: {err}");
                process::exit(1);
            }
        }
        None => {
            #[cfg(feature = "gui")]
            {
                if bit_janitor::core::sys::is_running_as_root() {
                    eprintln!(
                        "{}",
                        bit_janitor::gui::copy::root_gui_refusal_message(
                            bit_janitor::core::command::HostPlatform::current()
                        )
                    );
                    process::exit(1);
                }

                if let Err(err) = bit_janitor::gui::run() {
                    eprintln!("GUI error: {err}");
                    process::exit(1);
                }
            }

            #[cfg(not(feature = "gui"))]
            {
                let mut cmd = <Cli as clap::CommandFactory>::command();
                let _ = cmd.print_help();
                println!(
                    "\nNote: GUI support is disabled in this headless CLI build (`bit-janitor-cli`). Pass a subcommand such as `scan`, `clean`, or `analyze`."
                );
            }
        }
    }
}
