use clap::Parser;
use nix_cleaner::cli::{self, Cli};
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
                if nix_cleaner::core::sys::is_running_as_root() {
                    eprintln!(
                        "Error: Refusing to launch the Nix Cleaner GUI as root. Run as your regular user; privileged actions use Polkit (pkexec) on demand."
                    );
                    process::exit(1);
                }

                if let Err(err) = nix_cleaner::gui::run() {
                    eprintln!("GUI error: {err}");
                    process::exit(1);
                }
            }

            #[cfg(not(feature = "gui"))]
            {
                let mut cmd = <Cli as clap::CommandFactory>::command();
                let _ = cmd.print_help();
                println!(
                    "\nNote: GUI support is disabled in this headless CLI build (`nix-cleaner-cli`). Pass a subcommand such as `scan` or `clean`."
                );
            }
        }
    }
}
