#![cfg_attr(
    all(feature = "gui", not(feature = "cli")),
    windows_subsystem = "windows"
)]

use std::process::ExitCode;

#[cfg(feature = "cli")]
mod cli;
#[cfg(feature = "gui")]
mod gui;

#[cfg(all(feature = "gui", feature = "cli"))]
fn has_display() -> bool {
    #[cfg(any(target_os = "macos", target_os = "windows"))]
    {
        true
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        std::env::var_os("DISPLAY").is_some_and(|v| !v.is_empty())
            || std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty())
    }
}

fn main() -> ExitCode {
    #[cfg(all(feature = "gui", feature = "cli"))]
    {
        if std::env::args_os().len() == 1 && has_display() {
            match gui::run() {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("error: {error}");
                    ExitCode::from(2)
                }
            }
        } else {
            cli::run()
        }
    }

    #[cfg(all(feature = "cli", not(feature = "gui")))]
    {
        cli::run()
    }

    #[cfg(all(feature = "gui", not(feature = "cli")))]
    {
        match gui::run() {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("error: {error}");
                ExitCode::from(2)
            }
        }
    }

    #[cfg(not(any(feature = "cli", feature = "gui")))]
    {
        eprintln!("error: this build of significant has neither CLI nor GUI support");
        ExitCode::from(2)
    }
}
