use std::process::ExitCode;

#[cfg(feature = "cli")]
mod cli;

fn main() -> ExitCode {
    #[cfg(feature = "cli")]
    {
        cli::run()
    }
    #[cfg(not(feature = "cli"))]
    {
        eprintln!("error: this build of significant has no CLI support");
        ExitCode::from(2)
    }
}
