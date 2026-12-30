//! Window and tray in the owner's session (phase 4).
#![windows_subsystem = "windows"]

use proxyswitch_ui::{measure, window};
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        [] | ["--startup"] | ["--show"] => {
            match window::run(args == ["--startup"], args.is_empty()) {
                Ok(()) => ExitCode::SUCCESS,
                Err(_) => ExitCode::FAILURE,
            }
        }
        ["--measure"] => match measure::run_measure(false) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("{e}");
                ExitCode::FAILURE
            }
        },
        ["--measure", "--software"] | ["--software", "--measure"] => {
            match measure::run_measure(true) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("{e}");
                    ExitCode::FAILURE
                }
            }
        }
        _ => ExitCode::from(2),
    }
}
