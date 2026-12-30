//! `proxyswitch-svc.exe`: the service (phase 3) and its standalone commands (task 2.2).

use proxyswitch_svc::commands;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["service"] => commands::run_service(),
        ["console"] => commands::console(),
        ["off"] => commands::off(false),
        ["off", "--notify"] => commands::off(true),
        ["status"] => commands::status(),
        ["check-off"] => commands::check_off(),
        ["check-boot"] => commands::check_boot(),
        ["release-boot"] => commands::release_boot(),
        ["check-config"] => commands::check_config(),
        ["import-settings", path] => commands::import_settings(path, None),
        ["import-settings", path, "--owner-sid", sid] => commands::import_settings(path, Some(sid)),
        #[cfg(debug_assertions)]
        ["dev-wfp", rest @ ..] => commands::dev_wfp(rest),
        _ => commands::usage(),
    }
}
