//! deployer: OIDC-authenticated, cosign-verifying deploy server.
//!
//! Phase 0 only ships configuration checking; the HTTP API comes in phase 1.

use std::path::Path;
use std::process::ExitCode;

use deployer_config::Config;

const USAGE: &str = "usage: deployer check-config <path>";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["check-config", path] => check_config(Path::new(path)),
        ["--help" | "-h"] => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}

fn check_config(path: &Path) -> ExitCode {
    match Config::load(path) {
        Ok(config) => {
            let environments: usize = config.projects.values().map(|p| p.environments.len()).sum();
            println!(
                "configuration OK: {} issuer(s), {} project(s), {} environment(s)",
                config.issuers.len(),
                config.projects.len(),
                environments
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
