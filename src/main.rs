mod config;

use std::{env, process::ExitCode};

use clap::Parser;
use config::{Cli, Command, Settings};

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Command::Check => match Settings::load(&cli, |key| {
            env::var_os(key).map(|value| value.into_string().unwrap_or_default())
        }) {
            Ok(Settings {
                public_bind: _public_bind,
                admin_bind: _admin_bind,
                database: _database,
            }) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("{error}");
                ExitCode::from(2)
            }
        },
    }
}
