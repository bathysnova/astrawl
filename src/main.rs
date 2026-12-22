//! Command line entry point.

mod start;
mod subscribe;

use std::error::Error;
use std::process::ExitCode;

use astrawl::collect::describe;
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(version, about)]
struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run a node
    Start(start::Args),
    /// Print what one subscription receives, to debug a target
    Subscribe(Box<subscribe::Args>),
}

#[tokio::main]
async fn main() -> ExitCode {
    let result: Result<(), Box<dyn Error + Send + Sync>> = match Args::parse().command {
        Command::Start(args) => start::run(args).await,
        Command::Subscribe(args) => subscribe::run(*args).await,
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Error: {}", describe(error.as_ref()));
            ExitCode::FAILURE
        }
    }
}
