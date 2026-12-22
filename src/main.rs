//! Command line entry point.

mod cli;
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
    /// Manage the devices to collect from
    Target(cli::TargetCommand),
    /// Manage the settings targets inherit
    Template(cli::TemplateCommand),
    /// Manage the data to collect
    SubscriptionList(cli::SubscriptionListCommand),
    /// Manage the destinations of the data
    Output(cli::OutputCommand),
    /// Show how the collections of a node go
    Status(cli::StatusCommand),
}

#[tokio::main]
async fn main() -> ExitCode {
    let result: Result<(), Box<dyn Error + Send + Sync>> = match Args::parse().command {
        Command::Start(args) => start::run(args).await,
        Command::Subscribe(args) => subscribe::run(*args).await,
        Command::Target(command) => cli::target(command).await,
        Command::Template(command) => cli::template(command).await,
        Command::SubscriptionList(command) => cli::subscription_list(command).await,
        Command::Output(command) => cli::output(command).await,
        Command::Status(command) => cli::status(command).await,
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Error: {}", describe(error.as_ref()));
            ExitCode::FAILURE
        }
    }
}
