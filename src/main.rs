//! Command line entry point.

mod cli;
mod completion;
mod start;
mod subscribe;

use std::process::ExitCode;

use astrawl::BoxError;
use astrawl::collect::describe;
use clap::{CommandFactory, Parser, Subcommand};

#[derive(Parser)]
#[command(
    version,
    about,
    after_help = "Getting started:
  astrawl start --init
  astrawl output add out
  astrawl subscription-list add ifaces --path /interfaces --sample-interval 10s
  astrawl template add lab --username admin --subscription-list ifaces --output out
  astrawl target add leaf1 10.0.0.1 --template lab
  astrawl status"
)]
struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run a node: collect, and serve the API
    Start(start::Args),
    /// Print what one subscription receives, to debug a target
    Subscribe(Box<subscribe::Args>),
    /// Manage the devices to collect from
    Target(cli::TargetCommand),
    /// Manage the templates: settings targets inherit
    Template(cli::TemplateCommand),
    /// Manage the subscription lists: the data to collect, and how often
    SubscriptionList(cli::SubscriptionListCommand),
    /// Manage the outputs: where the collected data goes
    Output(cli::OutputCommand),
    /// Show what is collected, and what fails
    Status(cli::StatusCommand),
    /// Show the nodes of the cluster
    Node(cli::NodeCommand),
    /// Manage the tokens with which nodes join the cluster
    JoinToken(cli::JoinTokenCommand),
    /// Replace the token of the API
    ApiToken(cli::ApiTokenCommand),
    /// Print the completion script of a shell
    Completion(completion::Args),
}

#[tokio::main]
async fn main() -> ExitCode {
    let result: Result<(), BoxError> = match Args::parse().command {
        Command::Start(args) => start::run(args).await,
        Command::Subscribe(args) => subscribe::run(*args).await,
        Command::Target(command) => cli::target(command).await,
        Command::Template(command) => cli::template(command).await,
        Command::SubscriptionList(command) => cli::subscription_list(command).await,
        Command::Output(command) => cli::output(command).await,
        Command::Status(command) => cli::status(command).await,
        Command::Node(command) => cli::node(command).await,
        Command::JoinToken(command) => cli::join_token(command).await,
        Command::ApiToken(command) => cli::api_token(command).await,
        Command::Completion(args) => completion::run(args, Args::command()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Error: {}", describe(error.as_ref()));
            ExitCode::FAILURE
        }
    }
}
