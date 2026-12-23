//! The commands about the nodes of the cluster and the tokens to join it.

use std::time::Duration;

use astrawl::BoxError;
use astrawl::duration;
use astrawl::time::now_millis;
use clap::Subcommand;
use serde_json::{Value, json};

use super::client::{ApiFlags, Node};
use super::render;

#[derive(clap::Args)]
pub(crate) struct NodeCommand {
    #[command(flatten)]
    api: ApiFlags,
    #[command(subcommand)]
    action: NodeAction,
}

#[derive(Subcommand)]
enum NodeAction {
    /// List the nodes of the cluster
    List,
}

#[derive(clap::Args)]
pub(crate) struct JoinTokenCommand {
    #[command(flatten)]
    api: ApiFlags,
    #[command(subcommand)]
    action: JoinTokenAction,
}

#[derive(Subcommand)]
enum JoinTokenAction {
    /// Print a new token, to start another node with --join. It is worth an
    /// administrator's password: whoever uses it receives every secret
    Create {
        /// How long it can be used [default: 1h]
        #[arg(long, value_parser = duration::parse)]
        ttl: Option<Duration>,
    },
    /// List the tokens still valid
    List,
    /// Revoke a token
    Delete {
        /// Identifier of the token, as listed
        id: String,
    },
}

pub(crate) async fn node(command: NodeCommand) -> Result<(), BoxError> {
    let api = Node::new(&command.api)?;
    let NodeAction::List = command.action;
    let nodes = api.get("/v1/nodes").await?;
    let text = if command.api.json {
        render::json(&nodes)
    } else {
        let rows: Vec<_> = entries(&nodes)
            .map(|(name, node)| {
                let text = |field: &str| node[field].as_str().unwrap_or("-").to_owned();
                vec![name.clone(), text("id"), text("address"), text("software")]
            })
            .collect();
        render::table(&["NAME", "ID", "ADDRESS", "VERSION"], &rows)
    };
    Ok(render::print(&text)?)
}

pub(crate) async fn join_token(command: JoinTokenCommand) -> Result<(), BoxError> {
    let api = Node::new(&command.api)?;
    let text = match command.action {
        JoinTokenAction::Create { ttl } => {
            let ttl = ttl.map(|ttl| u64::try_from(ttl.as_nanos()).unwrap_or(u64::MAX));
            let created = api.post("/v1/join-tokens", &json!({ "ttl": ttl })).await?;
            if command.api.json {
                render::json(&created)
            } else {
                // Alone, so that a script can take it.
                format!("{}\n", created["token"].as_str().unwrap_or_default())
            }
        }
        JoinTokenAction::List => {
            let tokens = api.get("/v1/join-tokens").await?;
            if command.api.json {
                render::json(&tokens)
            } else {
                let now = now_millis();
                let rows: Vec<_> = entries(&tokens)
                    .map(|(id, token)| {
                        let expiry = token["expires"].as_u64().unwrap_or(now);
                        let left = Duration::from_secs(expiry.saturating_sub(now) / 1000);
                        vec![id.clone(), duration::format(left)]
                    })
                    .collect();
                render::table(&["ID", "EXPIRES IN"], &rows)
            }
        }
        JoinTokenAction::Delete { id } => {
            if !api.delete(&format!("/v1/join-tokens/{id}")).await? {
                return Err(format!("no join token {id}").into());
            }
            format!("join token {id} revoked\n")
        }
    };
    Ok(render::print(&text)?)
}

#[derive(clap::Args)]
pub(crate) struct ApiTokenCommand {
    #[command(flatten)]
    api: ApiFlags,
    #[command(subcommand)]
    action: ApiTokenAction,
}

#[derive(Subcommand)]
enum ApiTokenAction {
    /// Replace the API token on every node, for instance if it leaked
    Rotate,
}

pub(crate) async fn api_token(command: ApiTokenCommand) -> Result<(), BoxError> {
    let api = Node::new(&command.api)?;
    let ApiTokenAction::Rotate = command.action;
    api.post("/v1/api-token", &json!({})).await?;
    let text = "API token replaced: the `token` file of each node holds the new one\n";
    Ok(render::print(text)?)
}

fn entries(map: &Value) -> impl Iterator<Item = (&String, &Value)> {
    map.as_object().into_iter().flatten()
}
