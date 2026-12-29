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
    /// Remove a node for good, as one which is lost. It can only join again with
    /// an empty data directory
    Remove {
        /// Its name or identifier, as listed
        node: String,
        /// Even though it still answers
        #[arg(long)]
        force: bool,
    },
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
    if let NodeAction::Remove { node, force } = command.action {
        let force = if force { "?force=true" } else { "" };
        if !api.delete(&format!("/v1/nodes/{node}{force}")).await? {
            return Err(format!("no node {node}").into());
        }
        let text = if command.api.json {
            render::json(&json!({ "removed": node }))
        } else {
            format!(
                "node {node} removed, and every join token revoked\n\
                 it may still know secrets: replace the API token (api-token rotate), \
                 and the passwords of your devices if it is not trusted\n"
            )
        };
        return Ok(render::print(&text)?);
    }
    let nodes = api.get("/v1/nodes").await?;
    let text = if command.api.json {
        render::json(&nodes)
    } else {
        let mut rows: Vec<_> = entries(&nodes)
            .map(|(id, node)| {
                let text = |field: &str| node[field].as_str().unwrap_or("-").to_owned();
                let mut state = text("state");
                if let Some(silent) = node["silent"].as_u64() {
                    let silent = Duration::from_secs(Duration::from_nanos(silent).as_secs());
                    state = format!("{state} {}", duration::format(silent));
                }
                if node["duplicated"] == true {
                    state.push_str(", duplicated");
                }
                let (address, software) = (text("address"), text("software"));
                let count = |field: &str| {
                    let count = node[field].as_u64();
                    count.map_or_else(|| "-".to_owned(), |count| count.to_string())
                };
                let (owns, holds) = (count("owns"), count("holds"));
                vec![
                    text("name"),
                    state,
                    owns,
                    holds,
                    id.clone(),
                    address,
                    software,
                ]
            })
            .collect();
        rows.sort();
        let titles = ["NAME", "STATE", "OWNS", "HOLDS", "ID", "ADDRESS", "VERSION"];
        render::table(&titles, &rows)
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
            if command.api.json {
                render::json(&json!({ "revoked": id }))
            } else {
                format!("join token {id} revoked\n")
            }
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
    let text = if command.api.json {
        render::json(&json!({ "rotated": true }))
    } else {
        "API token replaced: the `token` file of each node holds the new one\n".to_owned()
    };
    Ok(render::print(&text)?)
}

fn entries(map: &Value) -> impl Iterator<Item = (&String, &Value)> {
    map.as_object().into_iter().flatten()
}
