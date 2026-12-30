//! The routes about the cluster itself: its nodes, and the tokens to join it.

use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, RawQuery, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{ApiError, confirmed};
use crate::cluster::{Health, JoinToken};
use crate::defaults;
use crate::duration;
use crate::node::Node;
use crate::store::Store;
use crate::time::now_millis;

/// Addresses a token holds at most, to keep it short enough to copy.
const TOKEN_ADDRESSES: usize = 3;

pub(super) fn routes(router: Router<Arc<Node>>) -> Router<Arc<Node>> {
    router
        .route("/v1/nodes", get(nodes))
        .route("/v1/nodes/{node}", delete(remove_node))
        .route("/v1/api-token", post(rotate_api_token))
        .route("/v1/join-tokens", get(tokens).post(create_token))
        .route("/v1/join-tokens/{id}", delete(revoke_token))
}

/// Every node, by identifier: names can collide between nodes apart. Their state
/// is as this node sees it, and only told when it listens for the others.
async fn nodes(State(node): State<Arc<Node>>) -> Json<Value> {
    let mut nodes: BTreeMap<_, _> = node.read(|store| {
        store
            .nodes()
            .map(|(id, member)| {
                let described = json!({
                    "name": member.name,
                    "address": member.address,
                    "software": member.software,
                    "level": member.level,
                });
                (id.clone(), described)
            })
            .collect::<BTreeMap<_, _>>()
    });
    if let Some(peers) = node.peers() {
        let this = node.read(|store| store.node_id().to_owned());
        for (id, described) in &mut nodes {
            // Only nodes which listen are pinged.
            if *id != this && described["address"] == "" {
                continue;
            }
            let (health, duplicated) = peers.health(id);
            let (state, silent) = match health {
                _ if *id == this && peers.returning() => ("returning", None),
                _ if *id == this => ("alive", None),
                Health::Alive => ("alive", None),
                Health::Leaving => ("leaving", None),
                Health::Stopped => ("stopped", None),
                Health::Returning => ("returning", None),
                Health::Dead(silent) => ("dead", silent),
                Health::Unknown => ("unknown", None),
            };
            described["state"] = json!(state);
            if let Some(silent) = silent {
                let silent = Duration::from_secs(silent.as_secs());
                described["silent"] = json!(duration::format(silent));
            }
            if duplicated {
                described["duplicated"] = json!(true);
            }
        }
        let mut statuses: Vec<_> = peers.statuses().await;
        let own = serde_json::to_value(node.status()).ok();
        statuses.push((this, String::new(), own));
        for (id, _, status) in statuses {
            if let (Some(described), Some(status)) = (nodes.get_mut(&id), status) {
                let holds = status["holds"].as_u64().unwrap_or(0);
                let leaving = status["handing_over"].as_array().map_or(0, Vec::len);
                described["holds"] = json!(holds);
                described["owns"] = json!(holds.saturating_sub(leaving as u64));
            }
        }
    }
    Json(json!(nodes))
}

/// Removes a node, by identifier or name, and revokes every join token, as it
/// may know them. `?force=true` removes a node even though it answers.
async fn remove_node(
    State(node): State<Arc<Node>>,
    Path(wanted): Path<String>,
    RawQuery(query): RawQuery,
) -> Result<Response, ApiError> {
    let conflict = |message: String| ApiError(StatusCode::CONFLICT, message);
    let (id, this) = node.read(|store| {
        let id = match store.node(&wanted) {
            Some(Some(_)) => wanted.clone(),
            _ => {
                let mut named = store.nodes().filter(|(_, member)| member.name == wanted);
                let (id, _) = named
                    .next()
                    .ok_or_else(|| ApiError::not_found("no such node"))?;
                if named.next().is_some() {
                    let message = format!("several nodes are named {wanted}: give its identifier");
                    return Err(conflict(message));
                }
                id.clone()
            }
        };
        Ok((id, store.node_id().to_owned()))
    })?;
    if id == this {
        let message = "a node does not remove itself: stop it, then remove it from another";
        return Err(conflict(message.to_owned()));
    }
    if query.as_deref() != Some("force=true")
        && let Some(peers) = node.peers()
        && peers.answers(&id).await
    {
        let message = format!("{wanted} still answers: stop it first, or use --force");
        return Err(conflict(message));
    }
    let ((), missing) = node
        .write(move |store| {
            store.remove_node(&id)?;
            Ok::<_, ApiError>(())
        })
        .await?;
    Ok(confirmed(missing))
}

/// The tokens still valid: never the tokens themselves, which are not kept.
async fn tokens(State(node): State<Arc<Node>>) -> Json<Value> {
    let now = now_millis();
    let tokens: BTreeMap<_, _> = node.read(|store| {
        store
            .join_tokens()
            .filter(|&(_, expiry)| expiry > now)
            .map(|(id, expiry)| (id.clone(), json!({ "expires": expiry })))
            .collect()
    });
    Json(json!(tokens))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewToken {
    /// A duration such as `1h`.
    ttl: Option<String>,
}

async fn create_token(
    State(node): State<Arc<Node>>,
    body: Result<Json<NewToken>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    let Json(NewToken { ttl }) =
        body.map_err(|rejection| ApiError(StatusCode::BAD_REQUEST, rejection.body_text()))?;
    let ttl = ttl
        .map(|text| duration::parse(&text))
        .transpose()
        .map_err(|error| ApiError(StatusCode::BAD_REQUEST, error.to_string()))?
        .unwrap_or(defaults::JOIN_TOKEN_TTL);
    if ttl.is_zero() {
        let message = "a token needs some time to be used".to_owned();
        return Err(ApiError(StatusCode::BAD_REQUEST, message));
    }
    let expiry = now_millis().saturating_add(u64::try_from(ttl.as_millis()).unwrap_or(u64::MAX));
    let unreachable = node.peers().map(|peers| peers.unreachable());
    let (mut answer, missing) = node
        .write(move |store| {
            let addresses = token_addresses(store, &unreachable.unwrap_or_default());
            if addresses.is_empty() {
                let message = "no node listens for others: start one with --cluster-listen";
                return Err(ApiError(StatusCode::CONFLICT, message.into()));
            }
            let authority = store.cluster().map(|c| c.ca_certificate.clone());
            let token = JoinToken::generate(&authority.unwrap_or_default(), addresses)?;
            store.set_join_token(&token.id(), Some(expiry))?;
            Ok(json!({
                "id": token.id(),
                "token": token.to_string(),
                "expires": expiry,
            }))
        })
        .await?;
    if !missing.is_empty() {
        answer["missing"] = json!(missing);
    }
    Ok(Json(answer))
}

/// Where a joining node asks: this node first, which surely knows the token,
/// then others which answered lately.
fn token_addresses(store: &Store, unreachable: &HashSet<String>) -> Vec<String> {
    let mut members: Vec<_> = store
        .nodes()
        .filter(|(id, member)| !member.address.is_empty() && !unreachable.contains(*id))
        .collect();
    members.sort_by_key(|(id, _)| id.as_str() != store.node_id());
    let addresses = members
        .into_iter()
        .map(|(_, member)| member.address.clone());
    addresses.take(TOKEN_ADDRESSES).collect()
}

async fn revoke_token(
    State(node): State<Arc<Node>>,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let ((), missing) = node
        .write(move |store| {
            if !store.join_tokens().any(|(known, _)| *known == id) {
                return Err(ApiError::not_found("no such token"));
            }
            Ok(store.set_join_token(&id, None)?)
        })
        .await?;
    Ok(confirmed(missing))
}

/// Replaces the API token on every node: clients need the new one.
async fn rotate_api_token(State(node): State<Arc<Node>>) -> Result<Response, ApiError> {
    let ((), missing) = node
        .write(|store| Ok::<_, ApiError>(store.rotate_api_token()?))
        .await?;
    Ok(confirmed(missing))
}
