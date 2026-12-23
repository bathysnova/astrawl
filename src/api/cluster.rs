//! The routes about the cluster itself: its nodes, and the tokens to join it.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{delete, get};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{ApiError, blocking};
use crate::cluster::JoinToken;
use crate::defaults;
use crate::node::Node;
use crate::time::now_millis;

/// Addresses a token holds at most, to keep it short enough to copy.
const TOKEN_ADDRESSES: usize = 3;

pub(super) fn routes(router: Router<Arc<Node>>) -> Router<Arc<Node>> {
    router
        .route("/v1/nodes", get(nodes))
        .route("/v1/join-tokens", get(tokens).post(create_token))
        .route("/v1/join-tokens/{id}", delete(revoke_token))
}

/// Every node, by name.
async fn nodes(State(node): State<Arc<Node>>) -> Json<Value> {
    let nodes: BTreeMap<_, _> = node.read(|store| {
        store
            .nodes()
            .map(|(id, member)| {
                let described = json!({
                    "id": id,
                    "address": member.address,
                    "software": member.software,
                    "level": member.level,
                });
                (member.name.clone(), described)
            })
            .collect()
    });
    Json(json!(nodes))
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
    /// In nanoseconds, as every duration.
    ttl: Option<u64>,
}

async fn create_token(
    State(node): State<Arc<Node>>,
    body: Result<Json<NewToken>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    let Json(NewToken { ttl }) =
        body.map_err(|rejection| ApiError(StatusCode::BAD_REQUEST, rejection.body_text()))?;
    let ttl = ttl.map_or(defaults::JOIN_TOKEN_TTL, Duration::from_nanos);
    let expiry = now_millis().saturating_add(u64::try_from(ttl.as_millis()).unwrap_or(u64::MAX));
    blocking(move || {
        node.with_store(|store| {
            let addresses: Vec<_> = store
                .nodes()
                .filter(|(_, member)| !member.address.is_empty())
                .map(|(_, member)| member.address.clone())
                .take(TOKEN_ADDRESSES)
                .collect();
            if addresses.is_empty() {
                let message = "no node listens for others: start one with --cluster-listen";
                return Err(ApiError(StatusCode::CONFLICT, message.into()));
            }
            let authority = store.cluster().map(|c| c.ca_certificate.clone());
            let token = JoinToken::generate(&authority.unwrap_or_default(), addresses)?;
            store.set_join_token(&token.id(), Some(expiry))?;
            Ok(Json(json!({
                "id": token.id(),
                "token": token.to_string(),
                "expires": expiry,
            })))
        })
    })
    .await
}

async fn revoke_token(
    State(node): State<Arc<Node>>,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    blocking(move || {
        node.with_store(|store| {
            if !store.join_tokens().any(|(known, _)| *known == id) {
                return Err(ApiError::not_found("no such token"));
            }
            Ok(store.set_join_token(&id, None)?)
        })
    })
    .await?;
    Ok(StatusCode::NO_CONTENT)
}
