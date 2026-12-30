//! The REST API of a node, over TLS, for holders of its token.
//!
//! `/v1/templates`, `/v1/targets`, `/v1/subscription-lists` and `/v1/outputs`
//! list objects; `/v1/<kind>/<name>` reads, creates, replaces or deletes one.
//! `/v1/targets/<name>/resolved` shows what a target does once its templates
//! are applied, and `/v1/status` how the collections go.
//!
//! `/v1/nodes` lists the nodes of the cluster and removes them,
//! `/v1/join-tokens` manages the tokens to join it, and `/v1/api-token` replaces
//! the token of this API. A change which some nodes did not confirm says so in
//! `missing`: they receive it later.
//!
//! Secrets are never returned: they read `{"sealed": ""}`, which keeps the
//! stored one when sent back. The token is that of an administrator: it can
//! point a target anywhere, which then receives its password.
//!
//! Objects are read with their version as `ETag`. A write can require it with
//! `If-Match`, or that there is no object yet with `If-None-Match: *`. A `PUT`
//! answers `{"targets": n}`, the number of targets it changed the behaviour of.

mod client;
mod cluster;
mod security;

use std::collections::BTreeMap;
use std::future::{Future, IntoFuture};
use std::io;
use std::sync::Arc;

use aws_lc_rs::constant_time::verify_slices_are_equal;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::time::sleep;

use crate::cluster::Missing;
use crate::config::{Name, Object, Output, Settings, SubscriptionList, Target};
use crate::defaults;
use crate::duration;
use crate::node::Node;
use crate::store::{StoreError, Version};

pub use crate::identity::{CA_FILE, Identity, TOKEN_FILE};
pub use client::{Answer, Client};

/// Serves the API until `shutdown` completes, then for the requests in progress,
/// which get [`defaults::API_SHUTDOWN_TIMEOUT`] to end.
pub async fn serve(
    listener: TcpListener,
    identity: &Identity,
    node: Arc<Node>,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> io::Result<()> {
    let listener = security::TlsListener::new(listener, identity)?;
    let (stopping, stopped) = oneshot::channel();
    let server = axum::serve(listener, router(node)).with_graceful_shutdown(async move {
        shutdown.await;
        let _ = stopping.send(());
    });
    tokio::select! {
        served = server.into_future() => served,
        // A client which never finishes its request must not hold the node.
        () = async {
            if stopped.await.is_ok() {
                sleep(defaults::API_SHUTDOWN_TIMEOUT).await;
            } else {
                std::future::pending::<()>().await;
            }
        } => Ok(()),
    }
}

fn router(node: Arc<Node>) -> Router {
    let router = Router::new()
        .route("/v1/status", get(status))
        .route("/v1/targets/{name}/resolved", get(resolved));
    let router = objects::<Settings>(router);
    let router = objects::<Target>(router);
    let router = objects::<SubscriptionList>(router);
    let router = objects::<Output>(router);
    let router = cluster::routes(router);
    router
        .fallback(|| async { ApiError::not_found("no such resource") })
        // Covers the fallback too: nothing answers without the token.
        .layer(middleware::from_fn_with_state(node.clone(), authenticate))
        .with_state(node)
}

async fn authenticate(State(node): State<Arc<Node>>, request: Request, next: Next) -> Response {
    // Read each time: it can be replaced, here or on another node.
    let token = node.read(|store| store.cluster().map(|c| c.api_token.clone()));
    let expected = token.map(|token| format!("Bearer {token}"));
    let given = request.headers().get(header::AUTHORIZATION);
    let allowed = given.zip(expected).is_some_and(|(given, expected)| {
        // Does not leak through timing how much of the token is right.
        verify_slices_are_equal(given.as_bytes(), expected.as_bytes()).is_ok()
    });
    if allowed {
        next.run(request).await
    } else {
        ApiError(StatusCode::UNAUTHORIZED, "a valid token is required".into()).into_response()
    }
}

fn objects<T: Object>(router: Router<Arc<Node>>) -> Router<Arc<Node>> {
    router
        .route(&format!("/v1/{}", T::PATH), get(list::<T>))
        .route(
            &format!("/v1/{}/{{name}}", T::PATH),
            get(read::<T>).put(write::<T>).delete(delete::<T>),
        )
}

fn redacted<T: Object>(mut object: T) -> T {
    if let Some(settings) = object.settings_mut() {
        settings.redact();
    }
    object
}

async fn list<T: Object>(State(node): State<Arc<Node>>) -> Response {
    let config = node.config();
    let objects: BTreeMap<_, _> = T::all(&config)
        .iter()
        .map(|(name, object)| (name, redacted(object.clone())))
        .collect();
    Json(objects).into_response()
}

async fn read<T: Object>(
    State(node): State<Arc<Node>>,
    Path(name): Path<Name>,
) -> Result<Response, ApiError> {
    let found = node.read(|store| {
        let object = T::all(store.config()).get(&name)?.clone();
        Some((object, store.version::<T>(&name)?))
    });
    let (object, version) = found.ok_or_else(|| ApiError::not_found("no such object"))?;
    Ok(([(header::ETAG, etag(version))], Json(redacted(object))).into_response())
}

async fn write<T: Object>(
    State(node): State<Arc<Node>>,
    Path(name): Path<Name>,
    headers: HeaderMap,
    body: Result<Json<T>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    let Json(mut object) =
        body.map_err(|rejection| ApiError(StatusCode::BAD_REQUEST, rejection.body_text()))?;
    let (targets, missing) = node
        .write(move |store| {
            let before = store.snapshot();
            store.try_update(|store, config| {
                check_version(&headers, store.version::<T>(&name))?;
                let objects = T::all_mut(config);
                let old = objects.get_mut(&name).and_then(Object::settings_mut);
                if let (Some(new), Some(old)) = (object.settings_mut(), old) {
                    new.restore_secrets(old);
                }
                objects.insert(name, object);
                Ok::<_, ApiError>(())
            })?;
            Ok::<_, ApiError>(before.targets_changed(store.config()))
        })
        .await?;
    let mut answer = json!({ "targets": targets });
    if !missing.is_empty() {
        answer["missing"] = json!(missing);
    }
    Ok(Json(answer))
}

async fn delete<T: Object>(
    State(node): State<Arc<Node>>,
    Path(name): Path<Name>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let ((), missing) = node
        .write(move |store| {
            store.try_update(|store, config| {
                check_version(&headers, store.version::<T>(&name))?;
                if !T::all(config).contains_key(&name) {
                    return Err(ApiError::not_found("no such object"));
                }
                let users = T::users(config, &name);
                if !users.is_empty() {
                    return Err(in_use(T::LABEL, &name, &users));
                }
                T::all_mut(config).remove(&name);
                Ok(())
            })
        })
        .await?;
    Ok(confirmed(missing))
}

/// The answer to a change which returns nothing: empty, unless some nodes did
/// not confirm it.
fn confirmed(missing: Vec<Missing>) -> Response {
    if missing.is_empty() {
        StatusCode::NO_CONTENT.into_response()
    } else {
        Json(json!({ "missing": missing })).into_response()
    }
}

/// Why an object cannot be removed yet.
fn in_use(label: &str, name: &str, users: &[String]) -> ApiError {
    const SHOWN: usize = 5;
    let mut list = users[..users.len().min(SHOWN)].join(", ");
    if users.len() > SHOWN {
        list = format!("{list} and {} more", users.len() - SHOWN);
    }
    let message = format!("{label} {name} is used by {list}: remove it from them first");
    ApiError(StatusCode::CONFLICT, message)
}

/// How a version is written in `ETag`, `If-Match` and `If-None-Match`.
fn etag(version: Version) -> String {
    format!("\"{version}\"")
}

/// Refuses a write on an object which is not at the version its headers want.
/// `*` stands for any existing object.
fn check_version(headers: &HeaderMap, version: Option<Version>) -> Result<(), ApiError> {
    let current = version.map(etag);
    let matches = |name| {
        let wanted = headers.get(name)?;
        let current = current.as_deref();
        Some(current.is_some_and(|current| wanted == "*" || wanted == current))
    };
    if matches(header::IF_MATCH) == Some(false) || matches(header::IF_NONE_MATCH) == Some(true) {
        let message = "the object changed meanwhile: read it again";
        return Err(ApiError(StatusCode::PRECONDITION_FAILED, message.into()));
    }
    Ok(())
}

/// How the collections of every node go, by name, and which nodes did not tell.
/// Results stay apart, so that a target held twice shows twice.
async fn status(State(node): State<Arc<Node>>) -> Result<Json<Value>, ApiError> {
    let (this, name) = node.read(|store| {
        let id = store.node_id().to_owned();
        let name = store.node(&id).flatten().map(|member| member.name.clone());
        (id, name.unwrap_or_else(|| "local".to_owned()))
    });
    let own = serde_json::to_value(node.status())
        .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let mut all = vec![(this, name.clone(), Some(own))];
    if let Some(peers) = node.peers() {
        all.extend(peers.statuses().await);
    }
    let mut nodes = serde_json::Map::new();
    let mut unanswered = Vec::new();
    for (id, name, status) in all {
        // Names can collide between nodes which were apart.
        let name = if nodes.contains_key(&name) {
            format!("{name} ({})", id.get(..6).unwrap_or(&id))
        } else {
            name
        };
        match status {
            Some(status) => drop(nodes.insert(name, status)),
            None => unanswered.push(name),
        }
    }
    unanswered.sort();
    Ok(Json(
        json!({ "this": name, "nodes": nodes, "unanswered": unanswered }),
    ))
}

async fn resolved(
    State(node): State<Arc<Node>>,
    Path(name): Path<Name>,
) -> Result<Json<Value>, ApiError> {
    let config = node.config();
    if !config.targets.contains_key(&name) {
        return Err(ApiError::not_found("no such object"));
    }
    let target = config
        .resolve(&name)
        .map_err(|error| ApiError(StatusCode::CONFLICT, error.to_string()))?;
    let mut transport = target.transport;
    transport.redact();
    let lists: Vec<_> = target
        .subscription_lists
        .iter()
        .map(|list| {
            let paths: Vec<_> = list
                .paths
                .iter()
                .map(|p| crate::path::format(list.prefix.iter().chain([p]).flat_map(|p| &p.elem)))
                .collect();
            json!({
                "name": list.name,
                "origin": list.prefix.iter().chain(&list.paths).map(|p| &p.origin)
                    .find(|origin| !origin.is_empty()),
                "mode": list.mode,
                "paths": paths,
                "updates_only": list.updates_only,
                "outputs": list.outputs,
            })
        })
        .collect();
    Ok(Json(json!({
        "address": target.address,
        "transport": transport,
        "username": target.credentials.map(|c| c.username),
        "encoding": target.encoding.as_str_name(),
        "retry_max": duration::format(target.retry_max),
        "subscription_lists": lists,
        "conflicts": target.conflicts.iter().map(ToString::to_string).collect::<Vec<_>>(),
    })))
}

/// An error, as `{"error": "..."}`.
struct ApiError(StatusCode, String);

impl ApiError {
    fn not_found(message: &str) -> Self {
        Self(StatusCode::NOT_FOUND, message.to_owned())
    }
}

impl From<StoreError> for ApiError {
    fn from(error: StoreError) -> Self {
        let status = match error {
            StoreError::InvalidName(_) | StoreError::SealedSecret => StatusCode::BAD_REQUEST,
            StoreError::Invalid(_) => StatusCode::CONFLICT,
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        };
        Self(status, error.to_string())
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({ "error": self.1 }))).into_response()
    }
}
