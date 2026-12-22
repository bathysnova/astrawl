//! The REST API of a node, over TLS, for holders of its token.
//!
//! `/v1/templates`, `/v1/targets`, `/v1/subscription-lists` and `/v1/outputs`
//! list objects; `/v1/<kind>/<name>` reads, creates, replaces or deletes one.
//! `/v1/targets/<name>/resolved` shows what a target does once its templates
//! are applied, and `/v1/status` how the collections go.
//!
//! Secrets are never returned: they read `{"sealed": ""}`, which keeps the
//! stored one when sent back.

mod security;

use std::collections::BTreeMap;
use std::future::Future;
use std::io;
use std::sync::Arc;

use aws_lc_rs::constant_time::verify_slices_are_equal;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, Request, State};
use axum::http::{StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use tokio::net::TcpListener;

use crate::config::{Config, Name, Output, Settings, SubscriptionList, Target};
use crate::connect::Transport;
use crate::node::Node;
use crate::store::StoreError;

pub use security::{Identity, TOKEN_FILE};

/// Serves the API until `shutdown` completes.
pub async fn serve(
    listener: TcpListener,
    identity: &Identity,
    node: Arc<Node>,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> io::Result<()> {
    let listener = security::TlsListener::new(listener, identity)?;
    axum::serve(listener, router(node, &identity.token))
        .with_graceful_shutdown(shutdown)
        .await
}

fn router(node: Arc<Node>, token: &str) -> Router {
    let router = Router::new()
        .route("/v1/status", get(status))
        .route("/v1/targets/{name}/resolved", get(resolved));
    let router = objects::<Settings>(router, "templates");
    let router = objects::<Target>(router, "targets");
    let router = objects::<SubscriptionList>(router, "subscription-lists");
    let router = objects::<Output>(router, "outputs");
    let authorization: Arc<str> = format!("Bearer {token}").into();
    router
        .fallback(|| async { ApiError::not_found("no such resource") })
        // Covers the fallback too: nothing answers without the token.
        .layer(middleware::from_fn_with_state(authorization, authenticate))
        .with_state(node)
}

async fn authenticate(State(expected): State<Arc<str>>, request: Request, next: Next) -> Response {
    let given = request.headers().get(header::AUTHORIZATION);
    let allowed = given.is_some_and(|given| {
        // Does not leak through timing how much of the token is right.
        verify_slices_are_equal(given.as_bytes(), expected.as_bytes()).is_ok()
    });
    if allowed {
        next.run(request).await
    } else {
        ApiError(StatusCode::UNAUTHORIZED, "a valid token is required".into()).into_response()
    }
}

/// A kind of configuration object.
trait Object: Clone + Serialize + DeserializeOwned + Send + Sync + 'static {
    fn all(config: &Config) -> &BTreeMap<Name, Self>;
    fn all_mut(config: &mut Config) -> &mut BTreeMap<Name, Self>;
    /// The part which may hold secrets.
    fn settings_mut(&mut self) -> Option<&mut Settings> {
        None
    }
}

impl Object for Settings {
    fn all(config: &Config) -> &BTreeMap<Name, Self> {
        &config.templates
    }
    fn all_mut(config: &mut Config) -> &mut BTreeMap<Name, Self> {
        &mut config.templates
    }
    fn settings_mut(&mut self) -> Option<&mut Settings> {
        Some(self)
    }
}

impl Object for Target {
    fn all(config: &Config) -> &BTreeMap<Name, Self> {
        &config.targets
    }
    fn all_mut(config: &mut Config) -> &mut BTreeMap<Name, Self> {
        &mut config.targets
    }
    fn settings_mut(&mut self) -> Option<&mut Settings> {
        Some(&mut self.settings)
    }
}

impl Object for SubscriptionList {
    fn all(config: &Config) -> &BTreeMap<Name, Self> {
        &config.subscription_lists
    }
    fn all_mut(config: &mut Config) -> &mut BTreeMap<Name, Self> {
        &mut config.subscription_lists
    }
}

impl Object for Output {
    fn all(config: &Config) -> &BTreeMap<Name, Self> {
        &config.outputs
    }
    fn all_mut(config: &mut Config) -> &mut BTreeMap<Name, Self> {
        &mut config.outputs
    }
}

fn objects<T: Object>(router: Router<Arc<Node>>, kind: &str) -> Router<Arc<Node>> {
    router.route(&format!("/v1/{kind}"), get(list::<T>)).route(
        &format!("/v1/{kind}/{{name}}"),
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
    let config = node.config();
    let object = T::all(&config)
        .get(&name)
        .ok_or_else(|| ApiError::not_found("no such object"))?;
    Ok(Json(redacted(object.clone())).into_response())
}

async fn write<T: Object>(
    State(node): State<Arc<Node>>,
    Path(name): Path<Name>,
    body: Result<Json<T>, JsonRejection>,
) -> Result<StatusCode, ApiError> {
    let Json(mut object) =
        body.map_err(|rejection| ApiError(StatusCode::BAD_REQUEST, rejection.body_text()))?;
    node.update(|config| {
        let objects = T::all_mut(config);
        let old = objects.get(&name).cloned();
        if let (Some(new), Some(mut old)) = (object.settings_mut(), old)
            && let Some(old) = old.settings_mut()
        {
            new.restore_secrets(old);
        }
        objects.insert(name, object);
    })?;
    Ok(StatusCode::NO_CONTENT)
}

async fn delete<T: Object>(
    State(node): State<Arc<Node>>,
    Path(name): Path<Name>,
) -> Result<StatusCode, ApiError> {
    let mut found = false;
    node.update(|config| found = T::all_mut(config).remove(&name).is_some())?;
    if found {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::not_found("no such object"))
    }
}

async fn status(State(node): State<Arc<Node>>) -> Response {
    Json(node.status()).into_response()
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
    let mut transport = Settings {
        transport: Some(target.transport),
        ..Default::default()
    };
    transport.redact();
    let transport: Option<Transport> = transport.transport;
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
        "retry_max": u64::try_from(target.retry_max.as_nanos()).unwrap_or(u64::MAX),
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
