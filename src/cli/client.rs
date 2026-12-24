//! Finds the node to talk to, and what to do with its answers.

use std::path::PathBuf;

use astrawl::BoxError;
use astrawl::api::{Answer, CA_FILE, Client, TOKEN_FILE};
use astrawl::defaults;
use hyper::header::HeaderName;
use hyper::{Method, StatusCode};
use serde_json::Value;

use super::flags::read;

/// Environment variable holding the token, instead of a file.
const TOKEN_VARIABLE: &str = "ASTRAWL_TOKEN";

/// Which node to talk to. On the machine of a node, nothing needs to be given.
#[derive(clap::Args)]
#[command(next_help_heading = "Node")]
pub(crate) struct ApiFlags {
    /// Data directory of the local node, holding its certificate and token
    #[arg(long, global = true, env = "ASTRAWL_DATA_DIR", default_value = defaults::DATA_DIR)]
    data_dir: PathBuf,

    /// Node to talk to, as host:port [default: the local one, on port 7443]
    #[arg(long, global = true, env = "ASTRAWL_SERVER")]
    server: Option<String>,

    /// CA certificate of the cluster [default: `ca.crt` in the data directory]
    #[arg(long, global = true)]
    ca: Option<PathBuf>,

    /// File holding the API token [default: ASTRAWL_TOKEN, else `token` in the
    /// data directory]
    #[arg(long, global = true)]
    token_file: Option<PathBuf>,

    /// Print the result as JSON; errors stay as text
    #[arg(long, global = true)]
    pub(crate) json: bool,
}

pub(crate) struct Node {
    client: Client,
    /// Where the token comes from.
    source: String,
}

impl Node {
    pub(crate) fn new(flags: &ApiFlags) -> Result<Self, BoxError> {
        let server = flags
            .server
            .clone()
            .unwrap_or_else(|| defaults::API_LISTEN.to_string());
        let local = |file: &str| flags.data_dir.join(file);
        let hint = "on another machine than the node, use --server, --ca and --token-file";
        let ca = flags.ca.clone().unwrap_or_else(|| local(CA_FILE));
        if flags.ca.is_none() && matches!(ca.try_exists(), Ok(false)) {
            let directory = flags.data_dir.display();
            return Err(format!(
                "no node in {directory}: start one with \"astrawl start --init\", \
                 or reach another with --server, --ca and --token-file"
            )
            .into());
        }
        let certificate = read(&ca).map_err(|e| format!("{e} ({hint})"))?;
        let (token, source) = match (&flags.token_file, std::env::var(TOKEN_VARIABLE)) {
            (Some(file), _) => (read(file)?, file.display().to_string()),
            (None, Ok(token)) => (token, TOKEN_VARIABLE.to_owned()),
            (None, Err(_)) => {
                let file = local(TOKEN_FILE);
                let token = read(&file).map_err(|e| format!("{e} ({hint})"))?;
                (token, file.display().to_string())
            }
        };
        let client = Client::new(&server, &certificate, &token)
            .map_err(|e| format!("{}: {e}", ca.display()))?;
        Ok(Self { client, source })
    }

    async fn send(
        &self,
        method: Method,
        path: &str,
        headers: &[(HeaderName, &str)],
        body: Option<&Value>,
    ) -> Result<Answer, BoxError> {
        let answer = self.client.send(method, path, headers, body).await?;
        if answer.status == StatusCode::UNAUTHORIZED {
            let source = &self.source;
            return Err(format!("the node refused the token of {source}").into());
        }
        Ok(answer)
    }

    /// The object at `path`, or `None` if there is none.
    pub(crate) async fn find(&self, path: &str) -> Result<Option<Found>, BoxError> {
        let answer = self.send(Method::GET, path, &[], None).await?;
        if answer.status == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        let etag = answer.etag.clone();
        let body = accept(answer)?;
        Ok(Some(Found { etag, body }))
    }

    pub(crate) async fn get(&self, path: &str) -> Result<Value, BoxError> {
        accept(self.send(Method::GET, path, &[], None).await?)
    }

    /// Creates something the node names.
    pub(crate) async fn post(&self, path: &str, body: &Value) -> Result<Value, BoxError> {
        accept(self.send(Method::POST, path, &[], Some(body)).await?)
    }

    /// Writes an object, as long as `headers` allow it.
    pub(crate) async fn put(
        &self,
        path: &str,
        object: &Value,
        headers: &[(HeaderName, &str)],
    ) -> Result<Written, BoxError> {
        let answer = self.send(Method::PUT, path, headers, Some(object)).await?;
        match answer.status {
            StatusCode::PRECONDITION_FAILED => Ok(Written::Stale),
            _ => {
                let body = accept(answer)?;
                Ok(Written::Done {
                    targets: body["targets"].as_u64().unwrap_or(0),
                })
            }
        }
    }

    /// Whether there was something to delete.
    pub(crate) async fn delete(&self, path: &str) -> Result<bool, BoxError> {
        let answer = self.send(Method::DELETE, path, &[], None).await?;
        if answer.status == StatusCode::NOT_FOUND {
            return Ok(false);
        }
        accept(answer).map(|_| true)
    }
}

/// An object read, with what tells whether it changed since.
pub(crate) struct Found {
    pub(crate) etag: Option<String>,
    pub(crate) body: Value,
}

/// How a write ended, other than in an error.
pub(crate) enum Written {
    /// It changed what this many targets do.
    Done { targets: u64 },
    /// The object is not as expected anymore.
    Stale,
}

/// The body of a successful answer, or the error the node gave. Says which
/// nodes did not confirm a change.
fn accept(Answer { status, body, .. }: Answer) -> Result<Value, BoxError> {
    if status.is_success() {
        for missing in body["missing"].as_array().into_iter().flatten() {
            let (node, reason) = (&missing["node"], &missing["reason"]);
            let (node, reason) = (node.as_str(), reason.as_str());
            eprintln!(
                "warning: saved, but {} has not confirmed it ({}): it receives it once back",
                node.unwrap_or("a node"),
                reason.unwrap_or("no reason given")
            );
        }
        return Ok(body);
    }
    match body["error"].as_str() {
        Some(error) => Err(error.into()),
        None => Err(format!("the node answered {status}").into()),
    }
}
