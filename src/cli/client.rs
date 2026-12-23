//! Finds the node to talk to, and what to do with its answers.

use std::path::PathBuf;

use astrawl::BoxError;
use astrawl::api::{Answer, CERTIFICATE_FILE, Client, TOKEN_FILE};
use astrawl::defaults;
use hyper::header::HeaderName;
use hyper::{Method, StatusCode};
use serde_json::Value;

use super::flags::read;

/// Environment variable holding the token, instead of a file.
const TOKEN_VARIABLE: &str = "ASTRAWL_TOKEN";

/// Which node to talk to. On the machine of a node, nothing needs to be given.
#[derive(clap::Args)]
pub(crate) struct ApiFlags {
    /// Data directory of the local node, holding its certificate and token
    #[arg(long, global = true, env = "ASTRAWL_DATA_DIR", default_value = defaults::DATA_DIR)]
    data_dir: PathBuf,

    /// Node to talk to, as host:port [default: the local one, on port 7443]
    #[arg(long, global = true, env = "ASTRAWL_SERVER")]
    server: Option<String>,

    /// Certificate of the node [default: `api.crt` in the data directory]
    #[arg(long, global = true)]
    ca: Option<PathBuf>,

    /// File holding the API token [default: ASTRAWL_TOKEN, else `token` in the
    /// data directory]
    #[arg(long, global = true)]
    token_file: Option<PathBuf>,

    /// Print the answer of the node as JSON
    #[arg(long, global = true)]
    pub(crate) json: bool,
}

pub(crate) struct Node(Client);

impl Node {
    pub(crate) fn new(flags: &ApiFlags) -> Result<Self, BoxError> {
        let server = flags
            .server
            .clone()
            .unwrap_or_else(|| defaults::API_LISTEN.to_string());
        let local = |file: &str| flags.data_dir.join(file);
        let hint = "on another machine than the node, use --server, --ca and --token-file";
        let ca = flags.ca.clone().unwrap_or_else(|| local(CERTIFICATE_FILE));
        let certificate = read(&ca).map_err(|e| format!("{e} ({hint})"))?;
        let token = match (&flags.token_file, std::env::var(TOKEN_VARIABLE)) {
            (Some(file), _) => read(file)?,
            (None, Ok(token)) => token,
            (None, Err(_)) => read(&local(TOKEN_FILE)).map_err(|e| format!("{e} ({hint})"))?,
        };
        Ok(Self(Client::new(&server, &certificate, &token)?))
    }

    /// The object at `path`, or `None` if there is none.
    pub(crate) async fn find(&self, path: &str) -> Result<Option<Found>, BoxError> {
        let answer = self.0.send(Method::GET, path, &[], None).await?;
        if answer.status == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        let etag = answer.etag.clone();
        let body = accept(answer)?;
        Ok(Some(Found { etag, body }))
    }

    pub(crate) async fn get(&self, path: &str) -> Result<Value, BoxError> {
        accept(self.0.send(Method::GET, path, &[], None).await?)
    }

    /// Writes an object, as long as `headers` allow it.
    pub(crate) async fn put(
        &self,
        path: &str,
        object: &Value,
        headers: &[(HeaderName, &str)],
    ) -> Result<Written, BoxError> {
        let answer = self
            .0
            .send(Method::PUT, path, headers, Some(object))
            .await?;
        match answer.status {
            StatusCode::PRECONDITION_FAILED => Ok(Written::Stale),
            _ => accept(answer).map(|_| Written::Done),
        }
    }

    /// Whether there was something to delete.
    pub(crate) async fn delete(&self, path: &str) -> Result<bool, BoxError> {
        let answer = self.0.send(Method::DELETE, path, &[], None).await?;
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
    Done,
    /// The object is not as expected anymore.
    Stale,
}

/// The body of a successful answer, or the error the node gave.
fn accept(Answer { status, body, .. }: Answer) -> Result<Value, BoxError> {
    if status.is_success() {
        return Ok(body);
    }
    match body["error"].as_str() {
        Some(error) => Err(error.into()),
        None => Err(format!("the node answered {status}").into()),
    }
}
