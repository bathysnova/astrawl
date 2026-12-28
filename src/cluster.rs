//! What nodes say to each other, on a port of their own, over TLS where both
//! sides prove who they are.
//!
//! A node joins by proving it holds a token, after checking that the member
//! answering belongs to the cluster the token is from. From then on, every write
//! is pushed to the others, and a periodic synchronisation repairs the rest.

mod join;
mod liveness;
mod peers;
mod placement;
mod server;
mod tls;
mod token;

pub use join::{Joiner, check_name, host_of, join, register};
pub(crate) use liveness::Health;
pub use peers::Missing;
pub(crate) use peers::Peers;
pub(crate) use placement::owners;
pub use server::serve;
pub use token::JoinToken;
pub(crate) use token::hex;

/// Protocol level: what messages and replicated objects may hold.
pub const LEVEL: u32 = 1;
/// Name every node certificate is valid for, so that nodes verify each other
/// whatever address they dial.
pub(crate) const SERVER_NAME: &str = "node.astrawl.internal";
