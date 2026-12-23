//! What nodes say to each other, on a port of their own. For now, how a node
//! joins: it proves it holds a token, after checking that the member answering
//! belongs to the cluster the token is from.

mod join;
mod token;

pub use join::{Joiner, join, register, serve};
pub use token::JoinToken;
pub(crate) use token::hex;

/// Protocol level: what messages and replicated objects may hold.
pub const LEVEL: u32 = 1;
/// Name every node certificate is valid for, so that nodes verify each other
/// whatever address they dial.
pub(crate) const SERVER_NAME: &str = "node.astrawl.internal";
