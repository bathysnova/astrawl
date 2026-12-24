//! Astrawl, a clustered gNMI collector.

pub mod api;
mod backoff;
pub mod cluster;
pub mod collect;
pub mod config;
pub mod connect;
pub mod defaults;
pub mod duration;
pub mod identity;
pub mod node;
pub mod output;
pub mod path;
pub mod proto;
pub mod reconcile;
pub mod serve;
pub mod store;
#[cfg(test)]
mod testing;
pub mod time;

/// Any error of the crate, for callers which only report it.
pub type BoxError = Box<dyn std::error::Error + Send + Sync>;
