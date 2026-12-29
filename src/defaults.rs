//! The values the binary chooses on its own.
//!
//! They are part of the binary and not of each node's options, so that all the
//! nodes of a cluster behave the same.

use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use crate::connect::{Transport, Verification};
use crate::proto::gnmi::Encoding;

/// Port registered by IANA for gNMI. Many devices listen elsewhere.
pub const PORT: u16 = 9339;

/// TLS, verified against the system authorities.
pub const TRANSPORT: Transport = Transport::Tls {
    verification: Verification::SystemRoots,
    server_name: None,
    identity: None,
};

/// Encoding asked from targets.
pub const ENCODING: Encoding = Encoding::Proto;

/// Time between two samples.
pub const SAMPLE_INTERVAL: Duration = Duration::from_secs(10);

/// Time allowed to establish a connection.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Largest gNMI message accepted. A single notification can exceed the 4 MiB
/// gRPC default on large devices.
pub const MAX_MESSAGE_SIZE: usize = 16 * 1024 * 1024;

/// Shortest time between two HTTP/2 pings.
pub const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);

/// Time between two HTTP/2 pings when the target may stay quiet: common gRPC
/// servers close connections which ping repeatedly while they have nothing to
/// send.
pub const QUIET_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(310);

/// Time a ping may stay unanswered before the link is declared dead.
pub const KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(5);

/// Idle time before TCP starts probing a connection.
pub const TCP_KEEPALIVE_IDLE: Duration = Duration::from_secs(10);

/// Time between two TCP probes.
pub const TCP_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(5);

/// Unanswered TCP probes before the connection is dropped.
pub const TCP_KEEPALIVE_RETRIES: u32 = 3;

/// A subscription list is stalled after this many expected periods without data.
pub const STALL_INTERVALS: u32 = 3;

/// Shortest period the stall detection is computed from.
pub const STALL_MIN_INTERVAL: Duration = Duration::from_secs(5);

/// Time allowed between two messages until the target has sent its whole state.
/// It does not depend on how often the data is sampled afterwards.
pub const INITIAL_STATE_TIMEOUT: Duration = Duration::from_secs(60);

/// Time before trying again credentials a target refused. Long, as a few
/// failures in a row lock accounts on many devices.
pub const AUTH_RETRY: Duration = Duration::from_secs(300);

/// Smallest `retry_max` a configuration may set.
pub const RETRY_MAX_FLOOR: Duration = Duration::from_secs(1);

/// First delay before reconnecting.
pub const RETRY_MIN: Duration = Duration::from_millis(100);

/// Longest delay before reconnecting.
pub const RETRY_MAX: Duration = Duration::from_secs(10);

/// Data directory of a node.
pub const DATA_DIR: &str = "/var/lib/astrawl";

/// Where the API listens: the local machine only, unless asked otherwise.
pub const API_LISTEN: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST), 7443);

/// Names the generated API certificate is always valid for.
pub const API_NAMES: [&str; 3] = ["localhost", "127.0.0.1", "::1"];

/// Time a client has to complete the TLS handshake.
pub const API_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Time requests in progress get to end when the node stops.
pub const API_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

/// Time the command line waits for a node to answer.
pub const API_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Longest time a finishing collection keeps reading what has arrived.
pub const FINISH_READ: Duration = Duration::from_secs(1);

/// Time a stopping node takes at most to write what it received. Fits in the
/// 10 s Docker leaves before killing.
pub const STOP_TIMEOUT: &str = "8s";

/// Largest message a node accepts from a caller it has not identified.
pub const MAX_JOIN_REQUEST_SIZE: usize = 64 * 1024;

/// Largest message between nodes: a joining one receives everything at once.
pub const MAX_CLUSTER_MESSAGE_SIZE: usize = 64 * 1024 * 1024;

/// Largest difference between the clocks of a joining node and of a member, as
/// conflicts between changes are settled by time.
pub const MAX_CLOCK_SKEW: Duration = Duration::from_secs(60);

/// Time between two pings of each of the other nodes.
pub const PING_INTERVAL: Duration = Duration::from_secs(1);

/// Time a ping takes at most, connection included. Shorter than the interval, so
/// that two never overlap.
pub const PING_TIMEOUT: Duration = Duration::from_millis(800);

/// A node is dead once nothing proved it alive for this long.
pub const DEAD_AFTER: Duration = Duration::from_secs(4);

/// Failed pings in a row after which the connection is replaced. Low enough for a
/// new one to prove the node alive before it is dead.
pub const PING_FAILURES_TO_RECONNECT: u32 = 2;

/// How long a node is reported as duplicated after two processes were last seen
/// using its identifier.
pub const DUPLICATE_MEMORY: Duration = Duration::from_secs(60);

/// Time between two questions about the targets to hand over.
pub const HANDOVER_INTERVAL: Duration = Duration::from_millis(500);

/// How long the new owner of a target must have collected it as well as the old
/// one before this one stops: changes from just before may still be on their way.
pub const HANDOVER_OVERLAP: Duration = Duration::from_secs(1);

/// Shortest delay before a node reconnects to a target another node owns: it
/// asks that node first, or the two would close each other's session in turn on a
/// device which accepts only one.
pub const HANDOVER_RETRY: Duration = Duration::from_secs(2);

/// How long a node which crashed waits before taking targets back, when the others
/// had declared it dead: one which crashes in a loop would move them each time.
pub const STABILITY_DELAY: Duration = Duration::from_secs(30);

/// How long every subscription of a target must have failed before a node which
/// no longer owns it gives it up to an owner which fails too: a brief cut must
/// not leave it to one which cannot reach it.
pub const LET_GO_AFTER: Duration = Duration::from_secs(30);

/// Time before synchronising again with a node whose differences the last
/// synchronisation did not settle, as when it holds what this one cannot read.
pub const RESYNC_DELAY: Duration = Duration::from_secs(60);

/// Time a starting node waits at most to hear from the others before collecting:
/// it would otherwise believe itself alone.
pub const STARTUP_WAIT: Duration = Duration::from_secs(3);

/// Time the status of the cluster waits for the other nodes to tell theirs.
pub const STATUS_WAIT: Duration = Duration::from_secs(1);

/// Time a write waits for the other nodes to confirm it.
pub const PUSH_WAIT: Duration = Duration::from_secs(1);

/// Time a call to another node takes at most.
pub const CLUSTER_CALL_TIMEOUT: Duration = Duration::from_secs(10);

/// Difference between the clocks of two nodes worth a warning.
pub const CLOCK_WARNING: Duration = Duration::from_secs(5);

/// How long a join token is valid, unless asked otherwise.
pub const JOIN_TOKEN_TTL: Duration = Duration::from_secs(3600);
