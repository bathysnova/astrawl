//! Types generated from the gNMI protobuf definitions, see `proto/README.md`.
//!
//! The module names mirror the protobuf packages, as the generated code refers
//! to sibling packages through `super::`.

/// The gNMI service: messages, client and server.
pub mod gnmi {
    tonic::include_proto!("gnmi");
}

/// Extensions carried by gNMI messages.
pub mod gnmi_ext {
    tonic::include_proto!("gnmi_ext");
}

/// What the nodes of a cluster say to each other.
pub mod cluster {
    tonic::include_proto!("astrawl.cluster.v1");
}
