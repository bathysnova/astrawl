# Astrawl

A clustered gNMI collector written in Rust.

> **Status: alpha, under construction.** Nodes collect from targets, are
> configured through their REST API or the command line, and can form a cluster
> which shares its configuration. Targets are not yet split between nodes: **each
> node collects all of them**.

## Goals

- **Native, leaderless cluster.** From one node to many, with no external
  service (no Consul, Redis or Kubernetes required).
- **Implicit balancing.** Each target is collected by a single node. Targets
  move on their own when a node joins, fails or is drained.
- **One configuration.** Persistent, identical on every node, and editable at
  runtime from any node through a REST API or the CLI.
- **Secure by default.** Mutual TLS between nodes with a built-in certificate
  authority, authenticated API, secrets encrypted at rest. The API token is that
  of an administrator, who can redirect a target and receive its password:
  protect it as such.
- **Simple.** A single static binary or a container image, little
  configuration, few dependencies.

Fast reaction to failures comes first: short-lived duplicate data is accepted
when nodes cannot reach each other.

## Inspiration

Astrawl is openly inspired by [gNMIc](https://github.com/openconfig/gnmic), an
excellent gNMI client and collector. It is an independent project, not a fork,
and is not affiliated with gNMIc or OpenConfig. It focuses on the collector use
case and revisits the clustering design from the ground up.

## Use of AI

For transparency: Astrawl is developed with the help of AI coding assistants.

## License

[Apache-2.0](LICENSE)
