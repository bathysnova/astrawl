# Astrawl

A simple gNMI collector written in Rust, driven by a REST API.

> **Status: alpha, under construction.** It collects from targets and is
> configured through its REST API or the command line. Collected data goes to
> the standard output only, for now.

## Goals

- **One job.** A single collector which does what its API asks. Sharing targets
  between several collectors belongs to a separate tool, to be developed later.
- **Changeable at runtime.** Persistent configuration, editable through the REST
  API or the CLI without restarting.
- **Secure by default.** Targets reached over verified TLS, an API served over
  TLS and authenticated, secrets encrypted at rest. The API token is that of an
  administrator, who can redirect a target and receive its password: protect it
  as such.
- **Simple.** A single binary, little configuration, few
  dependencies.

## Inspiration

Astrawl is openly inspired by [gNMIc](https://github.com/openconfig/gnmic), an
excellent gNMI client and collector. It is an independent project, not a fork,
and is not affiliated with gNMIc or OpenConfig. It focuses on the collector use
case, and keeps it small.

## Use of AI

For transparency: Astrawl is developed with the help of AI coding assistants.

## License

[Apache-2.0](LICENSE)
