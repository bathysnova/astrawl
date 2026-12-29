# Cluster design

Status: proposal, partly implemented.

| Sections | State |
|---|---|
| 3 Transport, 4 Identity and security, 6 Replication | Done |
| 8.3 Normal stop | Done, but handing targets over first comes with 8.2 |
| 5 Membership | Done |
| 7.1 Placement, 7.2 Handover | Done |
| 7.3 Failures | Done, not every line has its own test |
| 7.4 Stability delay, status of the cluster | Done |
| 8.2 Drain, 9 Rolling upgrades | Planned |


A cluster is a set of Astrawl nodes sharing one configuration and dividing the
targets among themselves. There is no leader, no quorum and no external service.
A single node is a cluster of one.

What wins when goals conflict, in this order:

1. Security: nobody enters the cluster, or reads a secret, without being allowed.
2. Collection goes on: a target is rather collected twice than not at all.
3. Reaction time.
4. Simplicity.

## 1. Departures from the agreed base

The base was agreed before this detailed design. These points differ from it, or
complete it where something was missing. All of them were accepted since.

| # | Agreed | Proposed | Why |
|---|--------|----------|-----|
| 1 | QUIC (`quinn`) between nodes | gRPC over TLS 1.3 (`tonic`, already used) | [Section 3](#3-transport) |
| 2 | The token holds the CA fingerprint and a secret | It also holds node addresses | `--join <token>` cannot find the cluster otherwise |
| 3 | Being signed by the CA admits a node | It must also be in the replicated node table | Every node holds the CA key: a signature alone proves little, and `node remove` would be worth nothing |
| 4 | Tombstones are purged | They are kept in v1 | [Section 6.4](#64-tombstones) |
| 5 | A returning node is stable for a while before it gets targets | Only after a crash, not after a clean stop or a healed partition | [Section 7.4](#74-stability-delay) |
| 6 | `foca` handles membership | Every node pings every other one | As fast or faster in the prototypes, with half the code and no new crate ([section 5](#5-membership)) |
| 7 | Death declared in about 5 s | About 4 s | Prototyped ([section 5](#5-membership)) |
| 8 | (nothing) | Only proofs of life are spread, never deaths | A node coming back from a partition cannot get healthy ones declared dead |
| 9 | (nothing) | The cluster port is closed until asked for | A single node should not expose anything |
| 10 | The old owner stops once the new one is `synced` | It also reads what it already received, and writes it out, first | Otherwise data is lost ([section 8](#8-draining-and-stopping)) |

## 2. Overview

```
             API / CLI (any node)
                     |
   +-----------------v------------------+
   | Store   config + nodes + secrets   |<--- Push / Sync ---> other nodes
   +-----------------+------------------+
                     | snapshot
   +-----------------v------------------+
   | Placement  (config, alive nodes)   |<--- Ping ----------> other nodes
   |            -> owner of each target |
   +-----------------+------------------+
                     | owned + still held
   +-----------------v------------------+
   | Collector (exists today)           |<--- Handover ------> other nodes
   +------------------------------------+
```

Three mechanisms, independent of each other:

- **Replication** makes every node hold the same objects.
- **Membership** tells which nodes are alive.
- **Placement** is a pure function of both. Nodes never negotiate who collects
  what: they compute it, and agree because their inputs do. While the inputs
  differ, the handover rule prevents gaps.

| Term | Meaning |
|------|---------|
| known | In the node table: joined, not removed |
| alive | Known, and recently proved alive ([section 5](#5-membership)) |
| eligible | Alive and not drained: can own targets |
| owner | The eligible node placement gives a target to |
| holder | A node collecting a target, whether or not it still owns it |

## 3. Transport

**Decision: gRPC with `tonic` over mutual TLS, on one TCP port, instead of
`quinn`.** Both membership prototypes ran over it.

| | gRPC (`tonic`) | QUIC (`quinn` 0.11.12) |
|---|---|---|
| New crates | none | 12 |
| Remote denial-of-service advisories in 2026 | 1 in `h2`, which gNMI already exposes us to | 10 in `quinn-proto` |
| Messages | Protobuf, already compiled by `build.rs`; unknown fields are ignored | To define: framing, codec, compatibility |
| TLS | `rustls` code already in `connect.rs` and `api/security.rs` | Same `rustls`, another integration |
| Large messages | No limit | A datagram holds about one MTU, else a stream |
| Lossy links | A lost segment delays the pings behind it | Datagrams are independent |
| Firewalls | Plain TCP | UDP, sometimes blocked |

QUIC's advantage is real on lossy links. It matters little here: a retransmission
usually takes a few hundred milliseconds, against 4 s before a death. All of
these `quinn-proto` advisories are fixed in 0.11.19. But at least one is described
as open to unauthenticated peers, and others are rated as needing no privilege, on
a port which must be reachable. That weighs more than datagrams when security
comes first.

Details:

- **Closed by default.** The cluster port only opens with
  `--cluster-listen <address:port>` (or `ASTRAWL_CLUSTER_LISTEN`), usually
  `0.0.0.0:7444`. It is apart from the API (7443), so that each is exposed on its
  own terms.
- Every member needs it, as nodes call each other in both directions. So `--join`
  requires it, `join-token create` is refused on a node whose port is closed, and
  **a node which knows others refuses to start without it**: it would believe
  itself alone and collect everything.
- Without a certificate, a peer only reaches the TLS handshake and `Join`. Pending
  handshakes are limited in time, not yet in number.
- TLS 1.3 is what nodes negotiate, but the port also accepts 1.2: `tonic` offers
  no way to refuse it.
- **Every call has a limit covering all of it**, connection included
  (`tokio::time::timeout` around the call). A frozen process still accepts TCP
  connections, but never completes the TLS handshake: with `connect_timeout` and
  the request timeout alone, the prototype never declared it dead.
- One lazy connection per peer, replaced after two pings without an answer: one
  silently lost is not reused forever.
- A node is connected to all the others, since it pings each of them.

## 4. Identity and security

### 4.1 Node identity

- Each node generates an ECDSA P-256 key pair, which never leaves it.
- `node_id` is the first 16 bytes of the SHA-256 of its public key
  (`SubjectPublicKeyInfo`), written in hexadecimal. It cannot be claimed without
  the private key, even by someone holding the CA key.
- The **name** (`--node-name`, `node-` and the start of the identifier by default) is for people. It follows
  the rules of object names.

### 4.2 Certificates

`start --init` creates the CA. Since every node receives the CA key, each signs
its own certificate, at first start and whenever its names change. There is no
signing request to exchange. The same certificate serves the API and the cluster
port.

Certificates do not expire in practice, as today: trust comes from the node table,
which acts at once, and not from dates. It also removes a class of failures: a
wrong clock or a forgotten renewal cannot split the cluster. Some clients,
Apple's in particular, refuse long-lived server certificates; the CLI does not.

For clients, `ca.crt` replaces `api.crt` in the data directory: one file is enough
to reach any node. It must not be added to the trust store of a machine, as any
node could then impersonate any site to it.

### 4.3 Who may talk

A connection between nodes is accepted when all of these hold, on both sides:

1. The certificate is signed by the cluster CA.
2. The identifier computed from its public key is in the node table. When
   dialing, it must be the node expected at that address.
3. That node was not removed. This is checked again at each request, so that a
   removal also applies to open connections.

A certified but unknown node may simply have joined through another node a moment
ago. The answer says so, the receiver synchronizes with its peers at once, and
the caller tries again.

### 4.4 Join token

```
astrawl1.<base64url( ca_fingerprint[32] | secret[16] | addresses )>
```

- Created on any node, valid 1 h by default (`--ttl`), for any number of nodes.
  A single use cannot be guaranteed: two separated nodes could each accept it.
- The secret is random (128 bits). Only its SHA-256 and expiry are replicated,
  which is why any node can check a token.
- `addresses` holds up to three nodes, tried in turn. `--peer host:port`
  overrides them.
- **It is worth an administrator's password**: whoever uses it receives every
  secret. A command-line argument is visible to the other users of the machine,
  so `ASTRAWL_JOIN` is accepted and documented first.

### 4.5 Joining

```
 joining node                                         any member
      |  TLS 1.3, no client certificate                    |
      |--------------------------------------------------->|
      |  certificate chain, CA included                    |
      |<---------------------------------------------------|
      |  checks: CA fingerprint is that of the token,      |
      |  and the CA signed the certificate                 |
      |  Join { secret, node_id, name, address, ... }      |
      |--------------------------------------------------->| checks the secret,
      |                                                    | adds the node to the
      |                                                    | table, pushes it (1 s)
      |  Joined { every object, CA key and API token }     |
      |<---------------------------------------------------|
      |  saves, signs its certificate, connects with it    |
```

The secret is only sent once the member has proven it belongs to the cluster, so
it cannot be intercepted by impersonating one.

Refused, with the reason given:

- wrong, expired or revoked secret (one message for the three);
- name used by another node, even dead: remove that one first;
- incompatible protocol level ([section 9](#9-versions-and-rolling-upgrades));
- clocks more than 60 s apart, as conflicts are settled by time.

`--join` is ignored once the node belongs to a cluster, like `--init` today, so
that a container can always be started with the same command. The two exclude
each other.

### 4.6 Secrets

- Between nodes: in clear inside mutual TLS. Each node then seals them on disk
  with its own key, as today. Sharing a storage key would expose every node when
  one disk leaks.
- `Secret` refuses to be serialized in clear, and still will: messages carry
  secrets in a field of their own, filled from `Settings::secrets_mut()`.

### 4.7 Removing a node

`node remove` replaces the node with a tombstone. For nodes a **tombstone is
final**: no later version brings the node back, otherwise a removed node could
undo its removal with a more recent write. It has to join again, as a new node.

What it protects from:

| Threat from the removed node | Covered in v1 |
|---|---|
| Talks to the cluster again | Yes |
| Signs itself a new identity with the CA key | Yes: not in the table |
| Poses as another node | Yes: identifiers derive from keys |
| Uses a join token it knew | Yes: removing a node revokes them all |
| Uses the API token | After `api-token rotate`, which the command suggests |
| Poses as an API server, to steal a token from a client | **No**, until the CA can be rotated |
| Uses device passwords it knew | **No**: change them on the devices |
| Added other nodes before its removal | **No**: check `node list` |

A node told by a member that it was removed stops collecting, records it and
exits. It then refuses to start until its data directory is emptied.

Expired join tokens stay in `config.json`: they are a few bytes each.

Like any write, a removal acts on each node once received: a part of the cluster
which is cut off keeps accepting the removed node, and the revoked tokens, until
it is reachable again.

**Limit to document**: every node is fully trusted. Compromising one gives the
device passwords, the CA key and the API token. Leaderless joining is what makes
this necessary: any node must be able to admit another.

## 5. Membership

Every node calls every other known node each second (`Ping`). Nothing else: no
leader, no rumor, no new crate.

- A call has 800 ms, connection included. After two failed ones, the connection is
  replaced: it may be lost without either side knowing.
- A node is **alive** while it was proved so less than 4 s ago, by either:
  - an answer this node got from it, dated from the question;
  - another node which answered this one and had itself got an answer from it.
    Each answer carries how long ago its sender reached each node **itself**, never
    what it heard from others, so that nothing loops.
- Otherwise it is **dead**, and placement changes. It is still pinged: two halves
  of a cluster heal on their own.
- Ages are durations, so that clocks do not have to agree.

| Setting | Value |
|---|---|
| Ping period | 1 s |
| Limit of a call | 800 ms |
| Dead after no proof of life for | 4 s |

The settings are the same on every node, in `defaults.rs`.

A ping and its answer also carry:

- **Leaving**: the caller or the answering node is stopping (and later, draining).
  It is pinged out at once, not found out. It shows as `leaving`, then `stopped`,
  until it starts again.
- **An instance number**, new at each start. A node which sees one identifier go
  back to an earlier instance has two processes using the same data directory: it
  says so in its logs and status. Their only effect is duplicates.

An answer also carries **a digest of the replicated versions**. When it differs
from ours twice in a row, so not only because a write is on its way, a `Sync` with
that node starts at once.

Placement will add one more: the answering node **had declared the caller dead**
([section 7.4](#74-stability-delay)).

### 5.1 What was measured

Two prototypes over `tonic` and mutual TLS, one process per node, on one machine:
the design above, and `foca` 2.0.0 (SWIM) with a direct call to check each death,
which was the first choice. Same scenarios, 5 runs each. Median time until the
last node knows, with 20 nodes, and in brackets when 5 % of calls are not sent:

| Failure | Ping | `foca` |
|---|---|---|
| Killed | 4.0 s (4.0) | 4.8 s (5.2) |
| Frozen (`SIGSTOP`) | 3.9 s (3.9) | 6.7 s (5.7) |
| One node cut off | 4.0 s (3.8) | 4.9 s (4.7) |
| Cut in two halves | 4.1 s (4.1) | 10.2 s (9.4) |
| Only one link cut | nobody declared dead | same |

The worst detection with `Ping` was 4.1 s. A returning node was seen again in about
1 s. No healthy node was declared dead by `Ping`, nor during 20 minutes with 20
nodes on a saturated machine.

What it costs, per node at rest:

| Nodes | Ping: CPU (share of a core), memory | `foca` |
|---|---|---|
| 20 | 1.3 %, 10 MB | 0.25 %, 10 MB |
| 50 | 2.1 %, 13 MB | 0.30 %, 7 MB |
| 100 | 2.1 %, 14 MB | 0.32 %, 7 MB |

Calls in the whole cluster grow with the square of its size: 100 nodes make about
10,000 a second. Nothing was measured beyond.

Part of the gap in detection times comes from the settings: those of `foca` were
not tuned further. It is the simplicity which decided.

Neither prototype covers a real network or a cut in one direction only, nor had
the digest, leaving and instance fields, which the tests of the implementation
cover in one process.

## 6. Replication

### 6.1 What is replicated

Every object has a kind, a name, a version, and a value or a tombstone:

| Kind | Value |
|---|---|
| `templates`, `targets`, `subscription-lists`, `outputs` | As today |
| `nodes` (by `node_id`) | Name, address, drained, software version, protocol level |
| `join-tokens` (by hash of the secret) | Expiry |
| `cluster` (single) | CA certificate and key, API token |

One mechanism carries them all. The last three have their own API routes and are
not part of `Config`.

### 6.2 Versions

A version is `(clock, node_id)`, compared in that order. `clock` is a hybrid
logical clock on 64 bits: 48 for the milliseconds, 16 for a counter.

- Local write: `max(now, highest clock seen + 1)`, as `Store::replace` does now.
- On reception: the highest clock seen is raised if needed.
- `node_id` settles ties, identically everywhere.

The highest clock is saved. The `ETag` becomes `"<clock>-<node_id>"`, still
opaque to clients: an `If-Match` obtained from one node works on another.

**The most recent write wins, object by object.** Two people changing the same
object on two nodes at the same moment lose one change, silently. `If-Match` only
protects against what the answering node already knows. A clock running ahead wins
conflicts unfairly: nodes compare clocks in the answers to pings and warn beyond
5 s. They never refuse an object for that, which would leave the cluster diverging
for good.

### 6.3 Messages

- **Push**, at each write: the objects go directly to every node.
- **Sync**, with a node whose answers to pings show other versions, at the first
  answer or twice in a row. The two compare a digest (SHA-256 of all keys and
  versions, sorted). If it differs, the caller sends its list of versions, gets
  what it lacks, and pushes what the other lacks. A difference which a sync does
  not settle, such as an object one of them cannot read, is tried again after a
  minute.

Merging keeps the highest version of each object, except for nodes, whose
tombstones are final. It gives the same result whatever the order, repetitions
included. Between two tombstones of a node, the latest wins. An object is acknowledged once it is on disk.

**Writing through the API**: check, save locally, push, then wait for the alive
nodes, 1 s at most. The answer is a success in any case, since the write is saved
and will spread:

```json
{ "targets": 12, "missing": [{ "node": "node3", "reason": "unreachable" }] }
```

`missing` lists every known node which has not confirmed. No majority is
required: a node alone still accepts changes.

### 6.4 Tombstones

The danger: a node absent for longer than tombstones are kept comes back with an
object deleted meanwhile, and restores it everywhere.

**v1 never purges them.** One takes about 100 bytes, and creating an object again
reuses its place: 10,000 deleted names make 1 MB. In exchange, a node can be away
for a year and return safely: old versions lose, the deletions reach it, and
changes made on it meanwhile apply if they are the most recent.

If purging is needed one day, the safe condition is that **every known node has
the tombstone**, never an age. Nodes gone for good would then have to be removed.

### 6.5 Broken references

Each node checks its own writes, but two valid writes can conflict once merged:
one side deletes a subscription list while the other starts using it.

- Merging never refuses or repairs anything: nodes would diverge.
- The target becomes invalid on every node and is not collected. `status` shows
  why. Creating the missing object, or removing the reference, repairs it.
- `Store` already accepts existing problems without blocking other changes.
- Templates which now disagree: the first one wins, with a warning, as today.

## 7. Placement

### 7.1 Who owns a target

Rendezvous hashing: each target ranks the eligible nodes by a score computed from
its name and their `node_id`, and goes to the first one with room left.

```
room  = ceil(targets / nodes * 1.1)
score = mix(hash(target name) + hash(node_id))
for each target, in the order of hash(target name):
    owner = the node with room left which has the highest score
```

- `hash` is the first 8 bytes of SHA-256, and `mix` a fixed 64-bit function
  (the finalizer of SplitMix64). Rust's default hasher is not guaranteed to stay
  the same between versions.
- Every configured target counts, even invalid: the result then only depends on
  names and nodes.

A simulation compared several margins:

| Targets, nodes | Margin | Targets per node | Moved when a node joins (ideal) | Moved when a target is added (mean) |
|---|---|---|---|---|
| 1000, 10 | 0 % | 100 to 100 | 112 (90) | 8.8 |
| 1000, 10 | 10 % | 89 to 108 | 96 (90) | 0 |
| 1000, 10 | none | 89 to 108 | 94 (90) | 0 |
| 2000, 30 | 0 % | 57 to 67 | 101 (64) | 3.0 |
| 2000, 30 | 10 % | 49 to 74 | 76 (64) | 0.6 |
| 2000, 30 | none | 48 to 80 | 70 (64) | 0 |

A perfect balance makes unrelated targets move whenever one is added. 10 % is a
good compromise; the gain over no limit at all is modest, but costs a few lines.

**Limit**: targets count the same, whether a core router or a small switch. A
weight could be added later without changing the rest.

### 7.2 Handover

Two rules on every node:

1. I collect what I own, at once.
2. I keep collecting what I no longer own **until its owner does as well as I do**.

"As well" is judged for each subscription list, on these levels:

| Level | Meaning |
|---|---|
| `NOT_WORKING` | No session, or it failed |
| `RECEIVING` | Data arrives, but the target has not announced the end of its initial state |
| `SYNCED` | It has (`sync_response`), **and what came before is written to the outputs** |

The holder asks the owner twice a second, for all the targets concerned at once:

```
Handover { target: leaf1, lists: { ifaces: SYNCED, bgp: NOT_WORKING } }
```

The owner accepts a target if it also considers itself the owner, and if each of
its lists is at least at the level given. Once every answer has been positive **for
1 s**, the holder finishes:

1. It reads what it already received, until nothing is waiting, 1 s at most.
2. It ends its calls, and writes out what is still queued.
3. Only then does it stop counting as a holder.

Why each precaution:

- **Synchronized, not only connected**: the target has then sent its whole state,
  and will send every later change to the new session as well.
- **Written, not only received**: a node dying with the state in memory would
  otherwise lose it after the old holder left. The end of the initial state
  therefore goes through the same queue as the data.
- **1 s of overlap**: changes from just before the synchronization may still be on
  their way to the old holder, and only it receives the intermediate values.
- **Reading to the end**: what waits in the buffers is lost otherwise
  ([section 8.1](#81-what-was-lost-before-step-1)).

What each mode gets, from a target which follows the gNMI specification:

| Mode | During a handover |
|---|---|
| `ON_CHANGE` | No change lost. The current state is sent again by the new session |
| `SAMPLE` | Never more than one interval between two samples, except with `updates_only` (see below). The phase shifts, as each session has its own |
| `TARGET_DEFINED` | As above, depending on what the target chooses for each path |
| `ONCE` | Runs again on the new owner: repeated, not lost |

**Accepted gap**: with `updates_only`, the target announces the end of its initial
state at once, and the first sample only comes one interval later. The holder may
have stopped before, which skips one sample. A fourth level, "data received", would
close it and can be added without breaking the messages.

Data is thus delivered **at least once**. Consumers can recognize repeated changes
by source, path and device timestamp. Samples of two sessions are different
measures, with different timestamps.

Everything else follows from the two rules:

| Situation | Result |
|---|---|
| A node joins | It starts its targets, the others stop theirs one by one |
| A node dies | Its targets have no holder: their new owners start at once |
| The new owner cannot reach the target | The holder keeps it: **a working collection is never dropped for one that does not work** |
| The target is down | The holder has nothing better to offer and lets go |
| A subscription list the device refuses | Fails on both sides, does not block |
| Views differ: each believes the other owns it | The one asked refuses, so the holder continues |
| Views differ: both believe they own it | Collected twice until they agree |
| The holder dies during the handover | The owner is already on it |
| The owner dies during the handover | The holder still has it; placement changes |
| The device refuses a second session | The new owner fails, the holder continues; the target moves when the holder stops |
| The device closes the first session when a second one opens | See the third rule |

3. **A holder whose session fails asks the owner before connecting again.** Without
   it, the two nodes would close each other's session in turn.

This is done by waiting 2 s at least before reconnecting to a target another node
owns, which leaves time for several questions. Until the holder learns that the
other node is there, about 1.5 s at most, such a device sees the two take turns.

The question is stateless and can be repeated: nothing is left to clean up when a
node dies in the middle.

One gap remains: a target which was **just created** has no holder. If views
differ at that moment, nobody collects it until they agree, normally within a
push.

### 7.3 Failures

| Failure | What happens |
|---|---|
| Crash, power loss | Collected elsewhere after the detection (about 4 s), plus the time to connect and synchronize |
| Quick restart, before detection | The node resumes its targets; nothing moves |
| Two nodes cannot see each other, others see both | The others prove each one alive to the other; nothing moves |
| Output failing on a node | It cannot be trusted with targets: it leaves at once and exits, as a single node does today |
| Partition | Each side collects **everything**, from what it can reach |
| Partition heals | Configurations merge, placement is computed again, duplicates stop within a second or so |
| Full or failing disk | Local writes are refused; received ones are not acknowledged, so the node shows as `missing` |
| Whole cluster restarts | See below |
| All addresses changed | `start --peer host:port` on the nodes; prefer DNS names in `--advertise` |

**Isolated node**: one node cut off from nine others opens the sessions of all the
targets. It follows from preferring duplicates to gaps, but each node must then be
able to carry everything, or it may collapse and lose its own share as well.

**Cluster restart**: a starting node which knows others waits for them before
collecting, 3 s at most, or until all have answered. Otherwise each would first
believe itself alone and open every session.

**Not covered**: a target unreachable from its owner but reachable from another
node stays with its owner. Moving it would mean trying a target which is simply
down from every node, in turn. `status` shows the error.

**What a crash loses**: samples and intermediate changes from the failure until the
new session, and what the dead node had not written. The initial state then gives
the current values, except for `updates_only` lists, which miss the changes of the
interval for good. Only two permanent sessions per target would avoid it.

**Not covered either**: changing a subscription list, or the connection of a target,
replaces the session on the same node: the two only overlap for the time the old
one takes to finish.

### 7.4 Stability delay

A node which crashes in a loop would take its targets back at each start. After a
crash, it waits before announcing itself: it synchronizes and serves its API, but
the others still see it as not alive, so placement ignores it. It says so in its
pings, and shows as `returning`.

It waits 30 s when both hold:

- its previous stop was not clean (the file `running` of its data directory is
  still there);
- an alive node says it had declared it dead.

It stops waiting if no alive node answers anymore: it may be the only one left.

There is no delay for a new node, for one back from an upgrade, or after a
partition. In the last case the node is already collecting: making it wait would
hand its targets over, only to take them back.

## 8. Draining and stopping

The goal: a node only stops once others have taken over, without losing anything.

### 8.1 What was lost before step 1

Measured before the fix (on a throwaway copy), with a target sending every
millisecond:

| Case | Lost |
|---|---|
| Normal stop, output keeping up | Nothing seen, but nothing prevents it |
| Normal stop, output blocked | About 890 notifications |
| Target released, output slower than the target | 178 notifications, with a queue of 8 |

- `Collector` aborts its tasks: it drops the notification being queued, and what
  waits in the HTTP/2 buffers. What is already queued is still written.
- At the end of the process, nobody waits for the writing thread: its queue, up
  to 1024 notifications, disappears. From the code, a line could also be cut in
  the middle, as long ones are written in several parts.

Fixed first, as a single node needs it too:

- A collection is asked to finish instead of being aborted. It only stops between
  two notifications, never while queuing one.
- `Node` gains a `stop`, which finishes the collections, closes the queue, and
  waits until the thread has written everything.

### 8.2 Drain

`node drain` sets `drained` in the replicated record of the node, from any node.
Placement ignores it from then on, and targets leave by the normal handover. The
node stays a member, and serves its API.

```
$ astrawl node drain node2
node2: 334 targets to hand over
node2: 2 left
  leaf7: node1 cannot collect it: connection refused
  leaf9: node3 cannot collect it: too many sessions
```

- **The command only succeeds once the node holds nothing**, and everything it
  received is written. By default it waits without limit, and shows what blocks.
  Interrupting it does not cancel the drain. `--timeout` makes it fail after a
  while, for scripts.
- The node never drops a target to finish sooner. Only the operator decides to
  stop it anyway.
- Draining the last eligible node is refused, as nothing would be collected.
- `node undrain` cancels it. **So does a start**: after an upgrade, the node takes
  its share back by itself. Otherwise a forgotten flag would silently reduce the
  capacity.

An upgrade without loss is therefore:

```
astrawl node drain node2 && docker compose up -d node2
```

### 8.3 Normal stop

`SIGTERM` and `docker stop` follow the same path, but **the time is not ours**:
Docker kills after 10 s by default, Kubernetes after 30 s.

1. The node marks itself as drained and hands its targets over (not before 8.2:
   for now it stops collecting at once).
2. It finishes the collections left, and writes everything out.
3. It announces that it leaves, and exits.

- `--stop-timeout` limits the whole, 8 s by default to fit in Docker's 10 s. The
  last 2 s are kept for steps 2 and 3. The API finishes its requests meanwhile,
  not after.
- What was not handed over is named in the log. Its new owners know at once that
  the node left, and **try again immediately** instead of waiting for their next
  attempt.
- If no other node is eligible (single node, or whole cluster stopping), step 1
  is skipped.
- A second signal exits at once.
- After a drain, there is nothing left to hand over: the stop is immediate.

To make `docker stop` wait as long as a drain, raise both limits:
`stop_grace_period: 2m` and `--stop-timeout 110s`.

### 8.4 What is guaranteed

**After a successful `node drain`, stopping the node loses nothing**: every change
was written by at least one node, and samples are never more than an interval
apart. This assumes that:

- the target accepts two sessions at once, and announces the end of its initial
  state as gNMI requires;
- the holder can read what is waiting within 1 s. If its output is slower than
  the target for that long, it logs what it gives up;
- whatever reads the standard output of the nodes reads all of them: once written
  there, the data is out of our hands.

| Case | Loss |
|---|---|
| `node drain`, then stop | None |
| `SIGTERM` alone, handover completed in time | None |
| `SIGTERM` alone, too short | For the targets left: the time to open a session, plus their initial state |
| Target refusing a second session | Same. **Impossible to avoid**: the drain waits and says so |
| Target no other node can collect | Until the node is back |
| New owner crashing after taking over | As any crash ([section 7.3](#73-failures)) |
| `SIGKILL`, crash | As any crash |

For a target limited to one session, a coordinated swap could later replace the
stop of the node: stop, let the other try, take back if it fails. It would shorten
nothing, but avoid losing a target that the other node cannot reach.

## 9. Versions and rolling upgrades

One number, the **protocol level**, covers messages and replicated objects. Each
binary supports a range of them, with at least the previous release included.

- The level in use is the highest one supported by **all known nodes**, computed
  from the node table.
- The API refuses settings which need a higher level, naming the nodes to upgrade.
  Older nodes thus never receive an object they cannot read, although unknown
  fields are rejected (`deny_unknown_fields`).
- A binary which does not support the level in use cannot join or come back.
- A dead node left on an old version blocks new settings until it is upgraded or
  removed.

Within a level, unknown Protobuf fields are ignored.

## 10. Messages

The messages are those of [`cluster.proto`](../proto/astrawl/cluster.proto),
compiled with the gNMI definitions. `Joining` serves the only call open without a
certificate, and `Cluster` those between members: `Push` and `Sync` so far.

Planned calls:

| Call | Purpose |
|---|---|
| `Ping` | Proves a node alive and tells whom it reached ([section 5](#5-membership)) |
| `Handover` | The holder tells what it collects, the owner answers what it took |
| `Status` | Collections of a node, for the API of another one |

Messages are limited to 64 MiB. A joining node receives everything in one answer:
about 5 MB for 10,000 targets of 500 bytes.

## 11. Data directory

| File | Content | Replicated |
|---|---|---|
| `config.json` | Every replicated object, secrets sealed. Format 4 | Yes |
| `node.json` | Below | Never |
| `key` | Seals the secrets of this node | Never |
| `running` | There while the node runs: still there after a crash | Never |
| `ca.crt`, `token` | Copies for the local CLI, rewritten when they change | Derived |

```json
{
  "format": 1,
  "node_id": "9f2c...",
  "name": "node1",
  "key": { "sealed": "..." },
  "certificate": "-----BEGIN CERTIFICATE-----...",
  "clean_stop": true,
  "removed": false
}
```

`node.json` is written before `config.json` when joining: the second one marks the
operation as complete. An interrupted join starts over with the same key, hence
the same `node_id`, so that its name is not taken by its own first attempt.

`api.crt` and `api.key` disappear. Format 2 is refused rather than converted: the
project is in alpha.

Restoring an old `config.json` on one node is harmless, as the others bring it up
to date. Copying a data directory to make a second node is not allowed, and
detected.

## 12. API and command line

| Route | Effect |
|---|---|
| `GET /v1/nodes` | Every known node, its state, and how many targets it owns and holds |
| `GET /v1/nodes/{node}` | One of them |
| `PUT`, `DELETE /v1/nodes/{node}/drain` | Drain, cancel |
| `DELETE /v1/nodes/{node}` | Remove. Refused if alive, unless `?force=true` |
| `GET /v1/join-tokens` | Identifiers and expiry, never the token |
| `POST /v1/join-tokens` | Create one, the only time it is shown |
| `DELETE /v1/join-tokens/{id}` | Revoke |
| `POST /v1/api-token` | Replace the API token on every node |
| `GET /v1/status` | **Changed**: covers the cluster, see below |

`{node}` is a name or a `node_id`.

`/v1/status` asks every alive node and waits 1 s at most. Results stay separated
by node, so that a target held twice shows twice. `this` names the answering node:

```json
{ "this": "node1",
  "nodes": { "node1": { "targets": {}, "invalid": {}, "warnings": {},
                        "holds": 0, "handing_over": [] } },
  "unanswered": ["node3"] }
```

```
astrawl start --init [--cluster-listen address:port] [--advertise host:port]
              [--node-name NAME] [--stop-timeout 8s]
astrawl start --join TOKEN --cluster-listen address:port [--peer host:port]
astrawl node list | show | drain [--timeout 5m] | undrain | remove
astrawl join-token create [--ttl 1h] | list | delete
astrawl api-token rotate
```

```
$ astrawl node list
NAME   STATE     OWNS  HOLDS  VERSION  ADDRESS
node1  alive      334    334  0.2.0    node1.lab:7444
node2  draining     0     12  0.2.0    node2.lab:7444
node3  dead 2m      -      -  0.2.0    node3.lab:7444
```

A returning node which is waiting shows as `returning`. `--advertise` is the
address given to the others. By default it is the local address used to reach the
peer when joining, and that of the default route with `--init`.

With Docker:

```yaml
services:
  node1:
    image: astrawl
    hostname: node1
    command: start --init --cluster-listen 0.0.0.0:7444 --advertise node1:7444
    volumes: [node1:/var/lib/astrawl]
```

The cluster port is not published: containers reach each other on their own
network. The others start with `ASTRAWL_JOIN` set to the output of
`docker compose exec node1 astrawl join-token create`. Starting a whole cluster
from one file, without that step, would need a token chosen in advance: left for
later.

## 13. Scale

"No limit" is the direction, not a promise. What grows:

| Cost | Growth | Comment |
|---|---|---|
| Pings per node | Nodes | About 2 % of a core at 100 nodes |
| Connections per node | Nodes | 100 is nothing |
| Pushes per write | Nodes | Sent by the node written to |
| Configuration on each node | Targets | Everything is everywhere |
| Rewriting `config.json` | Targets, at each write | Importing *n* targets one by one costs *n²* |
| Placement | Targets x nodes | 10,000 x 100 is a million mixes; to be measured |

The goal for v1 is **100 nodes and 10,000 targets**, to be verified. The first
limit should be importing many targets one by one. The remedy is an API call taking
several objects at once, useful even on a single node. Beyond a few hundred nodes,
pushes and pings would have to be relayed.

## 14. Dependencies

Membership adds no crate.

Rejected: `foca` ([section 5.1](#51-what-was-measured); it also brought `rand` and
`bytes`, and has a single maintainer), `chitchat` (carries state we replicate
ourselves), `memberlist` (far fewer users), `iroh` (made to cross the Internet),
`uhlc` (twenty lines replace it), `quinn` ([section 3](#3-transport)).

## 15. Steps

Each one is usable and tested. The order is the agreed one, preceded by a
prototype.

| Step | Content | Done when |
|---|---|---|
| 0. Prototype | Done, see [section 5.1](#51-what-was-measured) | Done |
| 1. Clean stop | Collections which finish, `Node::stop`. Useful to a single node, and independent of the rest | Nothing received is lost by a release or a stop, even with a slow output ([8.1](#81-what-was-lost-before-step-1)) |
| 1b. Identity | CA, `node.json`, format 3, API certificate signed by the CA | A single node works as before; the CLI trusts `ca.crt` |
| 2. Join | Cluster port, node table, tokens, `Join` | A node joins and holds the same objects; every refusal of 4.3 and 4.5 is tested |
| 3. Replication (done) | Clock, `Push`, `Sync`, `missing`, `api-token rotate` | A write is everywhere within 1 s, and after a partition; a token works on any node |
| 4. Membership (done) | `Ping`, liveness, digest, `node list` with states | Death, return and removal are seen; two halves heal; one cut link declares nobody dead; a cut in one direction creates no gap |
| 5. Placement | Owners and `Handover` (done); stability delay and cluster status | Every line of the tables of 7.2 and 7.3 is tested |
| 6. Drain | `drain`, handover on `SIGTERM` | A rolling upgrade of 3 nodes loses no change and no sample, with `drain`, and with `SIGTERM` alone when it has the time |
| 7. Release | Image, user documentation, test at the size of section 13 | |

No release before step 5 is complete.

Changes to existing code stay limited: `Store` gains `merge` next to `update`,
`Collector::apply` takes the set of targets to collect, `Node` calls placement
before it, and `api/security.rs` gets its certificate from the CA.

### Testing

- **Pure functions** (merge, clock, placement, handover decision, token): unit
  tests. Merging the same objects in many random orders must always give the same
  result. Fixed placement results are recorded, as changing one by accident would
  split a cluster during an upgrade.
- **Membership**: deciding who is alive is a pure function of the dated proofs,
  tested with chosen instants.
- **Cluster**: several nodes in one process, with `FakeTarget`, short delays given
  through a structure like `Timing`, and `tests/support/proxy.rs` extended to cut
  and restore links in one direction or both.
- **The property which matters most**: during any scenario except the loss of a
  node, a target always has at least one working holder. The fake target counts
  its sessions to check it, and that a single one remains at the end.
- **No loss**: the fake target numbers its changes the same way for every session.
  After a drain, the outputs of all the nodes put together must hold every number.
  Repeated with a slow output, a slow initial state, `updates_only`, a target
  limited to one session, and one closing the first when a second opens.
- **Security**: another CA, a certificate signed by the right CA but not in the
  table, a removed node on an open connection, an expired token, a member posing as
  another. No secret in logs, errors or API answers.
- **By hand, before a release**: Docker with `tc netem` (delay, loss) and
  `docker network disconnect`.

## 16. Left for later

CA rotation, purging tombstones, weighted targets, moving a target its owner
cannot reach, importing several objects at once, starting a whole cluster from one
file, the gNMI tunnel server (devices choose their node, which contradicts
placement), processors.

## 17. Open questions

Accepted on 2026-12-23: gRPC, addresses in the token, an isolated node takes every
target, a start ends a drain, 100 nodes and 10,000 targets as the goal of v1.

Accepted later: during a drain, wait for a target limited to one session and tell
the operator; `--stop-timeout` at 8 s by default; fix the stop of a single node
first.

## 18. Uncertain

- Neither the prototype nor the simulation ran on a real network.
- That pings stay under their limit while a large `Sync` shares the connection.
  The prototype did not try it. If not, pings get their own.
- A cut in one direction only: each side should at worst collect more, not less.
- How devices react to two sessions from the same account: accepting, refusing,
  or closing the first. The design handles the three, but the guarantee of
  section 8.4 only holds for the first. To be tried on SR Linux and one other
  vendor.
- Whether devices really announce the end of the initial state after sending it
  all. One announcing it too early would weaken the handover of `ON_CHANGE` lists.
- The size of the cluster port's exposure: `h2` and `rustls` are widely used, but
  reachable before authentication.
