# Splitting the collector from the cluster

Status: proposal, nothing changed yet.

Astrawl becomes a standalone collector: it does what its API asks, and knows of
no other node. A second tool, written later, exposes a similar API, divides the
targets between several collectors and moves them. It is called the
*orchestrator* below; its name is open.

**Recommendation: do it, now, by removing the cluster from `main` rather than
hiding it behind a cargo feature. Do not start the orchestrator yet.**

| | Today | After | |
|---|---|---|---|
| `src`, all lines | 10,676 | about 6,400 | -40 % |
| `src`, code only | 7,682 | about 4,800 | -38 % |
| `tests` | 3,985 | about 3,000 | -25 % |
| Release binary (macOS, arm64) | 14.9 MB | 11.8 MB | -21 % |
| Crates in the binary | 114 | 114 | none |

"After" was measured, not guessed: the cut was made on a throwaway copy, which
compiles, passes clippy and passes its 103 tests. The command line is kept as it
is (see [section 2.4](#24-the-command-line)). "Code only" leaves out comments,
blank lines and inline tests. The real change should land within 100 lines or so.

## 1. Assessment

### What gets simpler

- **The collector has one source of truth.** Versions merged between nodes, node
  tables, join tokens, clocks and tombstones have no more reason to exist.
- **Security is easier to argue.** One port instead of two. No CA key and no join
  token, each worth every secret. Today each node holds all the device passwords;
  a collector would only hold those it needs.
- **The interleaved code goes too.** The files which are only about the cluster
  hold 3,118 lines, but removing it takes out 4,275: over a quarter was spread in
  `node.rs`, `store.rs`, `start.rs` and `identity.rs`. That part made every other
  change harder.
- **Each tool can fail, be upgraded and be tested alone.**

### What gets harder, or is lost

- **The complexity moves, it does not vanish.** Both tools together will be larger
  than Astrawl today. The gain is that those who need one collector do not pay.
- **No high availability until the orchestrator exists.** Today three nodes cover
  for each other with nothing else to run. That works, is tested, and is given up.
- **The orchestrator becomes a central component.** The leaderless design had none.
  While it is down, collection goes on, but nothing replaces a failed collector.
- **A redundant orchestrator brings most of the removed code back**: replication,
  membership, joining, certificates ([section 4](#4-what-becomes-of-the-cluster-design)).
  It is also harder in one respect: two orchestrators which cannot see each other
  would give opposite orders to the same collectors, where two nodes only
  collected twice.
- **It concentrates secrets**: all device passwords and the administrator token of
  each collector.
- **A collector stopped on its own cannot hand its targets over.** `docker stop`
  leaves a gap until the orchestrator reacts, unless it was drained through it.
- **More to deploy** for a cluster: an orchestrator and its collectors, instead of
  the same binary everywhere.

### Alternatives

| Option | For | Against |
|---|---|---|
| Keep the cluster built in | Works today; no central component | The size and entanglement which prompted this |
| Cargo feature `cluster` | One repository, small binary by default | Nothing gets simpler to read. The feature would cut through `node.rs`, `store.rs`, `api.rs` and the data format, and two variants must be tested forever |
| Workspace: shared library, two binaries | Best way to share code | Useful once there is a second binary, not before |
| Remove now, second tool later | Smallest collector soonest; the second tool is designed on a stable API | A period without clustering |
| **No second tool at all** | Nothing to write | See below |

The last one deserves a real thought before writing the orchestrator:

- **Redundancy**: two collectors with the same configuration, and duplicates
  removed downstream. No code, no failover delay, no gap at all. It costs a second
  session per device, which some refuse, and twice the data.
- **Sharding**: each collector is given its share by whatever deploys it.

The orchestrator is worth writing when there are too many targets for one
collector *and* they must move on their own. That need is not established yet.

**Choice**: remove now. Turn the repository into a workspace the day the
orchestrator starts, if it lives here. The crate is already a library and a binary,
so that step stays cheap.

## 2. What changes in the collector

### 2.1 Source

Lines are total / code only.

| File | Before | After | What |
|---|---|---|---|
| `cluster.rs`, `cluster/*` | 2,022 / 1,266 | 0 | Drop |
| `store/wire.rs`, `store/members.rs` | 675 / 390 | 0 | Drop: replication and node table |
| `api/cluster.rs`, `cli/cluster.rs` | 421 / 368 | 0 | Drop: nodes, join tokens, `api-token rotate` |
| `identity.rs` | 266 / 211 | 0 | Drop the CA and node identity. **A certificate and a token are still needed**: next line |
| `api/security.rs` | 103 / 86 | 175 / 144 | Creates a self-signed certificate and the token |
| `serve.rs`, `testing.rs` | 103 / 81 | 0 | Drop: a single server, no more users |
| `node.rs` | 530 / 406 | 256 / 187 | No sharing, peers or handover. `written` becomes public |
| `store.rs` | 689 / 532 | 463 / 357 | A version is a number again |
| `start.rs` | 290 / 237 | 137 / 114 | Five flags fewer |
| `api.rs` | 348 / 289 | 300 / 251 | Flat status, no `missing` |
| `defaults.rs` | 173 / 55 | 101 / 35 | |
| `collect.rs` | 798 / 566 | 781 / 553 | No yielding to another node |
| `reconcile.rs` | 232 / 177 | 213 / 163 | No filter on targets |
| `cli.rs`, `cli/client.rs`, `cli/render.rs` | 1,269 / 1,065 | 1,237 / 1,037 | No node column nor missing nodes |
| `main.rs`, `lib.rs`, `proto.rs` | 118 / 87 | 99 / 73 | |
| `config*`, `connect.rs`, `output.rs`, `path.rs`, `subscribe.rs`, `cli/flags.rs`, `api/client.rs`, `backoff.rs`, `duration.rs`, `store/crypto.rs`, `time.rs` | 2,639 / 1,866 | same | Keep |
| **Total** | **10,676 / 7,682** | **6,401 / 4,780** | |

`identity.rs` was counted among the cluster-only files so far (3,384 lines with it,
3,118 without). Part of its role has to stay.

**The starting point is `7092570`**, the last commit before the cluster, for
`store.rs`, `node.rs`, `start.rs`, `api.rs` and `api/security.rs`. It must not
become a plain return to it. These later improvements help a lone collector:

- a stopped collection ends its call on the target (`collect.rs`), with its test;
- the mark telling that the initial state is written out, not only received;
- network failures said plainly, `status` output, file names in format errors;
- stopping when the API fails, and a second signal which stops everything at once
  (`start.rs`). The copy did not port these: about 15 lines to add.

### 2.2 Everything else

| Item | Change |
|---|---|
| `tests` | Drop `cluster.rs`, `placement.rs`, `identity.rs`, and most of `start.rs`. Shrink `support/node.rs` from 246 to about 110 lines. Add tests of the generated certificate, of `written`, and of a handover through the API |
| `proto` | Drop `astrawl/cluster.proto` (146 lines). The gNMI files stay |
| `build.rs` | One file to compile |
| `Cargo.toml` | Drop `rustls-webpki`, change the description. **All other dependencies stay**, and this one still comes with `rustls`: fewer crates was not the gain here |
| CLI | Drop `node`, `join-token`, `api-token`, and `start --join --peer --cluster-listen --advertise --node-name` |
| API | Drop `/v1/nodes`, `/v1/join-tokens`, `/v1/api-token` and `missing`. `/v1/status` becomes `{"targets", "invalid", "warnings"}` |
| README | New summary and goals: no cluster, a word on two collectors side by side |
| `docs/cluster.md` | Leaves `main`, stays on the archive branch. A present tense design for absent code would mislead |
| `docs/outputs.md` | Still valid. To fix: "each output of each node", the replicated object, the format number, and the "Effect on the cluster" and handover notes, which become the `written` rule of [section 3](#3-what-the-orchestrator-needs-from-the-collector) |

**Data directory.** `config.json` moves to **format 6**: 2 to 5 were all used, and
reusing 2 would let an old file be misread. The outputs then take 6. `node.json`,
`ca.crt` and `running` disappear; `api.crt` and `api.key` (sealed) come back. As
before, an older format is refused and not converted: the project is in alpha.

**Two losses to accept or refuse** ([section 6](#6-questions-to-settle)):

- *Names of the certificate.* With a CA, `--name` could change without clients
  noticing. A self-signed certificate must be generated and handed out again.
- *Changing the API token* means stopping, deleting `token` and starting, so a few
  seconds of collection. Keeping it online would cost about 60 lines.

### 2.3 Lighter still, apart from the split

Even at 6,400 lines, the collector is not tiny. The largest part is not collection
but the command line: 1,623 lines with `subscribe`, 25 %. Gains below are estimates,
unless said otherwise.

| Idea | Gain | Opinion |
|---|---|---|
| Version as a number without tombstones | 40 | **Yes**, during the split: only replication needed them. Versions must keep growing, so that a recreated object never gets an old `ETag` |
| Command line without code for each setting | 270 to 470, measured | No: decided to keep the command line, [section 2.4](#24-the-command-line) |
| A single template per target | 80 to 120 | Not now: conflicts between templates disappear, but so does combining them |
| No `/resolved` route | 50 | No: it answers "what does this target really do?" |
| No sealing of secrets on disk | 130 | No. With the key beside the file it only protects partial copies, but with `--key-file` it is real protection |
| No support of older devices in `output.rs` and `collect.rs` | 40 | No |

What will grow it again: network outputs, most of all. They are what a collector
needs next, whereas today it only writes to `stdout`. A rough guess is 600 to 1,000
lines. It argues for the split, not against it.

### 2.4 The command line

The command line is a convenience over the API. It should cost little, repeat
nothing the API already knows, and stay pleasant.

Durations are since written and read as texts only, so the 10 nanoseconds trap
described below is gone.

**Decision: the command line stays as it is.** The gain is not worth the change.
The flattened API goes with it, as only the new command line called for it. What
follows is kept as the record of the evaluation.

#### What is duplicated today

Not the flags themselves. A flag is 2 to 4 lines, half of them its help. The rest is:

- the same six actions (`add`, `set`, `list`, `show`, `delete`, `--unset`) written
  four times, once per kind of object;
- code which turns each flag into nested JSON, because the API is nested;
- rules the API should own: which interval goes with which mode;
- the settings listed again for `--unset`, twice.

#### Measured

Three copies, each passing clippy and all its tests: the split alone, then the
flattened API with each command line. Lines are total / code only.

| | Split alone | Declared flags | `key=value` |
|---|---|---|---|
| Command line and `subscribe` | 1,623 / 1,341 | 1,126 / 876 | 895 / 746 |
| of which the settings | 251 and more | 235 | 0 |
| Flattening the API | | +211 / +197 | +211 / +197 |
| Accepting `outputs=out` for a list | | | +44 / +39 |
| **Whole `src`** | **6,401 / 4,780** | **6,127 / 4,523** | **5,928 / 4,422** |

The earlier guess in this plan, 600 to 800 lines, forgot what flattening costs.

With declared flags, a setting is written like this and nowhere else in the command
line. It is sent as is, under its API name:

```rust
/// Certificate authority (PEM) to trust instead of the system ones
#[arg(long, value_name = "FILE", value_parser = file)]
#[serde(rename = "tls.ca")]
tls_ca: Option<String>,
```

One duplicate remains, the name and type of each setting: 25 declarations. A test of
25 lines checks that the API knows every one of them. It was tried with a
wrong name, and fails. It does not notice a new API setting which has no flag.

#### Everyday commands

Today, then with declared flags (F), then with `key=value` (K). All of F and K were
run, the password being typed at a terminal.

```
Add a target
     target add leaf1 10.0.0.1 --template lab
  F  the same
  K  target add leaf1 10.0.0.1 templates=lab

TLS with a CA
     template set lab --tls-ca ca.pem
  F  the same
  K  template set lab tls.ca=@ca.pem

Mutual TLS
     template set lab --tls-ca ca.pem --tls-cert c.pem --tls-key c.key
  F  the same
  K  template set lab tls.ca=@ca.pem tls.cert=@c.pem tls.key=@c.key

No verification, no TLS
     --tls-skip-verify             --insecure
  F  --tls-verify false            --tls-enabled false
  K  tls.verify=false              tls.enabled=false

Credentials, the password being asked for
     template set lab --username admin
  F  the same
  K  template set lab credentials.username=admin

Credentials, in a script
     template set lab --username admin --password-stdin
  F  the same
  K  template set lab credentials.username=admin credentials.password=@-

Subscription list: SAMPLE
     subscription-list add ifaces --path /interfaces --path /system --sample-interval 30s
  F  the same
  K  subscription-list add ifaces paths=/interfaces paths=/system sample_interval=30s

ON_CHANGE
     subscription-list add state --path /interfaces --subscription-mode on-change
  F  the same
  K  subscription-list add state paths=/interfaces subscription_mode=ON_CHANGE

TARGET_DEFINED
     subscription-list add auto --path /interfaces --subscription-mode target-defined
  F  the same
  K  subscription-list add auto paths=/interfaces subscription_mode=TARGET_DEFINED

ONCE
     subscription-list add inventory --path /components --mode once
  F  the same
  K  subscription-list add inventory paths=/components mode=ONCE

Set, unset
     target set leaf1 --port 57401           target set leaf1 --unset port
  F  the same
  K  target set leaf1 port=57401             target unset leaf1 port

Output
     output add out
  F  output add out --type stdout
  K  output add out type=stdout
```

#### Values and mistakes

A command which knows no setting must guess types. That is the weak point of `key=value`:

| Typed | Declared flags | `key=value` |
|---|---|---|
| Interval of `10`, unit forgotten | Refused: "expected such as 30s or 1m" | **Accepted as 10 nanoseconds**: a number is nanoseconds in the API. The device is asked to sample as fast as it can |
| Username `1234` | Works | Refused as a number. Must be typed `'"1234"'` |
| Port `70000` | "70000 is not in 0..=65535" | "integer 70000, expected u16", without naming the port |
| Misspelt setting | "a similar argument exists: `--port`" | "unknown field `prot`, expected one of `port`, `tls`..." Good too |
| Misspelt `unset` | Refused, with the names | "unchanged": it cannot know |
| `json` for an encoding | Accepted | Refused: `JSON` is required, and not suggested |
| Boolean `no` | "possible values: true, false" | "expected a boolean" |
| Several names | Flag repeated | Setting repeated; `out,out2` is taken as one name |
| File in `~` | Expanded by the shell, with completion | `@~/ca.pem` is not expanded, by bash nor zsh |
| Password as an argument | Impossible | Refused, but only by naming `credentials.password` and `tls.key` in the code |

The first line can be repaired by sending everything as text and letting the API
convert. The API would then accept `"57400"` and `"true"` from everyone, which is
looser for programs. Trying types until the API accepts one would be worse.

Errors which come from the API need work in both cases, for about 10 lines: remove
"Failed to deserialize the JSON body into the target type" and "at line 1 column 96",
and name the field for a target, whose hand-written conversion loses it.

#### Finding the settings

- **Declared flags**: `--help` lists them with their meaning, default and values.
  Shell completion can be generated later from the same declarations.
- **`key=value`**: `--help` says "settings such as port=57400". One learns the names
  from the README or from an error. Real help needs a table of names, types and
  texts, in the API or the command line. **That table is what the declared flags
  already are**, without the parser, help and completion which come with `clap`.
- Generating the flags from the types of `config.rs` would remove the last
  duplicate. It would tie the library to `clap`, and secrets, lists and the TLS rules
  do not map directly. Not worth it for 25 settings.

#### The flattened API

Worth doing for whoever writes JSON by hand, whatever the command line, and now:
format 6 already breaks the shape.

| Before | After |
|---|---|
| `"transport": "plaintext"` | `"tls": {"enabled": false}` |
| `"transport": {"tls": {"verification": {"authority": "..."}}}` | `"tls": {"ca": "..."}` |
| `"transport": {"tls": {"verification": "disabled"}}` | `"tls": {"verify": false}` |
| `"identity": {"certificate": "...", "key": "..."}` | `"cert": "...", "key": "..."` in `tls` |
| `"mode": {"STREAM": {"SAMPLE": {"sample_interval": "10s"}}}` | `"sample_interval": "10s"` |
| `"mode": {"STREAM": {"ON_CHANGE": {}}}` | `"subscription_mode": "ON_CHANGE"` |
| `"mode": "ONCE"` | the same |
| `"stdout"` | `{"type": "stdout"}` |

- `STREAM`, `SAMPLE`, verified TLS and 10 s are the defaults, so are left out.
- Names come from `gnmi.proto` where it has one. There, `mode` names two fields: that
  of the list, and that of each subscription. The second takes the name of its enum,
  `SubscriptionMode`. The `.proto` says nothing of TLS: these names are ours.
- `credentials` and `tls` stay groups, because each is inherited as a whole.

**The cost is 211 lines**, in `config/serial.rs` (+133), `connect.rs` (+86) and `api.rs`
(+7), less 15 in `config.rs`. Nested types made nonsense impossible to write:
an interval on `ONCE`, a CA without verification, a certificate without its key. Flat
fields allow it, so the conversion checks it. The rest of the code keeps the strict
types and does not change. Part of this only moves out of the command line, which
checked modes itself: now everyone gets the same answer.

One consequence for `set`: going from `SAMPLE` to `ON_CHANGE` would be refused because of
the stored interval. Both prototypes forget the settings of the old mode when the
mode is named, and show it. It is the only rule about settings left in the command
line, with the one asking for a password.

#### `subscribe`

**Keep flags, the same ones.** It is typed by hand, while debugging, so help matters most
there. It reuses the declarations of the targets and lists, and goes from 135 to
88 lines. With `key=value` it takes 80, but must know which settings
are about the target and which about the list.

#### Alternatives

| Option | Opinion |
|---|---|
| Common flags, and `key=value` for the others | No: two syntaxes to learn, and one more choice for each new setting |
| `apply -f file.json` | **Later, in addition.** Good for many objects and for keeping them in git; poor for changing a port. About 50 lines for one object, more for several, which want the grouped write of [section 3](#3-what-the-orchestrator-needs-from-the-collector) |
| `curl` only | No: the token, certificate, `ETag` and readable status are the useful part |
| Client generated from OpenAPI | No: a new tool and more code, for four kinds of objects |

#### Where the recommendation hurts

- `--insecure` and `--tls-skip-verify` become `--tls-enabled false` and `--tls-verify false`:
  longer, but the same names everywhere. The risk stays written in the help.
- Giving a CA where verification was disabled is refused until `--tls-verify true` is
  added too. Today it is implied.
- `--heartbeat-interval 0s` no longer means never: use `--unset heartbeat-interval`.
- Help is less specific: "Add one" for all four kinds, and the examples are gone. A
  few lines per kind bring them back.
- An option of 20 characters is long to type. Templates make it rare.
- 25 declarations to maintain, one more for each setting of the network outputs.

## 3. What the orchestrator needs from the collector

Principle: **the collector does not know that it is orchestrated.** Everything goes
through the API anyone uses. No lease, no "managed" mode, no callback.

A target moves in three calls, tried on the copy with two collectors:

```
PUT    new collector  /v1/targets/leaf1
GET    new collector  /v1/status          until every list is `written`
DELETE old collector  /v1/targets/leaf1
```

| Need | Today | To do now |
|---|---|---|
| **Ready to take over** | `synced` is public, but only says *received*. `written` exists and is hidden | **Expose `written`.** It is the only addition: the rest exists |
| Compare two collectors on a list the device refuses | `error`, `synced`, `last_received` | Nothing |
| Desired configuration | `PUT` and `DELETE` by object, persistent | Nothing. Sending an identical object again writes nothing and interrupts nothing, so the orchestrator can repeat itself blindly after a doubt |
| Protection from concurrent writes | `ETag`, `If-Match` | Nothing |
| Liveness | Any authenticated answer | Nothing |
| A collector alone goes on | Its configuration is on disk | Nothing |

**Secrets.** The orchestrator is their owner. It sends them in clear inside TLS, and
the collector seals them with its own key. They are never read back, so the
orchestrator cannot verify them: it sends them again. It should send targets with
their templates already applied, so that a collector only receives the secrets of
its own targets.

**Identity.** Each side is declared to the other by hand: the orchestrator is given
the address, `api.crt` and token of each collector, and trusts that certificate
only. No CA to share, and nothing which admits a machine on its own.

**What can wait**, as each is an addition which breaks nobody:

| Later | Why |
|---|---|
| Several objects in one call | One write to disk per object today: importing *n* targets costs *n^2*. Useful to a collector alone too, so probably first |
| `GET /v1/status/{target}`, or a light health route | Reading everything each second becomes heavy with thousands of targets |
| Version of the binary and start time in the status | To handle mixed versions and notice restarts |
| Several tokens, or client certificates | To revoke the orchestrator without locking people out |
| Order to drain before stopping | The orchestrator can do it from outside |

### Devices accepting one session

The nodes had a rule for devices which close the first session when a second opens:
wait 2 s before connecting again. Without it, two collectors take the session from
each other in turn until their growing delays leave enough room. Measured on the
copy, on the test target, one or two runs each:

| Initial state sent in | Move, two sessions accepted | Move, newest session only |
|---|---|---|
| 0.5 s | 0.6 s | 1.6 and 2.6 s |
| 2 s | 2.1 s | 6.8 and 11.4 s |
| 5 s | 5.1 s | 23.6 and 26.4 s |

It ends well, but data is disturbed meanwhile. **The answer belongs to the
orchestrator**: for such a device, `DELETE` first and `PUT` after. That leaves a
short, bounded gap, and asks nothing of the collector. For a device which *refuses*
the second session, the same order is the only one which works.

## 4. What becomes of the cluster design

References are to `docs/cluster.md` on `cluster-archive`.

| Decision | For the orchestrator |
|---|---|
| Priorities: security, no gap, reaction time, simplicity (intro) | **Kept** |
| Rendezvous placement with 10 % of margin (7.1) | **Kept as is**: `placement.rs` is a pure function, with its recorded results |
| Handover rules (7.2): collect at once, let go once the other does as well, 1 s of overlap | **Kept**, decided by the orchestrator instead of the holder. `handover.rs` is a base |
| A working collection is never dropped for one which does not work; a brief failure is not enough to let go | **Kept** |
| Holder waits 2 s before reconnecting | **Dropped**, see [section 3](#devices-accepting-one-session) |
| Dead after 4 s without proof (5) | **Adapted**: same delays, but calls to collectors. "Another node still sees it" only returns with several orchestrators |
| Stability delay after a crash (7.4), drain (8.2) | **Kept**, simpler: the orchestrator just waits, or empties the collector |
| Partition: each side collects everything (7.3) | **Changed**. A collector cut off keeps its own targets only, and others take them too. Duplicates, no gap, and no more overload of an isolated node |
| Clean stop which writes everything (8.1) | **Stays in the collector** |
| Token rotation, node removal (4.7) | **Changed**: removing a collector means forgetting it and changing its token |
| gRPC with mutual TLS, CA, join tokens (3, 4) | Not for collectors. **For redundant orchestrators only** |
| Replication, hybrid clock, tombstones (6) | Same |
| Protocol level (9) | Same between orchestrators. Towards collectors, `/v1` only gains fields |

### When the orchestrator is down

- Collectors go on with their last configuration, even after a restart.
- Nothing moves: the targets of a collector which fails in the meantime are not
  collected until the orchestrator is back.
- On its return it reads what each collector holds, and corrects the difference.
  It never deletes a target it finds twice before one of them is `written`.
- A change made directly on a collector is overwritten. That must be documented.

A single orchestrator is therefore a sound first version: losing it loses
reactions, not data. It must be backed up, as it holds the only complete
configuration.

### Making it redundant

To be designed when needed. Two paths:

1. **Active and standby (recommended).** The configuration is replicated with the
   archived code, and only one gives orders. Choosing it automatically with two
   nodes is not safe under partition: either a person promotes the standby, or
   there are three with a majority. This is the opposite of the leaderless choice,
   because giving orders is not idempotent as collecting is.
2. **All active, leaderless**, as today. If their views of the collectors differ,
   they undo each other's orders. The handover rule still prevents a gap, but
   targets would move in circles. To be proven before being chosen.

### Reusing the code

`cluster-archive` points at `c1ccdca`, complete, tested, with its design. The plan
is to copy from it into the new tool, never to merge it back:

| From the archive | For |
|---|---|
| `cluster/placement.rs`, rules and tests of `peers/handover.rs`, `tests/placement.rs` as scenarios | First version |
| `store/wire.rs`, `store/members.rs`, `cluster/{join,token,tls,server,liveness,peers}.rs`, `identity.rs`, `cluster.proto` | Redundancy only |
| `docs/cluster.md` | Reasons, measures and rejected options: worth as much as the code |

From the collector, used as a library: configuration and template rules, store and
encryption, `api::Client`, and most of the API and command line. If the
orchestrator serves the same routes, **the `astrawl` command works on it
unchanged** with `--server`. My guess for a first version without redundancy is
1,500 to 2,500 new lines, with low confidence.

**The archive only exists on this machine.** The branch is not pushed, and
`main` is three commits ahead of GitHub. Pushing one of them is enough to save
everything but `docs/outputs.md`, which is not committed at all.

## 5. Steps

Forward commits only: history already published is not rewritten. After each step,
`cargo fmt --check`, `clippy -D warnings` and all tests pass.

| # | Step | Done when |
|---|---|---|
| 0 | **Save**: push `cluster-archive`, commit `docs/outputs.md` and this plan | The archive is on GitHub |
| 1 | **Expose `written`** in the status, still with the cluster | A blocked output shows `synced` without `written` |
| 2 | **Remove the cluster**: `cluster/`, its routes, commands, flags, `.proto`, replication, sharing in `node.rs`. Flat status. The identity and format 5 stay | One node behaves as before; nothing listens but the API |
| 3 | **Simplify what is saved**: self-signed certificate, version as a number, no CA, node or token table. Format 6 | Format 5 is refused with a clear message; secrets and the key are sealed; the token file is private |
| 4 | **Documentation**: README, `outputs.md`, remove `cluster.md`, `Cargo.toml`, comments which still speak of nodes | Searching for "cluster" only finds this plan and the pointer to the archive |
| 5 | **Test the contract**: two collectors, a target moved through the API without a missing change; the single-session order too | Both tests pass repeatedly |
| 6 | Resume `docs/outputs.md` | |
| Later | Orchestrator, only once the need is confirmed | |

Step 2 is large but almost only deletes. Splitting it further would mean writing
temporary code to keep half a cluster alive. Step 3 is separate as it changes the
data directory and the security of the API, and deserves its own review.

## 6. Questions to settle

| # | Question | Recommendation |
|---|---|---|
| 1 | Accept having no high availability until the orchestrator exists? | **Yes**, if no deployment relies on the cluster. Two identical collectors cover the urgent cases |
| 2 | Push `cluster-archive` to GitHub? | **Yes**, before any deletion |
| 3 | Self-signed certificate, or keep a small CA for each collector? | **Self-signed**: less code, and nothing to protect but one key. Changing names means handing out the certificate again |
| 4 | Drop `api-token rotate`? | **Yes**, documented as delete and restart. Reconsider if a few seconds of collection matter when a token leaks |
| 5 | Refuse the existing data directories? | **Yes**, as for each format so far |
| 6 | Rewrite the command line? | **Decided: no**, it stays as it is |
| 7 | Same repository for the orchestrator? | **Yes, as a workspace**, when it starts: both evolve together at first. The collector must never depend on it |
| 8 | What comes next, outputs or orchestrator? | **Outputs**: without them the collector is of little use, with or without a cluster |

## 7. Not verified

- The copy was tested on one machine with the fake target, never with a real device.
- The handover through the API was tried by reading `written`, not by counting
  each change: step 5 has to prove that none is lost.
- Moving thousands of targets through one API call each was not measured.
- The command lines of 2.4 were compared by running them, not by using them for days.
- Sizes in 2.3 not marked as measured, those of the outputs and of the orchestrator are guesses.
