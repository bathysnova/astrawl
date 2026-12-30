# Output design

Status: proposal, nothing implemented beyond `stdout`.

## 1. Scope

| Output | Role |
|---|---|
| `stdout` | JSON lines, to debug and to pipe |
| `prometheus` | Pushes samples with [remote write 1.0](https://prometheus.io/docs/specs/prw/remote_write_spec/) |
| `http` | Posts batches of JSON lines: the way to everything else |

No plugin system and no connector per product. Kafka, InfluxDB or anything else
is reached through a relay such as Vector or Telegraf, fed by `http`. The price
is one more process to run for those.

Left out: Prometheus scraping (a port to open and protect on each node, and every
node to declare in Prometheus) and remote write 2.0, still experimental.

## 2. Configuration

An output becomes an object with a type and its settings:

```json
{ "type": "prometheus", "url": "https://prometheus.lab:9090/api/v1/write",
  "credentials": { "username": "astrawl", "password": "..." },
  "tls": { "ca": "-----BEGIN CERTIFICATE-----..." },
  "values": { "up": 1, "down": 0 } }
```

```
astrawl output add prom --type prometheus --url URL [--username NAME
    --password-stdin | --token-stdin] [--tls-ca FILE] [--value up=1]
```

- `https` is verified against the system authorities, or against `ca`. A client
  certificate is accepted, as for targets.
- Credentials are refused over `http`, sealed on disk and never returned by the
  API. A URL holding a password is refused.
- Redirects are not followed: they could send data and credentials elsewhere.
- `config.json` moves to format 6 and the replicated object changes, so all nodes
  must be upgraded together.

As for targets, whoever holds the API token can point an output at another
machine and receive its credentials.

## 3. Delivery

Each network output has its own bounded queue and one sender.

- **A destination which is down or slow never slows the collection**, nor the
  other outputs. When the queue is full, the oldest data is dropped and counted.
- One request at a time, which keeps each series in order.
- Network errors, `5xx` and `429` are retried with a growing delay. Any other
  `4xx` drops the batch and counts it: sending it again cannot succeed.
- The queue is in memory. A restart loses what it holds.
- A stop sends what is queued within `--stop-timeout`, and says what is left.
- `status` shows, for each output of each node: sent, dropped, last error.

`stdout` keeps today's behaviour: it never drops, so a blocked reader slows every
collection, and a broken one stops the node. A network output which fails does
not stop the node, as the others would fail on the same destination.

**Effect on the cluster.** A handover waits until the initial state is written
([cluster.md](cluster.md), section 7.2). For a network output, "written" means
accepted by the destination, and a failing output is not waited for: otherwise no
target could move while a destination is down. "A drain loses nothing" therefore
holds only for outputs which answer.

## 4. `http`

`POST` with `Content-Type: application/x-ndjson`. The body holds the lines
`stdout` writes, so there is a single format to document. A batch leaves when it
is large enough, or after one second.

That relays accept it as is remains to be verified.

## 5. `prometheus`

Protobuf `WriteRequest`, compressed with Snappy (block format). One new
dependency, `snap`, for the compression.

### 5.1 Series

```
/interfaces/interface[name=ethernet-1/1]/state/counters/in-octets
interfaces_interface_state_counters_in_octets{source="leaf1",interface_name="ethernet-1/1"}
```

- Name: the element names joined by `_`, other characters replaced by `_`.
- Labels: `source` (the target), and `<element>_<key>` for each list key.
- No node label: a target which moves must stay the same series.
- Timestamp of the device, in milliseconds.

### 5.2 Values

| Value | Sample |
|---|---|
| Integer, float, decimal | As is. Integers beyond 2^53 lose precision |
| Boolean | 0 or 1 |
| Text holding a number | The number: JSON IETF writes 64 bit integers this way |
| Text listed in `values` | Its number, for states such as `up` and `down` |
| Any other text, bytes | Dropped and counted |

A JSON object is split into its leaves, without the module prefixes. A list
inside JSON cannot be turned into labels, as its keys are not known: it is
dropped and counted. **`proto` is the encoding to use with this output.**

Text as a label of a metric of value 1 is not proposed: each change would create
a new series.

### 5.3 Limits to know

- **Deletions are ignored.** The series stops and Prometheus forgets it.
- **`ON_CHANGE` data disappears from queries** after 5 minutes without a change,
  by default. Use `SAMPLE`, or a heartbeat.
- **During a handover two nodes send the same series.** Prometheus may refuse
  some samples as out of order, unless an out of order window is configured. To
  be tested.
- Two subscription lists covering the same path send the same series twice.
- A Prometheus server only receives with `--web.enable-remote-write-receiver`.

## 6. Order of implementation

| Step | Content | Test |
|---|---|---|
| 1 | Output object, one queue per output, `status`. Still `stdout` only | Existing tests, a blocked output |
| 2 | `http` | A receiver which fails, delays and refuses |
| 3 | `prometheus` | A fake receiver decoding the requests, then a real Prometheus |

## 7. Questions to settle

| Question | Recommendation |
|---|---|
| The `values` table in the first version? | Yes: without it, interface states are lost |
| Remote write only, no scraping? | Yes |
| A handover does not wait for a failing output? | Yes |
