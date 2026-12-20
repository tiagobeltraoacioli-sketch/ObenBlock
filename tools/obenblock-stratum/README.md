# obenblock-stratum

A stratum bridge for ObenBlock's **kHeavyHash** proof of work, speaking the
**Kaspa stratum dialect** that Kaspa-class kHeavyHash ASIC firmware speaks,
and `obenblock-cpu-miner`, a multi-threaded kHeavyHash CPU miner that mines
through it. The specification is the draft
[docs/obip/obip-0015.md](../../docs/obip/obip-0015.md).

> **Not tested on ASIC hardware.** The dialect was written from the source
> of the reference bridge (`kaspa-stratum-bridge`, §5) and is exercised
> here by byte-level tests derived from that source, by
> `obenblock-cpu-miner` in each firmware family's form, and end to end
> against a regtest node. No IceRiver, Bitmain or other device has been
> connected to it. What a hardware test must still confirm is listed in
> OBIP-15 §8.

- **Upstream**: the ObenBlock node's JSON-RPC: `getdaginfo` (tip poll),
  `getblocktemplate` header jobs and `submitblock`
  ([docs/OBENBLOCK-MINING.md](../../docs/OBENBLOCK-MINING.md)).
- **Downstream**: JSON lines over TCP: `mining.subscribe`,
  `mining.authorize`, `mining.set_extranonce`, `mining.set_difficulty`,
  `mining.notify` (pre-pow hash and timestamp), `mining.submit` (job id and
  a 64-bit nonce).
- **Solo**: no custody, no payouts. Every block pays one configured `obb1`
  address (default), or the address each miner authorizes with (§3). PPLNS
  accounting is available and off by default.

## 1. What a miner computes

ObenBlock's proof of work (OBIP-14, docs/OBENBLOCK-MINING.md §3):

```text
pre_pow_hash = SHA-256d("OBB-PREPOW-v1" ‖ version ‖ parents_commitment ‖ merkle_root ‖ bits)
pow_hash     = kHeavyHash(pre_pow_hash, time, nonce)      time, nonce: 64 bits
a block  <=>  le256(pow_hash) <= target(bits)
```

`kHeavyHash(pre_pow_hash, timestamp, nonce)` is Kaspa's function with
Kaspa's inputs, so a job is what a Kaspa job is: 32 bytes and a timestamp.
The miner needs nothing else, and the bridge never sends it coinbase data.

Two things differ from Kaspa, neither visible in the message format:

- the timestamp is in **seconds** (Kaspa's is in milliseconds). The bridge
  sends the node's value unchanged, because the miner must hash exactly the
  value the header carries. Whether any firmware checks the timestamp
  against its own clock is not known (OBIP-15 §8);
- the target is ObenBlock's. The miner never sees it: it works to the
  share difficulty, and the bridge recognises a block.

## 2. Quick start

Build. The tool is its own cargo workspace, and the node is built from the
repository root:

```text
cargo build --release --manifest-path tools/obenblock-stratum/Cargo.toml
cargo build --release -p gnb --bin gnb
```

Run a node with an RPC API key (at least 16 characters). `getblocktemplate`
and `submitblock` are privileged methods:

```text
gnb --chain obenblock --rpc-api-key-file /etc/obenblock/rpc.key ...
```

Run the bridge next to it:

```text
OBB_STRATUM_PAYOUT_ADDRESS=<obb1 address> \
OBB_STRATUM_RPC_API_KEY_FILE=/etc/obenblock/rpc.key \
tools/obenblock-stratum/target/release/obenblock-stratum
```

Mine with the CPUs of the same machine:

```text
obenblock-cpu-miner -o stratum+tcp://127.0.0.1:5555 -u <obb1 address>.server1
```

## 3. Miner settings

| Field | Value |
| --- | --- |
| URL | `stratum+tcp://<STRATUM_HOST>:5555` |
| Worker / user | an ObenBlock address of the network, optionally `.<worker>`: `obb1q…`, `obb1m…`, `obb1z…` |
| Password | `x`, or `d=<difficulty>` for a starting share difficulty |
| Difficulty | vardiff aims at one share per 3 s (20 a minute) |

**Difficulty.** Difficulty 1 is the target 2^224, about 2^32 hashes, the
reference bridge's scale. For 20 shares a minute:

```text
difficulty ≈ hashrate (H/s) × 3 / 2^32
```

| Hashrate | Difficulty | Sent as (power of two) |
| --- | --- | --- |
| 1 GH/s | 0.70 | 0.5 |
| 100 GH/s | 70 | 64 |
| 1 TH/s | 698 | 512 |
| 10 TH/s | 6,985 | 4096 |

Difficulties are rounded down to a power of two by default
(`OBB_STRATUM_POW2_CLAMP`): the reference bridge notes that IceRiver and
Bitmain units need it. A new difficulty is announced together with the next
job, as the reference bridge does.

The share difficulty never exceeds the network difficulty of the current
job (unless that is below `OBB_STRATUM_DIFFICULTY_MIN`): a miner works to
the share target only, so a share target harder than the block target would
make it throw blocks away.

**Who is paid** (`OBB_STRATUM_PAYOUT_MODE`):

- `pool` (default): every block pays `OBB_STRATUM_PAYOUT_ADDRESS`. The
  address in the username is checked (it must be valid for the network) so
  a typo shows at once, but it does not change the payout. With
  `OBB_STRATUM_ANY_USER=on` any username is accepted.
- `miner`: a block pays the address its finder authorized with, as the
  reference bridge does on Kaspa. The coinbase is part of the hashed job,
  so the bridge asks the node for one header job per distinct address
  (limit `OBB_STRATUM_MAX_PAYOUT_ADDRESSES`, 16), one after the other,
  because the node builds one template at a time. A connection over the
  limit is refused at `mining.authorize`. This mode is for a few owners on
  one bridge, not for a public pool.

**Agents.** The bridge picks the wire form from the agent string of
`mining.subscribe`, with the reference bridge's patterns:

| Agent contains | Subscribe answer | Extranonce | Job |
| --- | --- | --- | --- |
| `GodMiner` (Bitmain) | `[null, extranonce, nonce bytes left]` | `mining.set_extranonce [extranonce, nonce bytes left]` | four u64 words, timestamp |
| `IceRiverMiner`, `BzMiner` | `[true, "EthereumStratum/1.0.0"]` | `mining.set_extranonce [extranonce]` | one hex string |
| anything else | `[true, "EthereumStratum/1.0.0"]` | `mining.set_extranonce [extranonce]` | four u64 words, timestamp |

### obenblock-cpu-miner

```text
obenblock-cpu-miner -o stratum+tcp://HOST:5555 -u <obb1 address>[.<worker>] [-p x] [-t THREADS]
                    [--agent NAME] [--full-nonce] [--share-pause-ms MS] [--once]
obenblock-cpu-miner --bench SECS [-t THREADS]
```

A client of this dialect: it also mines through any other bridge that
speaks it for ObenBlock.

- **Threads**: all logical CPUs by default. Thread i scans the nonces
  i, i + T, i + 2T, … below the connection's nonce prefix.
- **Hashing**: the consensus crate's `kheavyhash::State` (the matrix is
  generated once per job).
- **`--agent NAME`**: the agent string sent in `mining.subscribe`. With
  `GodMiner…` or `IceRiverMiner…` the bridge answers in that family's form,
  and the miner understands all of them. This is how the tests exercise
  the three forms.
- **`--full-nonce`**: submit all 16 hex digits of the nonce instead of the
  part after the prefix.
- **Difficulty**: a self-benchmark at start, then a
  `mining.suggest_difficulty` (an extension of this bridge; the reference
  bridge ignores it).
- **`--share-pause-ms`**: wait after a submitted share. By default the
  miner pauses 100 ms when the difficulty is below 2^-20 (regtest), so it
  does not flood the bridge.
- **Connection**: reconnects every 5 s if it drops (`--once`: exit instead).

Measured (`--bench 5`, release build, 2026-12-20, 4-vCPU Intel Xeon 2.3 GHz
build host): 1.2 MH/s per thread, 4.7 MH/s on 4 threads. A kHeavyHash ASIC
is in the GH/s to TH/s range: CPU mining finds blocks only on regtest or
after stall relief has lowered the target.

## 4. Configuration

Configuration comes from environment variables
(`deploy/stratum.env.example`). An unset variable keeps its default. A set
but invalid one stops the bridge at startup.

| Variable | Default | Meaning |
| --- | --- | --- |
| `OBB_STRATUM_PAYOUT_ADDRESS` | (required) | The address blocks pay (`pool` mode), and the job a not yet authorized connection gets |
| `OBB_STRATUM_PAYOUT_MODE` | `pool` | `pool` or `miner` (§3) |
| `OBB_STRATUM_MAX_PAYOUT_ADDRESSES` | `16` | `miner` mode: distinct payout addresses served at once (1 to 256) |
| `OBB_STRATUM_NETWORK` | `mainnet` | `mainnet` or `regtest` (regtest uses `obb1t…`/`obb1n…`/`tobb1z…` addresses) |
| `OBB_STRATUM_LISTEN` | `0.0.0.0:5555` | Stratum listen address |
| `OBB_STRATUM_METRICS` | `127.0.0.1:9333` | Prometheus endpoint (empty: off) |
| `OBB_STRATUM_RPC` | `127.0.0.1:18210` (regtest `:18211`) | Node RPC `host:port` |
| `OBB_STRATUM_RPC_API_KEY_FILE` | | File whose first line is the node's API key |
| `OBB_STRATUM_RPC_API_KEY` | | The key itself (prefer the file) |
| `OBB_STRATUM_EXTRANONCE_BYTES` | `2` | Bytes of the nonce the bridge fixes per connection (0 to 3). 0: no extranonce is sent, connections are not kept apart |
| `OBB_STRATUM_DIFFICULTY` | `4096` | Starting share difficulty |
| `OBB_STRATUM_DIFFICULTY_MIN` / `_MAX` | `0.125` / `2^42` | Vardiff band |
| `OBB_STRATUM_SHARE_SECS` | `3` | Vardiff target seconds per share |
| `OBB_STRATUM_SHARES_PER_MIN` | `20` | The same, as the reference bridge states it (set one of the two) |
| `OBB_STRATUM_POW2_CLAMP` | `on` | Round difficulties down to a power of two |
| `OBB_STRATUM_POLL_MS` | `500` | Tip poll interval |
| `OBB_STRATUM_REFRESH_SECS` | `10` | Fresh job (time, mempool) at least this often |
| `OBB_STRATUM_HANDSHAKE_SECS` | `15` | Time to authorize |
| `OBB_STRATUM_IDLE_SECS` | `600` | A silent connection is closed |
| `OBB_STRATUM_ANY_USER` | `off` | `pool` mode: accept any username |
| `OBB_STRATUM_PPLNS_WINDOW` | `0` (off) | PPLNS window in shares (accounting only, `/pplns`) |
| `OBB_STRATUM_PPLNS_WINDOW_SECS` | `0` | PPLNS window in seconds |
| `OBB_STRATUM_MAX_WORKERS` | `4096` | Connection cap (at most 256^`EXTRANONCE_BYTES` when that is not 0) |
| `OBB_STRATUM_MAX_PER_IP` | `64` | Connections per source IP (a farm behind NAT shares one IP) |
| `RUST_LOG` | `info` | Log level |

## 5. Protocol

The reference is `kaspa-stratum-bridge` at commit `523bba85` (the head of
the `rdugan/kaspa-stratum-bridge` fork and of pull request 90 of
`onemorebsmith/kaspa-stratum-bridge`), which carries the IceRiver and
Bitmain handling; the original's `main` (v1.1.6) has none. Its files
`src/gostratum/default_client.go`, `src/kaspastratum/client_handler.go`,
`hasher.go`, `share_handler.go` and `stratum_test.go` were read; nothing of
it was built or run. OBIP-15 §3 gives the messages field by field and says
for each rule whether it comes from that source.

### 5.1 Messages

Every line is one JSON object ended by `\n`. Replies are
`{"id":…,"result":…,"error":…}`; notifications are
`{"id":…,"jsonrpc":"2.0","method":…,"params":…}`, in that field order.

- **`mining.subscribe [agent, …]`**: the agent string selects the form
  (§3). Optional: work starts on `mining.authorize` alone.
- **`mining.extranonce.subscribe`**: answered `true`.
- **`mining.authorize [user, password]`**: answered `true`, then
  `mining.set_extranonce` (when the prefix is not empty),
  `mining.set_difficulty [difficulty]` and the first `mining.notify`.
- **`mining.notify`**: `[job_id, [w0, w1, w2, w3], timestamp]`, the words
  being the pre-pow hash as four little-endian u64, or
  `[job_id, hex]` with 80 hex digits: the 32 bytes of the pre-pow hash,
  then the timestamp as a little-endian u64. `job_id` is a decimal string,
  counted per connection; the message `id` is the same number.
- **`mining.submit [user, job_id, nonce]`**: `nonce` is hex, with or
  without `0x`. A nonce of at most `16 - 2 × prefix bytes` digits is the
  miner's part: it is left-padded with zeros and the connection's prefix is
  put in front. A longer one is taken whole.
- **`mining.suggest_difficulty [d]`**, password `d=<difficulty>`:
  extensions; they apply only until the first credited share.
- Any other method gets no answer, as in the reference bridge.

### 5.2 Share validation

For the job the miner names, the bridge computes
`kHeavyHash(pre_pow_hash, job time, nonce)` (the matrix is built once per
job) and compares it as a little-endian number:

- `<= target(bits)`: a block, submitted to the node;
- `< share target`: a credited share (`true`);
- else the same nonce is tried on the connection's other stored jobs,
  newest first (the reference bridge does this because IceRiver and Bitmain
  units submit under wrong job ids), and if none fits: error 23.

Errors, as the reference bridge words them:

| Code | Text | When |
| --- | --- | --- |
| 20 | `Unknown problem` | malformed submit |
| 21 | `Job not found` | unknown job id, or a job of other parents than the current tip's |
| 22 | `Duplicate share submitted` | the same pow hash twice on this connection |
| 23 | `Invalid difficulty` | above the share target |
| 24 | the reason | submit before authorize; a username that is not an address of the network; over the payout address limit (not a reference code) |

Differences from the reference bridge, all on the bridge's side of the
wire: duplicates are detected (the reference has that check commented
out); an unknown job id is answered with error 21 (the reference sends
nothing); `mining.set_difficulty` is sent right after authorize and when
the idle escape lowers the difficulty (the reference sends it only with a
job).

After 256 refused submits in a row (stale shares excepted) the connection
is closed.

### 5.3 Jobs and blocks

- **Template**: one `getblocktemplate` header job per payout script, with
  an 8-byte coinbase extranonce drawn at random once per bridge process.
  Connections are kept apart by the nonce prefix, not by the coinbase.
- **Self-check**: each job is checked against itself before it is served:
  the Merkle root from `coinb1 ‖ extranonce ‖ coinb2` and the branch, the
  parents commitment, the header, and the pre-pow hash must all equal the
  node's, and the coinbase must pay the requested script.
- **Time**: a job's time is the node's `curtime` and is never changed
  (it is an input of kHeavyHash). The node gives the window
  `[mintime, maxtime]` in which that header is valid with those bits.
- **New jobs**:
  - on a new tip (older jobs of other parents are dropped: their shares
    are stale);
  - every `OBB_STRATUM_REFRESH_SECS` (fresh time and mempool);
  - before the window ends: at the node's `next_bits_time` (the next
    stall-relief step changes `bits`) or once `maxtime` has passed. A job
    that arrives with its window already over is not published;
  - right after a block is found.
  A miner is only notified when the work changed (another pre-pow hash or
  time).
- **Blocks**: the bridge sends
  `submitblock [block, {"version", "time", "nonce", "extranonce"}]`
  (docs/OBENBLOCK-MINING.md §3.4) with the job's block bytes. The node
  writes the fields, recomputes the root and judges the block like any
  other. The verdict is logged and counted.

## 6. Metrics

Prometheus text on `OBB_STRATUM_METRICS`. `GET /pplns` returns the PPLNS
credit as JSON (empty while accounting is off).

- **Connections**: `obb_stratum_workers_active`, `_workers_total`,
  `_workers_authorized`.
- **Shares**: `obb_stratum_shares_accepted_total`, `_rejected_total`,
  `_stale_total`, `_duplicate_total`, `_low_difficulty_total`.
- **Hashrate**: `obb_stratum_share_work_total`. Its rate times 2^32 is the
  hashrate in H/s.
- **Blocks**: `obb_stratum_blocks_found_total`, `_blocks_accepted_total`,
  `_blocks_rejected_total`.
- **Node and jobs**: `obb_stratum_rpc_failures_total`, `_templates_total`,
  `_template_height`, `_template_bits`, `_template_parent_count`.
- **PPLNS**: `obb_stratum_pplns_*`.
- **Traffic**: `obb_stratum_bytes_in_total`, `_bytes_out_total`.

## 7. Deployment

`deploy/` has systemd units and environment examples:

- `obenblock-stratum.service` and `stratum.env.example`: the bridge, next
  to a node.
- `obenblock-cpu-miner.service` and `cpu-miner.env.example`: the CPU miner.
  It runs at `Nice=19` with a low `CPUWeight`, so the node stays ahead.

Both units carry the repository's sandboxing set
(`deploy/test_deploy_files.py`).

On a host managed by the launch kit (`deploy/obenblock-launch`), do not
install these units by hand: set `ASIC_BRIDGE="on"` in the kit's `kit.conf`
instead. The kit installs the bridge as `obenblock-kheavy-bridge.service`
with its own env file and firewall rules, and its `install.sh` removes a
unit named `obenblock-stratum.service` and `/etc/obenblock/stratum.env`,
which were the names of the SHA-256d releases.

Limits:

| Limit | Value |
| --- | --- |
| Connections | `OBB_STRATUM_MAX_WORKERS` (4096), `OBB_STRATUM_MAX_PER_IP` (64) |
| Line length | 8 KiB; a longer line closes the connection |
| Time to authorize | `OBB_STRATUM_HANDSHAKE_SECS` (15 s) |
| Silence | `OBB_STRATUM_IDLE_SECS` (600 s) |
| Refused submits in a row | 256 |
| Stored jobs per connection | 32 |
| Payout addresses (`miner` mode) | `OBB_STRATUM_MAX_PAYOUT_ADDRESSES` (16) |

Security:

- **Plaintext, unauthenticated.** The stratum port has no TLS and no
  login: anyone who can reach it can connect and mine. In `pool` mode that
  only ever pays the configured address. In `miner` mode anyone who can
  reach the port can have the bridge mine to an address of their choice
  (up to the address limit), and anyone on the network path can rewrite a
  miner's `mining.authorize` and take its blocks. Run `miner` mode only on
  a network you control, and open the port to your miners only.
- **On the path**, an attacker can also feed a miner false jobs or drop
  its shares in either mode. That costs hashrate, never funds already
  paid.
- **RPC**: the bridge needs only the node's RPC, normally on 127.0.0.1.
  Do not expose the node RPC to reach a remote bridge; run one bridge per
  node instead. The API key is read from a file readable by the bridge's
  user only.
- **DNS**: Cloudflare's proxy does not carry raw TCP without Spectrum. A
  stratum hostname must be a DNS-only A record to the server's IP.

Several bridges on one payout address do not search the same work: each
draws its own coinbase extranonce.

## 8. Tests

```text
cargo test --manifest-path tools/obenblock-stratum/Cargo.toml
```

- **Unit tests**:
  - `dialect`: both `mining.notify` forms against the reference bridge's
    own test vector (`stratum_test.go`), agent patterns, subscribe and
    extranonce answers, nonce completion with a prefix;
  - `validator`: difficulty to target against the reference bridge's
    vector, the node's job vectors (`reference/obb_job_vectors.json`);
  - `job`, `jobstore`, `template`: self-check of templates (every
    inconsistent field is refused), the time window, payout scripts;
  - `session`: accept, low difficulty, duplicate, stale, unknown and wrong
    job ids, blocks, vardiff announcements, the network cap, both payout
    modes;
  - codec, vardiff, extranonce registry, PPLNS, metrics, RPC client,
    addresses, configuration.
- **`tests/mock_node.rs`**: the real bridge and `obenblock-cpu-miner`
  against a mock node RPC that judges `submitblock` with the consensus
  crate's `verify_header`: the default form, the IceRiver form with full
  nonces, the Bitmain form, no extranonce, `miner` mode with two
  addresses; and a scripted client that checks the bridge's lines byte for
  byte.
- **`tests/e2e_regtest.rs`** (`--ignored`): a real regtest node from a
  fresh data directory, the bridge, the CPU miner (5 blocks), then a
  device written in the test from the wire protocol alone (IceRiver form,
  3 blocks). The node must accept every block, its block count must grow
  by them and the coinbases must pay the address. It needs the node
  binary:

```text
cargo build -p gnb --bin gnb
cargo test --manifest-path tools/obenblock-stratum/Cargo.toml --test e2e_regtest -- --ignored
```

`OBB_NODE_BIN` overrides the binary path.

## 9. History

This crate began as a port of the Bloch pool proxy and served Bitcoin's
Stratum V1 while ObenBlock's proof of work was SHA-256d. Kept from it: the
bounded line codec, vardiff with retarget grace and the low-share and idle
escapes, the PPLNS ledger, the Prometheus endpoint, the RPC client, the
connection caps. Removed with SHA-256d: coinbase halves and Merkle branches
on the wire, `extranonce2`, version rolling, `ntime` rolling, the SHA-256
kernels.
