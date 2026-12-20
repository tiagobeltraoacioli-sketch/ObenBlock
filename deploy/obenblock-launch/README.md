# ObenBlock mainnet launch kit

This kit launches ObenBlock mainnet on three servers, step by step from
the Mac. The procedure is in [LAUNCH-RUNBOOK.md](LAUNCH-RUNBOOK.md).

```
cp kit.conf.example kit.conf
./obb-launch.sh preflight
./obb-launch.sh genesis --rehearsal
./obb-launch.sh dns
./obb-launch.sh genesis
./obb-launch.sh build
./obb-launch.sh deploy
./obb-launch.sh explorer-tls
./obb-launch.sh start
./obb-launch.sh verify
./obb-launch.sh backup-keys
./obb-launch.sh site
./obb-launch.sh explorer-auth hmac
```

Each host runs the node (peers = the other two, P2P 18110, RPC 18210 on
loopback with an API key, PoWit witness, its own CPU miner `--mine` with
logical CPUs − 2 threads, payout = the owner's address) and the explorer API
(TLS on 2087 for the obenblock.xyz Worker).

**No Stratum endpoint by default.** The proof of work is kHeavyHash (Kaspa's
function). The node has no Stratum server, and Bitcoin-dialect Stratum
cannot carry kHeavyHash work. Solo mining uses `getblocktemplate` header
jobs and `submitblock` on a node's RPC (`docs/OBENBLOCK-MINING.md`).
`install.sh` retires the `obenblock-cpu-miner` and `obenblock-stratum` units
of the SHA-256d releases, their env files and their ufw rules if an older
release of the kit left them on a host.

**Optional: the ASIC bridge** (`ASIC_BRIDGE="on"` in `kit.conf`; default
`off`). The kHeavyHash stratum bridge of `tools/obenblock-stratum` (Kaspa
stratum dialect; the draft `docs/obip/obip-0015.md`) lets Kaspa-class ASICs
mine through a host. **It has not been tested on ASIC hardware.** With the
option on:

- `build` also builds it and ships it as `obenblock-kheavy-bridge`
  (`RELEASE` says `stratum=obenblock-kheavy-bridge`);
- `deploy` installs `obenblock-kheavy-bridge.service` on every host with
  its own user `obenblock-bridge` and `/etc/obenblock/kheavy-bridge.env`
  (every block pays `OWNER_ADDRESS`; stratum on `ASIC_BRIDGE_PORT`, 5555;
  metrics on 127.0.0.1:18312), and opens the port in ufw **only** to the
  sources of `ASIC_BRIDGE_ALLOW`, which is required: the port is plaintext
  and unauthenticated;
- `start` starts it after the node; `verify` fails when it is not running,
  not listening, has no ufw rule, built no job from the node, or had a
  block refused, and warns when no miner is connected;
- `stop`, `rollback` and `remove` handle the unit like the others.

Turning it off again and running `deploy` removes the unit, its env file
and its ufw rules. With the option off, `verify` fails if the unit runs.

| File | Runs on | Purpose |
| --- | --- | --- |
| `obb-launch.sh` | Mac | The steps: preflight, genesis, build, dns, deploy, explorer-tls, start, verify, backup-keys, site, explorer-auth, logs, stop, rollback, remove |
| `kit.conf.example` | Mac | Hosts, owner address (obb1 and GnB forms), launch time, the node's miner, witness, explorer names |
| `lib/common.sh` | Mac | SSH, scp and rsync for key hosts; expect for the password host; the source excludes (no secret leaves the Mac) |
| `lib/pw-ssh.exp` | Mac | Password login (`ssh -tt`, sudo prompts); never installs a key |
| `lib/apply_genesis.py` | Mac, build host | Writes the mined constants over the LAUNCH PLACEHOLDER |
| `lib/check_address.py` | Mac | Checks the owner address with the reference codec |
| `lib/verify_summary.py` | Mac | Checks the hosts' status against the plan (split, finality, witness, the node's miner) |
| `lib/site_launch.py` | Mac | Builds `launch.json` for `scripts/site-launch-fill.mjs`; sets the Worker's `[vars]` |
| `lib/explorer_probe.py` | anywhere | One HMAC-signed request to an explorer origin, as the Worker sends it, with the answer's signature checked |
| `lib/first_blocks.py` | anywhere | First-block timing for a given hashrate |
| `host/genesis-build.sh` | build host | Mines, writes, rewrites the vectors, runs the genesis tests |
| `host/release-build.sh` | build host | Builds the release (node, cli, wallet, genesis tool) and the bundle with `SHA256SUMS` |
| `host/install.sh` | each host (sudo) | Users, directories, env files, keys (RPC, witness), units, ufw; starts nothing |
| `host/obenblock-launch` | each host | The node's command line from `/etc/obenblock/obenblock.env` |
| `host/*.service` | each host | `obenblock-node`, `obenblock-explorer-api` |
| `host/explorer-tls.sh` | each host (sudo) | Let's Encrypt certificate for the origin name, hooks scoped to it |
| `host/status.py` | each host | Status as one JSON line |
| `host/rollback.sh` | each host (sudo) | stop, previous, remove |
| `rehearse-regtest.sh` | build host | The whole kit in regtest, without systemd or root |
| `test_launch_kit.py` | anywhere | Kit tests (Linux runs all of them) |

`state/` (created on first use, never committed, never copied to a host)
holds the release tarballs, the logs, the genesis result, the site tree and
`secrets/` (the explorer API shared secret, the key backups).
