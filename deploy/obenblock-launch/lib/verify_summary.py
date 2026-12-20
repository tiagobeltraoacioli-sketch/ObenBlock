#!/usr/bin/env python3
"""Check the hosts' status lines (host/status.py) against the launch plan.

    verify_summary.py [--network mainnet|regtest] [--genesis <raw hex>]
                      [--miner-threads auto|N] [--node-mine on|off]
                      [--witness on|off] [--no-units]
                      [--miner-hosts <label,...>] [--no-hashing-check]
                      [--min-finalized <height>]
                      <label>=<file with status.py output> ...

FAIL (exit 1): not exactly one node process, the node unit not active, a
process running another release than /opt/obenblock/current, RPC silent or
public, no RPC key, wrong chain id, genesis differs from the expected one or
between hosts, a CHAIN SPLIT (different block ids at the lowest common
height, or different finalized checkpoints at one height), tips more than
29 blocks apart, a node syncing or behind, a peer list without the other
kit hosts, the node's CPU miner (--mine) off when the plan says on or on
when it says off, with the wrong thread count (auto = logical CPUs - 2) or
not hashing (CPU time of the node between the two samples), a unit of the
abandoned SHA-256d releases still active (obenblock-cpu-miner,
obenblock-stratum: nothing they talk to exists), witness duty missing, and
after the PoCI launch height a witness outside the PoCI configuration in
force (getpowitinfo poci.signer_weights), with no vote included in the
chain, or PoCI not active; a finality conflict; with --min-finalized, a
finalized height below it. Regtest rehearsal options: --miner-hosts names
the hosts whose node mines (the others must not), --no-hashing-check skips
the busy-cores check (at the regtest pow limit a block takes about two
hashes: the miner threads mostly wait for the next template).
WARN: GnB processes running, explorer not active, a halted PoWit signer, a
tip that did not move between the samples, node warnings, finalized heights
apart, a witness whose last included vote is more than an epoch behind, no
share work yet in the bootstrap epochs.
The node has no Stratum server (kHeavyHash). The optional ASIC bridge
(obenblock-kheavy-bridge, docs/obip/obip-0015.md) is checked with
--asic-bridge on: FAIL when it is not installed, not active, not listening,
has no ufw rule, built no job from the node or had a block refused; WARN
when no miner is connected. Without the option, FAIL when it runs.
Python 3.9 or later, standard library only.
"""
import argparse
import json
import sys

CHAIN_IDS = {"mainnet": "0x4f420001", "regtest": "0x4f420002"}


def load(path):
    with open(path, errors="replace") as fh:
        for line in fh.read().replace("\r", "").splitlines():
            if line.startswith("OBB-STATUS "):
                return json.loads(line[len("OBB-STATUS "):])
    return None


def check_witness(label, st, a, fails, warns):
    """The host's PoWit witness against PoCI (docs/DESIGN-obenblock-poci.md §9)."""
    if a.witness != "on":
        return
    pw = st.get("powit")
    if not pw:
        fails.append(f"{label}: getpowitinfo not answering")
        return
    ws = st.get("witness") or []
    if not ws:
        fails.append(f"{label}: no PoWit signer in this node (getpowitinfo.signers is empty)")
        return
    poci = pw.get("poci") or {}
    params = pw.get("params") or {}
    launch = poci.get("launch_height") or 0
    ci = params.get("checkpoint_interval") or 1
    el = params.get("epoch_len") or 1
    tip = pw.get("tip_height") or 0
    for w in ws:
        name = f"{label}: witness {str(w.get('key'))[:16]}"
        if w.get("halted"):
            fails.append(f"{name} HALTED: {w.get('alert')}")
        if tip >= launch + 2 * ci:
            if not poci.get("active"):
                fails.append(f"{label}: PoCI not active at height {tip} (launch height {launch})")
            if w.get("weight") is None:
                fails.append(f"{name} is not in the PoCI configuration in force at height {tip} (its votes do not count)")
            if not w.get("votes_in_chain"):
                fails.append(f"{name} has no vote included in the chain at height {tip}")
            elif (w.get("last_vote_target") or 0) < tip - el:
                warns.append(f"{name}: last included vote targets {w.get('last_vote_target')}, tip {tip}")
        elif tip >= el and w.get("weight") is None and not ((pw.get("pool") or {}).get("shares")):
            warns.append(f"{name}: no share work in the witness set yet at height {tip} (bootstrap: C_4 is built from it)")


def check_bridge(label, st, a, fails, warns):
    """The optional kHeavyHash stratum bridge for ASICs (obenblock-kheavy-bridge)."""
    b = st.get("asic_bridge")
    if a.asic_bridge != "on":
        if b and (b.get("unit") or {}).get("active") == "active":
            fails.append(f"{label}: obenblock-kheavy-bridge is active but ASIC_BRIDGE is off in kit.conf (run deploy again: install.sh removes it)")
        return
    if not b:
        fails.append(f"{label}: the ASIC bridge is not installed (no kheavy-bridge.env): build and deploy with ASIC_BRIDGE=on")
        return
    name = f"{label}: ASIC bridge"
    unit = b.get("unit") or {}
    if not a.no_units:
        if unit.get("active") != "active":
            fails.append(f"{name}: obenblock-kheavy-bridge is {unit.get('active')}")
        elif unit.get("enabled") != "enabled":
            warns.append(f"{name}: obenblock-kheavy-bridge is {unit.get('enabled')} (not enabled at boot)")
    if not b.get("listening"):
        fails.append(f"{name}: nothing listens on its stratum port {b.get('port')}")
    ufw = st.get("ufw")
    if not a.no_units and ufw is not None and not any("ObenBlock ASIC bridge" in r for r in ufw):
        fails.append(f"{name}: no ufw rule opens port {b.get('port')} (ASIC_BRIDGE_ALLOW): no miner can reach it")
    m = b.get("metrics")
    if m is None:
        warns.append(f"{name}: its metrics endpoint does not answer")
        return
    if not m.get("templates_total"):
        fails.append(f"{name}: it has built no job from the node (rpc failures {m.get('rpc_failures_total')}): check the RPC key and journalctl -u obenblock-kheavy-bridge")
    if m.get("blocks_rejected_total"):
        fails.append(f"{name}: the node refused {int(m['blocks_rejected_total'])} block(s) it submitted (journalctl -u obenblock-kheavy-bridge)")
    if not m.get("workers_authorized"):
        warns.append(f"{name}: no miner is connected")


def main(argv):
    ap = argparse.ArgumentParser()
    ap.add_argument("--network", default="mainnet", choices=sorted(CHAIN_IDS))
    ap.add_argument("--genesis", default="")
    ap.add_argument("--miner-threads", "--threads", dest="threads", default="auto")
    ap.add_argument("--node-mine", default="on", choices=("on", "off"))
    ap.add_argument("--witness", default="on", choices=("on", "off"))
    ap.add_argument("--asic-bridge", default="off", choices=("on", "off"),
                    help="on: every host must run the kHeavyHash stratum bridge (kit.conf ASIC_BRIDGE)")
    ap.add_argument("--no-peer-check", action="store_true",
                    help="skip the check that each peer list has the other hosts (labels that are not IPs)")
    ap.add_argument("--no-units", action="store_true")
    ap.add_argument("--miner-hosts", default="",
                    help="comma-separated labels of the hosts whose node mines (default: every host)")
    ap.add_argument("--no-hashing-check", action="store_true",
                    help="skip the busy-cores check of the node's miner (regtest rehearsal: blocks take about two hashes)")
    ap.add_argument("--min-finalized", type=int, default=None,
                    help="FAIL when a host's finalized height is below this")
    ap.add_argument("hosts", nargs="+")
    a = ap.parse_args(argv[1:])

    fails, warns, rows, genesis, tips = [], [], [], {}, {}
    hashes, pins = {}, {}
    labels = [item.partition("=")[0] for item in a.hosts]
    n_hosts = len(a.hosts)
    for item in a.hosts:
        label, _, path = item.partition("=")
        st = load(path)
        if st is None:
            fails.append(f"{label}: no status (host unreachable or status.py failed)")
            rows.append((label, "-", "-", "-", "-", "-", "-", "-"))
            continue
        procs = st.get("node_processes", [])
        if len(procs) != 1:
            fails.append(f"{label}: {len(procs)} node processes running, expected exactly 1")
        units = st.get("units", {})
        if not a.no_units:
            for unit, must in (("obenblock-node", True), ("obenblock-explorer-api", False)):
                u = units.get(unit, {})
                if u.get("active") != "active":
                    (fails if must else warns).append(f"{label}: {unit} is {u.get('active')}")
                elif u.get("enabled") != "enabled":
                    warns.append(f"{label}: {unit} is {u.get('enabled')} (not enabled at boot)")
            for unit, u in (st.get("retired_units") or {}).items():
                if u.get("active") == "active":
                    fails.append(f"{label}: {unit} is active: a unit of the SHA-256d releases (run deploy again: install.sh retires it)")
            if units.get("obenblock-explorer-api", {}).get("active") == "active":
                for u in ("obenblock-explorer-firewall", "obenblock-explorer-firewall-reapply.timer"):
                    if units.get(u, {}).get("active") not in ("active", None):
                        warns.append(f"{label}: {u} is {units[u].get('active')} (the API port relies on it)")
                if st.get("explorer_nft_table") is False:
                    fails.append(f"{label}: the explorer API runs but the nft table inet gnb_explorer is not loaded")
            if st.get("ntp_synchronized") is False:
                warns.append(f"{label}: the clock is not NTP-synchronized (the explorer API refuses requests 60 s off)")
            if st.get("gnb_node", {}).get("active") == "active":
                warns.append(f"{label}: GnB gnb-node is active")
        if st.get("gnb_processes"):
            warns.append(f"{label}: {st['gnb_processes']} GnB 'gnb' processes running")

        p = procs[0] if len(procs) == 1 else {}
        rel = st.get("release_dir")
        exe = p.get("exe") if p else None
        if rel and exe and not exe.startswith(rel.rstrip("/") + "/"):
            fails.append(f"{label}: the node runs {exe}, not the installed release {rel} (restart it: deploy restarts the units)")
        want = max(1, (st.get("nproc") or 3) - 2) if a.threads == "auto" else int(a.threads)
        mines_here = a.node_mine == "on" and (not a.miner_hosts or label in a.miner_hosts.split(","))
        m_threads = None
        if p:
            if p.get("mine") and not mines_here:
                fails.append(f"{label}: the node runs --mine, expected no miner on this host")
            if not p.get("mine") and mines_here:
                fails.append(f"{label}: the node runs without --mine: nothing mines on this host")
            if p.get("mine") and mines_here:
                m_threads = p.get("mine_threads")
                if str(m_threads) != str(want):
                    fails.append(f"{label}: miner threads {m_threads} (--mine-threads), expected {want}")
                elif (not a.no_hashing_check and p.get("cpu_cores_busy") is not None
                        and p["cpu_cores_busy"] < 0.5 * want):
                    fails.append(f"{label}: the node used {p['cpu_cores_busy']} cores over the sample, expected about {want}: its miner is not hashing")
            if a.witness == "on" and not p.get("witness"):
                fails.append(f"{label}: the node runs without the PoWit witness duty (--witness-key)")
            if p.get("rpc_public"):
                fails.append(f"{label}: the node runs with --rpc-public")
            if not p.get("rpc_key"):
                fails.append(f"{label}: the node runs without --rpc-api-key-file")

        met = st.get("metrics") or {}
        if met.get("powit_signer_halted", 0) > 0:
            warns.append(f"{label}: PoWit signer HALTED (getpowitinfo.signers; docs/RUNNING.md 'Witness signer protection')")

        if not st.get("rpc_ok"):
            fails.append(f"{label}: RPC not answering ({st.get('rpc_error')})")
            rows.append((label, len(procs), m_threads, "-", "-", "-", "-", "-"))
            continue
        net = st["network"]
        if net.get("chain_id") != CHAIN_IDS[a.network]:
            fails.append(f"{label}: chain id {net.get('chain_id')}, expected {CHAIN_IDS[a.network]}")
        g = st.get("genesis")
        genesis[label] = g
        if a.genesis and g != a.genesis.lower():
            fails.append(f"{label}: genesis {g}, expected {a.genesis.lower()}")
        if (net.get("peers") or 0) < n_hosts - 1:
            fails.append(f"{label}: {net.get('peers')} peers, expected at least {n_hosts - 1}")
        if net.get("syncing") or (net.get("behind_by") or 0) > 0:
            fails.append(f"{label}: syncing={net.get('syncing')} behind_by={net.get('behind_by')}")
        if net.get("warnings"):
            warns.append(f"{label}: node warnings: {net.get('warnings')}")
        if not a.no_peer_check:
            plist = " ".join(str(x) for x in st.get("peer_list") or [])
            if not plist:
                # getpeerinfo reports only peer_count on this node: the count
                # check above is all that can be verified.
                warns.append(f"{label}: the node does not list peer addresses; only the peer count was checked")
            else:
                for other in labels:
                    if other != label and other not in plist:
                        fails.append(f"{label}: {other} is not among its peers ({plist})")
        fin = st.get("finality") or {}
        if fin.get("conflict"):
            fails.append(f"{label}: finality conflict {fin['conflict']} (docs/RUNNING.md)")
        tip_h = (st.get("tip") or {}).get("tip_height")
        tips[label] = tip_h
        hashes[label] = st.get("hashes") or {}
        if fin.get("pin_height") is not None:
            pins[label] = (fin.get("pin_height"), fin.get("pin_hash"))
        if a.min_finalized is not None and (fin.get("pin_height") or 0) < a.min_finalized:
            fails.append(f"{label}: finalized height {fin.get('pin_height')}, expected at least {a.min_finalized}")
        if st.get("tip_later") is not None and st.get("tip_later") == tip_h:
            warns.append(f"{label}: the tip did not move in {st.get('sample_secs')} s (normal while CPUs mine at the launch difficulty)")
        check_witness(label, st, a, fails, warns)
        check_bridge(label, st, a, fails, warns)
        rows.append((label, len(procs), m_threads, net.get("peers"), tip_h, fin.get("pin_height"),
                     st.get("hashrate"), (g or "")[:16]))

    if len(set(genesis.values())) > 1:
        fails.append("hosts disagree on the genesis: " + ", ".join(f"{k}={v}" for k, v in genesis.items()))
    known = [t for t in tips.values() if isinstance(t, int)]
    if len(known) > 1:
        low = min(known)
        if max(known) - low > 29:
            fails.append("tips more than 29 blocks apart (split or stuck node): " + ", ".join(f"{k}={v}" for k, v in tips.items()))
        else:
            at = {k: h.get(str(low)) for k, h in hashes.items() if str(low) in h}
            if len(set(map(str, at.values()))) > 1:
                fails.append(f"CHAIN SPLIT: block ids at height {low} differ: " + ", ".join(f"{k}={v}" for k, v in at.items()))
            elif max(known) - low > 3:
                warns.append("tips apart by more than 3 blocks: " + ", ".join(f"{k}={v}" for k, v in tips.items()))
    by_height = {}
    for k, (h, hh) in pins.items():
        by_height.setdefault(h, set()).add(hh)
    for h, ids in by_height.items():
        if len(ids) > 1:
            fails.append(f"CHAIN SPLIT: different finalized checkpoints at height {h}: {sorted(map(str, ids))}")
    if len(by_height) > 1:
        warns.append("finalized heights differ: " + ", ".join(f"{k}={v[0]}" for k, v in pins.items()))

    print("%-18s %5s %7s %5s %8s %9s %12s %s" % ("host", "procs", "miner_t", "peers", "tip", "finalized", "hashrate", "genesis"))
    for r in rows:
        print("%-18s %5s %7s %5s %8s %9s %12s %s" % tuple("-" if x is None else x for x in r))
    for w in warns:
        print("WARN", w)
    for f in fails:
        print("FAIL", f)
    print("RESULT", "FAIL" if fails else "OK")
    return 1 if fails else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
