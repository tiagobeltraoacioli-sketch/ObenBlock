"""ObenBlock genesis blocks -- executable reference specification.

docs/DESIGN-obenblock.md §3. Rebuilds the ObenBlock genesis blocks (mainnet,
regtest and the public test network) from
their constants, independently of the Rust code
(`crates/gnb-crypto/src/core/genesis.rs`), and writes / checks
`obb_genesis_vectors.json`, which `crates/gnb-crypto/tests/obb_genesis_vectors.rs`
checks the Rust code against.

    coinbase   = Tx(version 1,
                    in:  prev_txid 0^32, prev_index 0xffffffff, sequence 0xffffffff,
                         script_sig = coinbase_commitment(0, [], body_commitment) || text,
                    out: value 0 to 0^20, locktime 0)
    body_commitment = obb_merkle.body_commitment(witness_root([coinbase]),
                          SHA3-256("gnb:block:shielded:v1"),
                          SHA3-256("GNB-POWIT-v1/body" || 00 00 00 00))
                 (PoWit and liveness from height 0: empty shares,
                 attestations, evidence and exits)
    merkle_root = Bitcoin's root of [txid(coinbase)] = txid(coinbase)
                 (obb_merkle.bitcoin_merkle_root, as for every ObenBlock block)
    header     = pow_header(version, parents_commitment([]), merkle_root, time, bits, nonce)   80 bytes
    block_id   = SHA-256d(header)

Mainnet's bits are the pow limit 0x1d00ffff and regtest's 0x207fffff; the
version is 0x20000000 plus any BIP 320 bits the search rolled. The mainnet
timestamp, version and nonce are fixed at launch (owner decision); until then
the vectors carry the template (everything but those three) and one
rehearsal solution at an example timestamp, which proves the launch search
end to end (`gnb-mine-genesis --chain obenblock --timestamp 1792281600`).

The public test network ("testnet", chain id 0x4F420003) is the mainnet
construction under its own name: the same bits, the same ledger statements
on the same keys, the word "testnet" in the text, so its coinbase, its header
root and its block id are its own. Its genesis is not mined either: the
vectors carry its template and one rehearsal solution at the same example
timestamp (`gnb-mine-genesis --chain obenblock --testnet --timestamp
1792281600 --rehearsal`).

Usage:  python3 obb_genesis.py --check   (CI: regenerate in memory, compare)
        python3 obb_genesis.py --write   (after a deliberate change)
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
from pathlib import Path

import gnb_difficulty as d
import gnb_merkle as m
import obb_merkle as om
import obb_pow as o

HERE = Path(__file__).resolve().parent
VECTOR_FILE = HERE / "obb_genesis_vectors.json"
SNAPSHOT_GZ = HERE.parent / "genesis" / "bloch-g3-carryover.tsv.gz"
GENESIS_DIR = HERE.parent / "crates" / "gnb-crypto" / "genesis"
# The founder key file of each network (core::vesting): {"founder": "<hex>"}.
# The mainnet file holds FOUNDER_KEY_PENDING until the owner supplies the key.
# The public test network locks its founder tranches on mainnet's key: the
# same file.
VESTING_JSON = {"mainnet": GENESIS_DIR / "vesting.json", "regtest": GENESIS_DIR / "vesting-regtest.json",
                "testnet": GENESIS_DIR / "vesting.json"}
FOUNDER_KEY_PENDING = "FOUNDER-PUBLIC-KEY-PENDING"

# The genesis ledger (owner decision, 2026-12-22; core::tokenomics,
# core::carryover, core::vesting). Three allocations, the whole cap.
SAT = 100_000_000
MAX_SUPPLY_SAT = 1_000_000 * SAT
CARRYOVER_ALLOCATION_SAT = 180_000 * SAT      # 18%: the Bloch Genesis-3 snapshot, converted
FOUNDER_ALLOCATION_SAT = 100_000 * SAT        # 10%: locked on the founder key
MINING_ALLOCATION_SAT = 720_000 * SAT         # 72%: the block subsidy
assert CARRYOVER_ALLOCATION_SAT + FOUNDER_ALLOCATION_SAT + MINING_ALLOCATION_SAT == MAX_SUPPLY_SAT
CARRYOVER_SOURCE_ROWS = 452_726
CARRYOVER_SOURCE_TOTAL_SAT = 3_810_744_000 * SAT
CARRYOVER_SNAPSHOT_SHA3 = "3d67246e94881a17d302b464f79fee55886d8068794e76fed43081117fbe308d"
# What the conversion writes: floor(v * allocation / source total) per row.
CARRYOVER_CONVERTED_UTXOS = 452_725
CARRYOVER_CONVERTED_TOTAL_SAT = 17_999_999_835_393
# Who holds the carry-over (recomputed from the snapshot by
# check_ledger_files). Carry-over outputs have no timelock.
CARRYOVER_KEYS = 16
CARRYOVER_FOUNDER_KEY_OUTPUTS = 426_193
CARRYOVER_FOUNDER_KEY_SAT = 16_909_300_249_282      # 169,093.00249282 OBB, 93.94%
CARRYOVER_SECOND_KEY_SAT = 836_357_616_989          # 8,363.57616989 OBB, 4.65%
CARRYOVER_OTHER_KEYS_SAT = 254_341_969_122          # 14 keys, 2,543.41969122 OBB, 1.41%
# The founder key of each network, by its 20-byte key hash
# (SHA3-256(public key)[..20], what an address shows). Mainnet: the owner's
# existing key, obb1qe986db5149cff7499b282a048272a09aff0af4ff84242073.
# Regtest: a public test key (vesting::OBB_REGTEST_FOUNDER_TEST_SEED).
# Testnet: mainnet's key (the mainnet construction under the test chain id).
FOUNDER_KEY_HASH = {"mainnet": "e986db5149cff7499b282a048272a09aff0af4ff",
                    "regtest": "874a0e204b16987f57735de89cdf3b183a4e61b9",
                    "testnet": "e986db5149cff7499b282a048272a09aff0af4ff"}
# The lock: a 1-year cliff, then 36 monthly tranches (30 s blocks).
VESTING_CLIFF_BLOCKS = 365 * 2_880
VESTING_TRANCHE_BLOCKS = 87_600
VESTING_TRANCHES = 36


def genesis_text(network: str) -> str:
    return (f"ObenBlock {network} genesis: SHA-256d proof of work, PoWit finality, every rule from height 0, "
            f"1M OBB cap. Carryover Bloch G3 terminal snapshot sha3 {CARRYOVER_SNAPSHOT_SHA3} "
            f"{CARRYOVER_SOURCE_TOTAL_SAT // SAT} BLCH -> {CARRYOVER_ALLOCATION_SAT // SAT} OBB, "
            "to the key hashes of the snapshot. "
            f"Founder {FOUNDER_ALLOCATION_SAT // SAT} OBB locked, 1y cliff + 36 monthly, "
            f"key hash {FOUNDER_KEY_HASH[network]}. "
            f"Mined {MINING_ALLOCATION_SAT // SAT} OBB. No other allocation.")


def founder_tranches() -> list[dict]:
    """The locked founder outputs: equal tranches rounded down, the
    remainder in the last one; tranche k unlocks at cliff + k months."""
    base = FOUNDER_ALLOCATION_SAT // VESTING_TRANCHES
    out = []
    for k in range(1, VESTING_TRANCHES + 1):
        value = base if k < VESTING_TRANCHES else FOUNDER_ALLOCATION_SAT - base * (VESTING_TRANCHES - 1)
        out.append({"k": k, "value_sat": value, "unlock_height": VESTING_CLIFF_BLOCKS + k * VESTING_TRANCHE_BLOCKS})
    assert sum(t["value_sat"] for t in out) == FOUNDER_ALLOCATION_SAT
    return out


def ledger() -> dict:
    """The genesis ledger as numbers (strings where they exceed 2^53)."""
    t = founder_tranches()
    return {
        "max_supply_sat": str(MAX_SUPPLY_SAT),
        "carryover_allocation_sat": str(CARRYOVER_ALLOCATION_SAT),
        "founder_allocation_sat": str(FOUNDER_ALLOCATION_SAT),
        "mining_allocation_sat": str(MINING_ALLOCATION_SAT),
        "carryover_converted_utxos": CARRYOVER_CONVERTED_UTXOS,
        "carryover_converted_total_sat": str(CARRYOVER_CONVERTED_TOTAL_SAT),
        "carryover_distribution": {
            "locked": False,
            "keys": CARRYOVER_KEYS,
            "founder_key_outputs": CARRYOVER_FOUNDER_KEY_OUTPUTS,
            "founder_key_sat": str(CARRYOVER_FOUNDER_KEY_SAT),
            "second_key_sat": str(CARRYOVER_SECOND_KEY_SAT),
            "other_keys_sat": str(CARRYOVER_OTHER_KEYS_SAT),
        },
        "founder_key_hash": dict(FOUNDER_KEY_HASH),
        "founder_tranches": [{"k": x["k"], "value_sat": str(x["value_sat"]), "unlock_height": x["unlock_height"]} for x in t],
    }


NETWORKS = {
    # LAUNCHED: the constants gnb-mine-genesis printed at launch.
    "mainnet": {"bits": o.POW_LIMIT_BITS,
                "timestamp": 1798015800, "version": 0x20004000, "nonce": 3866692587},
    "regtest": {"bits": o.REGTEST_POW_LIMIT_BITS,
                "timestamp": 1_792_281_600, "version": o.BLOCK_VERSION, "nonce": 4},
    # TEST NETWORK GENESIS PLACEHOLDER: as mainnet's, at that network's launch.
    "testnet": {"bits": o.POW_LIMIT_BITS},
}
# A mainnet solution at an example timestamp (2026-10-18 00:00 UTC), found by
# the launch tool; NOT the mainnet genesis.
MAINNET_REHEARSAL = {"timestamp": 1_792_281_600, "version": 0x20002000, "nonce": 3_296_446_213}
# The same for the public test network (its own template: the "testnet"
# genesis text), found by `gnb-mine-genesis --chain obenblock --testnet
# --timestamp 1792281600 --rehearsal`; NOT that network's genesis.
TESTNET_REHEARSAL = {"timestamp": 1_792_281_600, "version": 0x20000000, "nonce": 1_086_392_162}

EMPTY_SHIELDED_ROOT = hashlib.sha3_256(b"gnb:block:shielded:v1").digest()
EMPTY_POWIT_ROOT = hashlib.sha3_256(b"GNB-POWIT-v1/body" + b"\x00\x00\x00\x00").digest()


def coinbase(text: str) -> m.Tx:
    cb = m.Tx(version=1,
              inputs=[m.TxIn(prev_txid=bytes(32), prev_index=0xFFFFFFFF, script_sig=b"", sequence=0xFFFFFFFF)],
              outputs=[m.TxOut(value=0, script_pubkey=bytes(20))], locktime=0)
    body = om.body_commitment(m.witness_root([cb]), EMPTY_SHIELDED_ROOT, EMPTY_POWIT_ROOT)
    cb.inputs[0].script_sig = m.coinbase_commitment(0, [], body) + text.encode()
    return cb


def body_root(cb: m.Tx) -> bytes:
    """The header root: Bitcoin's root of the one txid, the txid itself."""
    root, mutated = om.bitcoin_merkle_root([cb.txid()])
    assert root == cb.txid() and not mutated
    return root


def header(network: str, version: int, timestamp: int, nonce: int) -> bytes:
    cb = coinbase(genesis_text(network))
    return o.pow_header(version, o.parents_commitment([]), body_root(cb), timestamp, NETWORKS[network]["bits"], nonce)


def solution(network: str, version: int, timestamp: int, nonce: int) -> dict:
    h = header(network, version, timestamp, nonce)
    target = d.bits_to_target(NETWORKS[network]["bits"])
    bid = o.sha256d(h)
    assert o.version_ok(version) and o.meets_target(bid, target), f"{network}: not a solution"
    return {"timestamp": timestamp, "version": version, "nonce": nonce, "header_hex": h.hex(),
            "block_id_hex": bid.hex(), "block_id_display_hex": bid[::-1].hex()}


def template(network: str) -> dict:
    text = genesis_text(network)
    cb = coinbase(text)
    return {
        "text": text,
        "bits": NETWORKS[network]["bits"],
        "coinbase_wire_hex": cb.wire(True).hex(),
        "coinbase_txid_hex": cb.txid().hex(),
        "parents_commitment_hex": o.parents_commitment([]).hex(),
        "merkle_root_hex": body_root(cb).hex(),
    }


def network_vectors(network: str) -> dict:
    n = NETWORKS[network]
    v = template(network)
    if "timestamp" in n:
        v.update(solution(network, n["version"], n["timestamp"], n["nonce"]))
    return v


def vectors() -> dict:
    return {
        "spec": "docs/DESIGN-obenblock.md §3; reference/obb_genesis.py",
        "mainnet": {**network_vectors("mainnet"), "launched": "timestamp" in NETWORKS["mainnet"],
                    "rehearsal": solution("mainnet", **MAINNET_REHEARSAL)},
        "regtest": network_vectors("regtest"),
        "testnet": {**network_vectors("testnet"), "launched": "timestamp" in NETWORKS["testnet"],
                    "rehearsal": solution("testnet", **TESTNET_REHEARSAL)},
        "ledger": ledger(),
    }


def check_ledger_files() -> list[str]:
    """The files the text commits to hash to the committed values."""
    errs = []
    if SNAPSHOT_GZ.exists():
        got = hashlib.sha3_256(gzip.decompress(SNAPSHOT_GZ.read_bytes())).hexdigest()
        if got != CARRYOVER_SNAPSHOT_SHA3:
            errs.append(f"carryover snapshot sha3 {got} != {CARRYOVER_SNAPSHOT_SHA3}")
        # The conversion, recomputed here from the rows.
        rows = utxos = total = source = 0
        by_key: dict[str, list[int]] = {}
        for line in gzip.decompress(SNAPSHOT_GZ.read_bytes()).decode().splitlines():
            fields = line.split("\t")
            value = int(fields[2])
            rows += 1
            source += value
            converted = value * CARRYOVER_ALLOCATION_SAT // CARRYOVER_SOURCE_TOTAL_SAT
            held = by_key.setdefault(fields[3], [0, 0])
            if converted:
                utxos += 1
                total += converted
                held[0] += 1
                held[1] += converted
        # Who holds it: the founder key, the next key, the rest.
        ranked = sorted(by_key.items(), key=lambda kv: -kv[1][1])
        founder = by_key.get(FOUNDER_KEY_HASH["mainnet"], [0, 0])
        for what, got, want in (("keys", len(by_key), CARRYOVER_KEYS),
                                ("largest key", ranked[0][0], FOUNDER_KEY_HASH["mainnet"]),
                                ("founder key outputs", founder[0], CARRYOVER_FOUNDER_KEY_OUTPUTS),
                                ("founder key total", founder[1], CARRYOVER_FOUNDER_KEY_SAT),
                                ("second key total", ranked[1][1][1], CARRYOVER_SECOND_KEY_SAT),
                                ("other keys total", sum(v[1] for _, v in ranked[2:]), CARRYOVER_OTHER_KEYS_SAT)):
            if got != want:
                errs.append(f"carryover distribution: {what} {got} != {want}")
        for what, got, want in (("rows", rows, CARRYOVER_SOURCE_ROWS), ("source total", source, CARRYOVER_SOURCE_TOTAL_SAT),
                                ("converted outputs", utxos, CARRYOVER_CONVERTED_UTXOS),
                                ("converted total", total, CARRYOVER_CONVERTED_TOTAL_SAT)):
            if got != want:
                errs.append(f"carryover {what} {got} != {want}")
    for network, path in VESTING_JSON.items():
        if not path.exists():
            continue
        doc = json.loads(path.read_text())
        if set(doc) != {"founder"}:
            errs.append(f"{path.name}: expected exactly one key, \"founder\" (there is no team allocation)")
            continue
        if doc["founder"] == FOUNDER_KEY_PENDING:
            if network == "regtest":
                errs.append(f"{path.name}: the {network} founder key cannot be pending")
            continue
        got = hashlib.sha3_256(bytes.fromhex(doc["founder"])).digest()[:20].hex()
        if got != FOUNDER_KEY_HASH[network]:
            errs.append(f"{path.name}: the key hashes to {got}, not to the {network} founder key hash {FOUNDER_KEY_HASH[network]}")
    return errs


def render() -> str:
    return json.dumps(vectors(), indent=2) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser()
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--check", action="store_true")
    g.add_argument("--write", action="store_true")
    args = ap.parse_args()
    errs = check_ledger_files()
    for e in errs:
        print("FAIL:", e)
    text = render()
    if args.write:
        VECTOR_FILE.write_text(text)
        print(f"wrote {VECTOR_FILE.name}")
        return 1 if errs else 0
    if VECTOR_FILE.read_text() != text:
        print(f"FAIL: {VECTOR_FILE.name} differs from the reference (run --write after a deliberate change)")
        return 1
    print(f"{VECTOR_FILE.name}: OK")
    return 1 if errs else 0


if __name__ == "__main__":
    raise SystemExit(main())
