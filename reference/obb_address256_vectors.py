"""Deterministic vectors of ObenBlock's 256-bit single-key destination
(ADDRESS-V2 format version 3); no Rust codec calls.

Two sections:

* ``keys``: byte strings shaped like public keys (the suite envelope and the
  lengths are real, the key material is SHAKE-256 output: deriving a
  destination only hashes the bytes), with the hash, the output script and
  both address strings; and byte strings that are not enveloped keys.
* ``cases``: one string parsed by one family ("gnb" or "obenblock"). Accepted
  cases carry the network, the kind, the output script and the family's
  display. Rejected cases carry the rule that refuses them. Expected verdicts
  come from the construction (what was built, what was changed) and are
  cross-checked against obb_address256.destination. Strings of the other
  forms built from the same 32 bytes are included as accepted cases of their
  own kind, to pin that no string is read as two forms.

`--check` compares the bytes of the committed file.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

import address_v2 as v2
import obb_address as o
import obb_address256 as a

VECTOR_FILE = Path(__file__).with_name("obb_address256_vectors.json")
SEED = b"ObenBlock 256-bit address corpus / 2026-12 / v1"
FAMILIES = ("gnb", "obenblock")
BECH32 = 1  # the BIP173 constant: a Bech32 (not Bech32m) checksum


def _bytes(label, length):
    return hashlib.shake_256(SEED + label.encode()).digest(length)


def _flip_last(s):
    return s[:-1] + ("p" if s[-1] == "q" else "q")


def _upper_last_letter(s):
    # The HRP stays lowercase, so the result is mixed case.
    i = max(k for k, c in enumerate(s) if c.isalpha())
    return s[:i] + s[i].upper() + s[i + 1:]


def _words(version, kind, payload):
    return [version, kind] + v2._hash_words(payload)


def generate_keys():
    keys = []

    def key(name, public_key, enveloped):
        h = hashlib.sha3_256(enveloped).digest()
        keys.append({
            "name": name, "valid": True, "public_key_hex": public_key.hex(), "hash_hex": h.hex(),
            "script_hex": (b"\x04" + h).hex(), "mainnet": a.encode("mainnet", h), "testnet": a.encode("testnet", h),
            "legacy_hash_hex": hashlib.sha3_256(public_key).digest()[:20].hex(),
        })

    raw = _bytes("hybrid key material", a.RAW_HYBRID_PK_LEN)
    hybrid = b"\xb1\x0c\x01\x00" + raw
    key("hybrid-enveloped", hybrid, hybrid)
    # The raw (carry-over) encoding of the same key: the same destination.
    key("hybrid-raw", raw, hybrid)
    # A raw key that happens to start with the envelope magic is still raw
    # (classified by its exact length).
    magic_raw = b"\xb1\x0c" + _bytes("raw key starting with the magic", a.RAW_HYBRID_PK_LEN - 2)
    key("hybrid-raw-starting-with-magic", magic_raw, b"\xb1\x0c\x01\x00" + magic_raw)
    # Conservative suite 0x0003: SLH-DSA-SHAKE-128s (32) || Falcon-1024 (1,793).
    conservative = b"\xb1\x0c\x03\x00" + _bytes("conservative key material", 32 + 1793)
    key("conservative-enveloped", conservative, conservative)
    for name, public_key in (
        ("empty", b""), ("twenty-bytes", _bytes("twenty", 20)), ("no-magic", _bytes("no magic", 1829)),
        ("raw-length-minus-one", _bytes("short raw", a.RAW_HYBRID_PK_LEN - 1)),
    ):
        keys.append({"name": name, "valid": False, "public_key_hex": public_key.hex()})

    for k in keys:
        try:
            h = a.hash_public_key(bytes.fromhex(k["public_key_hex"]))
            got = {"valid": True, "hash_hex": h.hex(), "script_hex": a.script(h).hex()}
        except a.AddressError:
            got = {"valid": False}
        want = {f: k[f] for f in ("valid", "hash_hex", "script_hex") if f in k}
        if got != want:
            raise SystemExit(f"construction and reference disagree on key {k['name']}")
    return keys


def generate_cases():
    cases = []

    def case(name, address, family, valid, rule, network=None, kind=None, script=None, display=None):
        c = {"name": name, "address": address, "family": family, "valid": valid, "rule": rule}
        if valid:
            c.update(network=network, kind=kind, script_hex=script.hex(), display=display)
        else:
            c["display"] = address
        cases.append(c)

    for network in o.NETWORKS:
        hrp = a.HRP[network]
        patterns = [bytes(32), bytes([255]) * 32] + [_bytes(f"{network} hash {i}", 32) for i in range(3)]
        for index, h in enumerate(patterns):
            label = f"{network}-{index}"
            own = a.encode(network, h)
            script = b"\x04" + h
            case(f"{label}-own", own, "obenblock", True, "own", network, a.KIND, script, own)
            case(f"{label}-upper", own.upper(), "obenblock", True, "uppercase", network, a.KIND, script, own)
            # GnB has no version 3: its parsers refuse the string.
            case(f"{label}-own-in-gnb", own, "gnb", False, "family-does-not-accept")
            case(f"{label}-upper-in-gnb", own.upper(), "gnb", False, "family-does-not-accept")
            case(f"{label}-bad-checksum", _flip_last(own), "obenblock", False, "checksum")
            case(f"{label}-mixed-case-hrp", own[0].upper() + own[1:], "obenblock", False, "uniform-case")
            case(f"{label}-mixed-case-data", _upper_last_letter(own), "obenblock", False, "uniform-case")
            for other_hrp in ("gnb", "tgnb", "obb", "tobb"):
                if other_hrp != hrp:
                    case(f"{label}-hrp-{other_hrp}-old-checksum", other_hrp + own[len(hrp):], "obenblock", False,
                         "checksum-binds-hrp")
            case(f"{label}-bech32-constant", v2._encode_words(hrp, _words(3, 0, h), constant=BECH32), "obenblock",
                 False, "bech32m-only")

        # Structure, each string with a VALID Bech32m checksum.
        h = _bytes(f"{network} structure", 32)
        label = f"{network}-structure"
        for length in (0, 19, 20, 21, 31, 33, 40):
            payload = _bytes(f"{network} length {length}", length)
            case(f"{label}-v3-length-{length}", v2._encode_words(hrp, _words(3, 0, payload)), "obenblock", False,
                 "wrong-length-for-version")
        for kind in (1, 2, 31):
            case(f"{label}-v3-kind-{kind}", v2._encode_words(hrp, _words(3, kind, h)), "obenblock", False,
                 "version-3-has-one-kind")
        for version in (0, 1, 4, 31):
            case(f"{label}-version-{version}", v2._encode_words(hrp, _words(version, 0, h)), "obenblock", False,
                 "unknown-version")
        # Version / length confusion with the two version-2 kinds.
        case(f"{label}-v2-single-key-length-32", v2._encode_words(hrp, _words(2, 0, h)), "obenblock", False,
             "version-2-single-key-is-20-bytes")
        case(f"{label}-v2-policy-length-20", v2._encode_words(hrp, _words(2, 1, h[:20])), "obenblock", False,
             "version-2-policy-is-32-bytes")
        # The same 32 bytes as a version-2 policy string and as a legacy
        # policy string: policy outputs (0x02), never this form (0x04).
        for form in ("v2", "legacy"):
            s = o.render("obenblock", network, "policy", h, form)
            case(f"{label}-same-hash-policy-{form}", s, "obenblock", True, "another-form", network, "policy",
                 b"\x02" + h, s)
        # Its first 20 bytes as a single-key string of either older format:
        # a 20-byte output, another destination.
        for form in ("v2", "legacy"):
            s = o.render("obenblock", network, "single-key", h[:20], form)
            case(f"{label}-first-20-bytes-single-key-{form}", s, "obenblock", True, "another-form", network,
                 "single-key", h[:20], s)
        # Version 3 under the GnB HRPs, checksum computed for that HRP.
        gnb_hrp = o.HRP["gnb"][network]
        for family in FAMILIES:
            case(f"{label}-gnb-hrp-in-{family}", v2._encode_words(gnb_hrp, _words(3, 0, h)), family, False,
                 "version-3-has-no-gnb-hrp")
        case(f"{label}-unknown-hrp", v2._encode_words("obc", _words(3, 0, h)), "obenblock", False, "unknown-hrp")
        nonzero = _words(3, 0, h)
        nonzero[-1] |= 1
        case(f"{label}-nonzero-padding", v2._encode_words(hrp, nonzero), "obenblock", False, "canonical-padding")
        case(f"{label}-extra-word", v2._encode_words(hrp, _words(3, 0, h) + [0]), "obenblock", False,
             "canonical-padding")
        case(f"{label}-version-word-only", v2._encode_words(hrp, [3]), "obenblock", False, "framing")
        case(f"{label}-no-hash", v2._encode_words(hrp, [3, 0]), "obenblock", False, "wrong-length-for-version")
        case(f"{label}-too-long", v2._encode_words(hrp, _words(3, 0, _bytes("long", 64))), "obenblock", False,
             "length-limit")

    for name, address in (
        ("empty", ""), ("prefix-only", "obb1r"), ("regtest-prefix-only", "tobb1r"), ("short", "obb1rqqqq"),
        ("non-ascii", "obb1rqéqqqqqq"), ("space", "obb1rq qqqqqqq"),
    ):
        for family in FAMILIES:
            case(f"{name}-in-{family}", address, family, False, "framing")

    for c in cases:
        try:
            network, kind, script = a.destination(c["address"], c["family"])
            got = {"valid": True, "network": network, "kind": kind, "script_hex": script.hex()}
        except a.AddressError:
            got = {"valid": False}
        want = {k: c[k] for k in ("valid", "network", "kind", "script_hex") if k in c}
        if got != want:
            raise SystemExit(f"construction and decoder disagree on {c['name']}: {got} != {want}")
        if a.normalize(c["address"], c["family"]) != c["display"]:
            raise SystemExit(f"display disagrees on {c['name']}")
    names = [c["name"] for c in cases]
    if len(names) != len(set(names)):
        raise SystemExit("duplicate case name")
    return cases


def generate():
    return {
        "format": "obenblock-address-256-v1", "seed_hex": SEED.hex(),
        "description": "ObenBlock 256-bit single-key destinations: ADDRESS-V2 format version 3 "
                       "(docs/ADDRESS-V2.md, docs/DESIGN-address-256.md).",
        "keys": generate_keys(), "cases": generate_cases(),
    }


def serialized():
    return (json.dumps(generate(), indent=2, ensure_ascii=True) + "\n").encode("ascii")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    contents = serialized()
    if args.check:
        if VECTOR_FILE.read_bytes() != contents:
            raise SystemExit("obb address-256 vectors differ; regenerate and review")
    else:
        VECTOR_FILE.write_bytes(contents)
    doc = generate()
    valid = sum(c["valid"] for c in doc["cases"])
    print(f"{len(doc['keys'])} keys, {len(doc['cases'])} address vectors: {valid} accepted, "
          f"{len(doc['cases']) - valid} rejected; sha256={hashlib.sha256(contents).hexdigest()}")


if __name__ == "__main__":
    main()
