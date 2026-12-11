#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Extract SLH-DSA-SHAKE-256s/256f cases from NIST's ACVP-Server FIPS 205 files.

Usage: extract-acvp-slhdsa-shake256.py <dir with the three internalProjection.json files> <output.json>

The inputs are the unmodified `internalProjection.json` files of
`gen-val/json-files/SLH-DSA-{keyGen,sigGen,sigVer}-FIPS205/` at the pinned
ACVP-Server commit (see ACVP-SLHDSA-SHAKE256-PROVENANCE.md); their SHA-256
digests are checked before anything is read. Kept, for the WOTS+ and XMSS
code of the witness key version 2 (n = 32, lg_w = 4, the parameters of these
two sets):

  keyGen   every case of SLH-DSA-SHAKE-256s (tgId 10) and -256f (tgId 12)
  sigVer   every case of the internal-interface group of -256s (tgId 36)
  sigGen   the first three cases of the deterministic internal-interface
           group of -256f (tgId 18) and the first two of -256s (tgId 36)

Hex is lower-cased; sigVer's secret keys and the unused `deferred`,
`hashAlg`, `additionalRandomness` and `reason` fields are dropped (the reason
is kept for sigVer, as a label). Nothing else is transformed and no expected
value is computed here.
"""
import hashlib
import json
from pathlib import Path
import sys

COMMIT = "975de31eb83d87039ec88934fdc47d8c312b892d"
FILES = {
    "keyGen": "d7c53a1b6450087047b57aae83a5a51a0ac89ecdb23ebe071e83fbb69ae9d920",
    "sigGen": "62b42e7c27fda5de8a94aba2943ae413b59b6ea08141f3bc035b1eceae235dba",
    "sigVer": "a013fc2104f4ed4799d96d51141f65b965969b2cf10646626a021b6d456ce792",
}
KEYGEN_GROUPS = {10: "SLH-DSA-SHAKE-256s", 12: "SLH-DSA-SHAKE-256f"}
SIGVER_GROUPS = {36: "SLH-DSA-SHAKE-256s"}
SIGGEN_GROUPS = {18: ("SLH-DSA-SHAKE-256f", 3), 36: ("SLH-DSA-SHAKE-256s", 2)}


def load(directory: Path, mode: str) -> dict:
    raw = (directory / f"SLH-DSA-{mode}-internalProjection.json").read_bytes()
    if hashlib.sha256(raw).hexdigest() != FILES[mode]:
        raise SystemExit(f"unreviewed ACVP {mode} file")
    doc = json.loads(raw)
    if doc["algorithm"] != "SLH-DSA" or doc["revision"] != "FIPS205" or doc["mode"] != mode:
        raise SystemExit(f"unexpected ACVP {mode} header")
    return doc


def lower(case: dict, keys) -> dict:
    out = {}
    for k in keys:
        if k in case:
            v = case[k]
            out[k] = v.lower() if isinstance(v, str) and k != "reason" else v
    return out


def internal(group: dict, name: str) -> None:
    if group["parameterSet"] != name or group["signatureInterface"] != "internal" or group["preHash"] != "none":
        raise SystemExit(f"tgId {group['tgId']} is not the internal-interface group of {name}")


def main() -> None:
    directory, output = Path(sys.argv[1]), Path(sys.argv[2])
    fixture = {"source": f"usnistgov/ACVP-Server@{COMMIT}", "keyGen": [], "sigGen": [], "sigVer": []}
    for group in load(directory, "keyGen")["testGroups"]:
        name = KEYGEN_GROUPS.get(group["tgId"])
        if name is None:
            continue
        if group["parameterSet"] != name:
            raise SystemExit(f"keyGen tgId {group['tgId']} is not {name}")
        for case in group["tests"]:
            fixture["keyGen"].append({"tgId": group["tgId"], "parameterSet": name,
                                      **lower(case, ["tcId", "skSeed", "skPrf", "pkSeed", "sk", "pk"])})
    for group in load(directory, "sigGen")["testGroups"]:
        if group["tgId"] not in SIGGEN_GROUPS:
            continue
        name, count = SIGGEN_GROUPS[group["tgId"]]
        internal(group, name)
        if group["deterministic"] is not True:
            raise SystemExit(f"sigGen tgId {group['tgId']} is not deterministic")
        for case in group["tests"][:count]:
            fixture["sigGen"].append({"tgId": group["tgId"], "parameterSet": name,
                                      **lower(case, ["tcId", "sk", "pk", "message", "signature"])})
    for group in load(directory, "sigVer")["testGroups"]:
        name = SIGVER_GROUPS.get(group["tgId"])
        if name is None:
            continue
        internal(group, name)
        for case in group["tests"]:
            fixture["sigVer"].append({"tgId": group["tgId"], "parameterSet": name,
                                      **lower(case, ["tcId", "testPassed", "pk", "message", "signature", "reason"])})
    counts = {k: len(fixture[k]) for k in ("keyGen", "sigGen", "sigVer")}
    if counts != {"keyGen": 20, "sigGen": 5, "sigVer": 14}:
        raise SystemExit(f"unexpected case counts: {counts}")
    output.write_text(json.dumps(fixture, indent=1, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
