#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Extract the ML-KEM-768 and ML-KEM-1024 cases from NIST's ACVP-Server FIPS 203 files.

Usage: extract-acvp-mlkem.py <dir with the two internalProjection.json files> <output.json>

The inputs are the unmodified `internalProjection.json` files of
`gen-val/json-files/ML-KEM-{keyGen,encapDecap}-FIPS203/` at the pinned
ACVP-Server commit (see KEM-KAT-PROVENANCE.md), saved as
`ML-KEM-<mode>-internalProjection.json`; their SHA-256 digests are checked
before anything is read. Only the ML-KEM-768 and ML-KEM-1024 groups are kept
(ML-KEM-512 is not used by the node). Hex is lower-cased. To keep the fixture
small, values that are only compared (never fed back in) are replaced by
their SHA-256: keyGen's expected `ek` and `dk`, and encapsulation's expected
ciphertext `c`. The fields the tests do not read (`deferred`, encapsulation's
`dk`, decapsulation's `ek`, the key checks' unused half) and the
decapsulation-key-check groups (the node never imports a decapsulation key)
are dropped. Nothing else is transformed and no expected value is computed
here.
"""
import hashlib
import json
from pathlib import Path
import sys

COMMIT = "975de31eb83d87039ec88934fdc47d8c312b892d"
FILES = {
    "keyGen": "d7a62a2c3476957f56dd8d24f9004ea6776ccfe995ffe71a65bb9506dc9c7b1b",
    "encapDecap": "a556952ce869bb89c3a3196a701dad89647c193a34c86eafb61a9d710d5b810f",
}
PARAMETER_SETS = ("ML-KEM-768", "ML-KEM-1024")


def load(directory: Path, mode: str) -> dict:
    raw = (directory / f"ML-KEM-{mode}-internalProjection.json").read_bytes()
    if hashlib.sha256(raw).hexdigest() != FILES[mode]:
        raise SystemExit(f"unreviewed ACVP {mode} file")
    doc = json.loads(raw)
    if doc["algorithm"] != "ML-KEM" or doc["revision"] != "FIPS203" or doc["mode"] != mode:
        raise SystemExit(f"unexpected ACVP {mode} header")
    return doc


def low(case: dict, key: str) -> str:
    return case[key].lower()


def digest(case: dict, key: str) -> str:
    return hashlib.sha256(bytes.fromhex(case[key])).hexdigest()


def main() -> None:
    if len(sys.argv) != 3:
        raise SystemExit(__doc__)
    directory, out_path = Path(sys.argv[1]), Path(sys.argv[2])
    key_gen, encap_decap = load(directory, "keyGen"), load(directory, "encapDecap")
    out = {
        "source": f"usnistgov/ACVP-Server@{COMMIT} gen-val/json-files/ML-KEM-{{keyGen,encapDecap}}-FIPS203/internalProjection.json",
        "sourceSha256": FILES,
        "revision": "FIPS203",
        "parameterSets": {},
    }
    for name in PARAMETER_SETS:
        sets = {"keyGen": [], "encapsulation": [], "decapsulation": [], "encapsulationKeyCheck": []}
        for group in key_gen["testGroups"]:
            if group["parameterSet"] != name:
                continue
            if group["testType"] != "AFT":
                raise SystemExit("unexpected keyGen test type")
            for case in group["tests"]:
                sets["keyGen"].append({
                    "tcId": case["tcId"], "d": low(case, "d"), "z": low(case, "z"),
                    "ekSha256": digest(case, "ek"), "dkSha256": digest(case, "dk"),
                })
        for group in encap_decap["testGroups"]:
            if group["parameterSet"] != name:
                continue
            function = group["function"]
            for case in group["tests"]:
                if function == "encapsulation":
                    sets[function].append({
                        "tcId": case["tcId"], "ek": low(case, "ek"), "m": low(case, "m"),
                        "cSha256": digest(case, "c"), "k": low(case, "k"),
                    })
                elif function == "decapsulation":
                    sets[function].append({
                        "tcId": case["tcId"], "dk": low(case, "dk"), "c": low(case, "c"),
                        "k": low(case, "k"), "reason": case["reason"],
                    })
                elif function == "encapsulationKeyCheck":
                    sets[function].append({
                        "tcId": case["tcId"], "ek": low(case, "ek"),
                        "testPassed": case["testPassed"], "reason": case["reason"],
                    })
                elif function != "decapsulationKeyCheck":
                    raise SystemExit(f"unexpected function {function}")
        counts = {k: len(v) for k, v in sets.items()}
        if counts != {"keyGen": 25, "encapsulation": 25, "decapsulation": 10, "encapsulationKeyCheck": 10}:
            raise SystemExit(f"unexpected case counts for {name}: {counts}")
        out["parameterSets"][name] = sets
    out_path.write_text(json.dumps(out, indent=1, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
