#!/usr/bin/env python3
"""Read the open blockers of the ObenBlock mainnet genesis from the source tree.

    genesis_blockers.py status <src>
        "none", or "open <n>: <name>, <name>, ..."; exit 0.
        Exit 2 (and nothing on standard output) when the list cannot be read.

The list is the constant OBB_MAINNET_GENESIS_BLOCKERS of
crates/gnb-crypto/src/core/genesis.rs: while it is not empty, gnb-mine-genesis
refuses the search of the mainnet genesis (`mining_refusal`), and so does the
kit's genesis step, here, before any host is contacted. This tool only reads;
an entry is removed in the source, in the commit that closes it.

A tree in which the list is not found is refused, never taken as "none".
Python 3.9 or later, standard library only.
"""
import re
import sys
from pathlib import Path

GENESIS_RS = "crates/gnb-crypto/src/core/genesis.rs"
LIST = re.compile(r"pub const OBB_MAINNET_GENESIS_BLOCKERS: &\[GenesisBlocker\] = &\[(.*?)\n\];", re.S)
ENTRY = re.compile(r'GenesisBlocker\s*\{\s*name:\s*"([a-z0-9-]+)",\s*reason:\s*"((?:[^"\\]|\\.)*)",?\s*\}', re.S)


class Refused(Exception):
    pass


def blockers(src):
    """The (name, reason) pairs of the list in `src`, in order."""
    try:
        text = (Path(src) / GENESIS_RS).read_text()
    except OSError as e:
        raise Refused(f"{GENESIS_RS}: {e}") from e
    found = LIST.findall(text)
    if len(found) != 1:
        raise Refused(f"OBB_MAINNET_GENESIS_BLOCKERS is not in {GENESIS_RS} exactly once ({len(found)} times)")
    body = found[0]
    entries = ENTRY.findall(body)
    # Every entry of the list must have been read: what is left after
    # removing them is separators only.
    rest = ENTRY.sub("", body).replace(",", "").strip()
    if rest:
        raise Refused(f"the list has text this tool does not read: {rest[:60]!r}")
    names = [n for n, _ in entries]
    if len(set(names)) != len(names):
        raise Refused("a blocker is listed twice")
    return entries


def status(src):
    entries = blockers(src)
    if not entries:
        return "none"
    return f"open {len(entries)}: " + ", ".join(n for n, _ in entries)


def main(argv):
    if len(argv) != 3 or argv[1] != "status":
        print(__doc__, file=sys.stderr)
        return 64
    try:
        print(status(argv[2]))
    except Refused as e:
        print(f"genesis_blockers.py: refused: {e}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
