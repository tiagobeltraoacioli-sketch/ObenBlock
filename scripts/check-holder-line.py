#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Fail when the project's earlier holder names come back.

The holder line of this repository is "The ObenBlock developers" (owner
decision of 2026-12-22; see NOTICE). Before that date LICENSE-MIT and the
node manifest named the same authors under the project's earlier names. A
merge of an older branch can bring those strings back. This script reads
every tracked text file and fails if it finds one of them outside the paths
that hold other people's notices.

It also checks that the holder line, and the upstream notices that NOTICE
says must stay, are still in their files, so that a search-and-replace
cannot put this project's name on somebody else's work.

    python3 scripts/check-holder-line.py              the tree
    python3 scripts/check-holder-line.py --self-test  the script itself

Exit status: 0 nothing found, 1 a finding, 2 the tree could not be read.
"""

import os
import re
import subprocess
import sys

HOLDER = "Copyright (c) 2026 The ObenBlock developers"

# The earlier names. Matched without regard to case, on text whose runs of
# white space were reduced to one space.
OLD_NAMES = (
    "GnB-SMH Authors",
    "GnB developers",
)

# Other people's notices and license texts: never scanned for OLD_NAMES and
# never edited by this project. A path ending in "/" is a directory.
UPSTREAM_PATHS = (
    "crates/pqcrypto-internals/",
    "LICENSE",
    "LICENSE-APACHE",
)

# This file names the old strings in order to look for them.
SELF = "scripts/check-holder-line.py"

# (file, text that must be in it). White space is reduced the same way.
MUST_STAY = (
    ("LICENSE-MIT", HOLDER),
    ("NOTICE", HOLDER),
    ("docs/obip/LICENSE", HOLDER),
    ("README.md", "as inherited from Bloch"),
    ("crates/gnb-crypto/Cargo.toml", 'authors = ["Bloch-SIS Protocol"]'),
    ("crates/pqcrypto-internals/LICENSE-MIT",
     "Copyright (c) 2018 The pqcrypto-internals Developers (rustpq/pqcrypto)"),
    ("crates/pqcrypto-internals/LICENSE-MIT",
     "Copyright (c) 2026 GroundState"),
)

_SPACE = re.compile(r"\s+")


def squeeze(text):
    return _SPACE.sub(" ", text)


def is_upstream(path):
    for allowed in UPSTREAM_PATHS:
        if allowed.endswith("/"):
            if path.startswith(allowed):
                return True
        elif path == allowed:
            return True
    return False


def find_old_names(files):
    """files: iterable of (path, text). Returns [(path, line number, name)]."""
    found = []
    needles = [(name, squeeze(name).lower()) for name in OLD_NAMES]
    for path, text in files:
        if path == SELF or is_upstream(path):
            continue
        for number, line in enumerate(text.splitlines(), 1):
            low = squeeze(line).lower()
            for name, needle in needles:
                if needle in low:
                    found.append((path, number, name))
    return found


def find_missing(files):
    """files: dict path -> text. Returns [(path, text that is missing)]."""
    missing = []
    for path, wanted in MUST_STAY:
        text = files.get(path)
        if text is None or squeeze(wanted) not in squeeze(text):
            missing.append((path, wanted))
    return missing


def tracked_text_files(root):
    listing = subprocess.run(
        ["git", "-C", root, "ls-files", "-z"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True,
    ).stdout
    for raw in listing.split(b"\0"):
        if not raw:
            continue
        path = raw.decode("utf-8", "surrogateescape")
        full = os.path.join(root, path)
        if os.path.islink(full) or not os.path.isfile(full):
            continue
        with open(full, "rb") as handle:
            data = handle.read()
        if b"\0" in data[:8192]:
            continue
        yield path, data.decode("utf-8", "replace")


def self_test():
    old = OLD_NAMES[0]
    cases = [
        ("docs/x.md", "Copyright (c) 2026 The " + old + "\n", 1),
        ("docs/x.md", "the  gnb-smh\tAUTHORS wrote this\n", 1),
        ("node/Cargo.toml", 'authors = ["GnB developers"]\n', 1),
        ("crates/pqcrypto-internals/NOTICE", "The " + old + "\n", 0),
        ("LICENSE", "The " + old + "\n", 0),
        ("LICENSE-MIT", "The " + old + "\n", 1),
        ("LICENSES/x", "The " + old + "\n", 1),
        (SELF, "The " + old + "\n", 0),
        ("docs/x.md", HOLDER + "\n", 0),
        ("docs/x.md", "the GnB chain and its developers\n", 0),
    ]
    for path, text, expected in cases:
        got = len(find_old_names([(path, text)]))
        assert got == expected, (path, text, got, expected)

    good = {path: wanted + "\n" for path, wanted in MUST_STAY}
    good["crates/pqcrypto-internals/LICENSE-MIT"] = "\n".join(
        wanted for path, wanted in MUST_STAY
        if path == "crates/pqcrypto-internals/LICENSE-MIT") + "\n"
    assert find_missing(good) == []
    wrapped = dict(good)
    wrapped["README.md"] = "AGPL-3.0-or-later, as inherited\nfrom Bloch\n"
    assert find_missing(wrapped) == []
    for path, wanted in MUST_STAY:
        broken = dict(good)
        broken[path] = broken[path].replace(wanted, "")
        assert (path, wanted) in find_missing(broken), (path, wanted)
        absent = dict(good)
        del absent[path]
        assert (path, wanted) in find_missing(absent), (path, wanted)
    renamed = dict(good)
    renamed["crates/gnb-crypto/Cargo.toml"] = (
        'authors = ["The ObenBlock developers"]\n')
    assert find_missing(renamed) == [
        ("crates/gnb-crypto/Cargo.toml", 'authors = ["Bloch-SIS Protocol"]')]
    print("check-holder-line self-test: OK")
    return 0


def main(argv):
    if argv[1:] == ["--self-test"]:
        return self_test()
    if argv[1:]:
        print(__doc__)
        return 2
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    try:
        files = list(tracked_text_files(root))
    except (OSError, subprocess.CalledProcessError) as error:
        print("check-holder-line: cannot list the tracked files: %s" % error)
        return 2
    old = find_old_names(files)
    missing = find_missing(dict(files))
    for path, number, name in old:
        print('%s:%d: earlier holder name "%s"; the holder line is "%s"'
              % (path, number, name, HOLDER))
    for path, wanted in missing:
        print('%s: this notice must stay: "%s"' % (path, wanted))
    if old or missing:
        print("check-holder-line: FAILED (%d earlier names, %d notices "
              "missing). See NOTICE." % (len(old), len(missing)))
        return 1
    print("check-holder-line: OK (%d tracked text files)" % len(files))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
