#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Fail when a holder line, a license line or an upstream notice goes wrong.

Owner's decision of 2026-12-22 (see NOTICE): the copyright holder named in
this repository is Bloch Inc. and the license of everything that is the
repository's own is AGPL-3.0-or-later, stated as the Bloch repositories
state it. "The ObenBlock developers" is the name of the authors. A merge of
an older branch can bring other statements back. This script reads every
tracked text file and fails when it finds:

  1. one of the project's earlier holder names outside the paths that hold
     other people's notices;
  2. the authors' name used as a copyright holder;
  3. a `license` field of a Cargo.toml, an SPDX-License-Identifier line, or
     the License line of an OBIP that names another license, outside the
     same paths;
  4. a file that must not come back (the separate license text of the
     OBIPs);
  5. a missing holder line, authors line or upstream notice, so that a
     search-and-replace cannot put a name on somebody else's work.

    python3 scripts/check-holder-line.py              the tree
    python3 scripts/check-holder-line.py --self-test  the script itself

Exit status: 0 nothing found, 1 a finding, 2 the tree could not be read.
"""

import os
import re
import subprocess
import sys

HOLDER = "Copyright (C) 2026 Bloch Inc."
AUTHORS_NAME = "The ObenBlock developers"
LICENSE_ID = "AGPL-3.0-or-later"

# The earlier names. Matched without regard to case, on text whose runs of
# white space were reduced to one space.
OLD_NAMES = (
    "GnB-SMH Authors",
    "GnB developers",
)

# Other people's notices and license texts: never scanned for names or
# license lines and never edited by this project. A path ending in "/" is a
# directory.
UPSTREAM_PATHS = (
    "crates/pqcrypto-internals/",
    "LICENSE",
    "LICENSE-APACHE",
)

# This file names the strings it looks for.
SELF = "scripts/check-holder-line.py"

# (file, text that must be in it). White space is reduced the same way.
MUST_STAY = (
    ("NOTICE", HOLDER),
    ("README.md", HOLDER),
    ("AUTHORS", "Copyright holder: Bloch Inc."),
    ("AUTHORS", "Authors: " + AUTHORS_NAME),
    ("LICENSE-MIT", "Copyright (c) 2026 Bloch Inc."),
    ("node/Cargo.toml", 'authors = ["' + AUTHORS_NAME + '"]'),
    ("README.md", "derive from the Bloch node"),
    ("crates/gnb-crypto/Cargo.toml", 'authors = ["Bloch-SIS Protocol"]'),
    ("crates/pqcrypto-internals/LICENSE-MIT",
     "Copyright (c) 2018 The pqcrypto-internals Developers (rustpq/pqcrypto)"),
    ("crates/pqcrypto-internals/LICENSE-MIT",
     "Copyright (c) 2026 GroundState"),
)

# The OBIPs are under the root LICENSE since 2026-12-22; the BSD text that
# stood here for a few hours must not return with a merge.
MUST_NOT_EXIST = (
    "docs/obip/LICENSE",
)

_SPACE = re.compile(r"\s+")

# A copyright marker followed, in the same sentence, by the authors' name.
_AS_HOLDER = re.compile(
    r"(copyright|\(c\)|\u00a9)[^.]{0,40}" + re.escape(AUTHORS_NAME.lower()[4:]))

_LICENSE_FIELD = re.compile(r'^\s*license\s*=\s*"([^"]*)"')
_SPDX_LINE = re.compile(
    r"^\s*(?:#|//|/\*|\*|<!--|;|--|%)\s*SPDX-License-Identifier:\s*(.*?)"
    r"\s*(?:\*/|-->)?\s*$")
_OBIP_FILE = re.compile(r"^docs/obip/obip-\d+\.md$")
_OBIP_LICENSE = re.compile(r"^\s*License:\s*(.*?)\s*$")
_OBIP_PREAMBLE_LINES = 20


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


def find_authors_as_holder(files):
    """The authors' name on a copyright line. Returns [(path, line number)]."""
    found = []
    for path, text in files:
        if path == SELF or is_upstream(path):
            continue
        for number, line in enumerate(text.splitlines(), 1):
            if _AS_HOLDER.search(squeeze(line).lower()):
                found.append((path, number))
    return found


def find_other_licenses(files):
    """License statements that name another license.

    Returns [(path, line number, what was found)]; line 0 means "no License
    line in the preamble" of an OBIP.
    """
    found = []
    for path, text in files:
        if path == SELF or is_upstream(path):
            continue
        lines = text.splitlines()
        if os.path.basename(path) == "Cargo.toml":
            for number, line in enumerate(lines, 1):
                match = _LICENSE_FIELD.match(line)
                if match and match.group(1) != LICENSE_ID:
                    found.append((path, number, match.group(1)))
        for number, line in enumerate(lines, 1):
            match = _SPDX_LINE.match(line)
            if match and match.group(1) != LICENSE_ID:
                found.append((path, number, match.group(1)))
        if _OBIP_FILE.match(path):
            for number, line in enumerate(lines[:_OBIP_PREAMBLE_LINES], 1):
                match = _OBIP_LICENSE.match(line)
                if match:
                    if match.group(1) != LICENSE_ID:
                        found.append((path, number, match.group(1)))
                    break
            else:
                found.append((path, 0, "no License line"))
    return found


def find_missing(files):
    """files: dict path -> text. Returns [(path, text that is missing)]."""
    missing = []
    for path, wanted in MUST_STAY:
        text = files.get(path)
        if text is None or squeeze(wanted) not in squeeze(text):
            missing.append((path, wanted))
    return missing


def find_returned(paths):
    """paths: the tracked paths. Returns those that must not exist."""
    present = set(paths)
    return [path for path in MUST_NOT_EXIST if path in present]


def tracked_files(root):
    """Yields (path, text or None); None for a link or a binary file."""
    listing = subprocess.run(
        ["git", "-C", root, "ls-files", "-z"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True,
    ).stdout
    for raw in listing.split(b"\0"):
        if not raw:
            continue
        path = raw.decode("utf-8", "surrogateescape")
        full = os.path.join(root, path)
        if not os.path.lexists(full):
            continue                      # deleted in the working tree
        if os.path.islink(full) or not os.path.isfile(full):
            yield path, None
            continue
        with open(full, "rb") as handle:
            data = handle.read()
        if b"\0" in data[:8192]:
            yield path, None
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

    name = AUTHORS_NAME
    holder_cases = [
        ("LICENSE-MIT", "Copyright (c) 2026 " + name + "\n", 1),
        ("NOTICE", "Copyright  (C)\t2026 " + name.upper() + "\n", 1),
        ("docs/x.md", "\u00a9 2026 " + name + "\n", 1),
        ("docs/x.md", "(c) " + name + "\n", 1),
        ("AUTHORS", "Copyright holder: " + name + "\n", 1),
        ("AUTHORS", "Authors: " + name + "\n", 0),
        ("node/Cargo.toml", 'authors = ["' + name + '"]\n', 0),
        ("README.md", HOLDER + " Authors: " + name + ".\n", 0),
        ("docs/x.md", name + " hold no copyright here.\n", 0),
        ("crates/pqcrypto-internals/NOTICE",
         "Copyright (c) 2026 " + name + "\n", 0),
        (SELF, "Copyright (c) 2026 " + name + "\n", 0),
    ]
    for path, text, expected in holder_cases:
        got = len(find_authors_as_holder([(path, text)]))
        assert got == expected, (path, text, got, expected)

    preamble = "# OBIP-9\n\n```\n  OBIP: 9\n  License: %s\n```\n"
    license_cases = [
        ("crates/x/Cargo.toml", 'license = "MIT OR Apache-2.0"\n', 1),
        ("crates/x/Cargo.toml", 'license = "' + LICENSE_ID + '"\n', 0),
        ("crates/x/Cargo.toml", 'license-file = "LICENSE"\n', 0),
        ("crates/pqcrypto-internals/Cargo.toml",
         'license = "MIT OR Apache-2.0"\n', 0),
        ("docs/x.toml", 'license = "MIT"\n', 0),
        ("reference/x.py", "# SPDX-License-Identifier: MIT OR Apache-2.0\n", 1),
        ("reference/x.py", "# SPDX-License-Identifier: " + LICENSE_ID + "\n", 0),
        ("node/src/x.rs", "// SPDX-License-Identifier: MIT\n", 1),
        ("site/x.css", "/* SPDX-License-Identifier: MIT */\n", 1),
        ("docs/x.md", "<!-- SPDX-License-Identifier: BSD-2-Clause -->\n", 1),
        ("docs/x.md", "<!-- SPDX-License-Identifier: " + LICENSE_ID + " -->\n", 0),
        ("docs/x.md", "A file with its own SPDX-License-Identifier: MIT line\n", 0),
        ("crates/pqcrypto-internals/x.c", "// SPDX-License-Identifier: MIT\n", 0),
        ("docs/obip/obip-0009.md", preamble % "BSD-2-Clause", 1),
        ("docs/obip/obip-0009.md", preamble % LICENSE_ID, 0),
        ("docs/obip/obip-0009.md", "# OBIP-9\n\nno preamble\n", 1),
        ("docs/obip/README.md", "License: BSD-2-Clause\n", 0),
        ("docs/obip/obip-0001.md",
         preamble % LICENSE_ID + "\n" * 30 + "  License: <template>\n", 0),
    ]
    for path, text, expected in license_cases:
        got = len(find_other_licenses([(path, text)]))
        assert got == expected, (path, text, got, expected)

    assert find_returned(["README.md", "docs/obip/LICENSE"]) == [
        "docs/obip/LICENSE"]
    assert find_returned(["README.md", "LICENSE"]) == []

    good = {}
    for path, wanted in MUST_STAY:
        good[path] = good.get(path, "") + wanted + "\n"
    assert find_missing(good) == []
    wrapped = dict(good)
    wrapped["README.md"] = (HOLDER + "\nThe node and the crates derive\n"
                            "from the  Bloch node\n")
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
        'authors = ["' + AUTHORS_NAME + '"]\n')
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
        listed = list(tracked_files(root))
    except (OSError, subprocess.CalledProcessError) as error:
        print("check-holder-line: cannot list the tracked files: %s" % error)
        return 2
    files = [(path, text) for path, text in listed if text is not None]
    old = find_old_names(files)
    as_holder = find_authors_as_holder(files)
    licenses = find_other_licenses(files)
    returned = find_returned([path for path, _ in listed])
    missing = find_missing(dict(files))
    for path, number, name in old:
        print('%s:%d: earlier holder name "%s"; the holder line is "%s"'
              % (path, number, name, HOLDER))
    for path, number in as_holder:
        print('%s:%d: "%s" is the name of the authors, not of the copyright '
              'holder; the holder line is "%s"'
              % (path, number, AUTHORS_NAME, HOLDER))
    for path, number, value in licenses:
        print('%s:%d: "%s": this repository\'s own files are %s '
              "(NOTICE lists the excepted paths)"
              % (path, number, value, LICENSE_ID))
    for path in returned:
        print("%s: this file must not come back (NOTICE, \"Earlier "
              "versions\")" % path)
    for path, wanted in missing:
        print('%s: this notice must stay: "%s"' % (path, wanted))
    if old or as_holder or licenses or returned or missing:
        print("check-holder-line: FAILED (%d earlier names, %d authors as "
              "holder, %d other licenses, %d returned files, %d notices "
              "missing). See NOTICE."
              % (len(old), len(as_holder), len(licenses), len(returned),
                 len(missing)))
        return 1
    print("check-holder-line: OK (%d tracked text files)" % len(files))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
