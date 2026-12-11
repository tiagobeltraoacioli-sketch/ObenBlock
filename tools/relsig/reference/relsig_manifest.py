#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Reference implementation of the relsig manifest, version 1.

An independent second implementation of the canonical manifest form of
`relsig` (tools/relsig/src/manifest.rs, docs/RELEASE-SIGNING.md), written
from the format description, with the Python standard library only. It
exists so the Rust implementation has something to be compared with:

    relsig_manifest.py build --dir <release-dir> --project <p> --release <id>
                             --commit <hex> --created <YYYY-MM-DDTHH:MM:SSZ>
        writes the canonical manifest of the directory to standard output;

    relsig_manifest.py check --dir <release-dir> --manifest <file>
        exits 0 if the file is a canonical manifest and the directory holds
        exactly its artifacts, 1 (with one line on standard error) if not;

    relsig_manifest.py parse --manifest <file> [--manifest <file> ...]
        prints `ok <file>` or `refused <file>: <reason>` for each file and
        exits 0 if every file is a canonical manifest, 1 if not.

It checks no signature: a manifest that passes here is well formed, not
authentic. Use `relsig verify` to accept a release.

Canonical form (ASCII, every line ended by one line feed, nothing else):

    relsig manifest v1
    project: <1..32 of a-z 0-9 -, first and last not ->
    release: <1..128 of A-Z a-z 0-9 . _ -, first a letter or a digit>
    commit: <40 or 64 lowercase hexadecimal characters>
    created: <YYYY-MM-DDTHH:MM:SSZ, a real UTC date from 1970, no leap second>
    artifacts: <N, 1..4096, decimal without leading zero>
    <sha256> <sha3-256> <sha512> <size> <name>          (N lines)
    end

Artifact lines are in strictly ascending byte order of their names. A name is
1..255 bytes, components of A-Z a-z 0-9 . _ + - separated by '/', never '.'
or '..'. Two names that differ only in ASCII letter case, and a name that is
also a directory of another name, are refused.
"""
import argparse
import hashlib
import os
import re
import stat
import sys

HEADER = "relsig manifest v1"
MAX_MANIFEST_BYTES = 4 * 1024 * 1024
MAX_ARTIFACTS = 4096
MAX_NAME_BYTES = 255
MAX_DEPTH = 16

PROJECT = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?\Z")
RELEASE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
COMMIT = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")
CREATED = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})Z\Z")
COMPONENT = re.compile(r"[A-Za-z0-9._+-]+\Z")
DECIMAL = re.compile(r"(?:0|[1-9][0-9]*)\Z")
ARTIFACT = re.compile(r"([0-9a-f]{64}) ([0-9a-f]{64}) ([0-9a-f]{128}) ([0-9]+) ([^ ]+)\Z")


class Refused(Exception):
    """The input is not a canonical manifest, or the directory does not match."""


def check_project(project: str) -> None:
    if not PROJECT.match(project):
        raise Refused(f"bad project {project!r}")


def check_release(release: str) -> None:
    if not RELEASE.match(release):
        raise Refused(f"bad release id {release!r}")


def check_commit(commit: str) -> None:
    if not COMMIT.match(commit):
        raise Refused(f"bad commit {commit!r}")


def check_created(created: str) -> None:
    m = CREATED.match(created)
    if not m:
        raise Refused(f"bad creation time {created!r}")
    year, month, day, hour, minute, second = (int(g) for g in m.groups())
    leap = year % 4 == 0 and (year % 100 != 0 or year % 400 == 0)
    days = {1: 31, 2: 29 if leap else 28, 3: 31, 4: 30, 5: 31, 6: 30, 7: 31, 8: 31, 9: 30, 10: 31, 11: 30, 12: 31}
    if year < 1970 or month not in days or not 1 <= day <= days[month] or hour > 23 or minute > 59 or second > 59:
        raise Refused(f"bad creation time {created!r}")


def check_name(name: str) -> None:
    if not 1 <= len(name.encode()) <= MAX_NAME_BYTES:
        raise Refused(f"bad artifact name length {name!r}")
    for component in name.split("/"):
        if component in (".", "..") or not COMPONENT.match(component):
            raise Refused(f"bad artifact name {name!r}")


def check_name_set(names) -> None:
    """`names` in manifest order: strictly ascending bytes, no case twins, no
    name that is a directory of another."""
    for a, b in zip(names, names[1:]):
        if a.encode() >= b.encode():
            raise Refused(f"artifacts not in strictly ascending order: {a!r}, {b!r}")
    folded = {}
    for name in names:
        other = folded.setdefault(name.lower(), name)
        if other != name:
            raise Refused(f"{other!r} and {name!r} differ only in letter case")
    listed = set(names)
    for name in names:
        parts = name.split("/")
        for i in range(1, len(parts)):
            if "/".join(parts[:i]) in listed:
                raise Refused(f"{'/'.join(parts[:i])!r} is a file and a directory of {name!r}")


def digests(path: str):
    h256, h3, h512, size = hashlib.sha256(), hashlib.sha3_256(), hashlib.sha512(), 0
    with open(path, "rb") as f:
        while True:
            block = f.read(1 << 16)
            if not block:
                break
            size += len(block)
            h256.update(block)
            h3.update(block)
            h512.update(block)
    return h256.hexdigest(), h3.hexdigest(), h512.hexdigest(), size


def scan(root: str) -> dict:
    """Artifact name -> path of every regular file under `root`. Links are not
    followed; anything but regular files and directories is refused."""
    if not os.path.isdir(root):
        raise Refused(f"{root} is not a directory")
    found = {}

    def walk(directory: str, prefix: str, depth: int) -> None:
        for entry in os.listdir(directory):
            name = f"{prefix}/{entry}" if prefix else entry
            check_name(name)
            path = os.path.join(directory, entry)
            mode = os.lstat(path).st_mode
            if stat.S_ISDIR(mode):
                if depth >= MAX_DEPTH:
                    raise Refused(f"{name!r} is nested too deep")
                before = len(found)
                walk(path, name, depth + 1)
                if len(found) == before:
                    raise Refused(f"directory {name!r} holds no file")
            elif stat.S_ISREG(mode):
                if mode & 0o7000:
                    raise Refused(f"{name!r} has a set-id or sticky bit")
                if len(found) >= MAX_ARTIFACTS:
                    raise Refused("too many files")
                found[name] = path
            else:
                raise Refused(f"{name!r} is not a regular file")

    walk(root, "", 1)
    if not found:
        raise Refused(f"{root} holds no file")
    return found


def render(project: str, release: str, commit: str, created: str, artifacts) -> bytes:
    """`artifacts`: (sha256, sha3-256, sha512, size, name) tuples, any order."""
    check_project(project)
    check_release(release)
    check_commit(commit)
    check_created(created)
    artifacts = sorted(artifacts, key=lambda a: a[4].encode())
    if not 1 <= len(artifacts) <= MAX_ARTIFACTS:
        raise Refused("a manifest lists 1 to 4096 artifacts")
    for a in artifacts:
        check_name(a[4])
    check_name_set([a[4] for a in artifacts])
    lines = [HEADER, f"project: {project}", f"release: {release}", f"commit: {commit}", f"created: {created}",
             f"artifacts: {len(artifacts)}"]
    lines += [f"{a[0]} {a[1]} {a[2]} {a[3]} {a[4]}" for a in artifacts]
    lines.append("end")
    out = ("\n".join(lines) + "\n").encode("ascii")
    if len(out) > MAX_MANIFEST_BYTES:
        raise Refused("the manifest is too large")
    return out


def build(directory: str, project: str, release: str, commit: str, created: str) -> bytes:
    return render(project, release, commit, created, [(*digests(path), name) for name, path in scan(directory).items()])


def parse(data: bytes):
    """The fields of a canonical manifest: (project, release, commit, created,
    [(sha256, sha3-256, sha512, size, name), ...]). Raises Refused otherwise."""
    if len(data) > MAX_MANIFEST_BYTES:
        raise Refused("the manifest is too large")
    if any(b != 0x0A and not 0x20 <= b <= 0x7E for b in data):
        raise Refused("a byte is neither printable ASCII nor a line feed")
    if not data.endswith(b"\n"):
        raise Refused("no final line feed")
    lines = data[:-1].decode("ascii").split("\n")
    if len(lines) < 8 or lines[0] != HEADER or lines[-1] != "end":
        raise Refused("not a relsig manifest v1")
    fields = []
    for key, line in zip(("project", "release", "commit", "created", "artifacts"), lines[1:6]):
        if not line.startswith(key + ": "):
            raise Refused(f"expected the {key!r} line, found {line!r}")
        fields.append(line[len(key) + 2:])
    project, release, commit, created, count = fields
    check_project(project)
    check_release(release)
    check_commit(commit)
    check_created(created)
    if not DECIMAL.match(count) or not 1 <= int(count) <= MAX_ARTIFACTS or int(count) != len(lines) - 7:
        raise Refused(f"bad artifact count {count!r}")
    artifacts = []
    for line in lines[6:-1]:
        m = ARTIFACT.match(line)
        if not m or not DECIMAL.match(m.group(4)) or int(m.group(4)) >= 1 << 64:
            raise Refused(f"bad artifact line {line!r}")
        check_name(m.group(5))
        artifacts.append((m.group(1), m.group(2), m.group(3), int(m.group(4)), m.group(5)))
    check_name_set([a[4] for a in artifacts])
    if render(project, release, commit, created, artifacts) != data:
        raise Refused("not in canonical form")
    return project, release, commit, created, artifacts


def check(directory: str, data: bytes) -> None:
    _, _, _, _, artifacts = parse(data)
    on_disk = scan(directory)
    listed = {a[4] for a in artifacts}
    for name in sorted(listed - set(on_disk)):
        raise Refused(f"{name!r} is in the manifest but not in the directory")
    for name in sorted(set(on_disk) - listed):
        raise Refused(f"{name!r} is in the directory but not in the manifest")
    for sha256, sha3, sha512, size, name in artifacts:
        if digests(on_disk[name]) != (sha256, sha3, sha512, size):
            raise Refused(f"{name!r} does not match the manifest")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="command", required=True)
    b = sub.add_parser("build")
    for flag in ("--dir", "--project", "--release", "--commit", "--created"):
        b.add_argument(flag, required=True)
    c = sub.add_parser("check")
    c.add_argument("--dir", required=True)
    c.add_argument("--manifest", required=True)
    p = sub.add_parser("parse")
    p.add_argument("--manifest", required=True, action="append")
    args = ap.parse_args()

    def read(path: str) -> bytes:
        with open(path, "rb") as f:
            return f.read(MAX_MANIFEST_BYTES + 1)

    if args.command == "parse":
        status = 0
        for path in args.manifest:
            try:
                parse(read(path))
                print(f"ok {path}")
            except Refused as e:
                print(f"refused {path}: {e}")
                status = 1
        return status
    try:
        if args.command == "build":
            sys.stdout.buffer.write(build(args.dir, args.project, args.release, args.commit, args.created))
        else:
            check(args.dir, read(args.manifest))
    except Refused as e:
        print(f"relsig_manifest.py: refused: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
