#!/usr/bin/env python3
"""Wall-clock timings of the relsig commands, for docs/RELEASE-SIGNING.md.

    python3 tools/relsig/tests/timing.py <relsig binary> [runs]

Every key is a throwaway made in a temporary directory that is removed at
the end. The verification timing uses the committed release vector
(tests/vectors/release-v1: a 2-of-3 key set, two signatures, four small
files); the hashing rate is measured on a 256 MiB file written here.
"""
import os
import platform
import statistics
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
VECTOR = os.path.join(HERE, "vectors", "release-v1")
BIG_MIB = 256


def machine():
    if sys.platform == "darwin":
        def ctl(name):
            return subprocess.run(["sysctl", "-n", name], capture_output=True, text=True).stdout.strip()
        return "%s, %s logical CPUs, %d GiB RAM, macOS %s" % (
            ctl("machdep.cpu.brand_string"), ctl("hw.logicalcpu"), int(ctl("hw.memsize")) // 2**30, platform.mac_ver()[0])
    return "%s, %s logical CPUs, %s" % (platform.processor() or platform.machine(), os.cpu_count(), platform.platform())


def timed(argv):
    start = time.perf_counter()
    p = subprocess.run(argv, capture_output=True, text=True, stdin=subprocess.DEVNULL)
    elapsed = time.perf_counter() - start
    if p.returncode != 0:
        sys.exit("FAILED (%d): %s\n%s" % (p.returncode, " ".join(argv), p.stderr))
    return elapsed


def row(name, samples):
    print("%-58s median %8.3f s   min %8.3f s   max %8.3f s   (%d runs)" % (
        name, statistics.median(samples), min(samples), max(samples), len(samples)))


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    relsig = os.path.abspath(sys.argv[1])
    runs = int(sys.argv[2]) if len(sys.argv) > 2 else 5
    version = subprocess.run([relsig, "version"], capture_output=True, text=True).stdout.strip()
    print("machine: " + machine())
    print("binary:  %s (%s)" % (relsig, version))
    with tempfile.TemporaryDirectory() as tmp:
        password = os.path.join(tmp, "password")
        fd = os.open(password, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.write(fd, b"a throwaway timing password\n")
        os.close(fd)
        keys = [os.path.join(tmp, "key%d" % i) for i in range(runs)]
        row("keygen (key generation + Argon2id 256 MiB, twice)",
            [timed([relsig, "keygen", "--out", k, "--password-file", password]) for k in keys])
        manifest = os.path.join(VECTOR, "manifest")
        row("sign --dir (Argon2id + signature + self-verification)",
            [timed([relsig, "sign", "--key", keys[i], "--manifest", manifest, "--dir", os.path.join(VECTOR, "artifacts"),
                    "--out", os.path.join(tmp, "sig%d" % i), "--password-file", password]) for i in range(runs)])
        verify = [relsig, "verify", "--keyset", os.path.join(VECTOR, "keyset"), "--dir", os.path.join(VECTOR, "artifacts"),
                  "--manifest", manifest, "--minisig", os.path.join(VECTOR, "manifest.minisig"),
                  "--sig", os.path.join(VECTOR, "vector-a.slhsig"), "--sig", os.path.join(VECTOR, "vector-b.slhsig"),
                  "--release", "v1.0.0-vector"]
        row("verify (2 of 3, two signatures, four small files)", [timed(verify) for _ in range(max(runs, 20))])
        big = os.path.join(tmp, "big")
        os.mkdir(big)
        block = os.urandom(1 << 20)
        with open(os.path.join(big, "release.tar.gz"), "wb") as fh:
            for _ in range(BIG_MIB):
                fh.write(block)
        samples = [timed([relsig, "manifest", "--dir", big, "--project", "timing", "--release", "t%d" % i,
                          "--commit", "0" * 40, "--created", "2026-12-10T00:00:00Z",
                          "--out", os.path.join(tmp, "manifest%d" % i)]) for i in range(runs)]
        row("manifest of one %d MiB file (three digests)" % BIG_MIB, samples)
        print("hashing rate: %.0f MiB/s (SHA-256 + SHA3-256 + SHA-512 in one pass)" % (BIG_MIB / statistics.median(samples)))


if __name__ == "__main__":
    main()
