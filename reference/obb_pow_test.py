"""Independent checks of obb_pow.py against facts outside this repository
(the outputs of Kaspa's own kHeavyHash code, Bitcoin Core's chain work) and
its own invariants."""

import hashlib
import unittest

import gnb_difficulty as d
import kheavyhash as kh
import obb_pow as o


class ObbPowTest(unittest.TestCase):
    def test_kaspa_known_answers(self):
        """The proof function is Kaspa's: every output of Kaspa's own code."""
        cases = kh.kaspa_vectors()
        self.assertEqual(len(cases), 32)
        for c in cases:
            self.assertEqual(kh.kheavyhash(c["pre_pow_hash"], c["timestamp"], c["nonce"]), c["pow_hash"])
        self.assertIsNone(kh.kheavyhash(bytes(32), 1, 2))
        self.assertFalse(o.meets_target(None, (1 << 256) - 1))

    def test_header_layout(self):
        c, r = b"\x01" * 32, b"\x02" * 32
        h = o.pow_header(0x20000000, c, r, 0x1122334455667788, 0x207FFFFF, 0x99AABBCCDDEEFF00)
        self.assertEqual(len(h), 88)
        self.assertEqual(h[:4], bytes.fromhex("00000020"))
        self.assertEqual((h[4:36], h[36:68]), (c, r))
        self.assertEqual(h[68:76], bytes.fromhex("8877665544332211"))
        self.assertEqual(h[76:80], bytes.fromhex("ffff7f20"))
        self.assertEqual(h[80:], bytes.fromhex("00ffeeddccbbaa99"))
        self.assertEqual(o.parse_header(h), {"version": 0x20000000, "parents_commitment": c, "merkle_root": r,
                                             "time": 0x1122334455667788, "bits": 0x207FFFFF,
                                             "nonce": 0x99AABBCCDDEEFF00})

    def test_id_pre_pow_and_proof(self):
        c, r = b"\x01" * 32, b"\x02" * 32
        h = o.pow_header(0x20000000, c, r, 1_800_000_000, 0x207FFFFF, 5)
        self.assertEqual(o.header_id(h), hashlib.sha256(hashlib.sha256(h).digest()).digest())
        pre = hashlib.sha256(hashlib.sha256(
            b"OBB-PREPOW-v1" + h[:68] + h[76:80]).digest()).digest()
        self.assertEqual(o.header_pre_pow_hash(h), pre)
        self.assertEqual(o.header_pow_hash(h), kh.kheavyhash(pre, 1_800_000_000, 5))
        self.assertNotEqual(o.header_pow_hash(h), o.header_id(h))
        # Time and nonce are outside the pre-pow hash and inside the id and the proof.
        for other in (o.pow_header(0x20000000, c, r, 1_800_000_001, 0x207FFFFF, 5),
                      o.pow_header(0x20000000, c, r, 1_800_000_000, 0x207FFFFF, 5 + (1 << 32))):
            self.assertEqual(o.header_pre_pow_hash(other), pre)
            self.assertNotEqual(o.header_id(other), o.header_id(h))
            self.assertNotEqual(o.header_pow_hash(other), o.header_pow_hash(h))
        # Every other field is inside it.
        for other in (o.pow_header(0x20002000, c, r, 1_800_000_000, 0x207FFFFF, 5),
                      o.pow_header(0x20000000, r, r, 1_800_000_000, 0x207FFFFF, 5),
                      o.pow_header(0x20000000, c, c, 1_800_000_000, 0x207FFFFF, 5),
                      o.pow_header(0x20000000, c, r, 1_800_000_000, 0x207FFFFE, 5)):
            self.assertNotEqual(o.header_pre_pow_hash(other), pre)

    def test_verdict_is_the_pow_hash_against_the_bits(self):
        base = {"version": o.BLOCK_VERSION, "parents": [b"\x01" * 32], "merkle_root": b"\x02" * 32,
                "timestamp": 1_800_000_000, "bits": o.REGTEST_POW_LIMIT_BITS, "nonce": 0}
        target = d.bits_to_target(o.REGTEST_POW_LIMIT_BITS)
        seen = set()
        for nonce in range(64):
            h = dict(base, nonce=nonce)
            ok = int.from_bytes(o.block_pow_hash(h), "little") <= target
            seen.add(ok)
            self.assertEqual(o.check_header(h, o.REGTEST_POW_LIMIT_BITS), None if ok else "InsufficientWork")
            self.assertEqual(o.verify_header(o.header_bytes(h)), ok)
            self.assertEqual(o.block_id(h), o.sha256d(o.header_bytes(h)))
        self.assertEqual(seen, {True, False})
        # u64 time and nonce are ordinary values (no out-of-range verdicts).
        big = dict(base, timestamp=1 << 40, nonce=o.U64_MAX)
        self.assertIn(o.check_header(big, o.REGTEST_POW_LIMIT_BITS), (None, "InsufficientWork"))
        self.assertEqual(len(o.header_bytes(big)), 88)
        # Check order: version, parents, bits, limit, work.
        self.assertEqual(o.check_header(dict(base, version=1, parents=[b"\x02" * 32, b"\x01" * 32], bits=0),
                                        o.REGTEST_POW_LIMIT_BITS), "Version")
        self.assertEqual(o.check_header(dict(base, parents=[b"\x02" * 32, b"\x01" * 32], bits=0),
                                        o.REGTEST_POW_LIMIT_BITS), "Parents:NotSorted")
        self.assertEqual(o.check_header(dict(base, bits=0), o.REGTEST_POW_LIMIT_BITS), "BitsNotCanonical")
        self.assertEqual(o.check_header(base, o.POW_LIMIT_BITS), "AbovePowLimit")

    def test_work_is_bitcoin_core(self):
        self.assertEqual(o.work_from_bits(0x1D00FFFF), 0x100010001)
        self.assertEqual(o.work(0), 0)
        self.assertEqual(o.work((1 << 256) - 1), 1)
        self.assertEqual(o.work(1), o.U128_MAX)

    def test_comparison_inclusive(self):
        t = d.bits_to_target(0x1D00FFFF)
        self.assertTrue(o.meets_target(t.to_bytes(32, "little"), t))
        self.assertFalse(o.meets_target((t + 1).to_bytes(32, "little"), t))

    def test_launch(self):
        self.assertEqual(o.LAUNCH_HASHRATE_HPS, 10 ** 12)
        self.assertEqual(o.LAUNCH_BITS, 0x1B0961EB)
        self.assertEqual(o.work_from_bits(o.LAUNCH_BITS), 30_000_022_888_137)
        t = o.target_for_hashes(o.LAUNCH_HASHRATE_HPS, 30)
        self.assertGreaterEqual(o.work(t), 3 * 10 ** 13)
        self.assertLess(o.work(t + 1), 3 * 10 ** 13)

    def test_versions(self):
        self.assertTrue(o.version_ok(0x3FFFE000))
        self.assertFalse(o.version_ok(0x20001000))
        self.assertFalse(o.version_ok(0x60000000))

    def test_slow_start_withheld(self):
        full = 107_020_547
        withheld = sum(full - o.slow_start_subsidy(full, h) for h in range(1, o.SLOW_START_BLOCKS))
        self.assertEqual(withheld // 10 ** 8, 3_081)


if __name__ == "__main__":
    unittest.main()
