"""Contract tests for the 256-bit destination reference (obb_address256.py)."""
import hashlib
import unittest

import address_v2 as v2
import obb_address as o
import obb_address256 as a
import obb_address256_vectors as v

H = bytes(range(32))


class ObbAddress256Tests(unittest.TestCase):
    def test_layout(self):
        s = a.encode("mainnet", H)
        self.assertEqual(len(s), 64)
        self.assertTrue(s.startswith("obb1rq"))
        t = a.encode("testnet", H)
        self.assertEqual(len(t), 65)
        self.assertTrue(t.startswith("tobb1rq"))
        hrp, words = v2._decode_words(s)
        self.assertEqual((hrp, words[:2], len(words)), ("obb", [3, 0], 54))
        self.assertEqual(v2._words_hash(words[2:]), H)
        self.assertEqual(a.script(H), b"\x04" + H)
        self.assertEqual(a.decode(s, "obenblock"), ("mainnet", H))
        self.assertEqual(a.decode(s.upper(), "obenblock"), ("mainnet", H))
        self.assertEqual(a.destination(t, "obenblock"), ("testnet", a.KIND, b"\x04" + H))
        self.assertEqual(a.normalize(s.upper(), "obenblock"), s)

    def test_golden_strings(self):
        # Pinned in crates/gnb-crypto/tests/obb_address256_vectors.rs too.
        self.assertEqual(a.encode("mainnet", bytes(32)),
                         "obb1rqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq2apdq3")

    def test_one_script_for_both_encodings_of_a_hybrid_key(self):
        raw = hashlib.shake_256(b"k").digest(a.RAW_HYBRID_PK_LEN)
        enveloped = b"\xb1\x0c\x01\x00" + raw
        self.assertEqual(a.hash_public_key(raw), hashlib.sha3_256(enveloped).digest())
        self.assertEqual(a.hash_public_key(enveloped), hashlib.sha3_256(enveloped).digest())
        # The legacy script of the enveloped key is the first 20 bytes of the
        # same hash; the legacy script of the raw key is unrelated.
        self.assertEqual(hashlib.sha3_256(enveloped).digest()[:20], a.hash_public_key(raw)[:20])
        self.assertNotEqual(hashlib.sha3_256(raw).digest()[:20], a.hash_public_key(raw)[:20])
        for bad in (b"", b"\xb1\x0c\x01", bytes(1829)):
            with self.assertRaises(a.AddressError):
                a.hash_public_key(bad)

    def test_gnb_family_has_no_version_3(self):
        s = a.encode("mainnet", H)
        self.assertFalse(a.is_candidate(s, "gnb"))
        with self.assertRaises(a.AddressError):
            a.decode(s, "gnb")
        with self.assertRaises(a.AddressError):
            a.destination(s, "gnb")
        self.assertEqual(a.normalize(s, "gnb"), s)

    def test_the_older_reference_does_not_read_version_3(self):
        s = a.encode("mainnet", H)
        for family in ("gnb", "obenblock"):
            with self.assertRaises((o.AddressError, v2.AddressError)):
                o.decode(s, family)
        with self.assertRaises(v2.AddressError):
            v2.decode(s)

    def test_no_string_is_two_forms(self):
        policy = o.render("obenblock", "mainnet", "policy", H, "v2")
        self.assertEqual(a.destination(policy, "obenblock"), ("mainnet", "policy", b"\x02" + H))
        with self.assertRaises(a.AddressError):
            a.decode(policy, "obenblock")
        # Version 3 with the policy kind, and version 2 single-key with 32
        # bytes: neither exists.
        for words in ([3, 1] + v2._hash_words(H), [2, 0] + v2._hash_words(H), [3, 0] + v2._hash_words(H[:20])):
            with self.assertRaises(a.AddressError):
                a.destination(v2._encode_words("obb", words), "obenblock")

    def test_vector_file_is_current(self):
        with open(v.VECTOR_FILE, "rb") as f:
            self.assertEqual(f.read(), v.serialized())


if __name__ == "__main__":
    unittest.main()
