"""Tests of reference/obb_kes_hash.py against the official NIST ACVP vectors.

    python3 reference/obb_kes_hash_test.py -v

The fixture is `crates/gnb-crypto/tests/vectors/acvp-slhdsa-shake256.json`
(ACVP-SLHDSA-SHAKE256-PROVENANCE.md): SLH-DSA-SHAKE-256s and -256f, whose
WOTS+ and XMSS layers use the parameters of the witness key version 2
(n = 32, lg_w = 4). The reference's wots_pkGen and xmss_node must reproduce
every official public key root, its wots_pkFromSig and xmss_pkFromSig every
official verification verdict, and its wots_sign and xmss_sign every XMSS
signature inside the official SLH-DSA signatures, byte for byte.
"""
import hashlib
import json
import unittest
from pathlib import Path

import obb_kes_hash as ref

FIXTURE = Path(__file__).resolve().parent.parent / "crates/gnb-crypto/tests/vectors/acvp-slhdsa-shake256.json"
FIXTURE_SHA256 = "3c4b48250ec69ba31f43dc1a16c64a40c02991bda07c4a3cc3d6ed44b7019b5b"


def fixture() -> dict:
    raw = FIXTURE.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == FIXTURE_SHA256, "the vendored ACVP fixture was edited"
    return json.loads(raw)


class Acvp(unittest.TestCase):
    def test_keygen_roots(self):
        """Algorithm 18 line 3: PK.root = xmss_node(SK.seed, 0, h', PK.seed, ADRS(layer d - 1))."""
        cases = fixture()["keyGen"]
        self.assertEqual(len(cases), 20)
        for c in cases:
            _, d, hp, _, _, _ = ref.SLH_PARAMS[c["parameterSet"]]
            sk_seed, pk_seed, pk = bytes.fromhex(c["skSeed"]), bytes.fromhex(c["pkSeed"]), bytes.fromhex(c["pk"])
            self.assertEqual(pk[:32], pk_seed)
            adrs = ref.Adrs()
            adrs.set_layer_address(d - 1)
            self.assertEqual(ref.xmss_node(sk_seed, 0, hp, pk_seed, adrs), pk[32:], f"tcId {c['tcId']}")

    def test_sigver_verdicts(self):
        cases = fixture()["sigVer"]
        self.assertEqual(len(cases), 14)
        passed = 0
        for c in cases:
            got = ref.slh_verify_internal(c["parameterSet"], bytes.fromhex(c["message"]),
                                          bytes.fromhex(c["signature"]), bytes.fromhex(c["pk"]))
            self.assertEqual(got, c["testPassed"], f"tcId {c['tcId']}: {c['reason']}")
            passed += got
        self.assertEqual(passed, 2)

    def test_siggen_every_xmss_layer(self):
        cases = fixture()["sigGen"]
        self.assertEqual(len(cases), 5)
        layers = 0
        for c in cases:
            name = c["parameterSet"]
            _, d, hp, _, _, _ = ref.SLH_PARAMS[name]
            sk, pk, m, sig = (bytes.fromhex(c[k]) for k in ("sk", "pk", "message", "signature"))
            sk_seed, pk_seed = sk[:32], sk[64:96]
            self.assertEqual(sk[64:], pk)
            node, sig_ht, idx_tree, idx_leaf = ref.slh_split(name, m, sig, pk)
            step = (ref.LEN + hp) * ref.N
            for layer, tree, leaf in ref.ht_layers(name, idx_tree, idx_leaf):
                adrs = ref.Adrs()
                adrs.set_layer_address(layer)
                adrs.set_tree_address(tree)
                official = sig_ht[layer * step:(layer + 1) * step]
                self.assertEqual(ref.xmss_sign(node, sk_seed, leaf, pk_seed, adrs.copy(), hp), official,
                                 f"tcId {c['tcId']} layer {layer}")
                root = ref.xmss_node(sk_seed, 0, hp, pk_seed, adrs.copy())
                self.assertEqual(ref.xmss_pk_from_sig(leaf, official, node, pk_seed, adrs.copy(), hp), root)
                node = root
                layers += 1
            self.assertEqual(node, pk[32:])
        self.assertEqual(layers, 3 * 17 + 2 * 8)


class Construction(unittest.TestCase):
    def test_parameters(self):
        self.assertEqual((ref.N, ref.W, ref.LEN1, ref.LEN2, ref.LEN, ref.WOTS_SIG_LEN), (32, 16, 64, 3, 67, 2144))

    def test_base_2b(self):
        self.assertEqual(ref.base_2b(bytes([0x12, 0x34]), 4, 4), [1, 2, 3, 4])
        self.assertEqual(ref.base_2b(bytes([0xFF, 0x00, 0x80]), 9, 2), [0x1FE, 0x002])

    def test_checksum_extremes(self):
        self.assertEqual(ref.wots_digits(bytes(32))[64:], [0x3, 0xC, 0x0])          # 64 * 15 = 0x3C0
        self.assertEqual(ref.wots_digits(bytes([0xFF]) * 32)[64:], [0, 0, 0])

    def test_epoch_tree_is_the_standard_tree(self):
        """With one SK.seed for every epoch, the epoch-wise construction is
        xmss_node / xmss_sign of FIPS 205 at height d + SLOT_BITS."""
        d = 2
        sk_seed, pk_seed, m = ref.stream("t/sk", 32), ref.stream("t/pk", 32), ref.stream("t/m", 32)
        roots = [ref.epoch_subtree_root(sk_seed, e, pk_seed) for e in range(1 << d)]
        whole = ref.xmss_node(sk_seed, 0, d + ref.SLOT_BITS, pk_seed, ref.tree_adrs())
        self.assertEqual(ref.upper_levels(pk_seed, roots)[-1][0], whole)
        for epoch, slot in ((0, 0), (1, 7), (3, 15)):
            idx = epoch * ref.SLOTS + slot
            self.assertEqual(ref.xmss_sign_epoch(m, sk_seed, epoch, slot, pk_seed, roots),
                             ref.xmss_sign(m, sk_seed, idx, pk_seed, ref.tree_adrs(), d + ref.SLOT_BITS))

    def test_vectors_file_is_current(self):
        path = Path(__file__).with_name("kes_hash_vectors.json")
        self.assertEqual(path.read_text(), json.dumps(ref.vectors(), indent=1) + "\n")

    def test_tags_are_prefix_free(self):
        tags = [ref.DS_STEP, ref.DS_LEAF, ref.DS_XMSS, ref.DS_PKSEED, ref.DS_PK, ref.DS_NODE, ref.DS_ROOT, ref.DS_SIG]
        for a in tags:
            for b in tags:
                self.assertTrue(a == b or not b.startswith(a))
        # What the lattice components sign under this key version starts with
        # none of the prefixes they sign elsewhere.
        for other in (b"GNB-TXSIG-v3", b"GNB-KES-v1/", b"OBB-POCI-v1/", b"OBB-POWIT-v1/"):
            self.assertFalse(ref.DS_SIG.startswith(other) or other.startswith(ref.DS_SIG))

    def test_component_messages_name_the_scheme_and_the_component(self):
        m = bytes(range(32))
        a = ref.component_message(ref.SCHEME_TRIPLE, ref.COMPONENT_MLDSA65, m)
        b = ref.component_message(ref.SCHEME_TRIPLE, ref.COMPONENT_FALCON1024, m)
        self.assertEqual((len(a), len(b)), (48, 48))
        self.assertEqual(a, b"OBB-KES-v2/sig" + bytes([1, 1]) + m)
        self.assertEqual(b, b"OBB-KES-v2/sig" + bytes([1, 2]) + m)
        # Another scheme is another message for the same component and digest.
        self.assertNotEqual(ref.component_message(ref.SCHEME_RESERVED_LEAN, ref.COMPONENT_FALCON1024, m), b)
        # Neither a 32-byte digest (what a version 1 leaf and a legacy
        # transaction signature sign) nor a 47-byte suite-bound message.
        self.assertNotIn(len(a), (32, 47))

    def test_key_byte_carries_version_scheme_and_depth(self):
        self.assertEqual(ref.key_byte(ref.SCHEME_TRIPLE, 12), 0xAC)
        self.assertEqual(ref.key_byte(ref.SCHEME_TRIPLE, 1), 0xA1)
        self.assertEqual(ref.key_byte(ref.SCHEME_TRIPLE, 16), 0xB0)
        seen = {ref.key_byte(s, d) for s in range(4) for d in range(1, 17)}
        self.assertEqual(len(seen), 64)
        self.assertTrue(all(b & 0x80 for b in seen), "never a version 1 depth byte (1..=16)")
        # The scheme enters PK.seed and the root: the same seed under another
        # scheme is another key.
        seed0 = bytes(32)
        self.assertNotEqual(ref.pk_seed_of(ref.CHAIN_OBB_REGTEST, 1, 4, seed0),
                            ref.pk_seed_of(ref.CHAIN_OBB_REGTEST, 2, 4, seed0))
        self.assertNotEqual(ref.key_root(ref.CHAIN_OBB_REGTEST, 1, 4, seed0, seed0, seed0),
                            ref.key_root(ref.CHAIN_OBB_REGTEST, 2, 4, seed0, seed0, seed0))
        # (scheme, d) and (d, scheme) are not confused: two single bytes in a fixed order.
        self.assertNotEqual(ref.key_root(ref.CHAIN_OBB_REGTEST, 1, 2, seed0, seed0, seed0),
                            ref.key_root(ref.CHAIN_OBB_REGTEST, 2, 1, seed0, seed0, seed0))


if __name__ == "__main__":
    unittest.main()
