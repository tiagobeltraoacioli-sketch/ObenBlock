"""Recompute reference/obb_job_vectors.json (job fields produced by the node,
node/tests/obb_kheavyhash_mining.rs) from the job fields alone, as a pool
does (reference/obb_job.py): the coinbase txid, the header root, the 88-byte
header, the pre-pow hash a miner receives, and the kHeavyHash verdict of
every listed solution."""

import json
import os
import unittest

import gnb_difficulty as d
import kheavyhash as kh
import obb_job as j
import obb_merkle as om
import obb_pow

HERE = os.path.dirname(os.path.abspath(__file__))


class ObbJobTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(os.path.join(HERE, "obb_job_vectors.json")) as f:
            cls.text = f.read()
        cls.v = json.loads(cls.text)

    def test_constants(self):
        self.assertEqual(self.v["extranonce_bytes"], j.EXTRANONCE_LEN)
        self.assertEqual(self.v["bip320_mask"], obb_pow.BIP320_VERSION_MASK)
        self.assertEqual(bytes.fromhex(self.v["coinbase_tag"]), b"/obb/")
        self.assertEqual(self.v["merkle_root_rule"], j.MERKLE_RULE)

    def test_file_is_what_the_job_fields_derive(self):
        self.assertEqual(self.text, j.render(self.v))
        self.assertEqual(sorted(self.v), ["bip320_mask", "cases", "coinbase_tag", "description",
                                          "extranonce_bytes", "merkle_root_rule"])
        for c in self.v["cases"]:
            self.assertEqual(sorted(c), ["expect", "height", "job", "name", "parents", "shares", "txids"])

    def test_vectors(self):
        self.assertEqual(len(self.v["cases"]), 3)
        for c in self.v["cases"]:
            job, exp = c["job"], c["expect"]
            parents = [bytes.fromhex(p) for p in c["parents"]]
            self.assertIsNone(obb_pow.check_parents(parents), c["name"])
            en = bytes.fromhex(job["extranonce"])
            coinb1 = bytes.fromhex(job["coinb1"])
            # The extranonce sits at the end of the coinbase script_sig, after
            # the 80-byte commitment and the tag.
            self.assertTrue(coinb1.endswith(bytes.fromhex(self.v["coinbase_tag"])), c["name"])
            txid = j.coinbase_txid(coinb1, en, bytes.fromhex(job["coinb2"]))
            self.assertEqual(txid.hex(), exp["coinbase_txid"], c["name"])
            # The branch is Bitcoin's over [coinbase] + txids, and the header
            # root is Bitcoin's root of the block's txids.
            ids = [txid] + [bytes.fromhex(t) for t in c["txids"]]
            self.assertEqual([b.hex() for b in om.merkle_branch(ids)], job["merkle_branch"])
            root, mutated = om.bitcoin_merkle_root(ids)
            self.assertFalse(mutated)
            self.assertEqual(root.hex(), exp["merkle_root"], c["name"])
            h = j.job_header(job, parents, en, job["version"], job["time"], 0)
            self.assertEqual(len(h), 88)
            self.assertEqual(h[36:68].hex(), exp["merkle_root"], c["name"])
            self.assertEqual(h.hex(), exp["header"], c["name"])
            self.assertEqual(obb_pow.sha256d(h).hex(), exp["block_id"], c["name"])
            self.assertEqual(obb_pow.header_pre_pow_hash(h).hex(), exp["pre_pow_hash"], c["name"])
            target = d.bits_to_target(job["bits"])
            self.assertEqual(len(c["shares"]), len(j.SHARE_VERSIONS) * len(j.SHARE_NONCES))
            self.assertTrue(any(s["meets_target"] for s in c["shares"]), c["name"])
            self.assertFalse(all(s["meets_target"] for s in c["shares"]), c["name"])
            self.assertTrue(any(s["nonce"] > 0xFFFF_FFFF for s in c["shares"]))
            for s in c["shares"]:
                self.assertTrue(obb_pow.version_ok(s["version"]), s)
                h = j.job_header(job, parents, en, s["version"], s["time"], s["nonce"])
                self.assertEqual(h.hex(), s["header"])
                self.assertEqual(obb_pow.sha256d(h).hex(), s["block_id"])
                # A miner works from the pre-pow hash, the time and the nonce
                # alone: no header.
                pre = j.job_pre_pow_hash(job, parents, en, s["version"])
                self.assertEqual(pre.hex(), s["pre_pow_hash"])
                self.assertEqual(pre == bytes.fromhex(exp["pre_pow_hash"]), s["version"] == job["version"])
                pow_hash = kh.kheavyhash(pre, s["time"], s["nonce"])
                self.assertEqual(pow_hash.hex(), s["pow_hash"])
                self.assertEqual(int.from_bytes(pow_hash, "little") <= target, s["meets_target"])
                self.assertEqual(obb_pow.verify_header(h), s["meets_target"])
                # The same verdict from the DAG header the node rebuilds on submitblock.
                dag = {"version": s["version"], "parents": parents, "merkle_root": root, "timestamp": s["time"],
                       "bits": job["bits"], "nonce": s["nonce"]}
                self.assertEqual(obb_pow.block_id(dag).hex(), s["block_id"])
                self.assertEqual(obb_pow.check_header(dag, obb_pow.REGTEST_POW_LIMIT_BITS),
                                 None if s["meets_target"] else "InsufficientWork")
            # Another extranonce gives another root and another pre-pow hash
            # (a pool's work units differ).
            other_en = bytes(8) if en != bytes(8) else b"\x01" * 8
            other = j.job_header(job, parents, other_en, job["version"], job["time"], 0)
            self.assertNotEqual(other[36:68].hex(), exp["merkle_root"])
            self.assertNotEqual(j.job_pre_pow_hash(job, parents, other_en, job["version"]).hex(), exp["pre_pow_hash"])


if __name__ == "__main__":
    unittest.main()
