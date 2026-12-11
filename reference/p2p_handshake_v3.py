"""P2P handshake version 3: independent reference and test-vector generator.

Python standard library only (hashlib, hmac); no Rust code is called. It
implements, from docs/DESIGN-p2p-handshake-v-next.md:

* the wire encoding of the three messages (bincode "standard" configuration
  as that document states it: a u8 is one byte, a fixed array its bytes, a
  byte vector its length - one byte below 251, else 0xFB and a little-endian
  u16 - followed by its bytes; fields in declaration order);
* the transcript hashes th_i, th_r, th_f (SHA3-512 over length-prefixed
  items) and the two signed messages;
* the key schedule (HKDF-SHA-512, RFC 5869);
* the no-downgrade rule on the two lists of offered versions;
* X25519 (RFC 7748 section 5), only to confirm the RFC's test vector that
  the Rust tests use.

The KEMs themselves are not implemented here: ML-KEM-1024 is checked against
NIST's ACVP vectors and HQC-256 against the known-answer file of its
revision (crates/gnb-secret/tests/kem_kat.rs). A transcript hashes public
keys and ciphertexts as opaque byte strings, so the vectors use
deterministic filler of the right lengths: field = SHAKE-256(label)[..len].

    python3 reference/p2p_handshake_v3.py            # self-test + print summary
    python3 reference/p2p_handshake_v3.py --check    # committed JSON is what this file generates
    python3 reference/p2p_handshake_v3.py --write    # regenerate the JSON

The Rust side (node/src/transport/handshake_v3.rs, tests `vectors_*`) must
reproduce every expected value of the JSON from the same inputs.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import sys
from pathlib import Path

VECTOR_FILE = Path(__file__).with_name("p2p_handshake_v3_vectors.json")

# -- constants of handshake version 3 ---------------------------------------

VERSION = 3
SUITE = "X25519+ML-KEM-1024+HQC-256-R4-2023-04-30"
DOMAIN = b"GNB-P2P-PQ-v3 " + SUITE.encode()
LABEL_I2R = b"GNB-P2P-PQ-v3 i->r"
LABEL_R2I = b"GNB-P2P-PQ-v3 r->i"
CONTEXT_RESPONDER = b"GNB-P2P-PQ-v3 responder signature\x00"
CONTEXT_INITIATOR = b"GNB-P2P-PQ-v3 initiator signature\x00"

MLKEM1024_PK = 1568          # FIPS 203, table 3
MLKEM1024_CT = 1568
MLKEM1024_SS = 32
HQC256_PK = 7245             # revision hqc-submission_2023-04-30: seed (40) || s (7,205); PQClean api.h
HQC256_CT = 14421            # same revision: u (7,205) || v (7,200) || salt (16)
HQC256_SS = 64
X25519 = 32
ED25519_PK_PROTOBUF = 36     # 08 01 12 20 || 32 bytes
ED25519_SIG = 64
PQ_PK = 4 + 1952 + 1793      # envelope || ML-DSA-65 || Falcon-1024
PQ_SIG_MAX = 4 + 3309 + 1462
NONCE = 32
MAX_OFFERED = 8
V2_HANDSHAKE_FRAME_CAP = 32 * 1024


# -- encoding ---------------------------------------------------------------

def enc_vec(b: bytes) -> bytes:
    n = len(b)
    if n < 251:
        return bytes([n]) + b
    assert n <= 0xFFFF
    return b"\xfb" + n.to_bytes(2, "little") + b


def encode_init(m: dict) -> bytes:
    assert len(m["x25519_pk"]) == X25519 and len(m["nonce"]) == NONCE
    return (bytes([m["version"]]) + enc_vec(m["offered"]) + enc_vec(m["mlkem_pk"]) + enc_vec(m["hqc_pk"])
            + m["x25519_pk"] + enc_vec(m["ed_pk"]) + enc_vec(m["pq_pk"]) + m["nonce"])


def encode_resp(m: dict) -> bytes:
    assert len(m["x25519_pk"]) == X25519 and len(m["nonce"]) == NONCE
    return (bytes([m["version"]]) + enc_vec(m["offered"]) + enc_vec(m["mlkem_ct"]) + enc_vec(m["hqc_ct"])
            + m["x25519_pk"] + enc_vec(m["ed_pk"]) + enc_vec(m["pq_pk"]) + m["nonce"]
            + enc_vec(m["ed_sig"]) + enc_vec(m["pq_sig"]))


def encode_finish(m: dict) -> bytes:
    return enc_vec(m["ed_sig"]) + enc_vec(m["pq_sig"])


def vec_size(n: int) -> int:
    return (1 if n < 251 else 3) + n


INIT_MAX = (1 + vec_size(MAX_OFFERED) + vec_size(MLKEM1024_PK) + vec_size(HQC256_PK) + X25519
            + vec_size(ED25519_PK_PROTOBUF) + vec_size(PQ_PK) + NONCE)
RESP_MAX = (1 + vec_size(MAX_OFFERED) + vec_size(MLKEM1024_CT) + vec_size(HQC256_CT) + X25519
            + vec_size(ED25519_PK_PROTOBUF) + vec_size(PQ_PK) + NONCE
            + vec_size(ED25519_SIG) + vec_size(PQ_SIG_MAX))
FINISH_MAX = vec_size(ED25519_SIG) + vec_size(PQ_SIG_MAX)


# -- transcript -------------------------------------------------------------

def transcript(label: bytes, items: list[bytes]) -> bytes:
    h = hashlib.sha3_512()
    for item in [DOMAIN, label] + items:
        h.update(len(item).to_bytes(8, "little"))
        h.update(item)
    return h.digest()


def th_init(protocol_id: str, m: dict) -> bytes:
    return transcript(b"init", [protocol_id.encode(), bytes([m["version"]]), m["offered"], m["mlkem_pk"],
                                m["hqc_pk"], m["x25519_pk"], m["ed_pk"], m["pq_pk"], m["nonce"]])


def th_resp(th_i: bytes, m: dict) -> bytes:
    return transcript(b"resp", [th_i, bytes([m["version"]]), m["offered"], m["mlkem_ct"], m["hqc_ct"],
                                m["x25519_pk"], m["ed_pk"], m["pq_pk"], m["nonce"]])


def th_finish(th_r: bytes) -> bytes:
    return transcript(b"finish", [th_r])


# -- key schedule (RFC 5869 with HMAC-SHA-512) ------------------------------

def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt, ikm, hashlib.sha512).digest()


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    out, block, counter = b"", b"", 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha512).digest()
        out += block
        counter += 1
    return out[:length]


def session_keys(ss_mlkem: bytes, ss_x25519: bytes, ss_hqc: bytes, th_r: bytes) -> tuple[bytes, bytes]:
    assert (len(ss_mlkem), len(ss_x25519), len(ss_hqc), len(th_r)) == (MLKEM1024_SS, X25519, HQC256_SS, 64)
    prk = hkdf_extract(th_r, ss_mlkem + ss_x25519 + ss_hqc)
    return hkdf_expand(prk, LABEL_I2R, 32), hkdf_expand(prk, LABEL_R2I, 32)


# -- versions ---------------------------------------------------------------

def offered_is_canonical(lst: bytes) -> bool:
    return 1 <= len(lst) <= MAX_OFFERED and all(lst[i] > lst[i + 1] for i in range(len(lst) - 1))


def check_versions(own: bytes, peer: bytes, running: int) -> str:
    """'ok', 'bad-list', or 'downgrade:<highest common version>'."""
    if not offered_is_canonical(peer) or running not in peer or running not in own:
        return "bad-list"
    common = [v for v in own if v in peer]
    best = max(common)
    return "ok" if best == running else f"downgrade:{best}"


# -- X25519 (RFC 7748, section 5) -------------------------------------------

P25519 = 2**255 - 19


def x25519(k: bytes, u: bytes) -> bytes:
    kk = bytearray(k)
    kk[0] &= 248
    kk[31] &= 127
    kk[31] |= 64
    scalar = int.from_bytes(kk, "little")
    x1 = int.from_bytes(u, "little") & ((1 << 255) - 1)
    x2, z2, x3, z3, swap = 1, 0, x1, 1, 0
    for t in reversed(range(255)):
        kt = (scalar >> t) & 1
        swap ^= kt
        if swap:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = kt
        a, b = (x2 + z2) % P25519, (x2 - z2) % P25519
        aa, bb = a * a % P25519, b * b % P25519
        e = (aa - bb) % P25519
        c, d = (x3 + z3) % P25519, (x3 - z3) % P25519
        da, cb = d * a % P25519, c * b % P25519
        x3 = (da + cb) ** 2 % P25519
        z3 = x1 * (da - cb) ** 2 % P25519
        x2 = aa * bb % P25519
        z2 = e * (aa + 121665 * e) % P25519
    if swap:
        x2, x3, z2, z3 = x3, x2, z3, z2
    return (x2 * pow(z2, P25519 - 2, P25519) % P25519).to_bytes(32, "little")


RFC7748 = {
    "source": "RFC 7748, section 6.1",
    "alice_private": "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
    "alice_public": "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
    "bob_private": "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
    "bob_public": "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f",
    "shared_secret": "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742",
}

# The points of small order on Curve25519 and their non-canonical encodings
# below 2^255 (the list libsodium refuses): X25519 with any scalar gives the
# all-zero output for each (asserted in the self-test), and the handshake
# refuses that output.
X25519_LOW_ORDER = [
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0100000000000000000000000000000000000000000000000000000000000000",
    "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
    "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
]


# -- vectors ----------------------------------------------------------------

def filler(case: int, field: str, length: int) -> bytes:
    return hashlib.shake_256(f"GNB-P2P-PQ-v3 test vector {case}/{field}".encode()).digest(length)


def ed_pk(case: int, who: str) -> bytes:
    return bytes.fromhex("08011220") + filler(case, f"{who}.ed_pk", 32)


def pq_pk(case: int, who: str) -> bytes:
    return bytes.fromhex("b10c0100") + filler(case, f"{who}.pq_pk", PQ_PK - 4)


CASES = [
    # (name, protocol id, offered by initiator, offered by responder, responder pq_sig length, finish pq_sig length)
    ("GnB, both sides offer versions 3 and 2", "/gnb/pq/3.0.0", bytes([3, 2]), bytes([3, 2]), 4747, 4739),
    ("ObenBlock, initiator requires version 3", "/obenblock/pq/3.0.0", bytes([3]), bytes([3, 2]), 4740, 4775),
    ("ObenBlock regtest, longest lists and signatures", "/obenblock-regtest/pq/3.0.0",
     bytes([9, 8, 7, 6, 5, 4, 3, 2]), bytes([10, 9, 8, 7, 6, 5, 4, 3]), PQ_SIG_MAX, PQ_SIG_MAX),
]


def build_case(n: int, name: str, protocol_id: str, off_i: bytes, off_r: bytes, sig_r: int, sig_f: int) -> dict:
    init = {
        "version": VERSION, "offered": off_i,
        "mlkem_pk": filler(n, "init.mlkem_pk", MLKEM1024_PK), "hqc_pk": filler(n, "init.hqc_pk", HQC256_PK),
        "x25519_pk": filler(n, "init.x25519_pk", X25519), "ed_pk": ed_pk(n, "init"), "pq_pk": pq_pk(n, "init"),
        "nonce": filler(n, "init.nonce", NONCE),
    }
    resp = {
        "version": VERSION, "offered": off_r,
        "mlkem_ct": filler(n, "resp.mlkem_ct", MLKEM1024_CT), "hqc_ct": filler(n, "resp.hqc_ct", HQC256_CT),
        "x25519_pk": filler(n, "resp.x25519_pk", X25519), "ed_pk": ed_pk(n, "resp"), "pq_pk": pq_pk(n, "resp"),
        "nonce": filler(n, "resp.nonce", NONCE),
        "ed_sig": filler(n, "resp.ed_sig", ED25519_SIG), "pq_sig": filler(n, "resp.pq_sig", sig_r),
    }
    fin = {"ed_sig": filler(n, "finish.ed_sig", ED25519_SIG), "pq_sig": filler(n, "finish.pq_sig", sig_f)}
    ss_m, ss_x, ss_h = filler(n, "ss_mlkem", MLKEM1024_SS), filler(n, "ss_x25519", X25519), filler(n, "ss_hqc", HQC256_SS)
    th_i = th_init(protocol_id, init)
    th_r = th_resp(th_i, resp)
    th_f = th_finish(th_r)
    k_i2r, k_r2i = session_keys(ss_m, ss_x, ss_h, th_r)
    bodies = {"init": encode_init(init), "resp": encode_resp(resp), "finish": encode_finish(fin)}
    assert len(bodies["init"]) <= INIT_MAX and len(bodies["resp"]) <= RESP_MAX and len(bodies["finish"]) <= FINISH_MAX
    return {
        "case": n, "name": name, "protocol_id": protocol_id,
        "offered_initiator": off_i.hex(), "offered_responder": off_r.hex(),
        "responder_pq_sig_len": sig_r, "finish_pq_sig_len": sig_f,
        "expected": {
            "init_body_len": len(bodies["init"]), "init_body_sha3_256": hashlib.sha3_256(bodies["init"]).hexdigest(),
            "init_body_prefix": bodies["init"][:8].hex(),
            "resp_body_len": len(bodies["resp"]), "resp_body_sha3_256": hashlib.sha3_256(bodies["resp"]).hexdigest(),
            "finish_body_len": len(bodies["finish"]), "finish_body_sha3_256": hashlib.sha3_256(bodies["finish"]).hexdigest(),
            "th_i": th_i.hex(), "th_r": th_r.hex(), "th_f": th_f.hex(),
            "responder_signed_message": (CONTEXT_RESPONDER + th_r).hex(),
            "initiator_signed_message": (CONTEXT_INITIATOR + th_f).hex(),
            "ikm_sha3_256": hashlib.sha3_256(ss_m + ss_x + ss_h).hexdigest(),
            "k_i2r": k_i2r.hex(), "k_r2i": k_r2i.hex(),
        },
    }


VERSION_RULE_CASES = [
    # (own, peer, running)
    ([3, 2], [3, 2], 3), ([3], [3, 2], 3), ([3, 2], [3], 3), ([3], [3], 3),
    # A later version 4 on both sides while version 3 runs: refused.
    ([4, 3, 2], [4, 3, 2], 3), ([4, 3], [4, 3, 2], 3), ([4, 3, 2], [4, 3], 3),
    # Version 4 on one side only: version 3 is the honest outcome.
    ([4, 3, 2], [3, 2], 3), ([3, 2], [4, 3, 2], 3), ([3], [9, 8, 7, 6, 5, 4, 3, 2], 3),
    # Version 2 running between two lists that both hold 3 (the rule itself; version 2 carries no list).
    ([3, 2], [3, 2], 2), ([3, 2], [2], 2), ([2], [3, 2], 2),
    # Malformed lists from the peer.
    ([3, 2], [], 3), ([3, 2], [2, 3], 3), ([3, 2], [3, 3], 3), ([3, 2], [3, 2, 2], 3),
    ([3, 2], [10, 9, 8, 7, 6, 5, 4, 3, 2], 3), ([3, 2], [2], 3), ([3, 2], [4], 3), ([3, 2], [4, 2], 3),
    # The running version is not one this side offers.
    ([2], [3, 2], 3),
]


def generate() -> dict:
    return {
        "description": "P2P handshake version 3 test vectors; generated by reference/p2p_handshake_v3.py "
                       "(Python standard library only). Inputs: field = SHAKE-256('GNB-P2P-PQ-v3 test vector "
                       "<case>/<field>')[..len]; ed_pk = 08011220 || 32 filler bytes; pq_pk = b10c0100 || filler.",
        "version": VERSION, "suite": SUITE,
        "domain": DOMAIN.decode(), "label_i2r": LABEL_I2R.decode(), "label_r2i": LABEL_R2I.decode(),
        "context_responder_hex": CONTEXT_RESPONDER.hex(), "context_initiator_hex": CONTEXT_INITIATOR.hex(),
        "sizes": {
            "mlkem1024_public_key": MLKEM1024_PK, "mlkem1024_ciphertext": MLKEM1024_CT, "mlkem1024_shared_secret": MLKEM1024_SS,
            "hqc256_public_key": HQC256_PK, "hqc256_ciphertext": HQC256_CT, "hqc256_shared_secret": HQC256_SS,
            "ed25519_public_key_protobuf": ED25519_PK_PROTOBUF, "ed25519_signature": ED25519_SIG,
            "pq_public_key": PQ_PK, "pq_signature_max": PQ_SIG_MAX,
            "init_body_max": INIT_MAX, "resp_body_max": RESP_MAX, "finish_body_max": FINISH_MAX,
            "v2_handshake_frame_cap": V2_HANDSHAKE_FRAME_CAP,
        },
        "cases": [build_case(n, *c) for n, c in enumerate(CASES, start=1)],
        "version_rule": [
            {"own": bytes(o).hex(), "peer": bytes(p).hex(), "running": r, "result": check_versions(bytes(o), bytes(p), r)}
            for o, p, r in VERSION_RULE_CASES
        ],
        "x25519_rfc7748": RFC7748,
        "x25519_low_order_points": X25519_LOW_ORDER,
    }


def self_test() -> None:
    # RFC 5869 has no SHA-512 vectors; this implementation is checked against its SHA-256 test case 1
    # with the hash swapped back, then used with SHA-512.
    def hkdf256(salt, ikm, info, n):
        prk = hmac.new(salt, ikm, hashlib.sha256).digest()
        out, block, counter = b"", b"", 1
        while len(out) < n:
            block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
            out += block
            counter += 1
        return prk, out[:n]
    prk, okm = hkdf256(bytes.fromhex("000102030405060708090a0b0c"), bytes([0x0b] * 22),
                       bytes.fromhex("f0f1f2f3f4f5f6f7f8f9"), 42)
    assert prk.hex() == "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
    assert okm.hex() == ("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
                         "34007208d5b887185865")
    # RFC 7748 section 6.1.
    a, b = bytes.fromhex(RFC7748["alice_private"]), bytes.fromhex(RFC7748["bob_private"])
    base = (9).to_bytes(32, "little")
    assert x25519(a, base).hex() == RFC7748["alice_public"]
    assert x25519(b, base).hex() == RFC7748["bob_public"]
    assert x25519(a, bytes.fromhex(RFC7748["bob_public"])).hex() == RFC7748["shared_secret"]
    assert x25519(b, bytes.fromhex(RFC7748["alice_public"])).hex() == RFC7748["shared_secret"]
    # Every low-order point gives the all-zero output, whatever the scalar (what the handshake refuses).
    for point in X25519_LOW_ORDER:
        for scalar in (a, b, hashlib.sha3_256(b"any scalar").digest()):
            assert x25519(scalar, bytes.fromhex(point)) == bytes(32), point
    assert x25519(a, bytes.fromhex(RFC7748["bob_public"])) != bytes(32)
    # Sizes stated in the design document.
    assert (INIT_MAX, RESP_MAX, FINISH_MAX) == (12682, 24701, 4843), (INIT_MAX, RESP_MAX, FINISH_MAX)
    assert RESP_MAX <= V2_HANDSHAKE_FRAME_CAP
    assert len(DOMAIN) == 54 and len(CONTEXT_RESPONDER) == 34 and len(CONTEXT_INITIATOR) == 34
    # Length prefixes: no field can shift into its neighbour.
    m = {"version": 3, "offered": b"\x03\x02", "mlkem_pk": b"AAAA", "hqc_pk": b"BBBB", "x25519_pk": bytes(32),
         "ed_pk": b"C", "pq_pk": b"D", "nonce": bytes(32)}
    shifted = dict(m, mlkem_pk=b"AAAAB", hqc_pk=b"BBB")  # same concatenation, another split
    assert m["mlkem_pk"] + m["hqc_pk"] == shifted["mlkem_pk"] + shifted["hqc_pk"]
    assert th_init("/x", m) != th_init("/x", shifted)
    assert th_init("/x", m) != th_init("/y", m)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--check", action="store_true", help="fail unless the committed JSON is what this file generates")
    ap.add_argument("--write", action="store_true", help="write the JSON")
    args = ap.parse_args()
    self_test()
    text = json.dumps(generate(), indent=1, sort_keys=False) + "\n"
    if args.write:
        VECTOR_FILE.write_text(text)
        print(f"wrote {VECTOR_FILE.name} ({len(text)} bytes)")
        return 0
    if args.check:
        if VECTOR_FILE.read_text() != text:
            print(f"{VECTOR_FILE.name} differs from what this script generates", file=sys.stderr)
            return 1
        print(f"{VECTOR_FILE.name}: up to date")
        return 0
    data = json.loads(text)
    print("self-test passed; sizes:", data["sizes"])
    for c in data["cases"]:
        print(c["case"], c["name"], "k_i2r", c["expected"]["k_i2r"][:16], "...")
    return 0


if __name__ == "__main__":
    sys.exit(main())
