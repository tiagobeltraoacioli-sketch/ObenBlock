"""ObenBlock witness key version 2 (ML-DSA-65 AND Falcon-1024 AND hash-based) -- executable reference.

docs/DESIGN-powit-kes-hash.md. Written from the text of FIPS 205 (Stateless
Hash-Based Digital Signature Standard, August 2024) with hashlib only:

  * section 4.1  toInt, toByte, base_2b (Algorithms 2, 3, 4)
  * section 4.2  the 32-byte address ADRS and its member functions (Table 1)
  * section 5    WOTS+: chain, wots_pkGen, wots_sign, wots_pkFromSig
                 (Algorithms 5, 6, 7, 8)
  * section 6    XMSS: xmss_node, xmss_sign, xmss_pkFromSig (Algorithms 9, 10, 11)
  * section 11.1 the SHAKE256 instantiation of PRF, F, H and T_l

with the WOTS+ parameters of the SLH-DSA-SHAKE-256s/256f parameter sets
(Table 2): n = 32, lg_w = 4, so w = 16, len_1 = 64, len_2 = 3, len = 67.

The second half of the file is the ObenBlock construction on top of it: the
forward-secure seed chain, the per-epoch one-time keys, the tree of the
per-epoch hybrid ML-DSA-65 || Falcon-1024 leaf keys, the scheme identifier,
the key commitment, the duty -> one-time leaf mapping, the messages the two
lattice components sign and the signature layout. The lattice signatures
themselves are not computed here (this file has no lattice code and Falcon
signing is randomized): the reference fixes every byte around them.

`crates/gnb-crypto/src/core/hashsig.rs` and
`crates/gnb-crypto/src/core/kes_hash.rs` must reproduce
`kes_hash_vectors.json` exactly (`crates/gnb-crypto/tests/kes_hash_vectors.rs`).

    python3 reference/obb_kes_hash.py            # regenerate kes_hash_vectors.json
    python3 reference/obb_kes_hash.py --check    # CI: the file is what this generates
    python3 reference/obb_kes_hash_test.py -v    # the reference's own tests (NIST ACVP)

Sections 7 to 9 of FIPS 205 (hypertree, FORS, SLH-DSA verification) appear at
the end for one purpose only: checking this file's WOTS+ and XMSS against
the official NIST ACVP vectors of SLH-DSA-SHAKE-256s and SLH-DSA-SHAKE-256f,
which use the same n and lg_w. ObenBlock does not use them.
"""
import hashlib
import json
import sys
from pathlib import Path

# ── FIPS 205 section 4.1 ─────────────────────────────────────────────────────


def to_int(x: bytes) -> int:
    """Algorithm 2: big-endian byte string to integer."""
    total = 0
    for b in x:
        total = 256 * total + b
    return total


def to_byte(x: int, n: int) -> bytes:
    """Algorithm 3: integer to an n-byte big-endian string."""
    out = bytearray(n)
    total = x
    for i in range(n):
        out[n - 1 - i] = total % 256
        total >>= 8
    return bytes(out)


def base_2b(x: bytes, b: int, out_len: int) -> list:
    """Algorithm 4: the first out_len base-2^b digits of x."""
    i, bits, total, out = 0, 0, 0, []
    for _ in range(out_len):
        while bits < b:
            total = (total << 8) + x[i]
            i += 1
            bits += 8
        bits -= b
        out.append((total >> bits) % (1 << b))
    return out


# ── FIPS 205 section 4.2: ADRS ───────────────────────────────────────────────

WOTS_HASH, WOTS_PK, TREE, FORS_TREE, FORS_ROOTS, WOTS_PRF, FORS_PRF = range(7)


class Adrs:
    """The 32-byte address: layer (4) | tree (12) | type (4) | three 4-byte words.

    Word offsets (Table 1): key pair address 20, chain address / tree height
    24, hash address / tree index 28. All integers big-endian.
    """

    def __init__(self, raw: bytes = bytes(32)):
        assert len(raw) == 32
        self.b = bytearray(raw)

    def copy(self) -> "Adrs":
        return Adrs(bytes(self.b))

    def set_layer_address(self, layer: int):
        self.b[0:4] = to_byte(layer, 4)

    def set_tree_address(self, tree: int):
        self.b[4:16] = to_byte(tree, 12)

    def set_type_and_clear(self, kind: int):
        self.b[16:20] = to_byte(kind, 4)
        self.b[20:32] = bytes(12)

    def set_key_pair_address(self, i: int):
        self.b[20:24] = to_byte(i, 4)

    def get_key_pair_address(self) -> int:
        return to_int(self.b[20:24])

    def set_chain_address(self, i: int):
        self.b[24:28] = to_byte(i, 4)

    set_tree_height = set_chain_address

    def set_hash_address(self, i: int):
        self.b[28:32] = to_byte(i, 4)

    set_tree_index = set_hash_address

    def get_tree_index(self) -> int:
        return to_int(self.b[28:32])

    def bytes(self) -> bytes:
        return bytes(self.b)


# ── FIPS 205 section 11.1: SHAKE256, n = 32 ──────────────────────────────────

N = 32
LG_W = 4
W = 1 << LG_W
LEN1 = (8 * N + LG_W - 1) // LG_W        # 64
LEN2 = 3                                 # floor(log2(len1 * (w - 1)) / lg_w) + 1
LEN = LEN1 + LEN2                        # 67
WOTS_SIG_LEN = LEN * N                   # 2144

assert LEN1 == 64 and LEN2 == (LEN1 * (W - 1)).bit_length() // LG_W + (0 if (LEN1 * (W - 1)).bit_length() % LG_W == 0 else 1)


def shake256(data: bytes, out_len: int) -> bytes:
    return hashlib.shake_256(data).digest(out_len)


def prf(pk_seed: bytes, sk_seed: bytes, adrs: Adrs) -> bytes:
    return shake256(pk_seed + adrs.bytes() + sk_seed, N)


def f(pk_seed: bytes, adrs: Adrs, m1: bytes) -> bytes:
    return shake256(pk_seed + adrs.bytes() + m1, N)


def h(pk_seed: bytes, adrs: Adrs, m2: bytes) -> bytes:
    return shake256(pk_seed + adrs.bytes() + m2, N)


def t_l(pk_seed: bytes, adrs: Adrs, ml: bytes) -> bytes:
    return shake256(pk_seed + adrs.bytes() + ml, N)


# ── FIPS 205 section 5: WOTS+ ────────────────────────────────────────────────


def chain(x: bytes, i: int, s: int, pk_seed: bytes, adrs: Adrs) -> bytes:
    """Algorithm 5: s steps of F from position i."""
    tmp = x
    for j in range(i, i + s):
        adrs.set_hash_address(j)
        tmp = f(pk_seed, adrs, tmp)
    return tmp


def wots_pk_gen(sk_seed: bytes, pk_seed: bytes, adrs: Adrs) -> bytes:
    """Algorithm 6."""
    sk_adrs = adrs.copy()
    sk_adrs.set_type_and_clear(WOTS_PRF)
    sk_adrs.set_key_pair_address(adrs.get_key_pair_address())
    tmp = b""
    for i in range(LEN):
        sk_adrs.set_chain_address(i)
        sk = prf(pk_seed, sk_seed, sk_adrs)
        adrs.set_chain_address(i)
        tmp += chain(sk, 0, W - 1, pk_seed, adrs)
    wotspk_adrs = adrs.copy()
    wotspk_adrs.set_type_and_clear(WOTS_PK)
    wotspk_adrs.set_key_pair_address(adrs.get_key_pair_address())
    return t_l(pk_seed, wotspk_adrs, tmp)


def wots_digits(m: bytes) -> list:
    """The len base-w digits of an n-byte message and its checksum
    (Algorithm 7 lines 1-7, Algorithm 8 lines 1-7)."""
    assert len(m) == N
    msg = base_2b(m, LG_W, LEN1)
    csum = 0
    for i in range(LEN1):
        csum += W - 1 - msg[i]
    csum <<= (8 - ((LEN2 * LG_W) % 8)) % 8
    return msg + base_2b(to_byte(csum, (LEN2 * LG_W + 7) // 8), LG_W, LEN2)


def wots_sign(m: bytes, sk_seed: bytes, pk_seed: bytes, adrs: Adrs) -> bytes:
    """Algorithm 7."""
    msg = wots_digits(m)
    sk_adrs = adrs.copy()
    sk_adrs.set_type_and_clear(WOTS_PRF)
    sk_adrs.set_key_pair_address(adrs.get_key_pair_address())
    sig = b""
    for i in range(LEN):
        sk_adrs.set_chain_address(i)
        sk = prf(pk_seed, sk_seed, sk_adrs)
        adrs.set_chain_address(i)
        sig += chain(sk, 0, msg[i], pk_seed, adrs)
    return sig


def wots_pk_from_sig(sig: bytes, m: bytes, pk_seed: bytes, adrs: Adrs) -> bytes:
    """Algorithm 8."""
    assert len(sig) == WOTS_SIG_LEN
    msg = wots_digits(m)
    tmp = b""
    for i in range(LEN):
        adrs.set_chain_address(i)
        tmp += chain(sig[i * N:(i + 1) * N], msg[i], W - 1 - msg[i], pk_seed, adrs)
    wotspk_adrs = adrs.copy()
    wotspk_adrs.set_type_and_clear(WOTS_PK)
    wotspk_adrs.set_key_pair_address(adrs.get_key_pair_address())
    return t_l(pk_seed, wotspk_adrs, tmp)


# ── FIPS 205 section 6: XMSS ─────────────────────────────────────────────────


def xmss_node(sk_seed: bytes, i: int, z: int, pk_seed: bytes, adrs: Adrs) -> bytes:
    """Algorithm 9: the node of height z and index i."""
    if z == 0:
        adrs.set_type_and_clear(WOTS_HASH)
        adrs.set_key_pair_address(i)
        return wots_pk_gen(sk_seed, pk_seed, adrs)
    lnode = xmss_node(sk_seed, 2 * i, z - 1, pk_seed, adrs)
    rnode = xmss_node(sk_seed, 2 * i + 1, z - 1, pk_seed, adrs)
    adrs.set_type_and_clear(TREE)
    adrs.set_tree_height(z)
    adrs.set_tree_index(i)
    return h(pk_seed, adrs, lnode + rnode)


def xmss_sign(m: bytes, sk_seed: bytes, idx: int, pk_seed: bytes, adrs: Adrs, hp: int) -> bytes:
    """Algorithm 10: SIG_XMSS = sig_wots (len * n bytes) | AUTH (hp * n bytes)."""
    auth = b""
    for j in range(hp):
        k = (idx >> j) ^ 1
        auth += xmss_node(sk_seed, k, j, pk_seed, adrs)
    adrs.set_type_and_clear(WOTS_HASH)
    adrs.set_key_pair_address(idx)
    return wots_sign(m, sk_seed, pk_seed, adrs) + auth


def xmss_pk_from_sig(idx: int, sig_xmss: bytes, m: bytes, pk_seed: bytes, adrs: Adrs, hp: int) -> bytes:
    """Algorithm 11: the root a signature commits to."""
    assert len(sig_xmss) == (LEN + hp) * N
    adrs.set_type_and_clear(WOTS_HASH)
    adrs.set_key_pair_address(idx)
    sig, auth = sig_xmss[:WOTS_SIG_LEN], sig_xmss[WOTS_SIG_LEN:]
    node = wots_pk_from_sig(sig, m, pk_seed, adrs)
    adrs.set_type_and_clear(TREE)
    adrs.set_tree_index(idx)
    for k in range(hp):
        adrs.set_tree_height(k + 1)
        if (idx >> k) % 2 == 0:
            adrs.set_tree_index(adrs.get_tree_index() // 2)
            node = h(pk_seed, adrs, node + auth[k * N:(k + 1) * N])
        else:
            adrs.set_tree_index((adrs.get_tree_index() - 1) // 2)
            node = h(pk_seed, adrs, auth[k * N:(k + 1) * N] + node)
    return node


# ── ObenBlock witness key version 2 ──────────────────────────────────────────
#
# Everything below this line is ObenBlock's composition, fixed by this design
# (docs/DESIGN-powit-kes-hash.md lists it for external review). SHA3-256 with
# a domain tag, as the version 1 key (core/kes.rs, "GNB-KES-v1/...").

DS_STEP = b"OBB-KES-v2/step"
DS_LEAF = b"OBB-KES-v2/leaf"
DS_XMSS = b"OBB-KES-v2/xmss"
DS_PKSEED = b"OBB-KES-v2/pkseed"
DS_PK = b"OBB-KES-v2/lpk"            # not "pk": no tag is a prefix of another ("pkseed")
DS_NODE = b"OBB-KES-v2/node"
DS_ROOT = b"OBB-KES-v2/root"
DS_SIG = b"OBB-KES-v2/sig"          # prefix of what each lattice component signs
DS_ID = b"GNB-KES-v1/id"            # the witness id formula is unchanged

VERSION_BIT = 0x80                  # KesPublic.depth = VERSION_BIT | scheme << 5 | d
SCHEME_SHIFT = 5                    # bits 5-6 of the key byte: the scheme
SCHEME_TRIPLE = 0x01                # ML-DSA-65 || Falcon-1024 leaf AND WOTS+/XMSS one-time keys
SCHEME_RESERVED_LEAN = 0x02         # reserved (Falcon-1024 AND WOTS+/XMSS): not implemented, refused
MAX_DEPTH = 16
SLOT_BITS = 4                       # 16 one-time leaves per epoch
SLOTS = 1 << SLOT_BITS
SLOT_EXIT = 14
SLOT_REJOIN = 15
MAX_VOTE_SLOTS = 14                 # vote slots 0..13; 12 used on mainnet
COMPONENT_MLDSA65 = 0x01            # the component ids of the repository's suite signatures
COMPONENT_FALCON1024 = 0x02
MLDSA_PK_LEN, FALCON_PK_LEN = 1952, 1793
SUITE_HEADER = bytes([0xB1, 0x0C, 0x01, 0x00])   # envelope of suite 0x0001 (ML-DSA-65 || Falcon-1024)
LEAF_PK_LEN = len(SUITE_HEADER) + MLDSA_PK_LEN + FALCON_PK_LEN   # 3749, as a version 1 leaf

CHAIN_OBB_MAINNET = 0x4F420001
CHAIN_OBB_REGTEST = 0x4F420002
# (epoch_len, checkpoint_interval) of core/powit/poci.rs
CLOCK = {CHAIN_OBB_MAINNET: (720, 60), CHAIN_OBB_REGTEST: (20, 5)}


def sha3(*parts: bytes) -> bytes:
    return hashlib.sha3_256(b"".join(parts)).digest()


def u32le(x: int) -> bytes:
    return x.to_bytes(4, "little")


def step(seed: bytes) -> bytes:
    """seed_{e+1} from seed_e (the forward-secure chain)."""
    return sha3(DS_STEP, seed)


def leaf_keygen_seed(seed: bytes) -> bytes:
    """The 32-byte seed of epoch e's hybrid key generation (as a version 1
    leaf: crypto::generate_keypair_from_seed)."""
    return sha3(DS_LEAF, seed)


def xmss_sk_seed(seed: bytes) -> bytes:
    """SK.seed of epoch e's sixteen one-time keys."""
    return sha3(DS_XMSS, seed)


def key_byte(scheme: int, d: int) -> int:
    """KesPublic.depth of a version 2 key: 1 s s d d d d d."""
    assert 0 <= scheme < 4 and 1 <= d <= MAX_DEPTH
    return VERSION_BIT | scheme << SCHEME_SHIFT | d


def pk_seed_of(chain_id: int, scheme: int, d: int, seed0: bytes) -> bytes:
    """PK.seed of the key: public, bound to the chain, the scheme and the depth."""
    return sha3(DS_PKSEED, u32le(chain_id), bytes([scheme, d]), seed0)


def tree_adrs() -> Adrs:
    """The key's single XMSS tree: layer 0, tree 0."""
    return Adrs()


def epoch_subtree_root(sk_seed_e: bytes, epoch: int, pk_seed: bytes) -> bytes:
    """The node of height SLOT_BITS over epoch e's sixteen one-time keys."""
    return xmss_node(sk_seed_e, epoch, SLOT_BITS, pk_seed, tree_adrs())


def upper_levels(pk_seed: bytes, subtree_roots: list) -> list:
    """Levels SLOT_BITS .. SLOT_BITS + d of the tree, from the epoch roots."""
    levels, z = [list(subtree_roots)], SLOT_BITS
    while len(levels[-1]) > 1:
        z += 1
        prev, cur = levels[-1], []
        for i in range(len(prev) // 2):
            adrs = tree_adrs()
            adrs.set_type_and_clear(TREE)
            adrs.set_tree_height(z)
            adrs.set_tree_index(i)
            cur.append(h(pk_seed, adrs, prev[2 * i] + prev[2 * i + 1]))
        levels.append(cur)
    return levels


def xmss_sign_epoch(m: bytes, sk_seed_e: bytes, epoch: int, slot: int, pk_seed: bytes, subtree_roots: list) -> bytes:
    """Algorithm 10 for leaf 16*epoch + slot: the SLOT_BITS lowest AUTH
    nodes come from the epoch's SK.seed, the d upper ones from the stored
    epoch roots."""
    idx = epoch * SLOTS + slot
    d = (len(subtree_roots) - 1).bit_length()
    auth = b""
    for j in range(SLOT_BITS):
        auth += xmss_node(sk_seed_e, (idx >> j) ^ 1, j, pk_seed, tree_adrs())
    levels = upper_levels(pk_seed, subtree_roots)
    for j in range(d):
        auth += levels[j][(epoch >> j) ^ 1]
    adrs = tree_adrs()
    adrs.set_type_and_clear(WOTS_HASH)
    adrs.set_key_pair_address(idx)
    return wots_sign(m, sk_seed_e, pk_seed, adrs) + auth


def leaf_hash(leaf_pk: bytes) -> bytes:
    return sha3(DS_PK, leaf_pk)


def leaf_levels(leaf_hashes: list) -> list:
    levels = [list(leaf_hashes)]
    while len(levels[-1]) > 1:
        prev = levels[-1]
        levels.append([sha3(DS_NODE, prev[2 * i], prev[2 * i + 1]) for i in range(len(prev) // 2)])
    return levels


def leaf_path(leaf_hashes: list, epoch: int) -> list:
    levels = leaf_levels(leaf_hashes)
    return [levels[j][(epoch >> j) ^ 1] for j in range(len(levels) - 1)]


def leaf_root_from_path(leaf_pk: bytes, epoch: int, path: list) -> bytes:
    node, i = leaf_hash(leaf_pk), epoch
    for sib in path:
        node = sha3(DS_NODE, node, sib) if i % 2 == 0 else sha3(DS_NODE, sib, node)
        i >>= 1
    return node


def key_root(chain_id: int, scheme: int, d: int, leaf_root: bytes, pk_seed: bytes, xmss_root: bytes) -> bytes:
    """KesPublic.root of a version 2 key."""
    return sha3(DS_ROOT, u32le(chain_id), bytes([scheme, d]), leaf_root, pk_seed, xmss_root)


def witness_id(depth_byte: int, root: bytes) -> bytes:
    return sha3(DS_ID, bytes([depth_byte]), root)[:20]


def component_message(scheme: int, component: int, m: bytes) -> bytes:
    """The 48 bytes lattice component `component` signs for the duty digest m:
    tag || scheme || component || m (the shape of the repository's
    suite-bound transaction messages, "GNB-TXSIG-v3" || suite || component ||
    digest, with this key version's own tag and the scheme for the suite)."""
    assert len(m) == 32
    return DS_SIG + bytes([scheme, component]) + m


def vote_slot(chain_id: int, target_height: int):
    """(epoch, slot) of a vote for a target at target_height; None if the
    height is not a checkpoint slot."""
    epoch_len, interval = CLOCK[chain_id]
    if target_height % interval != 0:
        return None
    slot = (target_height % epoch_len) // interval
    assert slot < MAX_VOTE_SLOTS
    return target_height // epoch_len, slot


def encode_sig(lattice_sig: bytes, pk_seed: bytes, sig_xmss: bytes) -> bytes:
    """KesSignature.sig of a version 2 signature. lattice_sig is the hybrid
    signature in its canonical envelope, B1 0C 01 00 || mldsa_sig(3309) ||
    falcon_sig (compact), as a version 1 leaf signature is encoded."""
    return len(lattice_sig).to_bytes(2, "little") + lattice_sig + pk_seed + sig_xmss


def decode_sig(blob: bytes, d: int):
    """(lattice_sig, pk_seed, sig_xmss) or None; the length is exact."""
    if len(blob) < 2:
        return None
    flen = int.from_bytes(blob[:2], "little")
    if len(blob) != 2 + flen + N + (LEN + SLOT_BITS + d) * N:
        return None
    return blob[2:2 + flen], blob[2 + flen:2 + flen + N], blob[2 + flen + N:]


def verify_hash_half(chain_id: int, depth_byte: int, root: bytes, epoch: int, slot: int, m: bytes,
                     leaf_pk: bytes, blob: bytes, path: list):
    """Everything of the version 2 verification except the two lattice
    signature checks: returns the hybrid signature whose ML-DSA-65 component
    still has to verify over component_message(scheme, 0x01, m) and whose
    Falcon-1024 component over component_message(scheme, 0x02, m), both under
    leaf_pk; or None (reject)."""
    if depth_byte & VERSION_BIT == 0:
        return None
    scheme, d = (depth_byte >> SCHEME_SHIFT) & 3, depth_byte & 0x1F
    if scheme != SCHEME_TRIPLE:
        return None     # the only scheme admitted
    if d == 0 or d > MAX_DEPTH or epoch >= (1 << d) or slot >= SLOTS:
        return None
    if len(path) != d or len(leaf_pk) != LEAF_PK_LEN or leaf_pk[:4] != SUITE_HEADER or len(m) != 32:
        return None
    parts = decode_sig(blob, d)
    if parts is None:
        return None
    lattice_sig, pk_seed, sig_xmss = parts
    leaf_root = leaf_root_from_path(leaf_pk, epoch, path)
    xmss_root = xmss_pk_from_sig(epoch * SLOTS + slot, sig_xmss, m, pk_seed, tree_adrs(), SLOT_BITS + d)
    if key_root(chain_id, scheme, d, leaf_root, pk_seed, xmss_root) != root:
        return None
    return lattice_sig


# ── Vectors ──────────────────────────────────────────────────────────────────


def stream(label: str, n: int) -> bytes:
    """Fixture bytes (public test data)."""
    return shake256(b"obb-kes-hash fixture/" + label.encode(), n)


def primitive_vectors() -> dict:
    wots, xmss = [], []
    for c in range(4):
        sk_seed, pk_seed, m = stream(f"wots/sk/{c}", N), stream(f"wots/pk/{c}", N), stream(f"wots/m/{c}", N)
        if c == 2:
            m = bytes(N)              # every digit 0: checksum at its maximum
        if c == 3:
            m = bytes([0xFF]) * N     # every digit w - 1: checksum 0
        layer, tree, kp = [0, 3, 16, 0][c], [0, 0x0102030405060708090A0B, 1, 0][c], [0, 255, 7, 0xFFFFFFFF][c]
        adrs = Adrs()
        adrs.set_layer_address(layer)
        adrs.set_tree_address(tree)
        adrs.set_type_and_clear(WOTS_HASH)
        adrs.set_key_pair_address(kp)
        pk = wots_pk_gen(sk_seed, pk_seed, adrs.copy())
        sig = wots_sign(m, sk_seed, pk_seed, adrs.copy())
        assert wots_pk_from_sig(sig, m, pk_seed, adrs.copy()) == pk
        wots.append({"sk_seed": sk_seed.hex(), "pk_seed": pk_seed.hex(), "layer": layer, "tree": f"{tree:024x}",
                     "key_pair": kp, "message": m.hex(), "digits": wots_digits(m), "pk": pk.hex(), "sig": sig.hex()})
    for c, (hp, idx) in enumerate([(1, 0), (1, 1), (3, 5), (4, 0), (4, 15), (5, 17), (8, 200)]):
        sk_seed, pk_seed, m = stream(f"xmss/sk/{c}", N), stream(f"xmss/pk/{c}", N), stream(f"xmss/m/{c}", N)
        layer, tree = c % 3, c * 0x10001
        adrs = Adrs()
        adrs.set_layer_address(layer)
        adrs.set_tree_address(tree)
        root = xmss_node(sk_seed, 0, hp, pk_seed, adrs.copy())
        sig = xmss_sign(m, sk_seed, idx, pk_seed, adrs.copy(), hp)
        assert xmss_pk_from_sig(idx, sig, m, pk_seed, adrs.copy(), hp) == root
        other = xmss_pk_from_sig(idx ^ 1, sig, m, pk_seed, adrs.copy(), hp)
        assert other != root
        xmss.append({"sk_seed": sk_seed.hex(), "pk_seed": pk_seed.hex(), "layer": layer, "tree": f"{tree:024x}",
                     "height": hp, "index": idx, "message": m.hex(), "root": root.hex(), "sig": sig.hex(),
                     "root_from_sig_at_index_xor_1": other.hex()})
    return {"wots": wots, "xmss": xmss}


def key_vector(chain_id: int, d: int, label: str, duties: list) -> dict:
    seed0 = stream(f"key/{label}/seed0", 32)
    epochs = 1 << d
    seeds = [seed0]
    for _ in range(epochs - 1):
        seeds.append(step(seeds[-1]))
    scheme = SCHEME_TRIPLE
    pk_seed = pk_seed_of(chain_id, scheme, d, seed0)
    sk_seeds = [xmss_sk_seed(s) for s in seeds]
    subtree_roots = [epoch_subtree_root(sk_seeds[e], e, pk_seed) for e in range(epochs)]
    xmss_root = upper_levels(pk_seed, subtree_roots)[-1][0]
    # The whole tree is the FIPS 205 tree of height d + SLOT_BITS whose leaf
    # 16e + s is epoch e's one-time key s.
    # Stand-ins for the hybrid public keys: the envelope header and fixture
    # bytes of the right length (no lattice code here).
    leaf_pks = [SUITE_HEADER + stream(f"key/{label}/leaf-pk/{e}", LEAF_PK_LEN - 4) for e in range(epochs)]
    leaf_hashes = [leaf_hash(pk) for pk in leaf_pks]
    leaf_root = leaf_levels(leaf_hashes)[-1][0]
    root = key_root(chain_id, scheme, d, leaf_root, pk_seed, xmss_root)
    depth_byte = key_byte(scheme, d)
    out = {
        "chain_id": chain_id, "scheme": scheme, "d": d, "seed0": seed0.hex(),
        "seeds": [s.hex() for s in seeds],
        "leaf_keygen_seeds": [leaf_keygen_seed(s).hex() for s in seeds],
        "xmss_sk_seeds": [s.hex() for s in sk_seeds],
        "pk_seed": pk_seed.hex(),
        "subtree_roots": [r.hex() for r in subtree_roots],
        "xmss_root": xmss_root.hex(),
        "leaf_pks_sha3": [hashlib.sha3_256(pk).hexdigest() for pk in leaf_pks],
        "leaf_pk_fixture_label": f"obb-kes-hash fixture/key/{label}/leaf-pk/<epoch>",
        "leaf_hashes": [x.hex() for x in leaf_hashes],
        "leaf_root": leaf_root.hex(),
        "depth_byte": depth_byte, "root": root.hex(), "witness_id": witness_id(depth_byte, root).hex(),
        "signatures": [],
    }
    for n, (epoch, slot) in enumerate(duties):
        m = stream(f"key/{label}/duty/{n}", 32)
        sig_xmss = xmss_sign_epoch(m, sk_seeds[epoch], epoch, slot, pk_seed, subtree_roots)
        assert xmss_pk_from_sig(epoch * SLOTS + slot, sig_xmss, m, pk_seed, tree_adrs(), SLOT_BITS + d) == xmss_root
        path = leaf_path(leaf_hashes, epoch)
        lattice_sig = SUITE_HEADER + stream(f"key/{label}/lattice-sig/{n}", 3309 + 1200 + n)   # opaque here
        blob = encode_sig(lattice_sig, pk_seed, sig_xmss)
        assert verify_hash_half(chain_id, depth_byte, root, epoch, slot, m, leaf_pks[epoch], blob, path) == lattice_sig
        assert verify_hash_half(chain_id, depth_byte, root, epoch, slot ^ 1, m, leaf_pks[epoch], blob, path) is None
        assert verify_hash_half(chain_id ^ 3, depth_byte, root, epoch, slot, m, leaf_pks[epoch], blob, path) is None
        # Another scheme value in the key byte is no key of this round.
        for other in (0, SCHEME_RESERVED_LEAN, 3):
            assert verify_hash_half(chain_id, VERSION_BIT | other << SCHEME_SHIFT | d, root, epoch, slot, m,
                                    leaf_pks[epoch], blob, path) is None
        out["signatures"].append({
            "epoch": epoch, "slot": slot, "leaf": epoch * SLOTS + slot, "message": m.hex(),
            "mldsa65_message": component_message(scheme, COMPONENT_MLDSA65, m).hex(),
            "falcon1024_message": component_message(scheme, COMPONENT_FALCON1024, m).hex(),
            "sig_xmss": sig_xmss.hex(),
            "leaf_path": [x.hex() for x in path], "placeholder_lattice_sig": lattice_sig.hex(),
            "blob_sha3": hashlib.sha3_256(blob).hexdigest(), "blob_len": len(blob),
        })
    return out


def duty_vectors() -> list:
    out = []
    for chain_id in (CHAIN_OBB_MAINNET, CHAIN_OBB_REGTEST):
        epoch_len, interval = CLOCK[chain_id]
        assert epoch_len % interval == 0 and epoch_len // interval <= MAX_VOTE_SLOTS
        heights = [0, interval, epoch_len - interval, epoch_len, 7 * epoch_len + 3 * interval,
                   4095 * epoch_len + epoch_len - interval, 1, interval + 1]
        for t in heights:
            vs = vote_slot(chain_id, t)
            out.append({"chain_id": chain_id, "target_height": t,
                        "epoch": None if vs is None else vs[0], "slot": None if vs is None else vs[1],
                        "leaf": None if vs is None else vs[0] * SLOTS + vs[1]})
    return out


def vectors() -> dict:
    return {
        "about": "reference/obb_kes_hash.py; FIPS 205 sections 5-6 over SHAKE256 (n = 32, lg_w = 4) and the "
                 "ObenBlock witness key version 2 (scheme 1: ML-DSA-65 || Falcon-1024 leaf AND one-time keys) "
                 "built on them",
        "parameters": {"n": N, "lg_w": LG_W, "len1": LEN1, "len2": LEN2, "len": LEN, "slot_bits": SLOT_BITS,
                       "slot_exit": SLOT_EXIT, "slot_rejoin": SLOT_REJOIN, "max_vote_slots": MAX_VOTE_SLOTS,
                       "version_bit": VERSION_BIT, "scheme_shift": SCHEME_SHIFT, "scheme_triple": SCHEME_TRIPLE,
                       "component_mldsa65": COMPONENT_MLDSA65, "component_falcon1024": COMPONENT_FALCON1024,
                       "component_message_prefix": DS_SIG.decode(), "leaf_pk_len": LEAF_PK_LEN},
        "primitive": primitive_vectors(),
        "keys": [
            key_vector(CHAIN_OBB_REGTEST, 1, "regtest-d1", [(0, 0), (1, 3), (1, SLOT_REJOIN)]),
            key_vector(CHAIN_OBB_REGTEST, 2, "regtest-d2", [(0, 1), (2, SLOT_EXIT), (3, 2)]),
            key_vector(CHAIN_OBB_MAINNET, 3, "mainnet-d3", [(0, 0), (5, 11), (7, SLOT_EXIT), (7, SLOT_REJOIN)]),
        ],
        "duties": duty_vectors(),
    }


def main() -> None:
    path = Path(__file__).with_name("kes_hash_vectors.json")
    text = json.dumps(vectors(), indent=1) + "\n"
    if "--check" in sys.argv:
        if path.read_text() != text:
            raise SystemExit("kes_hash_vectors.json is not what reference/obb_kes_hash.py generates")
        print("kes_hash_vectors.json: up to date")
        return
    path.write_text(text)
    print(f"wrote {path} ({len(text)} bytes)")


# ── FIPS 205 sections 7-9, for the NIST ACVP cross-check only ────────────────

SLH_PARAMS = {
    # name: (h, d, h', a, k, m); n = 32 and lg_w = 4 for both (Table 2)
    "SLH-DSA-SHAKE-256s": (64, 8, 8, 14, 22, 47),
    "SLH-DSA-SHAKE-256f": (68, 17, 4, 9, 35, 49),
}


def h_msg(r: bytes, pk_seed: bytes, pk_root: bytes, m: bytes, out_len: int) -> bytes:
    return shake256(r + pk_seed + pk_root + m, out_len)


def fors_pk_from_sig(sig_fors: bytes, md: bytes, pk_seed: bytes, adrs: Adrs, a: int, k: int) -> bytes:
    """Algorithm 17."""
    indices = base_2b(md, a, k)
    roots = b""
    for i in range(k):
        base = i * (a + 1) * N
        sk = sig_fors[base:base + N]
        adrs.set_tree_height(0)
        adrs.set_tree_index(i * (1 << a) + indices[i])
        node = f(pk_seed, adrs, sk)
        auth = sig_fors[base + N:base + (a + 1) * N]
        for j in range(a):
            adrs.set_tree_height(j + 1)
            if (indices[i] >> j) % 2 == 0:
                adrs.set_tree_index(adrs.get_tree_index() // 2)
                node = h(pk_seed, adrs, node + auth[j * N:(j + 1) * N])
            else:
                adrs.set_tree_index((adrs.get_tree_index() - 1) // 2)
                node = h(pk_seed, adrs, auth[j * N:(j + 1) * N] + node)
        roots += node
    forspk_adrs = adrs.copy()
    forspk_adrs.set_type_and_clear(FORS_ROOTS)
    forspk_adrs.set_key_pair_address(adrs.get_key_pair_address())
    return t_l(pk_seed, forspk_adrs, roots)


def slh_split(name: str, m: bytes, sig: bytes, pk: bytes):
    """Algorithm 20 lines 1-12: (PK_FORS, SIG_HT, idx_tree, idx_leaf) or None
    when the signature has the wrong length."""
    hh, d, hp, a, k, mlen = SLH_PARAMS[name]
    if len(sig) != (1 + k * (1 + a) + hh + d * LEN) * N:
        return None
    pk_seed, pk_root = pk[:N], pk[N:]
    r, sig_fors, sig_ht = sig[:N], sig[N:(1 + k * (1 + a)) * N], sig[(1 + k * (1 + a)) * N:]
    digest = h_msg(r, pk_seed, pk_root, m, mlen)
    n_md, n_tree, n_leaf = (k * a + 7) // 8, (hh - hh // d + 7) // 8, (hh // d + 7) // 8
    md = digest[:n_md]
    idx_tree = to_int(digest[n_md:n_md + n_tree]) % (1 << (hh - hh // d))
    idx_leaf = to_int(digest[n_md + n_tree:n_md + n_tree + n_leaf]) % (1 << (hh // d))
    adrs = Adrs()
    adrs.set_tree_address(idx_tree)
    adrs.set_type_and_clear(FORS_TREE)
    adrs.set_key_pair_address(idx_leaf)
    return fors_pk_from_sig(sig_fors, md, pk_seed, adrs, a, k), sig_ht, idx_tree, idx_leaf


def ht_layers(name: str, idx_tree: int, idx_leaf: int):
    """The (layer, tree address, leaf index) of each XMSS signature of a
    hypertree signature (Algorithm 13)."""
    _, d, hp, _, _, _ = SLH_PARAMS[name]
    out = [(0, idx_tree, idx_leaf)]
    for j in range(1, d):
        idx_leaf = idx_tree % (1 << hp)
        idx_tree >>= hp
        out.append((j, idx_tree, idx_leaf))
    return out


def slh_verify_internal(name: str, m: bytes, sig: bytes, pk: bytes) -> bool:
    """Algorithm 20, through this file's xmss_pk_from_sig (Algorithm 13)."""
    split = slh_split(name, m, sig, pk)
    if split is None:
        return False
    node, sig_ht, idx_tree, idx_leaf = split
    _, _, hp, _, _, _ = SLH_PARAMS[name]
    step_len = (LEN + hp) * N
    for layer, tree, leaf in ht_layers(name, idx_tree, idx_leaf):
        adrs = Adrs()
        adrs.set_layer_address(layer)
        adrs.set_tree_address(tree)
        node = xmss_pk_from_sig(leaf, sig_ht[layer * step_len:(layer + 1) * step_len], node, pk[:N], adrs, hp)
    return node == pk[N:]


if __name__ == "__main__":
    main()
