"""Stdlib-only reference for ObenBlock's 256-bit single-key destination.

The contract is docs/ADDRESS-V2.md ("Format version 3") and
docs/DESIGN-address-256.md. It was written from those documents, not from the
Rust code:

* output script: ``0x04 || SHA3-256(enveloped public key)`` (33 bytes), where
  the enveloped public key is ``B1 0C || suite u16 LE || key bytes``; a raw
  hybrid key (3,745 bytes: ML-DSA-65 1,952 || Falcon-1024 1,793) is enveloped
  as suite 0x0001 first, so both encodings of one key give one script;
* address: Bech32m (BIP350; the generic codec is ``address_v2``) with HRP
  ``obb`` (mainnet) or ``tobb`` (regtest) and data words
  ``[3, 0] || words(hash32)``: format version 3, kind 0 (single key), the 32
  hash bytes in 52 five-bit words whose last 4 bits are zero. 64 characters on
  mainnet (``obb1r...``), 65 on regtest (``tobb1r...``).

Format version 3 exists for the ObenBlock HRPs only. Family "gnb" refuses
every such string. Every other address form is ``obb_address``'s, unchanged:
``destination`` reads a version-3 string here and anything else there. No
signing and no key generation here.
"""
from __future__ import annotations

import hashlib

import address_v2 as v2
import obb_address as o

FORMAT_VERSION = 3
KIND_SINGLE_KEY = 0
HASH_LEN = 32
SCRIPT_TAG = 0x04
SCRIPT_LEN = 1 + HASH_LEN
HRP = {"mainnet": "obb", "testnet": "tobb"}
KIND = "single-key-256"

ENVELOPE_MAGIC = b"\xb1\x0c"
SUITE_HYBRID = 0x0001
RAW_HYBRID_PK_LEN = 1952 + 1793


class AddressError(ValueError):
    """The string is not a version-3 address the family accepts."""


def enveloped_public_key(public_key):
    """The encoding the hash commits to: a raw hybrid key gets the suite
    0x0001 envelope; anything else must already carry an envelope."""
    if len(public_key) == RAW_HYBRID_PK_LEN:
        return ENVELOPE_MAGIC + SUITE_HYBRID.to_bytes(2, "little") + public_key
    if len(public_key) < 4 or public_key[:2] != ENVELOPE_MAGIC:
        raise AddressError("not an enveloped public key")
    return public_key


def hash_public_key(public_key):
    return hashlib.sha3_256(enveloped_public_key(public_key)).digest()


def script(hash32):
    if len(hash32) != HASH_LEN:
        raise AddressError("hash length")
    return bytes([SCRIPT_TAG]) + hash32


def encode(network, hash32):
    if len(hash32) != HASH_LEN:
        raise AddressError("hash length")
    return v2._encode_words(HRP[network], [FORMAT_VERSION, KIND_SINGLE_KEY] + v2._hash_words(hash32))


def is_candidate(address, family):
    """ASCII case-insensitive ``<obb hrp>1r``, family "obenblock" only."""
    if family != "obenblock":
        return False
    for network in o.NETWORKS:
        head = HRP[network] + "1r"
        if len(address) >= len(head) and all(c.isascii() and c.lower() == h for c, h in zip(address, head)):
            return True
    return False


def decode(address, family):
    """Return (network, hash32) of a version-3 string or raise."""
    if family != "obenblock":
        raise AddressError("family")
    try:
        hrp, words = v2._decode_words(address)
    except v2.AddressError as e:
        raise AddressError(str(e)) from None
    for network in o.NETWORKS:
        if HRP[network] == hrp:
            break
    else:
        raise AddressError("hrp")
    if len(words) < 2 or words[0] != FORMAT_VERSION or words[1] != KIND_SINGLE_KEY:
        raise AddressError("version or kind")
    try:
        payload = v2._words_hash(words[2:])
    except v2.AddressError as e:
        raise AddressError(str(e)) from None
    if len(payload) != HASH_LEN:
        raise AddressError("hash length")
    return network, payload


def destination(address, family):
    """(network, kind, output script) of any payable string the family
    accepts: a version-3 string here, every other form by ``obb_address``."""
    if is_candidate(address, family):
        network, payload = decode(address, family)
        return network, KIND, script(payload)
    try:
        network, kind, payload, _ = o.decode(address, family)
    except (o.AddressError, v2.AddressError) as e:
        raise AddressError(str(e)) from None
    return network, kind, o.script(kind, payload)


def normalize(address, family):
    """The family's display: canonical lowercase for a valid version-3
    string, ``obb_address.normalize`` for everything else; unchanged when the
    string does not parse."""
    if is_candidate(address, family):
        try:
            network, payload = decode(address, family)
        except AddressError:
            return address
        return encode(network, payload)
    return o.normalize(address, family)
