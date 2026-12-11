# ObenBlock address v2

This document specifies an opt-in representation of existing ObenBlock payment
destinations. It changes no output script, transaction byte, signature message,
key derivation, or consensus rule. A recipient must explicitly choose v2 output
until the application supports it. Existing legacy address formats remain
accepted with their existing bytes and checksums. The strings below use the
`gnb` prefixes; ObenBlock's prefixes ([DESIGN-obenblock.md](DESIGN-obenblock.md)
§2) are listed under "Address families" and change nothing else.

One later addition is of a different kind and is kept in its own section,
"Format version 3": the address of ObenBlock's 256-bit single-key output,
a new script with its own activation height. Nothing in the version-2
sections refers to it.

The checksum and alphabet are the generic Bech32m format from
[BIP350](https://github.com/bitcoin/bips/blob/master/bip-0350.mediawiki#bech32m),
using the framing and case rules from
[BIP173](https://github.com/bitcoin/bips/blob/master/bip-0173.mediawiki#bech32).
Bitcoin Core adopted the Bech32m checksum in
[bitcoin/bitcoin#20861](https://github.com/bitcoin/bitcoin/pull/20861).
GnB v2 is a custom application of this encoding. Its first data word is a GnB
format version, not a Bitcoin witness version. It is not a Bitcoin Segwit
address and must not be passed through a Segwit script constructor.

## Destination and network mapping

| Network | Human-readable part (HRP) |
| --- | --- |
| Mainnet | `gnb` |
| Testnet | `tgnb` |

No other HRP is valid for GnB.

### Address families

The code selects a family (`address::AddressFamily`) with the network. The
family picks only prefixes and HRPs; hashes, scripts and the rules below are
the same.

| Family | Network | Legacy single-key | Legacy policy | v2 HRP |
| --- | --- | --- | --- | --- |
| GnB | Mainnet | `gnb1q` | `gnb1m` | `gnb` |
| GnB | Testnet | `gnb1t` | `gnb1n` | `tgnb` |
| ObenBlock | Mainnet | `obb1q` | `obb1m` | `obb` |
| ObenBlock | Regtest | `obb1t` | `obb1n` | `tobb` |

ObenBlock regtest occupies the GnB testnet slot of `Network`, hence `tobb`
like `tgnb`. A GnB parser accepts only GnB forms (and the Bloch aliases
`bloch1q`/`bloch1t`), so its behaviour and diagnostics are unchanged. An
ObenBlock parser also accepts every GnB form and the Bloch aliases as the
same script and network, and `normalize_legacy_address_in` shows them in the
ObenBlock form (legacy stays legacy, v2 stays v2). The legacy single-key
checksum covers only the hash, so `gnb1q…` and `obb1q…` of one key differ in
the prefix only; the legacy policy checksum covers the prefix, so the
`obb1m…` form of a `gnb1m…` address has a new checksum, and swapping the
prefix alone fails. The reference is `reference/obb_address.py`, with vectors
in `reference/obb_address_vectors.json`.

A wallet, CLI or node process fixes its family once at startup
(`address::set_process_family`, from the chain selection; GnB when nothing is
selected). Its display (`address::display_address`) and its address inputs
(destinations, RPC queries, `validateaddress`) use that family. Keystores keep
the address string they were written with (the GnB form): the v3 associated
data binds it, so a GnB v2/v3 keystore opens unchanged on either chain and is
shown as `obb1…` on ObenBlock.

An application operating on a particular network must
compare the decoded network with that network and reject mismatches. A valid
address for the other network is not a recipient on the current network.
Changing the HRP without recomputing the checksum must fail. The checksum is
error detection, not authentication: someone can create another valid address
or recompute its checksum.

| Kind word | Meaning | Hash bytes | Output script bytes |
| --- | --- | --- | --- |
| `0` | Single-key destination | Exactly 20 | The same 20 hash bytes |
| `1` | Policy destination | Exactly 32 | `02` followed by those 32 hash bytes |

Every other kind is invalid. Policy v2 preserves the existing 33-byte
`0x02 || policy_hash` script. The address alone does not establish ownership,
the existence of an output, or that a policy can be satisfied.

## Encoding, word by word

1. Select the lowercase HRP for the destination network.
2. Form a sequence of 5-bit unsigned words. The first word is the integer
   `2` (format version); the second is the kind `0` or `1`.
3. Append the hash bits, most significant bit first within each byte, split
   into 5-bit words. Pad only the final word on its right with zero bits.
   A 20-byte hash contributes 32 words and no padding. A 32-byte hash
   contributes 52 words, with four zero low bits in its final word.
4. Calculate the six Bech32m checksum words over the expanded HRP and all
   data words, using constant `0x2bc830a3`, not Bech32's constant `1`.
5. Emit `hrp || "1" || alphabet(data_words || checksum_words)` in lowercase.

The alphabet at indices 0 through 31 is:

```text
qpzry9x8gf2tvdw0s3jn54khce6mua7l
```

For checksum construction, HRP expansion is the high five bits of each ASCII
character, one zero word, then the low five bits of each character. Start a
30-bit register at 1. For each word, save its top five bits, shift the low
25 bits left by five and XOR the new word; XOR the generator corresponding
to each set bit of the saved five bits. The generators, in low-bit order,
are `0x3b6a57b2`, `0x26508e6d`, `0x1ea119fa`, `0x3d4233dd`, `0x2a1462b3`.
For creation, process HRP expansion, data and six zero words; XOR the result
with `0x2bc830a3`; emit that result as six words, most significant first.
For verification, processing HRP expansion plus data and checksum must leave
exactly `0x2bc830a3`.

| Destination | First characters | Total ASCII characters |
| --- | --- | --- |
| Mainnet single-key | `gnb1zq` | 44 |
| Testnet single-key | `tgnb1zq` | 45 |
| Mainnet policy | `gnb1zp` | 64 |
| Testnet policy | `tgnb1zp` | 65 |

## Decoding and rejection rules

The decoder accepts at most 90 characters, all printable US-ASCII
(`0x21` through `0x7e`). It does not trim whitespace or normalize Unicode.
Uniform lowercase and uniform uppercase are accepted; mixed case is rejected.
Only after this check may it lowercase the string for checksum processing.

The final `1` separates the nonempty HRP from the data and checksum. At least
six symbols must follow it. Every following symbol must belong to the alphabet.
The six checksum symbols are removed only after successful Bech32m verification.
A checksum valid only under Bech32 is invalid here.

The HRP must be known, at least two data words must remain, the version must
be 2, and the kind must be 0 or 1. Convert only the words after those two
metadata words back into bytes. Discarded trailing bits must number at most
four and must all be zero. Discarding a full zero word is forbidden. The
decoded hash must have exactly the kind's specified byte length. Extra words,
truncated hashes, unknown metadata and nonzero padding are rejected even if
the sender recomputes a valid checksum.

Successful decoding returns the network and the existing output script from
the mapping above. Re-encoding returns the canonical lowercase address.
Canonicalization never changes a hash or converts between networks.

## Fixed vectors

These four vectors use all-zero hashes. Their scripts are exactly 20 zero
bytes for single-key and `02` followed by 32 zero bytes for policy.

| Network and kind | Address |
| --- | --- |
| Mainnet single-key | `gnb1zqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqdaq6uw` |
| Testnet single-key | `tgnb1zqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqtxkpzc` |
| Mainnet policy | `gnb1zpqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqggmvny` |
| Testnet policy | `tgnb1zpqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqht5fkx` |

## Executable reference and corpus

`reference/address_v2.py` is a Python standard-library implementation of this
contract. It implements no network calls, signing, secret handling or legacy
decoder. It was developed independently of the new Rust address-v2 codec,
from this contract, the BIPs and the existing output script representation.
Its bit-string hash conversion is deliberately distinct from a streaming
bit accumulator. Independence does not establish correctness on its own.

`reference/address_v2_vectors.py` generates the versioned corpus in
`reference/address_v2_vectors.json`. It contains 502 application cases:
128 accepted and 374 rejected. Verdicts are assigned by construction rules,
then checked by the reference tests. The generator includes fixed patterns,
12 deterministic SHAKE-derived hashes per network/kind, metadata and padding
rejections with recomputed checksums, wrong-network contexts and bounded
character mutations. Counts describe these finite tests, not comprehensive
fuzzing or a proof of all typographical errors.

Generic BIP350 vectors are tested separately: a valid generic checksum with
an unknown HRP is not a valid GnB destination. The shared corpus omits valid
legacy addresses because the **v2-only reference** does not implement them,
while the production unified parser must accept them. Separate production
tests must establish legacy compatibility. The Rust oracle may therefore
call that public parser directly, without a preliminary v2 syntax gate that
could mask a production parsing defect.

Run the reference and exact corpus reproducibility checks:

```sh
python3 reference/address_v2_test.py -v
python3 reference/address_v2_vectors.py --check
```

For a built Rust `address_v2_oracle` binary, compare all corpus decodes and
all 128 positive encodes (630 requests), plus 42 bounded JSON-envelope cases
(672 requests total):

```sh
python3 reference/address_v2_differential.py /path/to/address_v2_oracle
```

The differential driver requires exact verdicts and exact decoded fields,
reports the binary/reference/corpus hashes, and exits with failure on any
disagreement. A reported zero means zero differences in this finite corpus
and envelope set only.

The reference also exposes a JSON-lines oracle on standard input. Requests
are either `{"op":"decode","address":"...","expected_network":"mainnet"}`
(the expected network may be omitted or `null`, both meaning unconstrained) or
`{"op":"encode","network":"mainnet","kind":"single-key","hash_hex":"..."}`.
Hash input uses lowercase even-length hexadecimal. The kind is `single-key`
or `policy`; the network is `mainnet` or `testnet`. Success returns `ok: true`
and `address`, `network`, `kind`, `hash_hex`, `script_hex`; rejection returns
only `{"ok":false}`. Error wording is not part of the contract.
Requests must be objects. The decode operation permits exactly `op`, `address`
and optional `expected_network`; the encode operation requires exactly `op`,
`network`, `kind` and `hash_hex`. Unknown fields, missing required fields and
incorrect field types are rejected. Apart from optional `expected_network`,
the fields above must be strings; `null` is not a substitute for a required
string. These rules describe the local test adapters, not a node RPC method.

## Format version 3: the 256-bit single-key destination (ObenBlock)

Format version 2 names scripts that already existed. Format version 3 names
one script that did not: ObenBlock's 256-bit single-key output,
`04 || SHA3-256(enveloped public key)` (33 bytes), specified with its
consensus rules, activation height and security argument in
[DESIGN-address-256.md](DESIGN-address-256.md). Unlike version 2 it is not a
second spelling of a legacy address: there is no legacy (`obb1q…`) form of
this destination, and a version-2 single-key address (20 bytes) is not
stretched to carry it. Everything in this section is in addition to the
sections above, whose rules and vectors are unchanged.

| Network | HRP | First characters | Total ASCII characters |
| --- | --- | --- | --- |
| ObenBlock mainnet | `obb` | `obb1rq` | 64 |
| ObenBlock regtest | `tobb` | `tobb1rq` | 65 |

Encoding: the HRP of the network; the data words `3` (format version, the
character `r`) and `0` (kind: single-key, the character `q`); then the 32
hash bytes as 52 five-bit words, most significant bit first, the last word
padded on its right with four zero bits; then the six Bech32m checksum words.
The checksum, alphabet, case rule, 90-character limit and padding rule are
those of version 2.

Decoding accepts exactly this shape and nothing near it:

- the HRP must be `obb` or `tobb`. Version 3 has no `gnb`/`tgnb` form: GnB
  has no such output, and a GnB parser reads no version-3 string;
- the version word must be 3 and the kind word 0. Kind 1 (the policy kind of
  version 2) and every other kind are invalid under version 3;
- the payload must be exactly 32 bytes. A 20-byte payload under version 3
  and a 32-byte payload under version 2 kind 0 are both invalid, so neither
  version can be read as the other, and a version-2 policy address
  (version 2, kind 1, 32 bytes, script `02 || hash`) is a different string
  with a different script;
- mixed case, a Bech32 (not Bech32m) checksum, nonzero or over-long padding
  and any change of the HRP without a new checksum are rejected as above.

Successful decoding returns the network and the 33-byte script. The
canonical spelling is the lowercase string; there is no other.

| Network | Address of the all-zero hash |
| --- | --- |
| ObenBlock mainnet | `obb1rqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq2apdq3` |
| ObenBlock regtest | `tobb1rqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq47wg9n` |

Their script is `04` followed by 32 zero bytes.

In the code the version-3 parser is separate from the unified legacy/v2
parser: `address::KeyHash256Address`, `address::destination_script_any_in`
and `address::normalize_address_any_in` read and write it;
`address::destination_script_in`, `Address::parse*`, `PolicyAddress::parse*`
and `normalize_legacy_address_in` keep refusing it, byte for byte as before.
A caller therefore accepts a 256-bit destination only where it asks for one.
A string is valid text on any network of the family at any height; whether
it can be *paid* is the activation rule of DESIGN-address-256.md, which the
wallet and the node check separately.

`reference/obb_address256.py` is the standard-library reference (it reuses
the generic Bech32m codec of `reference/address_v2.py` and the legacy parser
of `reference/obb_address.py`). `reference/obb_address256_vectors.py` writes
`reference/obb_address256_vectors.json`: 8 public-key vectors (the hash,
script and both addresses of enveloped and raw hybrid keys, a raw key whose
first bytes look like an envelope and a conservative-suite key; four byte
strings that are not public keys) and 178 address cases, 28 accepted and 150
rejected (wrong length for the version, version/kind confusion with the
policy form, mixed case, wrong or re-labelled HRP, checksum, padding, length
limit, the GnB family). The Rust test
`crates/gnb-crypto/tests/obb_address256_vectors.rs` replays every case
through the public parsers. Counts describe this finite corpus.

```sh
python3 reference/obb_address256_test.py -v
python3 reference/obb_address256_vectors.py --check
```

## Compatibility and scope

Legacy single-key and policy representations remain available and retain
their original serialization. A legacy single-key checksum does not cover
its network prefix; accepting that historical format does not fix that
limitation. Callers must still check their expected network for every format.
V2 generation is additive and opt-in, without a consensus activation height.
Format version 3 is the one exception to "changes no output script": it
names a new script whose validity as an output is a consensus rule with its
own activation height (previous section).

This specification establishes neither full frontend adoption nor deployment
readiness. RPC, CLI, wallet and WASM integration, independent review and CI
results must be recorded separately in the round's evidence ledger.
