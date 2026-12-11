#!/bin/sh
# Rebuild the known-answer cases of the P2P handshake's key-encapsulation
# mechanisms from the C sources cargo compiles, and compare them with the
# digests PQClean pins and with the fixtures under
# crates/gnb-secret/tests/vectors/ (KEM-KAT-PROVENANCE.md).
#
#   HQC-256      pqcrypto-hqc   (PQClean crypto_kem/hqc-256/clean, revision
#                hqc-submission_2023-04-30): harness test/crypto_kem/hqckat.c
#                with the submission's SHAKE-256 generator test/common/hqckatrng.c
#   ML-KEM-768   pqcrypto-mlkem (PQClean crypto_kem/ml-kem-768/clean):
#   ML-KEM-1024  harness test/crypto_kem/nistkat.c with NIST's AES-256 CTR
#                DRBG test/common/nistkatrng.c
#
# The harness, the generator and the expected digest (META.yml,
# `nistkat-sha256`) all come from the crate archives cargo verified against
# Cargo.lock; nothing is downloaded. Why a script: key generation and
# encapsulation draw their randomness from the harness's generator, which
# cannot be put under the Rust wrappers' randomness source, so
# `cargo test` (crates/gnb-secret/tests/kem_kat.rs) replays decapsulation
# only. This replays all three operations.
#
# Needs a C compiler (cc) and shasum or sha256sum. Run from the repository
# root after a build has fetched the crates: sh scripts/pq-kem-kat.sh
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
vectors="$root/crates/gnb-secret/tests/vectors"
registry="${CARGO_HOME:-$HOME/.cargo}/registry/src"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

sha256() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi
}

# The exact release Cargo.lock pins.
locked_version() {
  awk -v name="$1" '$0 == "name = \"" name "\"" { getline; gsub(/version = |"/, ""); print; exit }' "$root/Cargo.lock"
}

crate_dir() {
  version=$(locked_version "$1")
  [ -n "$version" ] || { echo "pq-kem-kat: $1 is not in Cargo.lock" >&2; exit 1; }
  for d in "$registry"/*/"$1-$version"; do
    [ -d "$d/pqclean" ] && { echo "$d"; return 0; }
  done
  echo "pq-kem-kat: sources of $1 $version not found under $registry (build once first)" >&2
  exit 1
}

# The harness includes "randombytes.h" for the prototype only; the generator
# under test/common defines the function.
mkdir "$work/inc"
cat > "$work/inc/randombytes.h" <<'HEADER'
#ifndef RANDOMBYTES_H
#define RANDOMBYTES_H
#include <stddef.h>
#include <stdint.h>
int randombytes(uint8_t *buf, size_t n);
#endif
HEADER

# check <label> <crate> <scheme dir> <namespace> <harness> <generator> <extra common sources> <fixture>
check() {
  label=$1; crate=$2; scheme=$3; namespace=$4; harness=$5; generator=$6; extra=$7; fixture=$8
  dir=$(crate_dir "$crate")
  pqclean="$dir/pqclean"
  src="$pqclean/crypto_kem/$scheme/clean"
  expected=$(awk '$1 == "nistkat-sha256:" { print $2; exit }' "$pqclean/crypto_kem/$scheme/META.yml")
  [ -n "$expected" ] || { echo "pq-kem-kat: no nistkat-sha256 in $scheme/META.yml" >&2; exit 1; }
  common="$pqclean/common/fips202.c"
  for f in $extra; do common="$common $pqclean/common/$f"; done
  # shellcheck disable=SC2086
  cc -O2 -std=c99 -I"$work/inc" -I"$pqclean/common" -I"$src" -DPQCLEAN_NAMESPACE="$namespace" \
    "$pqclean/test/crypto_kem/$harness" "$pqclean/test/common/$generator" "$src"/*.c $common \
    -o "$work/$scheme.kat"
  "$work/$scheme.kat" > "$work/$scheme.rsp"
  got=$(sha256 "$work/$scheme.rsp")
  if [ "$got" != "$expected" ]; then
    echo "pq-kem-kat: $label: the rebuilt known-answer case has digest $got, META.yml pins $expected" >&2
    exit 1
  fi
  if ! cmp -s "$work/$scheme.rsp" "$vectors/$fixture"; then
    echo "pq-kem-kat: $label: the rebuilt known-answer case differs from $vectors/$fixture" >&2
    exit 1
  fi
  echo "pq-kem-kat: $label ok ($(basename "$dir"), sha256 $got)"
}

hqc_dir=$(crate_dir pqcrypto-hqc)
revision=$(awk '$1 == "version:" { print $2; exit }' "$hqc_dir/pqclean/crypto_kem/hqc-256/META.yml")
if [ "$revision" != "hqc-submission_2023-04-30" ]; then
  echo "pq-kem-kat: pqcrypto-hqc ships HQC revision '$revision', not hqc-submission_2023-04-30:" >&2
  echo "            a different revision is a different algorithm and needs a new handshake version" >&2
  exit 1
fi
if ls "$hqc_dir/pqclean/crypto_kem/hqc-256" | grep -qv -e '^clean$' -e '^META.yml$'; then
  echo "pq-kem-kat: pqcrypto-hqc ships an HQC-256 implementation other than clean" >&2
  exit 1
fi

check "HQC-256 ($revision)" pqcrypto-hqc hqc-256 PQCLEAN_HQC256_CLEAN hqckat.c hqckatrng.c "" hqc256-r4-20230430-kat-count0.rsp
check "ML-KEM-768" pqcrypto-mlkem ml-kem-768 PQCLEAN_MLKEM768_CLEAN nistkat.c nistkatrng.c "aes.c" mlkem768-kat-count0.rsp
check "ML-KEM-1024" pqcrypto-mlkem ml-kem-1024 PQCLEAN_MLKEM1024_CLEAN nistkat.c nistkatrng.c "aes.c" mlkem1024-kat-count0.rsp
echo "pq-kem-kat: all known-answer cases reproduce"
