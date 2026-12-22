#!/bin/bash
# Mine the ObenBlock mainnet genesis in a source tree and check it
# (docs/OBENBLOCK-GENESIS.md steps 2 to 5). Runs on the build host, from
# obb-launch.sh genesis (real launch) or rehearse-regtest.sh (dry run in a
# scratch copy).
#
#   genesis-build.sh <src-dir> <launch unix time> [--full-tests] [--rehearsal]
#
# 0. refuses while the founder public key of the genesis ledger is pending
#    (lib/apply_founder_key.py, docs/OBENBLOCK-GENESIS.md "Founder key");
#    --rehearsal searches all the same and says that nothing launches on
#    its result;
# 1. builds gnb-mine-genesis and mines at the given timestamp (2^32
#    SHA-256d on average, seconds on 32 threads);
# 2. writes the constants into crates/gnb-crypto/src/core/genesis.rs and
#    reference/obb_genesis.py (lib/apply_genesis.py), then rewrites and
#    checks reference/obb_genesis_vectors.json;
# 3. runs the genesis and consensus tests (the whole workspace with
#    --full-tests);
# 4. prints GENESIS_* lines with the block id.
# It never commits anything.
set -euo pipefail
die() { echo "genesis-build.sh: $*" >&2; exit 2; }
[ $# -ge 2 ] || die "usage: genesis-build.sh <src-dir> <launch unix time> [--full-tests] [--rehearsal]"
SRC=$(cd "$1" && pwd); TS=$2; FULL=""; REHEARSAL=""
for a in "${@:3}"; do
  case $a in --full-tests) FULL=$a ;; --rehearsal) REHEARSAL=$a ;; '') ;; *) die "unknown option $a" ;; esac
done
KIT=$(cd "$(dirname "$0")/.." && pwd)
case $TS in ''|*[!0-9]*) die "timestamp must be decimal unix seconds" ;; esac
[ "$TS" -gt 0 ] && [ "$TS" -lt 4294967296 ] || die "timestamp must fit a u32"
export PATH=$HOME/.cargo/bin:$PATH CARGO_TERM_COLOR=never
export BINDGEN_EXTRA_CLANG_ARGS=${BINDGEN_EXTRA_CLANG_ARGS:--I/usr/lib/gcc/x86_64-linux-gnu/13/include}
cd "$SRC"

state=$(python3 -I "$KIT/lib/apply_genesis.py" status "$SRC")
[ "$state" = placeholder ] || die "the source already has a mainnet genesis ($state)"
founder=$(python3 -I "$KIT/lib/apply_founder_key.py" status "$SRC")
echo "== founder key: $founder"
case $founder in
  set\ *) ;;
  pending\ *)
    [ -n "$REHEARSAL" ] || die "the founder public key of the genesis ledger is pending: the owner prints it with 'gnb-cli --chain obenblock --mainnet pubkey <keystore.json>' and 'obb-launch.sh founder-key <file>' writes it (docs/OBENBLOCK-GENESIS.md, Founder key). The genesis is not mined before it"
    echo "REHEARSAL with the founder public key pending: no node starts on this genesis" ;;
  *) die "unexpected founder key state: $founder" ;;
esac

blockers=$(python3 -I "$KIT/lib/genesis_blockers.py" status "$SRC") || die "the open blockers of the mainnet genesis cannot be read from the source"
echo "== open blockers of the mainnet genesis: $blockers"
case $blockers in
  none) ;;
  open\ *)
    [ -n "$REHEARSAL" ] || die "the mainnet genesis has open blockers ($blockers): it is not mined before each is closed in the source (OBB_MAINNET_GENESIS_BLOCKERS, docs/OBENBLOCK-GENESIS.md)"
    echo "REHEARSAL with open blockers: its result launches nothing" ;;
  *) die "unexpected blocker state: $blockers" ;;
esac

echo "== build gnb-mine-genesis"
cargo build -q --release -p gnb --bin gnb-mine-genesis
echo "== mine: --chain obenblock --timestamp $TS ($(date -u -d "@$TS" '+%Y-%m-%d %H:%M:%S UTC'))"
# shellcheck disable=SC2086  # REHEARSAL is empty or one flag
./target/release/gnb-mine-genesis --chain obenblock --timestamp "$TS" $REHEARSAL | tee genesis-mine.log
python3 -I "$KIT/lib/apply_genesis.py" parse genesis-mine.log > genesis-result.env

echo "== write the constants"
python3 -I "$KIT/lib/apply_genesis.py" apply "$SRC" genesis-mine.log
python3 reference/obb_genesis.py --write
python3 reference/obb_genesis.py --check

echo "== genesis and consensus tests"
cargo test -q --release -p gnb-crypto genesis
cargo test -q --release -p gnb-crypto --test obb_genesis_vectors --test obb_genesis_process_chain --test obb_genesis_regtest --test obb_merkle_vectors
cargo test -q --release -p gnb --test obb_regtest_genesis --test obb_sha256d_mining
if [ "$FULL" = --full-tests ]; then
  echo "== workspace tests"
  cargo test -q --release --workspace
fi

echo "== result"
cat genesis-result.env
python3 -I "$KIT/lib/apply_genesis.py" status "$SRC"
echo "founder key: $(python3 -I "$KIT/lib/apply_founder_key.py" status "$SRC")"
