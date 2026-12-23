# Shared helpers of the ObenBlock launch kit (sourced by obb-launch.sh).
# shellcheck shell=bash

kit_log() { printf '%s [obb-launch] %s\n' "$(date -u +%H:%M:%S)" "$*" >&2; }
kit_die() { printf 'obb-launch: error: %s\n' "$*" >&2; exit 2; }
kit_need() { command -v "$1" >/dev/null 2>&1 || kit_die "'$1' is required on this machine"; }

# Hosts and ports of OTHER systems. This kit never logs in to such a host
# and never binds such a port, whatever kit.conf says.
#   Hosts: the SHA-256 of the address in dotted text. Digests keep the
#   addresses out of this tree; they are a refusal list, not a secret.
#   Ports: 19100 and 19200 are used by another system on machines of this
#   provider; a listener on one of them means that system runs there.
KIT_REFUSED_HOST_DIGESTS="0158a234d9eaa3a27e9846c1c7b445734c37e35dc3d15d2f5c84217d405cf536 69e877e86f6e2522888c479dd20ed4077184840877646d3c91e1e659fc743319 b1314f4de6743bd68f087b2f97265f0b734c9aed53bb1be57d1984c32b5f096e f1cf49b1eef9cc2c9dd462280261c4a5dbcf37a242727941b90bf337047b706f"
KIT_REFUSED_PORTS="19100 19200"

# kit_refuse_other_hosts <address ...>: dies when one of them is on the
# refusal list. Every form of one IPv4 address is one address (leading
# zeros, a name=value entry of EXPLORER_NAMES, user@host).
kit_refuse_other_hosts() {
  local bad
  bad=$(python3 -I -c '
import hashlib, sys
refused = set(sys.argv[1].split())
seen = []
for raw in sys.argv[2:]:
    a = raw.split("=", 1)[0].rsplit("@", 1)[-1].strip()
    parts = a.split(".")
    if len(parts) == 4 and all(p.isdigit() for p in parts):
        a = ".".join(str(int(p)) for p in parts)
    if hashlib.sha256(a.encode()).hexdigest() in refused and a not in seen:
        seen.append(a)
print(" ".join(seen))
' "$KIT_REFUSED_HOST_DIGESTS" "$@") || kit_die "cannot check the hosts of kit.conf against the refusal list (python3)"
  [ -z "$bad" ] || kit_die "refused: $bad is a host of another production system and is never touched by this kit (KIT_REFUSED_HOST_DIGESTS in lib/common.sh); take it out of kit.conf"
}

# kit_refuse_other_ports <name ...>: each named setting must be a port
# number, and none may be a port of the refusal list.
kit_refuse_other_ports() {
  local name p
  for name in "$@"; do
    p=${!name}
    case $p in ''|*[!0-9]*) kit_die "$name in kit.conf must be a port number, got '$p'" ;; esac
    p=$((10#$p))
    case " $KIT_REFUSED_PORTS " in
      *" $p "*) kit_die "refused: $name=$p. Ports 19100 and 19200 belong to another system and are never bound by this kit" ;;
    esac
  done
}

# The shell lines a host runs before anything is installed on it: a listener
# on a refused port means another system runs there, and the host is left
# exactly as it is.
kit_remote_other_system_guard() {
  local p out=""
  for p in $KIT_REFUSED_PORTS; do
    out="${out}if sudo ss -ltnH 'sport = :$p' 2>/dev/null | grep -q .; then echo 'OTHER-SYSTEM port $p has a listener on this host' >&2; exit 43; fi; "
  done
  printf '%s' "$out"
}

# Load kit.conf (KIT_CONF overrides the path) and fill the defaults.
kit_load_conf() {
  KIT_CONF=${KIT_CONF:-$KIT_DIR/kit.conf}
  [ -f "$KIT_CONF" ] || kit_die "no $KIT_CONF: copy kit.conf.example to kit.conf and fill it"
  # shellcheck source=/dev/null
  . "$KIT_CONF"
  : "${HOSTS:?HOSTS is empty in kit.conf}"
  SSH_USER=${SSH_USER:-ubuntu}
  BUILD_DIR=${BUILD_DIR:-obenblock-launch}
  BUILD_JOBS=${BUILD_JOBS:-28}
  STRATUM_V1_PORT=${STRATUM_V1_PORT:-3333}
  STRATUM_V2_PORT=${STRATUM_V2_PORT:-3334}
  MINER_THREADS=${MINER_THREADS:-${MINE_THREADS:-auto}}
  MINER_LABEL_PREFIX=${MINER_LABEL_PREFIX:-cpu}
  NODE_MINE=${NODE_MINE:-off}
  WITNESS=${WITNESS:-on}
  WITNESS_SHARE_THREADS=${WITNESS_SHARE_THREADS:-1}
  STRATUM_PROXY=${STRATUM_PROXY:-off}
  STRATUM_PROXY_PORT=${STRATUM_PROXY_PORT:-3335}
  EXPLORER_TLS=${EXPLORER_TLS:-letsencrypt}
  EXPLORER_PORT=${EXPLORER_PORT:-2087}
  DNS_SEED=${DNS_SEED:-none}
  # The network this configuration installs: mainnet (default) or the public
  # test network. Everything that differs follows from it here.
  NETWORK=${NETWORK:-mainnet}
  case $NETWORK in
    mainnet) KIT_P2P_PORT=18110; KIT_RPC_PORT=18210; KIT_METRICS_PORT=18310; KIT_CHAIN_ID=0x4f420001; KIT_TICKER=OBB ;;
    testnet) KIT_P2P_PORT=18112; KIT_RPC_PORT=18212; KIT_METRICS_PORT=18312; KIT_CHAIN_ID=0x4f420003; KIT_TICKER=tOBB ;;
    *) kit_die "NETWORK in kit.conf must be mainnet or testnet (regtest is rehearse-regtest.sh), got '$NETWORK'" ;;
  esac
  # Roles per host (default: every host does everything, as before).
  #   STRATUM_PUBLIC_HOSTS  hosts whose Stratum ports are open to outside
  #                         miners; on the others the servers listen on
  #                         127.0.0.1 and no Stratum port is opened
  #   MINER_OFF_HOSTS       hosts whose CPU miner unit stays off
  #   EXPLORER_HOSTS        hosts that serve the public explorer API (the
  #                         origins the site step writes)
  #   WITNESS_OFF_HOSTS     hosts that hold no witness key and run no
  #                         witness duty (a public front host)
  STRATUM_PUBLIC_HOSTS=${STRATUM_PUBLIC_HOSTS-$HOSTS}
  MINER_OFF_HOSTS=${MINER_OFF_HOSTS:-}
  EXPLORER_HOSTS=${EXPLORER_HOSTS-$HOSTS}
  WITNESS_OFF_HOSTS=${WITNESS_OFF_HOSTS:-}
  local role_host
  for role_host in $STRATUM_PUBLIC_HOSTS $MINER_OFF_HOSTS $EXPLORER_HOSTS $WITNESS_OFF_HOSTS; do
    kit_is_known_host "$role_host" || kit_die "$role_host is named in STRATUM_PUBLIC_HOSTS, MINER_OFF_HOSTS, EXPLORER_HOSTS or WITNESS_OFF_HOSTS but is not in HOSTS"
  done
  # Other systems: no step runs with one of their hosts or ports in kit.conf.
  # shellcheck disable=SC2086
  kit_refuse_other_hosts $HOSTS ${KEY_HOSTS:-} ${PW_HOSTS:-} ${BUILD_HOST:-} ${EXPLORER_NAMES:-}
  kit_refuse_other_ports KIT_P2P_PORT KIT_RPC_PORT KIT_METRICS_PORT STRATUM_V1_PORT STRATUM_V2_PORT STRATUM_PROXY_PORT EXPLORER_PORT
  if [ -z "${SRC_DIR:-}" ]; then
    SRC_DIR=$(cd "$KIT_DIR/../.." 2>/dev/null && pwd)
  fi
  STATE_DIR=${STATE_DIR:-$KIT_DIR/state}
  # Never ship the kit's state (secrets, tarballs, logs) or kit.conf with a
  # source copy: excluded from every rsync of SRC_DIR (build host and the
  # rehearsal copy). A STATE_DIR elsewhere inside SRC_DIR is refused.
  KIT_SRC_EXCLUDES=(--exclude /target --exclude /.git --exclude /deploy/obenblock-launch/state
                    --exclude /deploy/obenblock-launch/kit.conf)
  local sd src_abs
  mkdir -p "$STATE_DIR"
  sd=$(cd "$STATE_DIR" && pwd -P)
  src_abs=$(cd "${SRC_DIR:-$KIT_DIR/../..}" 2>/dev/null && pwd -P || true)
  if [ -n "$src_abs" ]; then
    case $sd/ in
      "$src_abs"/deploy/obenblock-launch/state/) ;;
      "$src_abs"/*) kit_die "STATE_DIR=$STATE_DIR is inside SRC_DIR: it would be copied to the build host" ;;
    esac
  fi
  SITE_OUT=${SITE_OUT:-$STATE_DIR/site-deploy}
  RELEASE_URL=${RELEASE_URL:-}
  # Release signatures (docs/RELEASE-SIGNING.md). Empty RELSIG_KEYSET: no key
  # is pinned and a release is installed as before, without a signature check.
  RELSIG_KEYSET=${RELSIG_KEYSET:-}
  RELSIG_BIN=${RELSIG_BIN:-}
  mkdir -p "$STATE_DIR/logs" "$STATE_DIR/secrets" "$STATE_DIR/dist"
  chmod 700 "$STATE_DIR/secrets"
}

kit_src_check() {
  [ -f "$SRC_DIR/crates/gnb-crypto/src/core/genesis.rs" ] || kit_die "SRC_DIR=$SRC_DIR is not an ObenBlock checkout"
}

kit_is_pw_host() {
  case " ${PW_HOSTS:-} " in *" $1 "*) return 0 ;; esac
  return 1
}

kit_is_known_host() {
  case " $HOSTS " in *" $1 "*) return 0 ;; esac
  return 1
}

KIT_SSH_OPTS=(-o BatchMode=yes -o ConnectTimeout=15 -o ServerAliveInterval=30)

# Run a command string on a host (remote shell syntax). Key hosts use the
# key; password hosts go through expect with ssh -tt (stdout then carries
# CR line ends, which the callers strip).
kit_run() {
  local h=$1; shift
  if kit_is_pw_host "$h"; then
    [ -f "$PW_FILE" ] || kit_die "password file $PW_FILE not found"
    expect -f "$KIT_DIR/lib/pw-ssh.exp" run "$SSH_USER@$h" "$PW_FILE" "$*"
  else
    ssh "${KIT_SSH_OPTS[@]}" -i "$SSH_KEY" "$SSH_USER@$h" "$*"
  fi
}

kit_put() {
  local h=$1 src=$2 dst=$3
  if kit_is_pw_host "$h"; then
    expect -f "$KIT_DIR/lib/pw-ssh.exp" put "$SSH_USER@$h" "$PW_FILE" "$src" "$dst" >/dev/null
  else
    scp -q "${KIT_SSH_OPTS[@]}" -i "$SSH_KEY" "$src" "$SSH_USER@$h:$dst"
  fi
}

kit_get() {
  local h=$1 src=$2 dst=$3
  if kit_is_pw_host "$h"; then
    expect -f "$KIT_DIR/lib/pw-ssh.exp" get "$SSH_USER@$h" "$PW_FILE" "$src" "$dst" >/dev/null
  else
    scp -q "${KIT_SSH_OPTS[@]}" -i "$SSH_KEY" "$SSH_USER@$h:$src" "$dst"
  fi
}

# The source tree on the build host (no target/, no .git).
kit_sync_src() {
  kit_is_pw_host "$BUILD_HOST" && kit_die "BUILD_HOST must be a key host"
  kit_run "$BUILD_HOST" "mkdir -p ~/$BUILD_DIR/src"
  rsync -az --delete "${KIT_SRC_EXCLUDES[@]}" \
    -e "ssh ${KIT_SSH_OPTS[*]} -i $SSH_KEY" "$SRC_DIR/" "$SSH_USER@$BUILD_HOST:$BUILD_DIR/src/"
}

# Environment of every cargo command on the build host.
kit_cargo_env() {
  printf 'export PATH=$HOME/.cargo/bin:$PATH CARGO_BUILD_JOBS=%s CARGO_TERM_COLOR=never BINDGEN_EXTRA_CLANG_ARGS=-I/usr/lib/gcc/x86_64-linux-gnu/13/include' "$BUILD_JOBS"
}

# Multiaddrs of the hosts other than $1, space separated.
kit_peers_for() {
  local self=$1 out="" h
  for h in $HOSTS; do
    [ "$h" = "$self" ] && continue
    out="${out:+$out }/ip4/$h/tcp/$KIT_P2P_PORT"
  done
  printf '%s' "$out"
}

# Whether host $1 is in the space-separated list $2.
kit_in_list() {
  case " $2 " in *" $1 "*) return 0 ;; esac
  return 1
}

# The roles of host $1, as install.sh takes them.
kit_stratum_public() { if kit_in_list "$1" "$STRATUM_PUBLIC_HOSTS"; then printf on; else printf off; fi; }
kit_miner() { if kit_in_list "$1" "$MINER_OFF_HOSTS"; then printf off; else printf on; fi; }
kit_explorer_for() { if kit_in_list "$1" "$EXPLORER_HOSTS"; then printf '%s' "$EXPLORER_TLS"; else printf none; fi; }
kit_witness() { if kit_in_list "$1" "$WITNESS_OFF_HOSTS"; then printf off; else printf '%s' "$WITNESS"; fi; }

# The hosts that run the witness duty, comma separated (verify_summary.py).
kit_witness_hosts() {
  local h out=""
  for h in $HOSTS; do
    kit_in_list "$h" "$WITNESS_OFF_HOSTS" || out="${out:+$out,}$h"
  done
  printf '%s' "$out"
}

# The hosts that run the CPU miner, comma separated (verify_summary.py).
kit_miner_hosts() {
  local h out=""
  for h in $HOSTS; do
    kit_in_list "$h" "$MINER_OFF_HOSTS" || out="${out:+$out,}$h"
  done
  printf '%s' "$out"
}

# "placeholder" while the genesis of the public test network is not mined in
# the tree at $1, otherwise "launched". A tree without the test network is
# refused.
kit_testnet_genesis() {
  local f="$1/crates/gnb-crypto/src/core/genesis.rs"
  grep -q '^pub const OBB_TESTNET_GENESIS_TIMESTAMP: u64 = ' "$f" || kit_die "$1 has no public test network (OBB_TESTNET_GENESIS_TIMESTAMP)"
  if grep -q '^pub const OBB_TESTNET_GENESIS_TIMESTAMP: u64 = 0;$' "$f"; then printf placeholder; else printf launched; fi
}

kit_dashed() { printf '%s' "$1" | tr . -; }

# The explorer API origin name of host $1: its entry in EXPLORER_NAMES
# ("<ip>=<name> ..."; DNS-only A records in the owner's zone, preferred),
# else <ip-with-dashes>.sslip.io (fallback).
kit_explorer_name() {
  local e
  for e in ${EXPLORER_NAMES:-}; do
    [ "${e%%=*}" = "$1" ] && { printf '%s' "${e#*=}"; return; }
  done
  printf '%s.sslip.io' "$(kit_dashed "$1")"
}

# The CPU miner's worker label on host $1 (cpu-192-0-2-1).
kit_miner_label() { printf '%s-%s' "$MINER_LABEL_PREFIX" "$(kit_dashed "$1")"; }

kit_check_address() {
  local addr=$1 network=${2:-mainnet}
  case $addr in
    *LAUNCH-PLACEHOLDER*|'') kit_die "OWNER_ADDRESS is still the placeholder in kit.conf" ;;
  esac
  python3 -I "$KIT_DIR/lib/check_address.py" "$SRC_DIR/reference" "$addr" "$network" \
    || kit_die "OWNER_ADDRESS '$addr' is not a valid ObenBlock $network address"
}

# Selected hosts: the arguments, or every host, into $SEL (a die here stops
# the whole script, unlike inside a command substitution).
kit_select_hosts() {
  local h
  SEL=""
  if [ $# -eq 0 ]; then SEL=$HOSTS; return; fi
  for h in "$@"; do
    kit_is_known_host "$h" || kit_die "$h is not in HOSTS"
    SEL="${SEL:+$SEL }$h"
  done
}

# ── Release signatures (tools/relsig, docs/RELEASE-SIGNING.md) ──────────────
# A release tarball state/dist/<name>.tar.gz has its signature bundle next to
# it, state/dist/<name>.relsig/:
#   manifest            the canonical manifest of the tarball (release-manifest)
#   manifest.minisig    the owner's minisign (Ed25519) signature of the manifest
#   <label>.slhsig      one SLH-DSA-SHAKE-256s signature file per signer
#   artifacts/          the tarball alone, for `relsig sign --dir`
# With RELSIG_KEYSET pinned in kit.conf, a release is installed on a host only
# if `relsig verify` accepts it against that key set: the minisign signature
# AND the threshold of SLH-DSA signatures, over a manifest that lists exactly
# this tarball. There is no switch that skips part of the check.

kit_relsig_bundle() { printf '%s.relsig' "${1%.tar.gz}"; }

# The relsig binary into $RELSIG_EXE: RELSIG_BIN, or the release build of
# tools/relsig in SRC_DIR. Dies when there is none (a pinned key set never
# falls back to "not checked").
kit_relsig_exe() {
  RELSIG_EXE=${RELSIG_BIN:-$SRC_DIR/tools/relsig/target/release/relsig}
  [ -x "$RELSIG_EXE" ] || kit_die "no relsig binary at $RELSIG_EXE: build it (cargo build --release --locked --manifest-path $SRC_DIR/tools/relsig/Cargo.toml) or set RELSIG_BIN in kit.conf"
}

# kit_relsig_gate <tarball>: the signature check of one release tarball.
#   No key set pinned: one log line, RELSIG_SHA256 and RELSIG_SHA512 empty,
#   return 0 (the kit goes on exactly as it did before this check existed).
#   Key set pinned: dies unless relsig accepts the release; on success
#   RELSIG_SHA256 and RELSIG_SHA512 are the tarball's digests from the
#   verified manifest (each host re-checks the uploaded file against them).
kit_relsig_gate() {
  local tarball=$1 name id bundle scratch sig rc=0 out line n=0
  local args=()
  RELSIG_SHA256="" RELSIG_SHA512=""
  name=$(basename "$tarball" .tar.gz)
  id=${name#obenblock-release-}
  if [ -z "$RELSIG_KEYSET" ]; then
    kit_log "release signatures: no key set pinned (RELSIG_KEYSET is empty in kit.conf): $name is NOT signature-checked, as before"
    return 0
  fi
  [ -f "$RELSIG_KEYSET" ] || kit_die "release signatures: the pinned key set RELSIG_KEYSET=$RELSIG_KEYSET does not exist: $name is refused"
  kit_relsig_exe
  bundle=$(kit_relsig_bundle "$tarball")
  [ -f "$bundle/manifest" ] || kit_die "release signatures: no manifest in $bundle (run ./obb-launch.sh release-manifest, then sign it): $name is refused"
  # Everything is checked from a private copy made now, so what is verified
  # is what the digests below are read from. The tarball goes alone into its
  # own directory: the manifest must list exactly it.
  scratch=$(mktemp -d "$STATE_DIR/dist/.relsig-check.XXXXXX") || kit_die "release signatures: cannot create a scratch directory in $STATE_DIR/dist"
  mkdir "$scratch/release" "$scratch/sigs"
  cp "$RELSIG_KEYSET" "$scratch/keyset"
  cp "$bundle/manifest" "$scratch/manifest"
  args=(verify --keyset "$scratch/keyset" --dir "$scratch/release" --manifest "$scratch/manifest" --release "$id")
  if [ -f "$bundle/manifest.minisig" ]; then
    cp "$bundle/manifest.minisig" "$scratch/manifest.minisig"
    args+=(--minisig "$scratch/manifest.minisig")
  fi
  for sig in "$bundle"/*.slhsig; do
    [ -f "$sig" ] || continue
    cp "$sig" "$scratch/sigs/"
    args+=(--sig "$scratch/sigs/$(basename "$sig")")
    n=$((n + 1))
  done
  ln "$tarball" "$scratch/release/$name.tar.gz" 2>/dev/null || cp "$tarball" "$scratch/release/$name.tar.gz"
  out=$("$RELSIG_EXE" "${args[@]}" 2>&1) || rc=$?
  if [ $rc -eq 0 ]; then
    line=$(awk -v n="$name.tar.gz" 'NF == 5 && $5 == n { print $1, $3 }' "$scratch/manifest")
    RELSIG_SHA256=${line%% *}
    RELSIG_SHA512=${line##* }
  fi
  rm -rf "$scratch"
  if [ $rc -ne 0 ]; then
    printf '%s\n' "$out" >&2
    kit_die "release signatures: relsig refused $name (exit $rc; $n SLH-DSA signature file(s) in $bundle): nothing was installed"
  fi
  case $RELSIG_SHA256 in *[!0-9a-f]*|'') RELSIG_SHA256="" ;; esac
  case $RELSIG_SHA512 in *[!0-9a-f]*|'') RELSIG_SHA512="" ;; esac
  if [ ${#RELSIG_SHA256} -ne 64 ] || [ ${#RELSIG_SHA512} -ne 128 ]; then
    kit_die "release signatures: the verified manifest does not list $name.tar.gz: nothing was installed"
  fi
  kit_log "release signatures: $(printf '%s' "$out" | tail -1)"
}
