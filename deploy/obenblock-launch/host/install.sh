#!/bin/bash
# Install or upgrade ObenBlock mainnet on this host (Ubuntu; run with sudo).
#
#   install.sh --release <dir> --owner <obb1...> --peers "<multiaddr> ..."
#              [--node-mine on|off] [--miner-threads auto|N]
#              [--witness on|off] [--share-threads N]
#              [--explorer letsencrypt|none] [--explorer-port 2087]
#              [--explorer-key <file>] [--explorer-auth hmac|hmac+static]
#              [--dns-seed none|default]
#              [--asic-bridge on|off] [--asic-bridge-port 5555]
#              [--asic-bridge-allow "<address or CIDR> ..." | any]
#              [--network mainnet|regtest] [--root <dir>]
#
# Installs the release into /opt/obenblock/releases/<id> and points
# /opt/obenblock/current at it (the previous target becomes
# /opt/obenblock/previous, for rollback.sh), writes /etc/obenblock/*.env and
# the keys, installs and enables the units, and opens the ports in ufw. It
# does NOT start anything: obb-launch.sh start does, in order.
#
# On every host:
#   obenblock-node          the node, peers = the other hosts, P2P 18110
#                           public, RPC 18210 on 127.0.0.1 with the API key
#                           /etc/obenblock/rpc.key, its own CPU miner (--mine,
#                           logical CPUs - 2 threads, payout = the owner
#                           address), PoWit witness duty
#   obenblock-explorer-api  the read-only API for the obenblock.xyz Worker
#
# With --asic-bridge on (default off), also:
#   obenblock-kheavy-bridge the kHeavyHash stratum bridge for ASICs
#                           (tools/obenblock-stratum, the draft
#                           docs/obip/obip-0015.md; NOT tested on ASIC
#                           hardware): stratum on --asic-bridge-port, open in
#                           ufw only to --asic-bridge-allow, every block paid
#                           to the owner address, metrics on 127.0.0.1:18312.
#                           The release must be built with --with-bridge.
# With --asic-bridge off the unit, its env file and its ufw rules are removed.
#
# The proof of work is kHeavyHash, which Bitcoin-dialect Stratum cannot
# carry. Solo miners and pools can also use getblocktemplate / submitblock
# on the node's RPC. The units, env files and ufw rules an older release of
# this kit installed for SHA-256d Stratum (obenblock-cpu-miner,
# obenblock-stratum, 3333-3335/tcp) are retired here.
#
# Only obenblock-* units, the obenblock* users and the paths above are
# touched. GnB (gnb-node, /opt/gnb, /var/lib/gnb) and every bloch-* unit stay
# as they are; the script refuses when a port it needs belongs to another
# process.
#
# --root <dir> stages every file under <dir> instead (no users, no
# ownership, no ufw, no systemctl): the rehearsal and the tests use it.
set -euo pipefail
die() { echo "install.sh: $*" >&2; exit 2; }
say() { echo "install.sh: $*"; }

RELEASE="" OWNER="" PEERS="" MINER_THREADS=auto
WITNESS=on SHARE_THREADS=1 NODE_MINE=on
EXPLORER=none EXPLORER_PORT=2087 EXPLORER_KEY="" EXPLORER_AUTH=hmac+static DNS_SEED=none NETWORK=mainnet ROOT=""
ASIC_BRIDGE=off ASIC_BRIDGE_PORT=5555 ASIC_BRIDGE_ALLOW=""
while [ $# -gt 0 ]; do
  case $1 in
    --release) RELEASE=$2; shift 2 ;;
    --owner) OWNER=$2; shift 2 ;;
    --peers) PEERS=$2; shift 2 ;;
    --miner-threads|--threads) MINER_THREADS=$2; shift 2 ;;
    --witness) WITNESS=$2; shift 2 ;;
    --share-threads) SHARE_THREADS=$2; shift 2 ;;
    --node-mine) NODE_MINE=$2; shift 2 ;;
    --explorer) EXPLORER=$2; shift 2 ;;
    --explorer-port) EXPLORER_PORT=$2; shift 2 ;;
    --explorer-key) EXPLORER_KEY=$2; shift 2 ;;
    --explorer-auth) EXPLORER_AUTH=$2; shift 2 ;;
    --dns-seed) DNS_SEED=$2; shift 2 ;;
    --network) NETWORK=$2; shift 2 ;;
    --root) ROOT=$2; shift 2 ;;
    --asic-bridge) ASIC_BRIDGE=$2; shift 2 ;;
    --asic-bridge-port) ASIC_BRIDGE_PORT=$2; shift 2 ;;
    --asic-bridge-allow) ASIC_BRIDGE_ALLOW=$2; shift 2 ;;
    --stratum*|--miner-label) die "$1 is gone: the node has no Stratum server (kHeavyHash); the ASIC bridge is --asic-bridge (docs/obip/obip-0015.md)" ;;
    *) die "unknown argument $1" ;;
  esac
done

# ── Validation: nothing unchecked reaches a file systemd or a shell reads ──
isnum() { case $2 in ''|*[!0-9]*) die "$1 must be a decimal number" ;; esac; }
isonoff() { case $2 in on|off) ;; *) die "$1 must be on or off" ;; esac; }
[ -d "$RELEASE" ] || die "--release $RELEASE is not a directory"
[ -f "$RELEASE/RELEASE" ] || die "$RELEASE/RELEASE missing (not a kit release)"
case $OWNER in
  ''|*[!A-Za-z0-9]*) die "--owner must be an alphanumeric ObenBlock address" ;;
esac
case $NETWORK in
  mainnet) case $OWNER in obb1t*|obb1n*|tobb1*|obb1[!qmz]*) die "--owner is not a mainnet address" ;; obb1*) ;; *) die "--owner must start with obb1" ;; esac ;;
  regtest) case $OWNER in obb1t*|obb1n*|tobb1*) ;; *) die "--owner must be a regtest address (obb1t, obb1n, tobb1)" ;; esac ;;
  *) die "--network must be mainnet or regtest" ;;
esac
case $MINER_THREADS in
  auto) ;;
  *) isnum --miner-threads "$MINER_THREADS"; [ "$MINER_THREADS" -ge 1 ] || die "--miner-threads must be auto or at least 1" ;;
esac
isnum --share-threads "$SHARE_THREADS"
isonoff --witness "$WITNESS"; isonoff --node-mine "$NODE_MINE"
for p in $PEERS; do
  case $p in /*) ;; *) die "peer '$p' is not a multiaddr" ;; esac
  case $p in *[!A-Za-z0-9./:_-]*) die "peer '$p' has characters outside a multiaddr" ;; esac
done
case $EXPLORER in letsencrypt|none) ;; *) die "--explorer must be letsencrypt or none" ;; esac
isnum --explorer-port "$EXPLORER_PORT"
case $EXPLORER_AUTH in hmac|hmac+static) ;; *) die "--explorer-auth must be hmac or hmac+static" ;; esac
case $DNS_SEED in none|default) ;; *) die "--dns-seed must be none or default" ;; esac
[ -z "$EXPLORER_KEY" ] || [ -f "$EXPLORER_KEY" ] || die "--explorer-key $EXPLORER_KEY not found"
isonoff --asic-bridge "$ASIC_BRIDGE"
isnum --asic-bridge-port "$ASIC_BRIDGE_PORT"
if [ "$ASIC_BRIDGE" = on ]; then
  { [ "$ASIC_BRIDGE_PORT" -ge 1024 ] && [ "$ASIC_BRIDGE_PORT" -le 65535 ]; } || die "--asic-bridge-port must be 1024..65535"
  case $ASIC_BRIDGE_PORT in 18110|18111|18210|18211|18310|18311|18312|2086|2087|"$EXPLORER_PORT") die "--asic-bridge-port $ASIC_BRIDGE_PORT is a port of the node, the explorer API or the bridge's metrics" ;; esac
  # The stratum port is plaintext and unauthenticated: who may reach it is
  # stated, never implied.
  [ -n "$ASIC_BRIDGE_ALLOW" ] || die "--asic-bridge on needs --asic-bridge-allow \"<address or CIDR> ...\" (or the word any)"
  if [ "$ASIC_BRIDGE_ALLOW" != any ]; then
    for src in $ASIC_BRIDGE_ALLOW; do
      case $src in *[!0-9A-Fa-f.:/]*|/*|.*) die "--asic-bridge-allow: '$src' is not an address or a CIDR" ;; esac
    done
  fi
fi

ID=$(sed -n 's/^id=//p' "$RELEASE/RELEASE")
case $ID in ''|*[!A-Za-z0-9._-]*) die "bad release id '$ID'" ;; esac
GENESIS=$(sed -n 's/^genesis=//p' "$RELEASE/RELEASE")
if [ "$NETWORK" = mainnet ]; then
  case $GENESIS in
    [0-9a-f]*) [ ${#GENESIS} -eq 64 ] || die "release genesis '$GENESIS' is not a block id" ;;
    *) die "release $ID has no mainnet genesis (built from the launch placeholder)" ;;
  esac
fi
for f in obenblock obenblock-cli obenblock-launch; do
  [ -x "$RELEASE/$f" ] || die "release $ID has no $f"
done
if [ "$ASIC_BRIDGE" = on ]; then
  [ -x "$RELEASE/obenblock-kheavy-bridge" ] || die "release $ID has no obenblock-kheavy-bridge: build it with ASIC_BRIDGE=on (release-build.sh --with-bridge)"
  [ -f "$RELEASE/units/obenblock-kheavy-bridge.service" ] || die "release $ID has no obenblock-kheavy-bridge.service"
fi
if [ "$NETWORK" = mainnet ]; then P2P=18110; RPC=18210; else P2P=18111; RPC=18211; fi

STAGE=0
if [ -n "$ROOT" ]; then
  STAGE=1
  mkdir -p "$ROOT"
  ROOT=$(cd "$ROOT" && pwd)
else
  [ "$(id -u)" -eq 0 ] || die "run with sudo (or --root <dir> to stage)"
fi
R=$ROOT

(cd "$RELEASE" && sha256sum --quiet -c SHA256SUMS) || die "release checksums do not match"

# ── Ports: free, or already ours ──
port_owner() {
  ss -ltnpH "sport = :$1" 2>/dev/null | sed -n 's/.*users:(("\([^"]*\)".*/\1/p' | head -1
}
if [ $STAGE -eq 0 ]; then
  check_ports="$P2P $RPC"
  [ "$EXPLORER" = letsencrypt ] && check_ports="$check_ports $EXPLORER_PORT"
  [ "$ASIC_BRIDGE" = on ] && check_ports="$check_ports $ASIC_BRIDGE_PORT 18312"
  for port in $check_ports; do
    who=$(port_owner "$port")
    case $who in
      ''|obenblock|python3|obenblock-kheav*) ;;
      *) die "port $port is in use by '$who'" ;;
    esac
  done
fi

own() { [ $STAGE -eq 1 ] || chown "$@"; }
sysuser() {
  id -u "$1" >/dev/null 2>&1 || useradd --system --no-create-home --home-dir "${2:-/nonexistent}" \
      --shell /usr/sbin/nologin "$1"
}

# ── Users ──
if [ $STAGE -eq 0 ]; then
  getent group obenblock-rpc >/dev/null || groupadd --system obenblock-rpc
  sysuser obenblock /var/lib/obenblock
  sysuser obenblock-api
  usermod -a -G obenblock-rpc obenblock
  if [ "$ASIC_BRIDGE" = on ]; then
    # Its own user: it reads the RPC key (group obenblock-rpc) and nothing
    # else of the node.
    sysuser obenblock-bridge
  fi
fi

# ── Files ──
install -d -m 755 "$R/opt/obenblock/releases" "$R/opt/obenblock/share" "$R/etc/systemd/system"
install -d -m 755 "$R/etc/obenblock"
install -d -m 750 "$R/var/lib/obenblock"
own obenblock:obenblock "$R/var/lib/obenblock"

DEST=$R/opt/obenblock/releases/$ID
if [ -d "$DEST" ] && ! cmp -s "$DEST/SHA256SUMS" "$RELEASE/SHA256SUMS"; then
  die "release $ID is already installed with other contents (rebuilt under the same id): rebuild (the id carries a content digest) or remove $DEST"
fi
if [ ! -d "$DEST" ]; then
  tmp=$DEST.partial
  rm -rf "$tmp"
  cp -a "$RELEASE" "$tmp"
  chmod -R go-w "$tmp"
  own -R root:root "$tmp"
  mv "$tmp" "$DEST"
fi
(cd "$DEST" && sha256sum --quiet -c SHA256SUMS) || die "installed release $DEST does not match its SHA256SUMS"
cur=$(readlink "$R/opt/obenblock/current" 2>/dev/null || true)
if [ -n "$cur" ] && [ "$cur" != "releases/$ID" ]; then
  ln -sfn "$cur" "$R/opt/obenblock/previous"
fi
ln -sfn "releases/$ID" "$R/opt/obenblock/current"

SNAP=$R/opt/obenblock/share/bloch-g3-carryover.tsv
if [ ! -s "$SNAP" ]; then
  gzip -dc "$RELEASE/share/bloch-g3-carryover.tsv.gz" > "$SNAP.partial"
  chmod 644 "$SNAP.partial"
  mv "$SNAP.partial" "$SNAP"
fi

newsecret() { head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n'; }

# Node API key (privileged RPC: getblocktemplate/submitblock for a local
# solo miner or pool, operator recovery calls). Generated once, never
# overwritten.
if [ ! -s "$R/etc/obenblock/rpc.key" ]; then
  newsecret > "$R/etc/obenblock/rpc.key.partial"
  mv "$R/etc/obenblock/rpc.key.partial" "$R/etc/obenblock/rpc.key"
fi
chmod 640 "$R/etc/obenblock/rpc.key"
own root:obenblock-rpc "$R/etc/obenblock/rpc.key"

if [ -n "$EXPLORER_KEY" ]; then
  install -m 640 "$EXPLORER_KEY" "$R/etc/obenblock/explorer-api.key"
  own root:obenblock-api "$R/etc/obenblock/explorer-api.key"
fi

# PoWit witness key (KES, gnb-cli witnesskeygen), generated once on the host
# and never copied anywhere: exactly one signer per key (PoCI §8). Its
# password is a random line in /etc/obenblock/witness.pw. The key directory
# is the node's (the duty writes the high-water file beside the key).
WKEY=/var/lib/obenblock/witness/witness-key.json
WPW=/etc/obenblock/witness.pw
if [ "$WITNESS" = on ]; then
  install -d -m 700 "$R/var/lib/obenblock/witness"
  own obenblock:obenblock "$R/var/lib/obenblock/witness"
  if [ ! -s "$R$WPW" ]; then
    (umask 077; newsecret > "$R$WPW.partial")
    mv "$R$WPW.partial" "$R$WPW"
  fi
  # root only: the node gets it through systemd LoadCredential (drop-in
  # below), in its private /run/credentials directory.
  chmod 600 "$R$WPW"
  own root:root "$R$WPW"
  install -d -m 755 "$R/etc/systemd/system/obenblock-node.service.d"
  printf '[Service]\nLoadCredential=witness.pw:%s\n' "$WPW" > "$R/etc/systemd/system/obenblock-node.service.d/witness.conf"
  if [ ! -s "$R$WKEY" ]; then
    say "generating the PoWit witness key (KES depth 12, a few minutes)"
    # As root (the password reaches the CLI in its environment only), then
    # handed to the node's user.
    GNB_WALLET_PASSWORD=$(cat "$R$WPW") "$RELEASE/obenblock-cli" --chain obenblock witnesskeygen "$R$WKEY.partial" \
      > "$R/var/lib/obenblock/witness/keygen.log" 2>&1 || die "witnesskeygen failed"
    [ -s "$R$WKEY.partial" ] || die "witnesskeygen produced no key"
    chmod 600 "$R$WKEY.partial"
    own obenblock:obenblock "$R$WKEY.partial" "$R/var/lib/obenblock/witness/keygen.log"
    mv "$R$WKEY.partial" "$R$WKEY"
  fi
  wid=$(sed -n 's/^Witness id: *//p' "$R/var/lib/obenblock/witness/keygen.log" 2>/dev/null | head -1)
  say "witness key $WKEY${wid:+ (witness id $wid)}"
else
  rm -f "$R/etc/systemd/system/obenblock-node.service.d/witness.conf"
fi

# Read by systemd only: root-owned, 0600, written with printf (no heredoc
# expansion), one validated value per line.
{
  printf 'OBB_NETWORK=%s\n' "$NETWORK"
  printf 'OBB_CARRYOVER=/opt/obenblock/share/bloch-g3-carryover.tsv\n'
  printf 'OBB_PAYOUT_ADDRESS=%s\n' "$OWNER"
  printf 'OBB_PEERS="%s"\n' "$PEERS"
  printf 'OBB_RPC_KEY_FILE=/etc/obenblock/rpc.key\n'
  printf 'OBB_DNS_SEED=%s\n' "$DNS_SEED"
  printf 'OBB_NODE_MINE=%s\nOBB_MINE_THREADS=%s\n' "$NODE_MINE" "$MINER_THREADS"
  printf 'OBB_WITNESS=%s\n' "$WITNESS"
  if [ "$WITNESS" = on ]; then
    printf 'OBB_WITNESS_KEY=%s\nOBB_WITNESS_PASSWORD_FILE=credential:witness.pw\nOBB_WITNESS_PAYOUT=%s\nOBB_SHARE_THREADS=%s\n' \
      "$WKEY" "$OWNER" "$SHARE_THREADS"
  fi
  printf 'OBB_METRICS=on\n'
} > "$R/etc/obenblock/obenblock.env.partial"
chmod 600 "$R/etc/obenblock/obenblock.env.partial"
mv "$R/etc/obenblock/obenblock.env.partial" "$R/etc/obenblock/obenblock.env"

DROPIN=$R/etc/systemd/system/obenblock-explorer-api.service.d
install -d -m 755 "$DROPIN"
if [ "$EXPLORER" = letsencrypt ]; then
  # Direct TLS for the Worker. Every request must carry the Worker's HMAC
  # (OBB_API_AUTH=hmac; hmac+static also takes the old static header, for
  # the switch: deploy/explorer-api/README.md, worker/README.md). The port
  # is filtered to Cloudflare's ranges by the nftables table of
  # obenblock-explorer-firewall.service (persistent; the drop-in requires it
  # and refuses to start the API without it) AND by ufw below.
  printf 'OBB_API_BIND=0.0.0.0\nOBB_API_PORT=%s\nOBB_API_TLS_CERT=/etc/obenblock/tls/fullchain.pem\nOBB_API_TLS_KEY=/etc/obenblock/tls/privkey.pem\nOBB_API_AUTH=%s\n' \
    "$EXPLORER_PORT" "$EXPLORER_AUTH" > "$R/etc/obenblock/explorer-api.env"
  rm -f "$DROPIN/loopback.conf"
  printf '[Unit]\nRequires=obenblock-explorer-firewall.service\nAfter=obenblock-explorer-firewall.service\n\n[Service]\nExecStartPre=+/usr/sbin/nft list table inet gnb_explorer\n' \
    > "$DROPIN/firewall.conf"
  install -d -m 755 "$R/opt/obenblock/bin"
  install -m 755 "$RELEASE/host/firewall-cloudflare.sh" "$R/opt/obenblock/bin/firewall-cloudflare.sh"
  install -m 644 "$RELEASE/share/cloudflare-ips-v4.txt" "$R/etc/obenblock/cloudflare-ips-v4.txt"
  for u in obenblock-explorer-firewall.service obenblock-explorer-firewall-reapply.service obenblock-explorer-firewall-reapply.timer; do
    sed "s|firewall-cloudflare.sh 2087 |firewall-cloudflare.sh $EXPLORER_PORT |" "$RELEASE/units/$u" > "$R/etc/systemd/system/$u"
    chmod 644 "$R/etc/systemd/system/$u"
  done
else
  printf 'OBB_API_BIND=127.0.0.1\nOBB_API_PORT=2086\nOBB_API_AUTH=%s\n' "$EXPLORER_AUTH" > "$R/etc/obenblock/explorer-api.env"
  rm -f "$DROPIN/firewall.conf"
  printf '[Service]\nIPAddressDeny=any\nIPAddressAllow=localhost\n' > "$DROPIN/loopback.conf"
fi
chmod 644 "$R/etc/obenblock/explorer-api.env"

for u in obenblock-node obenblock-explorer-api; do
  install -m 644 "$RELEASE/units/$u.service" "$R/etc/systemd/system/$u.service"
done

# ── The kHeavyHash stratum bridge for ASICs (optional, default off) ──
BRIDGE_UNIT=obenblock-kheavy-bridge.service
BRIDGE_ENV=$R/etc/obenblock/kheavy-bridge.env
if [ "$ASIC_BRIDGE" = on ]; then
  # Read by systemd only (root, 0600). pool mode: every block pays the owner
  # address, whatever a miner authorizes with.
  {
    printf 'OBB_STRATUM_PAYOUT_ADDRESS=%s\n' "$OWNER"
    printf 'OBB_STRATUM_PAYOUT_MODE=pool\n'
    printf 'OBB_STRATUM_NETWORK=%s\n' "$NETWORK"
    printf 'OBB_STRATUM_LISTEN=0.0.0.0:%s\n' "$ASIC_BRIDGE_PORT"
    printf 'OBB_STRATUM_METRICS=127.0.0.1:18312\n'
    printf 'OBB_STRATUM_RPC=127.0.0.1:%s\n' "$RPC"
    printf 'OBB_STRATUM_RPC_API_KEY_FILE=/etc/obenblock/rpc.key\n'
  } > "$BRIDGE_ENV.partial"
  chmod 600 "$BRIDGE_ENV.partial"
  mv "$BRIDGE_ENV.partial" "$BRIDGE_ENV"
  install -m 644 "$RELEASE/units/$BRIDGE_UNIT" "$R/etc/systemd/system/$BRIDGE_UNIT"
  say "ASIC bridge: stratum on $ASIC_BRIDGE_PORT/tcp for [$ASIC_BRIDGE_ALLOW], blocks pay $OWNER (not tested on ASIC hardware)"
else
  if [ -e "$R/etc/systemd/system/$BRIDGE_UNIT" ]; then
    [ $STAGE -eq 1 ] || systemctl disable --now "$BRIDGE_UNIT" >/dev/null 2>&1 || true
    rm -f "$R/etc/systemd/system/$BRIDGE_UNIT"
    say "removed $BRIDGE_UNIT (--asic-bridge off)"
  fi
  rm -f "$BRIDGE_ENV"
fi

# ── Retired: what an older release of this kit installed for Stratum ──
# (the SHA-256d CPU miner unit through the node's V1 server, the external
# job server). Their units are stopped and removed, their env files deleted;
# the users obenblock-miner / obenblock-pool, if any, are left (they own
# nothing).
RETIRED_UNITS="obenblock-cpu-miner.service obenblock-stratum.service"
for u in $RETIRED_UNITS; do
  if [ -e "$R/etc/systemd/system/$u" ]; then
    [ $STAGE -eq 1 ] || systemctl disable --now "$u" >/dev/null 2>&1 || true
    rm -f "$R/etc/systemd/system/$u"
    say "retired $u (a unit of the SHA-256d releases)"
  fi
done
rm -f "$R/etc/obenblock/miner.env" "$R/etc/obenblock/stratum.env"

if [ $STAGE -eq 1 ]; then
  say "staged release $ID under $ROOT (no users, ufw or systemctl)"
  exit 0
fi

# ── Firewall: P2P public, explorer to Cloudflare only ──
if command -v ufw >/dev/null; then
  ufw allow "$P2P/tcp" comment 'ObenBlock P2P' >/dev/null
  # The Stratum rules of an older release (ports that nothing serves now).
  ufw status numbered | { grep 'ObenBlock stratum' || true; } | sed -n 's/^\[ *\([0-9]*\)\].*/\1/p' | sort -rn |
    while read -r n; do ufw --force delete "$n" >/dev/null; done
  # The ASIC bridge: its rules are rewritten from --asic-bridge-allow on
  # every install (and all removed when it is off).
  ufw status numbered | { grep 'ObenBlock ASIC bridge' || true; } | sed -n 's/^\[ *\([0-9]*\)\].*/\1/p' | sort -rn |
    while read -r n; do ufw --force delete "$n" >/dev/null; done
  if [ "$ASIC_BRIDGE" = on ]; then
    if [ "$ASIC_BRIDGE_ALLOW" = any ]; then
      ufw allow "$ASIC_BRIDGE_PORT/tcp" comment 'ObenBlock ASIC bridge' >/dev/null
      say "WARNING: the ASIC bridge port $ASIC_BRIDGE_PORT is open to the world (plaintext, unauthenticated)"
    else
      for src in $ASIC_BRIDGE_ALLOW; do
        ufw allow proto tcp from "$src" to any port "$ASIC_BRIDGE_PORT" comment 'ObenBlock ASIC bridge' >/dev/null
      done
    fi
  fi
  if [ "$EXPLORER" = letsencrypt ]; then
    while read -r cidr; do
      case $cidr in [0-9]*/[0-9]*) ufw allow proto tcp from "$cidr" to any port "$EXPLORER_PORT" comment 'ObenBlock explorer (Cloudflare)' >/dev/null ;; esac
    done < "$RELEASE/share/cloudflare-ips-v4.txt"
  fi
  ufw status | grep -q '^Status: active' || say "WARNING: ufw is inactive on this host; the rules are recorded but not enforced"
else
  say "WARNING: ufw not installed; open $P2P/tcp by hand"
fi

# The explorer API refuses requests more than 60 s off: keep the clock on NTP.
if command -v timedatectl >/dev/null && [ "$(timedatectl show -p NTP --value 2>/dev/null)" = no ]; then
  timedatectl set-ntp true && say "NTP time sync turned on (timedatectl set-ntp true)"
fi

systemctl daemon-reload
systemctl enable obenblock-node.service >/dev/null 2>&1
[ "$ASIC_BRIDGE" = off ] || systemctl enable "$BRIDGE_UNIT" >/dev/null 2>&1
if [ "$EXPLORER" = letsencrypt ]; then
  command -v nft >/dev/null || die "nft (nftables) is not installed: apt-get install nftables, then run deploy again"
  systemctl enable --now obenblock-explorer-firewall.service obenblock-explorer-firewall-reapply.timer >/dev/null 2>&1 \
    || die "obenblock-explorer-firewall did not start (journalctl -u obenblock-explorer-firewall)"
  nft list table inet gnb_explorer >/dev/null || die "the nftables table inet gnb_explorer is not loaded"
  say "explorer firewall: nft table inet gnb_explorer loaded (2087 from Cloudflare only), re-applied every 5 min"
fi
if [ "$EXPLORER" = none ] || [ -s /etc/obenblock/tls/fullchain.pem ]; then
  systemctl enable obenblock-explorer-api.service >/dev/null 2>&1
else
  say "explorer API not enabled yet: run the explorer-tls step for its certificate"
fi
say "installed release $ID (genesis ${GENESIS:-none}); units enabled, not started"
