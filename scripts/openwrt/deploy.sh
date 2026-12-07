#!/usr/bin/env bash
# Install the relay build on an OpenWrt router. Does not enable or start
# the service: initialise and enroll first (see README.md).
#
#   scripts/openwrt/deploy.sh root@192.168.8.1 [relay|full]
set -euo pipefail
HOST=${1:?usage: $0 <user@host> [relay|full]}
VARIANT=${2:-relay}
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
BIN=${CARGO_TARGET_DIR:-$ROOT/target}/mipsel-unknown-linux-musl/openwrt/node-$VARIANT
RESERVE_KB=2048

[ -f "$BIN" ] || { echo "build first: scripts/openwrt/build.sh $VARIANT" >&2; exit 1; }
size_kb=$(( ($(stat -c %s "$BIN") + 1023) / 1024 ))
# Space the binary would free if it replaces an installed one.
avail_kb=$(ssh "$HOST" 'df -k /overlay | awk "NR==2 {print \$4}"')
old_kb=$(ssh "$HOST" '[ -f /usr/bin/msg-node ] && du -k /overlay/upper/usr/bin/msg-node 2>/dev/null | cut -f1 || echo 0')
left=$(( avail_kb + old_kb - size_kb ))
echo "overlay: ${avail_kb} KiB free, binary ${size_kb} KiB, ${left} KiB left after install"
if [ "$left" -lt "$RESERVE_KB" ]; then
    echo "refusing: less than ${RESERVE_KB} KiB would remain on /overlay" >&2
    exit 1
fi

ssh "$HOST" '/etc/init.d/msg-node stop 2>/dev/null; true'
scp -O -q "$BIN" "$HOST:/usr/bin/msg-node.new"
scp -O -q "$ROOT/scripts/openwrt/msg-node.init" "$HOST:/etc/init.d/msg-node"
ssh "$HOST" 'mv /usr/bin/msg-node.new /usr/bin/msg-node && chmod 755 /usr/bin/msg-node /etc/init.d/msg-node &&
    mkdir -p /etc/msg-node && chmod 700 /etc/msg-node &&
    (grep -qx /etc/msg-node/ /etc/sysupgrade.conf || echo /etc/msg-node/ >> /etc/sysupgrade.conf) &&
    msg-node 2>&1 | head -1; df -k /overlay | tail -1'
