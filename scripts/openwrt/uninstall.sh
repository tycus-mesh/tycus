#!/usr/bin/env bash
# Remove the msg node from a router, including its data.
#   scripts/openwrt/uninstall.sh root@192.168.8.1
set -euo pipefail
HOST=${1:?usage: $0 <user@host>}
ssh "$HOST" '/etc/init.d/msg-node stop 2>/dev/null; /etc/init.d/msg-node disable 2>/dev/null;
    rm -rf /usr/bin/msg-node /etc/init.d/msg-node /etc/msg-node /tmp/msg-node;
    sed -i "\#^/etc/msg-node/\$#d" /etc/sysupgrade.conf; df -k /overlay | tail -1'
