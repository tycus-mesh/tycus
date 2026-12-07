# Router builds (OpenWrt)

Tested on OpenWrt 25.12.5, ramips/mt76x8 (GL-MT300N-V2). Needs `rustup`, `curl` and `zstd`. The SDK is downloaded once, checked against the checksum pinned in `build.sh`, and cached in `~/.cache/msg-openwrt` (`OPENWRT_SDK_CACHE` moves it). CI runs both builds on master and on release tags, and the relay build on pull requests.

The relay build fails if the binary is bigger than `RELAY_SIZE_BUDGET` in `build.sh`. The router keeps the binary and the database on a 9.9 MB flash overlay. To grow past the budget, raise it in the same PR as the growth and say in the PR what the extra bytes are for.

```
scripts/openwrt/build.sh            # relay build (no chat app): what a router runs
scripts/openwrt/build.sh full       # with the chat app, for size comparison
scripts/openwrt/deploy.sh root@192.168.8.1
```

`deploy.sh` does the following:
- refuses to install unless 2 MB of the overlay stays free;
- installs `/usr/bin/msg-node` and the procd script `/etc/init.d/msg-node`;
- adds `/etc/msg-node/` to `sysupgrade.conf`.

**Security note (`sysupgrade -b`):** Because `/etc/msg-node/` is listed in `/etc/sysupgrade.conf`, router backup archives produced by `sysupgrade -b` (or LuCI "Generate archive") include `/etc/msg-node/node.key` in plaintext. Treat router sysupgrade backup archives as identity secrets and store or wipe them accordingly.

It does not start the service. To initialise and enroll, then start it:

```
msg-node init /etc/msg-node --listen <lan-ip>:4433 --enroll <lan-ip>:4434 --name <name>
/etc/init.d/msg-node enable && /etc/init.d/msg-node start
msg-node join /etc/msg-node    # then paste the token from the inviter
```

Until `/etc/msg-node` holds `node.conf` and `node.key`, the service logs why and starts nothing, so there is no respawn loop.

To put the database somewhere other than flash, add `db /mnt/<disk>/msg-node/node.db` to `node.conf`. The directory must already exist, on a filesystem that keeps Unix permissions (ext4, f2fs; not FAT or exFAT): the node refuses a database others could read.

`scripts/openwrt/uninstall.sh root@192.168.8.1` removes everything, including the data.
