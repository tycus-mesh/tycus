# Home node quickstart (self-hosted Tycus)

Tycus is a self-hosted messenger: your phones connect to a home `node` you run (a Linux VPS, Raspberry Pi, home server, or OpenWrt router). There is no central Circuit Dojo server.

## 1. Download the static Linux binary

Grab `tycus-node-<version>-linux-x86_64` (and `SHA256SUMS-node-linux`) from the repository's Releases page, verify its SHA-256, and make it executable:

```sh
sha256sum -c SHA256SUMS-node-linux
chmod +x tycus-node-*-linux-x86_64
sudo mv tycus-node-*-linux-x86_64 /usr/local/bin/node
```

*(For OpenWrt routers, use `tycus-node-full-openwrt-ramips-mt76x8` or `tycus-node-relay-openwrt-ramips-mt76x8`.)*

## 2. Initialize your origination node

Pick a data directory and bind address. By default, `--enroll` uses `listen_port + 1` (e.g. `7001` for links and `7002` for enrollment):

```sh
node init /var/lib/tycus-node \
  --listen 0.0.0.0:7001 \
  --enroll 0.0.0.0:7002 \
  --name home \
  --origination
```

## 3. Configure public address and mailbox storage (`node.conf`)

Open `/var/lib/tycus-node/node.conf` and add:

1. **`public <host:port>`** — **`node init` does not write this automatically.** Without `public`, invites embed your raw bind address (`0.0.0.0:7002`), which phones cannot dial. Set it to your DNS name or public IP with the **link** port (`7001`; enrollment automatically uses the `--enroll` port `7002`):
   ```text
   public node.example.com:7001
   ```
2. **Mailbox + media blob storage** — required for offline catch-up, photos, videos, voice notes, and *Share to Tycus* on mobile:
   ```text
   mailbox 268435456
   mailbox_blobs 536870912
   ```
   *(256 MiB message log cap — 64 MiB per group, up to 4 groups — and 512 MiB encrypted media blob cap. Adjust to taste.)*

## 4. Open **both** UDP ports in your firewall / NAT

Tycus uses QUIC over UDP on **two** ports:

- **`7001/udp`** — peer links (`--listen`) and media blobs (`msg-blob/1`)
- **`7002/udp`** — device enrollment (`--enroll`)

Forward / allow both UDP ports to your node host.

### If you allow it from the open internet

Your node accepts links from any node, so the number of connections it will take in at once (eight by default) is also the number an outsider can occupy. If a handful of addresses each open a connection and leave it half-open, your phones cannot reconnect and photos and voice notes stall until those connections give up: each one takes a slot while it is being introduced, and every media transfer opens its own connection. The node itself keeps working, and links already up stay up while they keep talking. This comes from being reachable on UDP, not from your setup.

- **Open only what you need.** Phones on the same LAN, or a network you control over WireGuard or Tailscale, reach the node without `7001/udp` facing the whole internet. Point `public` at that address.
- **Watch for it.** When it refuses a connection your node writes about one line a second to stderr, leading with your `NODE_NAME`, and the words say what happened to *that* peer:

  ```text
  [tycus-home] quic: no handshake 203.0.113.9
  [tycus-home] quic: no admission slot 198.51.100.7 (11 refusals of all kinds since the last line)
  ```

  `no handshake` and `sent no credentials` name peers that opened a connection and never finished being introduced: those are the ones occupying your slots. `no admission slot` and `past its rate` name the opposite — peers your node turned away *because* it was already full, which during an attack is mostly your own phones trying to reconnect. So read the lines as a capacity signal (your node is at its limit for introductions), and do not build a rule that bans the addresses in them.

  Read them with `journalctl -u tycus-node -f` (or your `procd` log on OpenWrt). Blocking is a judgement you make, per address, not something to automate off this log: everyone in your house reaches the node through one public address, so a ban aimed at an attacker can lock out your own phones and keep doing it after the attack stopped. The count on a line is refusals of every kind from every source folded into it, not eleven from the address it names.
- **Know what that buys.** Blocking a stalling address helps against an attacker working from a few addresses and does nothing against many, and a node that must stay reachable while it is being attacked needs capacity in front of it rather than more configuration in the node. The enrollment port keeps its own limits and refuses everything while no invitation is open, so it is the easier half to protect.

## 5. Start the node

```sh
node run /var/lib/tycus-node
```

*(For always-on operation, wrap `node run /var/lib/tycus-node` in a `systemd` unit or OpenWrt `procd` service.)*

## 6. Invite your phone

Each `msg1:` network invitation is **single-use**. Mint one per device (default TTL 10 minutes; pass `--ttl` in seconds for longer):

```sh
# First phone (grant --may-add so you can invite others from the app):
node invite /var/lib/tycus-node --may-add --ttl 3600

# Additional standard phones:
node invite /var/lib/tycus-node --ttl 3600
```

In the Tycus iOS app, tap **Paste invitation** (or scan a QR code) on the *Join a network* screen.

> **LAN testing on iOS:** If your `public` address is a local LAN IP (e.g. `192.168.x.x`), allow iOS's **Local Network** permission prompt when Tycus dials your node; denying it causes QUIC connection failures.

## 7. Approve each new conversation on the mailbox

By design (`spec/mailbox.md` §3), a mailbox only stores logs for group tags explicitly approved by its operator — an empty allowlist admits no groups.

1. Create a conversation in the Tycus app.
2. Open the conversation → **Members** → **Mailboxes** and copy the conversation's 32-hex-digit group tag.
3. Add it to `/var/lib/tycus-node/node.conf`:
   ```text
   mailbox_allow <32-hex-digit-group-tag>
   ```
4. Restart `node run`, then trigger a mailbox sync (or create a conversation invite) in the app. Once accepted, messages get stored acks and photos/videos/voice notes unlock.

## Backups & uninstalling on iOS

Uninstalling Tycus on iOS deletes your device's local encrypted vault. Before uninstalling or moving phones, export an encrypted `.tycus` archive via **Settings → Back up & transfer**.
