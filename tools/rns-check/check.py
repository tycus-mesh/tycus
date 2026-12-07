"""Send real MLS messages through a real Reticulum stack and count what goes on the wire.

Two RNS instances (this process and a receiver subprocess) talk over a local
TCP interface with link MTU discovery off, so links use the 500-byte base MTU
that a LoRa (RNode) interface would use. Every Reticulum packet crossing the
sender's interface is counted, in both directions.

For each sample in results/samples/*.bin it records:
  packet   one opportunistic packet to a SINGLE destination (if it fits), + proof
  link     one packet over an established link (if it fits), + proof
  resource a Resource transfer over an established link
plus the one-off link establishment cost. Output: results/rns_check/observed.csv,
with a copy of the exact samples used in results/rns_check/samples/.

Usage (from the repo root):  uv run --project tools/rns-check tools/rns-check/check.py [FILTER]
FILTER keeps only samples whose name contains it (the CSV then holds only those).
"""

import csv
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

import RNS
from RNS.Interfaces.TCPInterface import TCPClientInterface

APP = "msgbench"
PORT = 47428
ROOT = Path(__file__).resolve().parents[2]
SAMPLES = ROOT / "results" / "samples"
# The bench regenerates samples on every run (fresh keys: same sizes, slightly
# different bz2 compressibility), so the exact inputs are kept with the output.
OUT_DIR = ROOT / "results" / "rns_check"
OUT = OUT_DIR / "observed.csv"
SETTLE_S = 0.5


def write_config(path: Path, interface: str) -> None:
    path.mkdir(parents=True, exist_ok=True)
    (path / "config").write_text(
        f"""[reticulum]
  enable_transport = No
  share_instance = No
  link_mtu_discovery = No
  panic_on_interface_error = Yes

[logging]
  loglevel = 2

[interfaces]
{interface}
"""
    )


# ---- receiver ---------------------------------------------------------------


def receiver(configdir: str) -> None:
    RNS.Reticulum(configdir)
    identity = RNS.Identity()
    dest = RNS.Destination(identity, RNS.Destination.IN, RNS.Destination.SINGLE, APP, "rx")
    dest.set_proof_strategy(RNS.Destination.PROVE_ALL)

    def on_link(link: RNS.Link) -> None:
        link.set_resource_strategy(RNS.Link.ACCEPT_ALL)
        # Link packets are proven automatically (PROVE_ALL on the destination).

    dest.set_link_established_callback(on_link)
    print(f"DEST {dest.hash.hex()}", flush=True)

    def announce_until_measuring():
        # The sender may connect after the first announce; repeat until its
        # first link arrives (announces would otherwise pollute the counts).
        while not dest.links:
            dest.announce()
            time.sleep(1.0)

    threading.Thread(target=announce_until_measuring, daemon=True).start()
    sys.stdin.read()  # run until the parent closes stdin


# ---- sender -----------------------------------------------------------------


class Tally:
    """Counts Reticulum packets crossing the sender's TCP interface."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.reset()

    def reset(self) -> None:
        with self.lock:
            self.out_pkts = self.out_bytes = self.in_pkts = self.in_bytes = 0

    def snapshot(self) -> tuple[int, int, int, int]:
        with self.lock:
            return self.out_pkts, self.out_bytes, self.in_pkts, self.in_bytes


TALLY = Tally()


def is_keepalive(raw: bytes) -> bool:
    """Link keepalives (every 5 s on localhost) fire on idle links at random
    points relative to a measurement window; exclude them from the counts.
    Link packets use header type 1: context byte follows the 16-byte hash."""
    header_type = (raw[0] >> 6) & 0x01
    ctx_at = 2 + (32 if header_type else 16)
    return len(raw) > ctx_at and raw[ctx_at] == RNS.Packet.KEEPALIVE


def install_hooks() -> None:
    orig_out = TCPClientInterface.process_outgoing
    orig_in = TCPClientInterface.process_incoming

    def out(self, data):
        if is_keepalive(data):
            return orig_out(self, data)
        with TALLY.lock:
            TALLY.out_pkts += 1
            TALLY.out_bytes += len(data)
        return orig_out(self, data)

    def inc(self, data):
        if is_keepalive(data):
            return orig_in(self, data)
        with TALLY.lock:
            TALLY.in_pkts += 1
            TALLY.in_bytes += len(data)
        return orig_in(self, data)

    TCPClientInterface.process_outgoing = out
    TCPClientInterface.process_incoming = inc


def wait(cond, timeout: float, what: str) -> None:
    deadline = time.time() + timeout
    while not cond():
        if time.time() > deadline:
            raise TimeoutError(what)
        time.sleep(0.01)


def measure(fn) -> tuple[int, int, int, int]:
    time.sleep(SETTLE_S)
    TALLY.reset()
    fn()
    time.sleep(SETTLE_S)  # catch trailing proofs
    return TALLY.snapshot()


def main() -> None:
    only = sys.argv[1] if len(sys.argv) > 1 else ""
    samples = sorted(p for p in SAMPLES.glob("*.bin") if only in p.stem)
    if not samples:
        sys.exit(f"no samples in {SAMPLES}; run `cargo run --manifest-path sim/Cargo.toml -p bench --release -- measure` first")

    with tempfile.TemporaryDirectory() as tmp:
        rx_dir, tx_dir = Path(tmp) / "rx", Path(tmp) / "tx"
        write_config(
            rx_dir,
            f"""  [[rx]]
    type = TCPServerInterface
    enabled = yes
    listen_ip = 127.0.0.1
    listen_port = {PORT}
""",
        )
        write_config(
            tx_dir,
            f"""  [[tx]]
    type = TCPClientInterface
    enabled = yes
    target_host = 127.0.0.1
    target_port = {PORT}
""",
        )
        rx = subprocess.Popen(
            [sys.executable, __file__, "--receiver", str(rx_dir)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
        )
        try:
            dest_hash = None
            for line in rx.stdout:
                if line.startswith("DEST "):
                    dest_hash = bytes.fromhex(line.split()[1])
                    break
            if dest_hash is None:
                sys.exit("receiver exited before announcing its destination")
            # Keep draining the receiver's log output so it never blocks.
            threading.Thread(target=lambda: [None for _ in rx.stdout], daemon=True).start()
            time.sleep(0.5)
            install_hooks()
            RNS.Reticulum(str(tx_dir))
            RNS.Transport.request_path(dest_hash)
            wait(lambda: RNS.Transport.has_path(dest_hash), 30, "path to receiver")
            identity = RNS.Identity.recall(dest_hash)
            dest = RNS.Destination(identity, RNS.Destination.OUT, RNS.Destination.SINGLE, APP, "rx")
            rows = run(dest, samples)
        finally:
            rx.stdin.close()
            rx.wait(timeout=10)

    if OUT_DIR.exists():
        shutil.rmtree(OUT_DIR)
    (OUT_DIR / "samples").mkdir(parents=True)
    for path in samples:
        shutil.copy2(path, OUT_DIR / "samples" / path.name)
    with OUT.open("w", newline="") as f:
        w = csv.writer(f)
        w.writerow(
            [
                "sample", "bytes", "mode", "out_packets", "out_bytes", "in_packets", "in_bytes",
                "transfer_size", "parts", "compressed",
            ]
        )
        w.writerows(rows)
    print(f"wrote {len(rows)} rows to {OUT}")
    print(
        f"constants: MTU={RNS.Reticulum.MTU} ENCRYPTED_MDU={RNS.Packet.ENCRYPTED_MDU} "
        f"Link.MDU={RNS.Link.MDU} Resource.SDU={RNS.Resource.SDU}"
    )


def run(dest: RNS.Destination, samples: list[Path]) -> list[list]:
    rows: list[list] = []
    link_holder: dict = {}

    def establish():
        link = RNS.Link(dest)
        wait(lambda: link.status == RNS.Link.ACTIVE, 15, "link")
        link_holder["link"] = link

    rows.append(["link_establishment", 0, "link_setup", *measure(establish), "", "", ""])
    link: RNS.Link = link_holder["link"]
    assert link.get_mtu() == RNS.Reticulum.MTU, f"link MTU {link.get_mtu()} != base MTU"

    for path in samples:
        data = path.read_bytes()
        name = path.stem

        if len(data) <= RNS.Packet.ENCRYPTED_MDU:
            def opportunistic():
                receipt = RNS.Packet(dest, data).send()
                wait(lambda: receipt.status == RNS.PacketReceipt.DELIVERED, 10, f"{name} proof")

            rows.append([name, len(data), "packet", *measure(opportunistic), "", "", ""])

        if len(data) <= link.mdu:
            def over_link():
                receipt = RNS.Packet(link, data).send()
                wait(lambda: receipt.status == RNS.PacketReceipt.DELIVERED, 10, f"{name} link proof")

            rows.append([name, len(data), "link", *measure(over_link), "", "", ""])

        # A fresh link per Resource: the receiver reuses the previous
        # transfer's request window on the same link, which would make each
        # row depend on the one before it.
        establish()
        res_link: RNS.Link = link_holder["link"]

        info: dict = {}

        def resource():
            done = threading.Event()
            res = RNS.Resource(data, res_link, callback=lambda r: done.set())
            info.update(size=res.size, parts=res.total_parts, compressed=int(res.compressed))
            if not done.wait(60):
                raise TimeoutError(f"{name} resource")
            if res.status != RNS.Resource.COMPLETE:
                raise RuntimeError(f"{name} resource status {res.status}")

        counted = measure(resource)
        rows.append(
            [name, len(data), "resource", *counted, info["size"], info["parts"], info["compressed"]]
        )
        res_link.teardown()
        print(f"{name:28} {len(data):6} B  done", flush=True)

    return rows


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--receiver":
        receiver(sys.argv[2])
    else:
        main()
