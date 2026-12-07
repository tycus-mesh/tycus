#!/usr/bin/env bash
# Cross-build `node` for OpenWrt 25.12.5 ramips/mt76x8 (mipsel_24kc, musl).
#
# Uses the matching OpenWrt SDK's gcc (downloaded once, checked against the
# checksum pinned below, cached in ~/.cache/msg-openwrt) as linker and C
# compiler, and a pinned nightly with -Zbuild-std
# (mipsel-unknown-linux-musl is a tier-3 target). Links dynamically against
# the router's own musl, like OpenWrt packages.
#
#   scripts/openwrt/build.sh          # relay build (no chat app): what the router runs
#   scripts/openwrt/build.sh full     # with the chat app, for size comparison
#
# The relay build fails when its binary is bigger than RELAY_SIZE_BUDGET
# (below); the full build only reports its size.
#
# OPENWRT_SDK_CACHE moves the SDK cache (CI keeps it on a volume), and
# CARGO_TARGET_DIR the build output, as for any cargo build.
set -euo pipefail

RELEASE=25.12.5
SDK=openwrt-sdk-${RELEASE}-ramips-mt76x8_gcc-14.3.0_musl.Linux-x86_64
URL=https://downloads.openwrt.org/releases/${RELEASE}/targets/ramips/mt76x8
# Pinned here, not read from the server's sha256sums: a checksum fetched
# from the host that serves the archive only catches a damaged download.
SDK_SHA256=b44636e0a53f0d769cbce64edb9ca3831e1a9ecdc8c53a5caf128884be6c490e
TOOLCHAIN=nightly-2026-04-10
TARGET=mipsel-unknown-linux-musl
# The most the relay binary may weigh, in bytes. The router's 9.9 MB jffs2
# overlay holds this binary and the SQLite database and WAL; the binary
# barely compresses, and deploy.sh refuses to install with under 2 MB free.
# Growth past this is a decision, not a drift: raise it here, in the same
# PR as the growth, and say in that PR what the bytes buy.
# 6,000,000 (R3.2): the relay was 4.86 MB, leaving room for R4b.
# 6,500,000 (PR #185): cumulative post-R3.2 additions (LoRa/serial, R4b, R4c,
# net v4/v5, #164–#185) reached 6.04 MB across a 64 KiB MIPS ELF alignment
# step, leaving ~3.86 MB free on the 9.9 MB flash overlay (~7.6% headroom).
RELAY_SIZE_BUDGET=6500000
CACHE=${OPENWRT_SDK_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/msg-openwrt}
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
OUT_DIR=${CARGO_TARGET_DIR:-$ROOT/target}/$TARGET/openwrt

mkdir -p "$CACHE"
if [ ! -d "$CACHE/$SDK" ]; then
    # Unpacked beside its final place and renamed when complete: a run cut
    # short part way must not leave a directory the next run takes for the
    # whole SDK (the cache outlives the run, in CI on a volume).
    (cd "$CACHE" &&
        rm -rf unpack &&
        mkdir unpack &&
        curl --proto '=https' --tlsv1.2 -sSfLO "$URL/$SDK.tar.zst" &&
        echo "$SDK_SHA256  $SDK.tar.zst" | sha256sum -c - &&
        tar --zstd -xf "$SDK.tar.zst" -C unpack &&
        mv "unpack/$SDK" "$SDK" &&
        rm -rf unpack "$SDK.tar.zst")
fi
rustup component add rust-src --toolchain "$TOOLCHAIN" >/dev/null

export STAGING_DIR="$CACHE/$SDK/staging_dir"
TC=$(echo "$STAGING_DIR"/toolchain-mipsel_24kc_gcc-*_musl)
export PATH="$TC/bin:$PATH"
CC=mipsel-openwrt-linux-musl-gcc
export CC_mipsel_unknown_linux_musl=$CC
export AR_mipsel_unknown_linux_musl=mipsel-openwrt-linux-musl-ar
export CFLAGS_mipsel_unknown_linux_musl="-Os -pipe -mno-branch-likely -mips32r2 -mtune=24kc -msoft-float"
export CARGO_TARGET_MIPSEL_UNKNOWN_LINUX_MUSL_LINKER=$CC
export CARGO_TARGET_MIPSEL_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C target-feature=-crt-static -C target-cpu=mips32r2"

VARIANT=${1:-relay}
case $VARIANT in
    relay) FEATURES=(--no-default-features --features serial) ;;
    full) FEATURES=() ;;
    *) echo "usage: $0 [relay|full]" >&2; exit 2 ;;
esac

# std's features, replacing build-std's default of panic-unwind,backtrace:
#   panic-unwind       kept: panics unwind as on the host (the openwrt
#                      profile's panic strategy is the host's);
#   backtrace          dropped: the binary is stripped, so a backtrace has
#                      no symbols to show (~200 KB);
#   optimize_for_size  smaller versions of a few std algorithms (sorting,
#                      integer formatting): same results, a little slower
#                      (~200 KB).
STD_FEATURES=panic-unwind,optimize_for_size

cd "$ROOT"
cargo +"$TOOLCHAIN" build --locked -Zbuild-std=std,panic_abort \
    -Zbuild-std-features="$STD_FEATURES" --target "$TARGET" \
    --profile openwrt -p node --bin node "${FEATURES[@]}"

BIN=$OUT_DIR/node
OUT=$OUT_DIR/node-$VARIANT
cp "$BIN" "$OUT"
SIZE=$(stat -c %s "$OUT")
mkdir -p results/r3
{
    echo "target: $TARGET ($SDK, $TOOLCHAIN)"
    echo "variant: $VARIANT (${FEATURES[*]:-default features})"
    echo "size: $SIZE bytes"
    if [ "$VARIANT" = relay ]; then
        echo "budget: $RELAY_SIZE_BUDGET bytes"
    fi
    mipsel-openwrt-linux-musl-readelf -d "$OUT" | grep NEEDED
} | tee "results/r3/build-$VARIANT.txt"

if [ "$VARIANT" = relay ] && [ "$SIZE" -gt "$RELAY_SIZE_BUDGET" ]; then
    cat >&2 <<EOF
error: the relay binary is $SIZE bytes, $((SIZE - RELAY_SIZE_BUDGET)) over its
budget of $RELAY_SIZE_BUDGET bytes.

The router keeps this binary and its database on a 9.9 MB flash overlay, so
the relay build has a size budget. Either make the change smaller, or raise the
budget deliberately: edit RELAY_SIZE_BUDGET in scripts/openwrt/build.sh in the
same PR as the growth, and say in the PR what the bytes buy.
EOF
    exit 1
fi
