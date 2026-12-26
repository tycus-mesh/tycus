#!/usr/bin/env bash
# Cross-build `node` for FreeBSD 15.1+ amd64 (`x86_64-unknown-freebsd`).
#
# Uses clang + lld and a pinned FreeBSD base.txz sysroot (downloaded once,
# verified by SHA-256, cached in ~/.cache/msg-freebsd or $FREEBSD_SYSROOT).
#
#   scripts/freebsd/build.sh
#
# Environment:
#   FREEBSD_SYSROOT   override where the extracted FreeBSD sysroot lives
#   CARGO_TARGET_DIR  override Cargo's target directory (standard Cargo env)
set -euo pipefail

FREEBSD_VERSION="15.1-RELEASE"
# Official SHA-256 from releases/amd64/amd64/15.1-RELEASE/MANIFEST.
BASE_SHA256="3768988b151c20f965679062b065c63a977d6bbb9f47fd83695ec2c40790c18f"
BASE_URL="https://download.freebsd.org/releases/amd64/amd64/${FREEBSD_VERSION}/base.txz"
TARGET="x86_64-unknown-freebsd"

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
FREEBSD_SYSROOT=${FREEBSD_SYSROOT:-${XDG_CACHE_HOME:-$HOME/.cache}/msg-freebsd/freebsd-${FREEBSD_VERSION}-amd64}
FREEBSD_SYSROOT=$(realpath -m -- "$FREEBSD_SYSROOT")
if [[ $FREEBSD_SYSROOT == "/" ]]; then
    echo "freebsd-build: refusing root directory as FREEBSD_SYSROOT" >&2
    exit 1
fi

if [[ ! -d "$FREEBSD_SYSROOT/usr/include" ]]; then
    mkdir -p -- "$(dirname "$FREEBSD_SYSROOT")"
    tmp_dir=$(mktemp -d "${FREEBSD_SYSROOT}.XXXXXX")
    cleanup() {
        chmod -R u+w "$tmp_dir" 2>/dev/null || true
        rm -rf -- "$tmp_dir"
    }
    trap cleanup EXIT

    tarball="${tmp_dir}/base.txz"
    echo "freebsd-build: downloading ${BASE_URL}" >&2
    curl --proto '=https' --tlsv1.2 -fsSL --retry 3 --retry-all-errors -o "$tarball" "$BASE_URL"
    echo "${BASE_SHA256}  ${tarball}" | sha256sum -c - >&2

    mkdir -p -- "${tmp_dir}/sysroot"
    tar --no-same-owner --warning=no-unknown-keyword \
        -xJf "$tarball" -C "${tmp_dir}/sysroot" ./lib ./usr/lib ./usr/include
    rm -f -- "$tarball"

    if [[ -d "$FREEBSD_SYSROOT/usr/include" ]]; then
        echo "freebsd-build: sysroot already populated at ${FREEBSD_SYSROOT}" >&2
    else
        chmod -R u+w "$FREEBSD_SYSROOT" 2>/dev/null || true
        rm -rf -- "$FREEBSD_SYSROOT"
        mv -T -- "${tmp_dir}/sysroot" "$FREEBSD_SYSROOT"
    fi
    trap - EXIT
    cleanup
fi

if ! rustup target list --installed | grep -qx "$TARGET"; then
    rustup target add "$TARGET" >/dev/null
fi

export FREEBSD_SYSROOT
export CC_x86_64_unknown_freebsd="$ROOT/scripts/freebsd/clang-cc"
export CFLAGS_x86_64_unknown_freebsd="--target=${TARGET}"
export LDFLAGS_x86_64_unknown_freebsd="--target=${TARGET}"
export CARGO_TARGET_X86_64_UNKNOWN_FREEBSD_LINKER="$ROOT/scripts/freebsd/clang-linker"
export CARGO_TARGET_X86_64_UNKNOWN_FREEBSD_RUSTFLAGS="-C target-cpu=generic"

cd "$ROOT"
cargo build --locked --release -p node --bin node --target "$TARGET"
cargo build --locked --release -p push-relay --bin tycus-push --target "$TARGET"

for name in node tycus-push; do
    BIN="${CARGO_TARGET_DIR:-$ROOT/target}/${TARGET}/release/${name}"
    file_out=$(file "$BIN")
    echo "$file_out"
    if [[ $file_out != *"ELF 64-bit LSB"*"x86-64"*"FreeBSD"* ]]; then
        echo "freebsd-build: unexpected binary format for ${BIN}: ${file_out}" >&2
        exit 1
    fi

    dynamic=$(readelf -d "$BIN")
    needed=$(grep '(NEEDED)' <<<"$dynamic" || true)
    echo "$needed"
    if [[ -z $needed ]]; then
        echo "freebsd-build: no NEEDED libraries found in ${BIN}" >&2
        exit 1
    fi
    if grep -qE 'libc\.so\.6|ld-linux' <<<"$needed"; then
        echo "freebsd-build: binary unexpectedly links Linux libraries" >&2
        exit 1
    fi
done
