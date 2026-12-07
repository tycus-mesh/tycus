#!/bin/sh
# Seed each target's corpus from the checked-in test vectors, valid and
# invalid alike (the invalid ones sit right next to decoder edge cases).
# Regenerated, not checked in: the vectors are the source of truth.
set -eu
cd "$(dirname "$0")"

seed() { # <vectors file> <corpus dir> <kinds...>
    file=$1 dir=corpus/$2
    shift 2
    mkdir -p "$dir"
    for kind in "$@"; do
        awk -v k="$kind" '$1 == k && NF == 3 { print $2, $3 }' "$file" |
            while read -r name hex; do
                printf '%s' "$hex" | xxd -r -p >"$dir/$kind-$name"
            done
    done
}

seed ../crates/mesh-core/tests/vectors.txt net_message \
    message bad-message bad-source revocation bad-revocation
seed ../crates/mesh-core/tests/vectors.txt net_payloads \
    capability revocation bad-revocation credential chain bad-chain \
    net-revocation bad-net-revocation link-hello bad-link-hello
seed ../crates/mesh-link/tests/vectors.txt link_frame \
    frame bad-frame sealed bad-seal

# Stream records: a read-size byte, then length-prefixed vectors.
mkdir -p corpus/stream_records
for f in corpus/net_message/message-*; do
    n=$(wc -c <"$f")
    {
        printf '\007'
        printf '%08x' "$n" | xxd -r -p
        cat "$f"
    } >"corpus/stream_records/$(basename "$f")"
done

# RNode KISS & Session: a read-size byte, then valid KISS frames (detect,
# firmware, signal reports, data packet, error, escape sequences).
for target in rnode_kiss rnode_session; do
    mkdir -p "corpus/$target"
    # Detect + FW 1.86 + RSSI + SNR + Data("hello") + Ready
    printf '07c00846c0c0500156c0c02366c0c024d6c0c00068656c6c6fc0c00fc0' |
        xxd -r -p >"corpus/$target/typical-session"
    # Escaped FEND/FESC + bad escape recovery + frequency echo (915 MHz)
    printf '03c0013689cadbdcc0c00001dbdc02dbddc0c00001db42c0c09002c0' |
        xxd -r -p >"corpus/$target/escapes-and-error"
done

# Stateful targets: minimal starting seeds so libFuzzer begins from valid shapes.
mkdir -p corpus/reassembly corpus/arq
printf '00040000010000030004616263640000010000030104656667680000010000030202696a' |
    xxd -r -p >corpus/reassembly/three-fragment-complete
printf '0007000000012003000100050005000600' |
    xxd -r -p >corpus/arq/basic-transfer
