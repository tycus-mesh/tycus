#!/usr/bin/env bash
# Generate THIRD-PARTY-NOTICES.txt from Cargo.lock via `cargo metadata` and
# sync the bundled licence assets under app/assets/licenses/.
#
#   scripts/gen-notices.sh          # regenerate and sync copies
#   scripts/gen-notices.sh --check  # verify synced copies and Cargo.lock parity
#
# Uses bash, awk, diff, cargo, and jq (all present in tycus-ci:latest).
set -euo pipefail

cd "$(dirname "$0")/.."

check_copy() {
  local src=$1 dst=$2
  if ! cmp -s "$src" "$dst"; then
    echo "gen-notices: $dst differs from $src; run scripts/gen-notices.sh" >&2
    return 1
  fi
}

check_lock_parity() {
  local lock_pkgs notice_pkgs rc=0
  lock_pkgs=$(mktemp "${TMPDIR:-/tmp}/tycus-lock-pkgs.XXXXXX")
  notice_pkgs=$(mktemp "${TMPDIR:-/tmp}/tycus-notice-pkgs.XXXXXX")

  awk '
    /^\[\[package\]\]/ { if (name != "" && has_src) print name " " ver; name=""; ver=""; has_src=0; next }
    /^name = "/ { sub(/^name = "/, ""); sub(/"$/, ""); name=$0; next }
    /^version = "/ { sub(/^version = "/, ""); sub(/"$/, ""); ver=$0; next }
    /^source = / { has_src=1; next }
    END { if (name != "" && has_src) print name " " ver }
  ' Cargo.lock | sort > "$lock_pkgs"

  awk '
    /^=== All third-party Rust crates \(Cargo\.lock\) ===$/ { in_sec=1; next }
    in_sec && /^=== / { exit }
    in_sec && NF >= 2 { print $1 " " $2 }
  ' THIRD-PARTY-NOTICES.txt | sort > "$notice_pkgs"

  if ! diff -u "$lock_pkgs" "$notice_pkgs" >&2; then
    echo "gen-notices: THIRD-PARTY-NOTICES.txt is out of sync with Cargo.lock; run scripts/gen-notices.sh" >&2
    rc=1
  fi
  rm -f "$lock_pkgs" "$notice_pkgs"
  return "$rc"
}

if [[ ${1:-} == "--check" ]]; then
  rc=0
  check_copy LICENSE-APACHE spec/LICENSE || rc=1
  check_copy LICENSE-AGPL app/LICENSE || rc=1
  check_copy LICENSE-AGPL app/rust_builder/LICENSE || rc=1
  check_copy LICENSE-AGPL crates/app-core/LICENSE || rc=1
  check_copy LICENSE-AGPL crates/app-ffi/LICENSE || rc=1
  check_copy LICENSE-AGPL app/assets/licenses/LICENSE-AGPL || rc=1
  check_copy THIRD-PARTY-NOTICES.txt app/assets/licenses/THIRD-PARTY-NOTICES.txt || rc=1
  check_lock_parity || rc=1
  exit "$rc"
fi

if (($# > 0)); then
  echo "usage: $0 [--check]" >&2
  exit 2
fi

meta_file=$(mktemp "${TMPDIR:-/tmp}/tycus-cargo-meta.XXXXXX")
out_file=$(mktemp "${TMPDIR:-/tmp}/tycus-notices.XXXXXX")
trap 'rm -f "$meta_file" "$out_file"' EXIT

cargo metadata --locked --format-version 1 > "$meta_file"

# Emit all listed notice/license files from each locked version of a crate.
emit_crate_files() {
  local heading=$1 pkg=$2
  shift 2
  local dirs=()
  local dir
  while IFS= read -r dir; do
    if [[ -n $dir ]]; then
      dirs+=("$dir")
    fi
  done < <(
    jq -r --arg pkg "$pkg" '
      .packages[]
      | select(.name == $pkg)
      | "\(.version)\t\(.manifest_path)"
    ' "$meta_file" | sort -u | cut -f2
  )

  if ((${#dirs[@]} == 0)); then
    echo "gen-notices: package $pkg not found in cargo metadata" >&2
    return 1
  fi

  {
    printf '=== %s ===\n\n' "$heading"
    local first_dir=1
    local manifest pkg_dir rel full
    for manifest in "${dirs[@]}"; do
      pkg_dir=$(dirname "$manifest")
      if ((first_dir == 0)); then
        printf '\n------------------------------------------------------------------------\n\n'
      fi
      first_dir=0
      for rel in "$@"; do
        full="$pkg_dir/$rel"
        if [[ -f $full ]]; then
          printf '[%s]\n\n' "$rel"
          tr -d '\r' < "$full"
          printf '\n'
        else
          echo "gen-notices: missing expected notice file $full" >&2
          return 1
        fi
      done
    done
    printf '\n'
  } >> "$out_file"
}

{
  cat <<'EOF'
Tycus Third-Party Rust & Native Notices

This file lists third-party Rust crates and bundled native libraries linked
into Tycus binaries (`node` and `app_ffi`), together with required licence
texts, attribution notices, and MPL-2.0 source-code pointers.

Generated from Cargo.lock by scripts/gen-notices.sh.

=== MPL-2.0 source-code notices (hpke-rs, serialport) ===

Tycus binaries statically link the following Mozilla Public License 2.0
(MPL-2.0) crates. Pursuant to MPL-2.0 Sections 3.1 and 3.2(a), their
unmodified Source Code Form is publicly available from their upstream
repositories:

EOF
  jq -r '
    [.packages[]
      | select((.license // "") | contains("MPL-2.0"))]
    | sort_by(.name, .version)
    | .[]
    | "- \(.name) \(.version) (\(.license)): \(.repository // "https://crates.io/crates/" + .name)"
  ' "$meta_file"
  printf '\nMPL-2.0 text: https://www.mozilla.org/en-US/MPL/2.0/\n\n'
} > "$out_file"

emit_crate_files "OpenSSL (via openssl-src)" "openssl-src" "openssl/LICENSE.txt"
emit_crate_files "SQLCipher (via libsqlite3-sys)" "libsqlite3-sys" "sqlcipher/LICENSE"
emit_crate_files "rusty-opus (Opus)" "rusty-opus" "NOTICE" "LICENSE"
emit_crate_files "ogg" "ogg" "LICENSE"
emit_crate_files "minicbor (BlueOak-1.0.0)" "minicbor" "LICENSE.md"
emit_crate_files "ring" "ring" "LICENSE" "LICENSE-other-bits" "LICENSE-BoringSSL" "third_party/fiat/LICENSE" "src/polyfill/once_cell/LICENSE-MIT"
emit_crate_files "libbz2-rs-sys" "libbz2-rs-sys" "LICENSE"
emit_crate_files "curve25519-dalek" "curve25519-dalek" "LICENSE"
emit_crate_files "ed25519-dalek" "ed25519-dalek" "LICENSE"
emit_crate_files "x25519-dalek" "x25519-dalek" "LICENSE"
emit_crate_files "subtle" "subtle" "LICENSE"
emit_crate_files "untrusted" "untrusted" "LICENSE.txt"
emit_crate_files "ICU4X (Unicode-3.0)" "icu_collections" "LICENSE"
emit_crate_files "unicode-ident (Unicode-3.0)" "unicode-ident" "LICENSE-UNICODE"
emit_crate_files "moxcms" "moxcms" "LICENSE.md"
emit_crate_files "pxfm" "pxfm" "LICENSE.md"
emit_crate_files "rustls-webpki" "rustls-webpki" "LICENSE"
emit_crate_files "allo-isolate" "allo-isolate" "LICENSE"

{
  printf '=== All third-party Rust crates (Cargo.lock) ===\n\n'
  jq -r '
    (.workspace_members | map({(.): true}) | add) as $ws
    | [.packages[] | select($ws[.id] | not)]
    | sort_by(.name, .version)
    | .[]
    | "\(.name) \(.version) — \(.license // (if .license_file then "see " + .license_file else "UNKNOWN" end)) — \(.repository // "https://crates.io/crates/" + .name)"
  ' "$meta_file"
  printf '\n'
} >> "$out_file"

chmod 644 "$out_file"
mv "$out_file" THIRD-PARTY-NOTICES.txt
mkdir -p app/assets/licenses
install -m 644 THIRD-PARTY-NOTICES.txt app/assets/licenses/THIRD-PARTY-NOTICES.txt
install -m 644 LICENSE-AGPL app/assets/licenses/LICENSE-AGPL
install -m 644 LICENSE-AGPL app/rust_builder/LICENSE
install -m 644 LICENSE-AGPL app/LICENSE
install -m 644 LICENSE-AGPL crates/app-core/LICENSE
install -m 644 LICENSE-AGPL crates/app-ffi/LICENSE
install -m 644 LICENSE-APACHE spec/LICENSE

echo "gen-notices: wrote THIRD-PARTY-NOTICES.txt and synced licence assets"
