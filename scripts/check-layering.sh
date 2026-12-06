#!/usr/bin/env bash
# Enforces the crate layering of ADR 0014 and AGENTS.md.
#
# - format, crypto and reader must not depend on a network client, an OAuth
#   crate or an async runtime.
# - the reader must not depend on the crypto crate: a vault or a medium gives it the keys
#   through the Keyring trait of the format crate (roadmap, step 1.3).
# - the journal side (the journal, the collectors and the file-system target) must not depend
#   on the crypto crate or on the vault: a journal has no key (ADR 0021). Only the vault, the
#   exporter and the recovery side link `nilperit-crypto` (ADR 0020).
# - format, crypto, reader, recover and wasm (the reader side) must not depend
#   on the journal or on anything above it.
#
# Only normal and build dependencies count; dev-dependencies are not shipped.
# Run from anywhere in the repository: scripts/check-layering.sh

set -euo pipefail
cd "$(dirname "$0")/.."

# Crates that must stay free of network, OAuth and async-runtime dependencies.
no_io_crates=(nilperit-format nilperit-crypto nilperit-reader)
# Crates that must never reach the writing side.
reader_side_crates=(nilperit-format nilperit-crypto nilperit-reader nilperit-recover nilperit-wasm)
# The crates that write a journal. They must stay free of keys.
journal_side_crates=(nilperit-journal nilperit-collector-fs nilperit-target-fs)

forbidden_upward='^nilperit-(journal|vault|exporter|node|cli|collector-.*|target-.*|fuzz)$'
forbidden_keys='^nilperit-(crypto|vault|exporter)$'
forbidden_io='^(tokio|async-std|smol|reqwest|hyper|ureq|isahc|surf|curl|oauth2|openidconnect|yup-oauth2)$'

workspace_packages=$(cargo metadata --format-version 1 --no-deps --locked |
  grep -o '"name":"nilperit-[a-z-]*"' | cut -d'"' -f4 | sort -u)

has_package() { grep -qx "$1" <<<"$workspace_packages"; }

# The dependencies of a crate, one name per line. A failure of `cargo tree` (for example a
# lock file that is out of date) stops the script: it must never look like "no dependency".
deps_of() { # crate
  local tree
  if ! tree=$(cargo tree --locked -p "$1" --edges normal,build --prefix none --format '{p}' 2>&1); then
    echo "::error::cargo tree failed for $1:" >&2
    echo "$tree" >&2
    return 1
  fi
  awk '{print $1}' <<<"$tree" | sort -u | grep -vx "$1" || true
}

status=0
check() { # crate, pattern, reason
  local deps hits
  deps=$(deps_of "$1") || exit 1
  hits=$(grep -E "$2" <<<"$deps" || true)
  if [ -n "$hits" ]; then
    echo "::error::$1 must not depend on ($3):"
    echo "$hits" | sed 's/^/  - /'
    status=1
  fi
}

for crate in "${reader_side_crates[@]}"; do
  has_package "$crate" && check "$crate" "$forbidden_upward" "the writing side"
done
for crate in "${journal_side_crates[@]}"; do
  has_package "$crate" && check "$crate" "$forbidden_keys" "the crypto crate, the vault or the exporter (a journal has no key)"
done
has_package nilperit-reader && check nilperit-reader '^nilperit-crypto$' "the crypto crate (use the Keyring trait)"
for crate in "${no_io_crates[@]}"; do
  has_package "$crate" && check "$crate" "$forbidden_io" "network, OAuth or async runtime"
done

[ "$status" -eq 0 ] && echo "Layering OK"
exit "$status"
