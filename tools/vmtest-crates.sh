#!/bin/bash
# Build and run the system tests of some crates in a virtual machine:
#   vmtest-crates.sh "bfd ldp" [FILTER]
set -euo pipefail
cd "$(dirname "$0")/.."
args=(); for c in $1; do args+=(-p "$c"); done
mapfile -t bins < <(cargo test --no-run --message-format=json "${args[@]}" --test system 2>/dev/null |
    python3 -c 'import sys,json
for l in sys.stdin:
    m=json.loads(l)
    if m.get("executable") and "test" in m["target"]["kind"]: print(m["executable"])')
exec tools/vmroot.sh bash -c 'r=0; f=$1; shift; for b in "$@"; do "$b" $f --test-threads=3 || r=1; done; exit $r' x "${2:-}" "${bins[@]}"
