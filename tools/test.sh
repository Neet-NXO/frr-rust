#!/bin/bash
# Build and run tests, several programs at a time: most of them only wait for the timers
# of protocols. The same for CI and here.
#
#   tools/test.sh [CARGO OPTIONS]     such as -p zebra; default --workspace
#
# Those of the RIB run a second time as on kernels before 5.3, see docs/kernels.md.
#
# With LIST=FILE it only builds, and writes to FILE what there is to run. What each
# program prints is in target/ci/. Not as root, the programs are started with sudo.
set -uo pipefail
cd "$(dirname "$0")/.."
export log=$PWD/target/ci; mkdir -p "$log"
[ $# -gt 0 ] || set -- --workspace
[ "$(id -u)" = 0 ] && export root= || export root="sudo -E"

t=$SECONDS list=${LIST:-$log/programs}
# Crate, name, directory, file, and whether it is of the crate itself (lib, bin) or beside it
# (test).
cargo test --locked --no-run --message-format=json-render-diagnostics "$@" >"$log/build.json" || exit 1
python3 - "$log/build.json" >"$list" <<'EOF'
import sys, json, os
for l in open(sys.argv[1]):
    if not l.startswith("{"):
        continue
    m = json.loads(l)
    if m.get("executable") and m.get("profile", {}).get("test"):
        d = os.path.dirname(m["manifest_path"])
        print(os.path.basename(d), m["target"]["name"], d, m["executable"], m["target"]["kind"][0], sep="\t")
EOF
echo "built $(wc -l <"$list") test programs in $((SECONDS - t)) s"
[ -z "${LIST:-}" ] || exit 0

one() {
    IFS=$'\t' read -r crate name dir file _ lacks <<<"$1"
    # What is said to be missing must not be a failure.
    local how=(env); [ -z "$lacks" ] || { how=(env -u ZEBRA_TEST_ALL FRR_TEST_LACKS="$lacks"); name+="-without-$lacks"; }
    local out=$log/$crate-$name.log t=$SECONDS
    cd "$dir" && "${how[@]}" $root "$file" --show-output >"$out" 2>&1
    local r=$?
    # Together, so that the lines of others do not come in between.
    { if [ $r = 0 ]; then
        local skipped; skipped=$(grep -a '^skipped: ' "$out" | cut -c10- | sort -u | paste -sd, | sed 's/,/, /g')
        echo "ok      $crate $name: $(grep -acE '^test .* ok$' "$out") tests, $((SECONDS - t)) s${skipped:+ (some without effect: $skipped)}"
    else
        echo "FAILED  $crate $name, $((SECONDS - t)) s"
        if [ -n "${CI:-}" ]; then cat "$out"; else grep -aE 'FAILED|panicked at|panic in' -A8 "$out" | head -60; echo "        all of it: $out"; fi
    fi; } | (flock 9; cat) 9>"$log/lock"
    return $r
}
export -f one
rm -f "$log"/*-*.log
t=$SECONDS
# The longest first: that of processes, and those with real networks.
awk -F'\t' '{ print ($2 == "processes" ? 0 : $2 == "system" || $2 == "mlag" ? 1 : $5 == "test" ? 2 : 3) "\t" $0 } $1 == "zebra" && $2 == "system" { print "1\t" $0 "\tnexthop-objects" }' "$list" | sort -s -n | cut -f2- | xargs -P "$(($(nproc) + 2))" -d '\n' -I{} bash -c 'one "$1"' x {}
r=$?
echo "$(cat "$log"/*-*.log | grep -acE '^test .* ok$') tests passed, $(cat "$log"/*-*.log | grep -acE '^test .* FAILED$') failed, in $((SECONDS - t)) s"
exit $((r != 0))
