#!/bin/bash
# Build and run tests, several programs at a time: most of them only wait for the timers
# of protocols. The same for CI and here.
#
#   tools/test.sh [--again] [--part NAME | -p CRATE...]     default: all crates
#
#   --again       only what has not passed yet with the same sources, see tools/tests.py
#   --part NAME   the crates that one of the machines of the CI has
#
# Those of the RIB run a second time as on kernels before 5.3, see docs/kernels.md.
#
# With LIST=FILE it only builds, and writes to FILE what there is to run. What each
# program prints is in target/ci/. Not as root, the programs are started with sudo. One that
# takes longer than TEST_TIMEOUT seconds hangs, and fails.
set -uo pipefail
cd "$(dirname "$0")/.."
export log=$PWD/target/ci limit=${TEST_TIMEOUT:-400}; mkdir -p "$log"
export passed=${PASSED:-$HOME/.cache/frr-rust/passed-$(uname -r)}; mkdir -p "$(dirname "$passed")"; touch "$passed"
[ "$(id -u)" = 0 ] && export root= || export root="sudo -E"

again='' crates=()
while [ $# -gt 0 ]; do
    case $1 in
    --again) again=1 ;;
    --part) mapfile -t crates < <(tools/tests.py part "$2"); [ ${#crates[@]} -gt 0 ] || exit 2; shift ;;
    -p) crates+=("$2"); shift ;;
    *) echo "$0: $1?" >&2; exit 2 ;;
    esac
    shift
done
t=$SECONDS list=${LIST:-$log/programs}
tools/tests.py sums >"$list.sums" || exit 2
[ ${#crates[@]} -gt 0 ] || mapfile -t crates < <(cut -f1 "$list.sums")
if [ -n "$again" ]; then
    all=${#crates[@]}
    mapfile -t crates < <(tools/tests.py crates "$list.sums" "$passed" "${crates[@]}" | grep .)
    [ ${#crates[@]} = "$all" ] || echo "$((all - ${#crates[@]})) of $all crates have passed before, with the same sources. To do: ${crates[*]:-nothing}"
    [ ${#crates[@]} -gt 0 ] || { : >"$list"; : >"$list.json"; exit 0; }
fi
cargo test --locked --no-run --message-format=json-render-diagnostics "${crates[@]/#/-p}" >"$list.json" || exit 1
tools/tests.py programs "$list.sums" "$list.json" "$([ -n "$again" ] && echo "$passed" || echo /dev/null)" "${crates[@]}" >"$list" || exit 1
echo "built what there was to build in $((SECONDS - t)) s; test programs to run: $(wc -l <"$list")"
[ -z "${LIST:-}" ] || exit 0

one() {
    IFS=$'\t' read -r crate name dir file kind lacks id <<<"$1"
    # What is said to be missing must not be a failure.
    local how=(env); [ "$lacks" = - ] || how+=(-u ZEBRA_TEST_ALL FRR_TEST_LACKS="$lacks")
    # Tests with real networks only wait most of the time.
    [ "$name" != system ] || how+=(RUST_TEST_THREADS=$(($(nproc) * 2)))
    [ "$lacks" = - ] || name+=-without-$lacks
    [ "$kind" = test ] || name+=-$kind
    local out=$log/$crate-$name.log t=$SECONDS
    date +%s >"$log/running/$crate $name"
    cd "$dir" && "${how[@]}" $root timeout -k 10 "$limit" "$file" --show-output >"$out" 2>&1
    local r=$?
    rm "$log/running/$crate $name"
    # Together, so that the lines of others do not come in between.
    { if [ $r = 0 ]; then
        echo "$id" >>"$passed"
        local skipped; skipped=$(grep -a '^skipped: ' "$out" | cut -c10- | sort -u | paste -sd, | sed 's/,/, /g')
        echo "ok      $crate $name: $(grep -acE '^test .* ok$' "$out") tests, $((SECONDS - t)) s${skipped:+ (some without effect: $skipped)}"
    else
        echo "FAILED  $crate $name, $((SECONDS - t)) s"
        [ $r != 124 ] && [ $r != 137 ] || echo "        It has not come to an end in $limit s."
        local what='^test .*FAILED$|panicked at|panic in|has been running for'
        if [ -n "${CI:-}" ]; then
            # With the results as a whole, and everything here.
            echo "::error title=$crate $name::$(grep -aE "$what" -A1 "$out" | head -20 | cut -c1-300 | sed 's/%/%25/g' | awk '{ printf "%s%%0A", $0 }')"
            echo "::group::all that it says"; cat "$out"; echo; echo "::endgroup::"
        else
            grep -aE "$what" -A8 "$out" | head -60; echo "        all of it: $out"
        fi
    fi; } | (flock 9; cat) 9>"$log/lock"
    return $r
}
export -f one
# One can see that it goes on, and what takes long.
watch() {
    while sleep 30; do
        (cd "$log/running" && for f in *; do s=$(cat "$f") && echo "$(($(date +%s) - s)) $f"; done) 2>/dev/null | sort -rn |
            awk -v t=$((SECONDS - t)) '{ s = $1; $1 = ""; l = l sep $0 " (" s " s)"; sep = "," } END { if (l) print "... " t " s, running:" l }'
    done
}
rm -rf "$log"/*-*.log "$log/running"; mkdir "$log/running"
t=$SECONDS
watch & watch=$!
xargs -P "$(($(nproc) + 2))" -d '\n' -I{} bash -c 'one "$1"' x {} <"$list"
r=$?
kill $watch; wait $watch 2>/dev/null
# There is no need to build anything for these the next time.
tools/tests.py settle "$list.sums" "$list.json" "$passed" "${crates[@]}"
count() { cat "$log"/*-*.log 2>/dev/null | grep -acE "^test .* $1\$"; }
echo "$(count ok) tests passed, $(count FAILED) failed, in $((SECONDS - t)) s"
exit $((r != 0))
