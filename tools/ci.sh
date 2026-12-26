#!/bin/bash
# What CI does, to be run before a push.
#
#   tools/ci.sh          clippy and all tests: on this kernel, and at the same time on one that
#                        has everything (tools/uml.sh, which is built at the first use)
#   tools/ci.sh all      the package as well
#   tools/ci.sh fast     clippy and the tests on this kernel
#   tools/ci.sh again    as the first one, without the tests that have passed before with the
#                        same sources: after a failure, or if only few crates have changed
#
# Needs root; the package needs Docker. A test that fails now and then is one that fails: so
# far there was mostly a reason for it in the program.
set -uo pipefail
cd "$(dirname "$0")/.."
mode=${1:-changed}
log=$PWD/target/ci; mkdir -p "$log"
export CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=line-tables-only
start=$SECONDS failed=()
[ "$mode" = again ] && again=--again || again=
export passed_uml=$HOME/.cache/frr-rust/passed-uml

# step NAME COMMAND...
step() {
    local t=$SECONDS
    echo "== $1"
    if "${@:2}"; then echo "== $1: ok ($((SECONDS - t)) s)"; else echo "== $1: FAILED ($((SECONDS - t)) s)"; failed+=("$1"); fi
}

clippy() {
    cargo clippy --workspace --all-targets --locked >"$log/clippy.txt" 2>&1 || { grep -E '^error' -A9 "$log/clippy.txt" | head -80; return 1; }
}

# All tests that are not only about the crate itself, on a kernel that has everything and in
# which waiting takes no time (tools/uml.sh). Each program has a kernel of its own.
machine() {
    # Without the comparisons if FRR is not here.
    [ -x "${FRR_PREFIX:-/opt/frr}/sbin/zebra" ] && export FRR_TEST_ALL=1 || unset FRR_TEST_ALL
    export ZEBRA_TEST_ALL=1 log
    rm -f "$log"/uml-*.txt
    # Time there passes only as fast as it can, unlike here: so these get what the others leave.
    <"$log/uml" nice -n 15 xargs -P "$(($(nproc) > 2 ? $(nproc) - 1 : 1))" --process-slot-var=UML_CPU -d '\n' -I{} bash -c 'machine_one "$1"' x {}
    local r=$?
    UML=1 tools/tests.py settle "$log/uml.sums" "$log/uml.json" "$passed_uml"
    echo "$(cat "$log"/uml-*.txt 2>/dev/null | grep -acE '^test .* .*ok') tests passed"
    return "$((r != 0))"
}
machine_one() {
    IFS=$'\t' read -r crate name dir file _ _ id <<<"$1"
    local out=$log/uml-$crate-$name.txt t=$SECONDS
    (cd "$dir" && VM_TIMEOUT=${VM_TIMEOUT:-900} "$tools/uml.sh" "$file" --show-output) >"$out" 2>&1 && { echo "$id" >>"$passed_uml"; echo "ok      $crate $name, $((SECONDS - t)) s"; return; }
    echo "FAILED  $crate $name, $((SECONDS - t)) s"
    grep -aE 'FAILED|panicked at|panic in|uml.sh: ' -A8 "$out" | head -60; echo "        all of it: $out"
    return 1
}
export -f machine_one
machine_end() {
    wait "$other"; local r=$?
    cat "$log/machine.txt"; return $r
}
export tools=$PWD/tools

package() {
    docker build --build-arg QUICK=1 -t frr-rust-ci . || return
    docker rm -f frr-rust-ci >/dev/null 2>&1
    docker run -d --name frr-rust-ci --cap-add NET_ADMIN --cap-add NET_RAW --cap-add SYS_ADMIN frr-rust-ci || return
    local r=1
    for _ in $(seq 20); do
        docker exec frr-rust-ci vtysh -c 'show modules' && docker exec frr-rust-ci vtysh -c 'show ip route' && r=0 && break
        sleep 1
    done
    docker rm -f frr-rust-ci
    return $r
}

# The proofs that take longer, if what they are about has changed.
proofs() {
    git diff --quiet origin/main -- crates/mlag && [ "$mode" != all ] && return 0
    CARGO_PROFILE_DEV_OPT_LEVEL=2 CARGO_TARGET_DIR=target/proofs cargo test --locked -q -p mlag --lib proof -- --ignored >"$log/proofs.txt" 2>&1 || { tail -40 "$log/proofs.txt"; return 1; }
}

step clippy clippy
if [ "$mode" != fast ]; then
    # Only here: it takes all CPUs.
    step "a kernel for the tests" tools/uml.sh --build
    step build env UML=1 LIST="$log/uml" PASSED="$passed_uml" tools/test.sh $again
    # This one computes and the other one mostly waits, so they go together.
    machine >"$log/machine.txt" 2>&1 & other=$!
fi
step tests tools/test.sh $again
if [ "$mode" != fast ]; then
    step "tests on a full kernel" machine_end
    step proofs proofs
fi
[ "$mode" != all ] || step package package
if [ ${#failed[@]} = 0 ]; then echo "All is well, after $((SECONDS - start)) s"; else echo "Not to be pushed: ${failed[*]}"; exit 1; fi
