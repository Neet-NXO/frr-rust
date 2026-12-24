#!/bin/bash
# What CI does, to be run before a push.
#
#   tools/ci.sh          clippy and all tests; for the crates that differ from origin/main,
#                        those that this kernel cannot run on one that has everything
#   tools/ci.sh all      that for all crates, and the package
#   tools/ci.sh fast     clippy and the tests on this kernel
#
# Needs root. That kernel runs in a virtual machine and is expected in ~/vm/root, see
# tools/vmroot.sh; the package needs Docker. A test that fails now and then is one that
# fails: so far there was mostly a reason for it in the program.
set -uo pipefail
cd "$(dirname "$0")/.."
mode=${1:-changed}
log=$PWD/target/ci; mkdir -p "$log"
export CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=line-tables-only
start=$SECONDS failed=()

# step NAME COMMAND...
step() {
    local t=$SECONDS
    echo "== $1"
    if "${@:2}"; then echo "== $1: ok ($((SECONDS - t)) s)"; else echo "== $1: FAILED ($((SECONDS - t)) s)"; failed+=("$1"); fi
}

clippy() {
    cargo clippy --workspace --all-targets --locked >"$log/clippy.txt" 2>&1 || { grep -E '^error' -A9 "$log/clippy.txt" | head -80; return 1; }
}

# Tests that had to be skipped here as the kernel lacks something, on one that does not.
machine() {
    python3 - "$log" "$mode" >"$log/machine.sh" <<'EOF' || return
import os, re, shlex, subprocess, sys
log, mode = sys.argv[1:]
git = lambda *a: subprocess.run(("git",) + a, capture_output=True, text=True, check=True).stdout.split("\n")
changed = {f.split("/")[1] for f in git("diff", "--name-only", "origin/main") + git("ls-files", "-o", "--exclude-standard") if f.startswith("crates/")}
for l in open(log + "/programs"):
    crate, name, d, file = l.rstrip("\n").split("\t")
    if mode != "all" and crate not in changed:
        continue
    text = open(f"{log}/{crate}-{name}.log", errors="replace").read()
    want = []
    for part in re.split(r"^---- (?=\S+ stdout ----$)", text, flags=re.M)[1:]:
        test = part.split()[0]
        # Needs other programs, which are not in that machine either.
        why = set(re.findall(r"^skipped: (.*)", part, flags=re.M)) - {"no FRR in $FRR_PREFIX", "no snmpd"}
        if why and test not in want:
            want.append(test)
    if want:
        print(f"echo; echo '-- {crate} {name}'; cd {shlex.quote(d)} && {{ {shlex.quote(file)} --exact --test-threads=3 {' '.join(want)} || r=1; }}")
EOF
    [ -s "$log/machine.sh" ] || { echo "nothing was skipped"; return 0; }
    grep -o -- "-- [^']*" "$log/machine.sh"
    # Without the comparisons if FRR is not here.
    local frr="unset FRR_TEST_ALL"; [ -x "${FRR_PREFIX:-/opt/frr}/sbin/zebra" ] && frr=:
    VM_TIMEOUT=${VM_TIMEOUT:-3000} tools/vmroot.sh bash -c "$frr; r=0; export ZEBRA_TEST_ALL=1; . $log/machine.sh; exit \$r" >"$log/machine.txt" 2>&1
    local r=$?
    grep -acE '^test .* .*ok' "$log/machine.txt" | sed 's/$/ tests passed/'
    [ $r = 0 ] || { grep -aE 'FAILED|panicked at|panic in' -A8 "$log/machine.txt" | head -80; tail -5 "$log/machine.txt"; echo "all of it: $log/machine.txt"; }
    return $r
}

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

step clippy clippy
step tests tools/test.sh
[ "$mode" = fast ] || step "tests on a full kernel" machine
[ "$mode" != all ] || step package package
if [ ${#failed[@]} = 0 ]; then echo "All is well, after $((SECONDS - start)) s"; else echo "Not to be pushed: ${failed[*]}"; exit 1; fi
