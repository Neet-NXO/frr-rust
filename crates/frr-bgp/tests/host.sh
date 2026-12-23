#!/bin/bash
# Two complete routers, each in its own network namespace, exchange routes with
# BGP inside the main program. Needs root. Usage: host.sh [DIRECTORY OF frr AND vtysh]
set -u
bin=$(realpath "${1:-target/release}")
dir=$(mktemp -d)
a=bgpt$$a b=bgpt$$b
fail=0
pids=()
cleanup() {
    for p in "${pids[@]}"; do kill "$p" 2>/dev/null; done
    wait 2>/dev/null
    ip netns del $a 2>/dev/null; ip netns del $b 2>/dev/null
    [ $fail = 0 ] && rm -rf "$dir" || echo "logs in $dir"
}
trap cleanup EXIT
in_ns() { ip netns exec "$1" "${@:2}"; }
sh_() { in_ns "$1" "$bin/vtysh" -s "$dir/$1.sock" "${@:2}"; }
ok() { echo "ok: $1"; }
bad() { echo "FAILED: $1"; fail=1; }
# want NAME PATTERN COMMAND...: until the output has the pattern, 15 s at most
want() {
    local name=$1 pat=$2 o; shift 2
    for _ in $(seq 75); do o=$("$@" 2>&1); grep -qE -- "$pat" <<<"$o" && { ok "$name"; return; }; sleep 0.2; done
    bad "$name"; echo "$o" | head -20
}
gone() {
    local name=$1 pat=$2 o; shift 2
    for _ in $(seq 75); do o=$("$@" 2>&1); grep -qE -- "$pat" <<<"$o" || { ok "$name"; return; }; sleep 0.2; done
    bad "$name"; echo "$o" | head -20
}
ip netns add $a; ip netns add $b
ip link add v0 netns $a type veth peer name v0 netns $b
for n in $a $b; do ip -n $n link set lo up; ip -n $n link set v0 up; done
cat >"$dir/$a.conf" <<X
interface v0
 ip address 10.0.0.1/24
exit
ip route 192.0.2.0/24 blackhole
ip prefix-list ALL permit 0.0.0.0/0 le 32
route-map OUT permit 10
 match ip address prefix-list ALL
 set community 65001:7
exit
router bgp 65001
 bgp router-id 1.1.1.1
 neighbor 10.0.0.2 remote-as 65002
 address-family ipv4 unicast
  network 192.0.2.0/24
  redistribute static
  neighbor 10.0.0.2 route-map OUT out
  neighbor 10.0.0.2 prefix-list ALL in
 exit-address-family
exit
X
cat >"$dir/$b.conf" <<X
interface v0
 ip address 10.0.0.2/24
exit
X
start() {
    mkdir -p "$dir/$1.state"
    # Not through in_ns: $! must be the program itself.
    ip netns exec "$1" "$bin/frr" -f "$dir/$1.conf" -s "$dir/$1.sock" -d "$dir/$1.state" >>"$dir/$1.log" 2>&1 &
    pids+=($!)
}
start $a; start $b
want "both run" "bgp" sh_ $b -c "show modules"
gone "no port 179 without a BGP instance" ":179 " in_ns $b ss -ltn
want "port 179" ":179 " in_ns $a ss -ltn
sh_ $b -c "configure terminal" -c "router bgp 65002" -c "no bgp ebgp-requires-policy" -c "neighbor 10.0.0.1 remote-as 65001" -c "end" || bad "configure"
want "session" "10.0.0.1 .*[0-9]+ " sh_ $b -c "show bgp summary"
want "route in the kernel" "192.0.2.0/24.*via 10.0.0.1" ip -n $b route
want "community" "65001:7" sh_ $b -c "show bgp ipv4 unicast 192.0.2.0/24"
sh_ $a -c "configure terminal" -c "ip route 198.51.100.0/24 blackhole" -c "end"
want "redistributed" "198.51.100.0/24.*via 10.0.0.1" ip -n $b route
sh_ $a -c "configure terminal" -c "no ip route 198.51.100.0/24 blackhole" -c "end"
gone "withdrawn" "198.51.100.0/24" ip -n $b route
want "configuration once" "^1$" bash -c "ip netns exec $a $bin/vtysh -s $dir/$a.sock -c 'show running-config' | grep -c '^ip prefix-list ALL'"
want "configuration has the route map" "set community 65001:7" sh_ $a -c "show running-config"
sh_ $b -c "module restart bgp"
want "back after a restart of the module" "192.0.2.0/24.*via 10.0.0.1" ip -n $b route
want "configuration kept" "neighbor 10.0.0.1 remote-as 65001" sh_ $b -c "show running-config"
threads() { cat "/proc/$(pgrep -P "${pids[1]}" -x frr-bgp)"/task/*/comm; }
want "BGP threads" "^bgp" threads
sh_ $b -c "configure terminal" -c "no router bgp 65002" -c "end"
gone "route gone with the instance" "192.0.2.0/24" ip -n $b route
gone "port closed" ":179 " in_ns $b ss -ltn
gone "no BGP threads" "^bgp" threads
kill "${pids[@]}"
for p in "${pids[@]}"; do timeout 10 tail --pid="$p" -f /dev/null && ok "ends" || bad "does not end"; done
grep -hE "panic|ERROR|error" "$dir"/*.log && fail=1
exit $fail
