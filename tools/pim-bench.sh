#!/bin/bash
# Compare the multicast daemon with the original: time, processor and memory for
# many (S,G). Needs root and a kernel with multicast routing.
#
#   pim-bench.sh PIMLOAD ENTRIES frr PROGRAM       # target/release/frr
#   pim-bench.sh PIMLOAD ENTRIES original PREFIX   # installed FRR
set -euo pipefail
load=$1 n=$2 kind=$3 what=$4
d=$(mktemp -d); pids=()
trap 'kill "${pids[@]}" 2>/dev/null || true; wait; ip netns del pbr; ip netns del pbp; rm -rf "$d"' EXIT
chmod 755 "$d"
ip netns add pbr; ip netns add pbp
r="ip netns exec pbr"
for i in 0 1; do
    ip link add "e$i" netns pbr type veth peer name "p$i" netns pbp
    ip -n pbr addr add "10.0.$((i + 1)).1/24" dev "e$i"; ip -n pbp addr add "10.0.$((i + 1)).2/24" dev "p$i"
    ip -n pbr link set "e$i" up; ip -n pbp link set "p$i" up
done
ip -n pbr link set lo up
$r sysctl -qw net.ipv4.ip_forward=1
cat >"$d/frr.conf" <<C
ip route 10.9.0.0/16 10.0.1.2
interface e0
 ip pim
exit
interface e1
 ip pim
 ip igmp
exit
router pim
 no autorp discovery
exit
C
if [ "$kind" = frr ]; then
    $r "$what" -f "$d/frr.conf" -s "$d/vtysh.sock" -d "$d/state" & pids+=($!)
    sleep 5
    pid=$(pgrep -n -x frr-pim)
else
    ip -n pbr route add 10.9.0.0/16 via 10.0.1.2
    sed -i '/^ip route/d' "$d/frr.conf"
    chown -R frr:frr "$d"
    for p in zebra pimd; do
        $r "$what/sbin/$p" -A 127.0.0.1 -z "$d/zserv" -i "$d/$p.pid" --vty_socket "$d" -f "$d/frr.conf" --log file:"$d/$p.log" --log-level warnings & pids+=($!)
        sleep 2
    done
    pid=$(cat "$d/pimd.pid")
fi
[ -n "$pid" ] || { echo "no process"; exit 1; }
echo "== $kind: $(cat "/proc/$pid/comm") ($pid)"
ip netns exec pbp "$load" "$pid" "$n"
