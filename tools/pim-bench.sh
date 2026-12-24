#!/bin/bash
# Compare the multicast daemon with the original: time, processor and memory for
# many (S,G). Needs root and a kernel with multicast routing.
#
#   pim-bench.sh PIMLOAD ENTRIES frr PROGRAM [4|6] [CYCLES]       # target/release/frr
#   pim-bench.sh PIMLOAD ENTRIES original PREFIX [4|6] [CYCLES]   # installed FRR
#
# 4 or 6 is the version of IP; CYCLES as for pimload.
set -euo pipefail
load=$1 n=$2 kind=$3 what=$4 v=${5:-4} cycles=${6:-0}
d=$(mktemp -d); pids=()
trap 'kill "${pids[@]}" 2>/dev/null || true; wait; ip netns del pbr; ip netns del pbp; rm -rf "$d"' EXIT
chmod 755 "$d"
ip netns add pbr; ip netns add pbp
r="ip netns exec pbr"
for i in 0 1; do
    ip link add "e$i" netns pbr type veth peer name "p$i" netns pbp
    if [ "$v" = 6 ]; then
        ip -n pbr link set "e$i" addrgenmode none; ip -n pbp link set "p$i" addrgenmode none
        ip -n pbr addr add fe80::1/64 dev "e$i" nodad; ip -n pbp addr add fe80::2/64 dev "p$i" nodad
        ip -n pbr addr add "2001:db8:$((i + 1))::1/64" dev "e$i" nodad
    else
        ip -n pbr addr add "10.0.$((i + 1)).1/24" dev "e$i"; ip -n pbp addr add "10.0.$((i + 1)).2/24" dev "p$i"
    fi
    ip -n pbr link set "e$i" up; ip -n pbp link set "p$i" up
done
ip -n pbr link set lo up
if [ "$v" = 6 ]; then
    $r sysctl -qw net.ipv6.conf.all.forwarding=1
    ip=ipv6 pim=pim6 gm=mld rest=''
    route=(2001:db8:9::/64 via fe80::2 dev e0)
    echo "ipv6 route 2001:db8:9::/64 fe80::2 e0" >"$d/frr.conf"
else
    $r sysctl -qw net.ipv4.ip_forward=1
    ip=ip pim=pim gm=igmp rest=$'router pim\n no autorp discovery\nexit'
    route=(10.9.0.0/16 via 10.0.1.2)
    echo "ip route 10.9.0.0/16 10.0.1.2" >"$d/frr.conf"
fi
cat >>"$d/frr.conf" <<C
interface e0
 $ip pim
exit
interface e1
 $ip pim
 $ip $gm
exit
$rest
C
if [ "$kind" = frr ]; then
    $r "$what" -f "$d/frr.conf" -s "$d/vtysh.sock" -d "$d/state" & pids+=($!)
    sleep 5
    pid=$(pgrep -n -x "frr-$pim")
else
    ip -n pbr route add "${route[@]}"
    sed -i '/^ip.* route/d' "$d/frr.conf"
    chown -R frr:frr "$d"
    for p in zebra "${pim}d"; do
        $r "$what/sbin/$p" -A 127.0.0.1 -z "$d/zserv" -i "$d/$p.pid" --vty_socket "$d" -f "$d/frr.conf" --log file:"$d/$p.log" --log-level warnings & pids+=($!)
        sleep 2
    done
    pid=$(cat "$d/${pim}d.pid")
fi
[ -n "$pid" ] || { echo "no process"; exit 1; }
echo "== $kind: $(cat "/proc/$pid/comm") ($pid)"
ip netns exec pbp "$load" "$pid" "$n" "$v" "$cycles"
