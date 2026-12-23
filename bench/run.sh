#!/bin/bash
# Benchmark one BGP daemon in a network namespace pair (needs root).
#   bench/run.sh frr|rust [bgp-bench options...]
# frr:  the system's FRR zebra+bgpd. Neither variant installs kernel routes.
set -euo pipefail
which=$1; shift
here=$(cd "$(dirname "$0")" && pwd)
bin=${BIN:-$here/../target/release}
# FRR_BUILD: use an FRR source tree built in place instead of the packaged one.
zebra=${FRR_BUILD:+$FRR_BUILD/zebra/}; zebra=${zebra:-/usr/lib/frr/}zebra
bgpd=${FRR_BUILD:+$FRR_BUILD/bgpd/}; bgpd=${bgpd:-/usr/lib/frr/}bgpd
run=/tmp/frr-bench; mkdir -p $run; rm -f $run/*.log
D=bgpdut G=bgpgen
pids=()
cleanup() { for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done; sleep 1
  ip netns del $D 2>/dev/null || true; ip netns del $G 2>/dev/null || true; }
trap cleanup EXIT
ip netns add $D; ip netns add $G
ip link add vd netns $D type veth peer name vg netns $G
ip -n $D addr add 10.0.0.1/24 dev vd; ip -n $D addr add fd00::1/64 dev vd nodad 2>/dev/null || true
for i in 1 2 3 4 5 6; do ip -n $G addr add 10.0.0.1$i/24 dev vg; ip -n $G addr add fd00::1$i/64 dev vg nodad 2>/dev/null || true; done
for x in "$D vd" "$G vg"; do set -- $x "$@"; ip -n $1 link set lo up; ip -n $1 link set $2 up; shift 2; done
case $which in
frr)
  chown frr:frr $run
  # -K 0 / -n: zebra keeps the routes in its RIB, bgpd does not send them on.
  ip netns exec $D $zebra -A 127.0.0.1 -z $run/zserv -i $run/zebra.pid -f /dev/null --vty_socket $run &
  pids+=($!); sleep 2
  ip netns exec $D $bgpd -A 127.0.0.1 -n -z $run/zserv -i $run/bgpd.pid -f "$here/${CONF:-frr-baseline.conf}" --vty_socket $run &
  pids+=($!); sleep 4; pid=$(cat $run/bgpd.pid) ;;
rust)
  ip netns exec $D "$bin/frr-bgpd" -f "$here/${CONF:-frr-baseline.conf}" --socket $run/bgpd.sock &
  pids+=($!); sleep 1; pid=$(pgrep -n -x frr-bgpd) ;;
esac
ip netns exec $G "$bin/bgp-bench" --pid "$pid" "$@"
if [ -n "${POST:-}" ]; then eval "$POST"; fi
