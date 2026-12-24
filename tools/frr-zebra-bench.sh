#!/bin/bash
# The same measurement as `ribbench host`, for FRR's zebra with sharpd as the
# source of routes. In a network namespace of its own; needs root.
#
#   frr-zebra-bench.sh FRR-PREFIX [ROUTES]
#
# For other prefixes than consecutive /32s (then compare with `ribbench report`):
#   ribbench prefixes 1500000 > FILE
#   SHARPD=... SHARP_PREFIXES=FILE frr-zebra-bench.sh FRR-PREFIX 1500000
# SHARPD is a sharpd built with tools/sharpd-prefixes.patch. V6=1: they are IPv6.
set -euo pipefail
if [ "${IN_NS:-}" != 1 ]; then IN_NS=1 exec unshare -n -m "$0" "$@"; fi
frr=$1 total=${2:-1500000} neighbors=5
each=$((total / neighbors))
d=$(mktemp -d); pids=()
trap 'kill "${pids[@]}" 2>/dev/null || true; wait; [ -n "${KEEP:-}" ] && cp -r "$d" "$KEEP"; rm -rf "$d"' EXIT
chmod 755 "$d"; mkdir -p "$d/run" /var/run/frr
mount --bind "$d/run" /var/run/frr
ip link set lo up
for i in up alt; do ip link add ${i}0 type veth peer name ${i}1; ip link set ${i}0 up; ip link set ${i}1 up; done
ip addr add 10.0.0.1/24 dev up0; ip addr add 10.0.1.1/24 dev alt0
net=192.0.2. via=10.0.0.2
if [ -n "${V6:-}" ]; then ip addr add 2001:db8::1/64 dev up0 nodad; net=2001:db8:: via=; fi
for p in mgmtd zebra staticd sharpd; do
    bin=$frr/sbin/$p
    [ $p = sharpd ] && bin=${SHARPD:-$bin}
    [ -x "$bin" ] || continue
    "$bin" --log "file:$d/log" --log-level "$([ $p = sharpd ] && echo debug || echo warn)" -A 127.0.0.1 -i "$d/$p.pid" >/dev/null 2>"$d/$p.err" & pids+=($!)
    [ $p = zebra ] && zebra=$!
    sleep 1
done
sh_() { "$frr/bin/vtysh" --vty_socket /var/run/frr -c "$1"; }
[ -z "$via" ] || sh_ "conf t
ip route ${net}0/24 $via" >/dev/null
sleep 1
rss() { awk -v k="$1:" '$1==k{print $2}' /proc/$zebra/status; }
slab() { awk '/^Slab:/{print $2}' /proc/meminfo; }
addr() { local n=$(((20 << 24) + $1)); echo $((n >> 24)).$((n >> 16 & 255)).$((n >> 8 & 255)).$((n & 255)); }
# What sharpd logs when zebra has reported on the last route.
finished() { while [ "$(grep -ci "$1 all items" "$d/log")" -lt "$2" ]; do sleep 0.01; done; }
ms() { date +%s%3N; }
report() { awk -v w="$1" -v ms="$2" -v n="$total" 'BEGIN{printf "%-34s in the kernel %6.2f s (%9.0f routes/s)\n", w, ms/1000, n/ms*1000}'; }

"$frr/sbin/zebra" --version | head -1
rss0=$(rss VmRSS) slab0=$(slab) n=0
all() {
    local t=$(ms) k
    for ((k = 0; k < neighbors; k++)); do
        n=$((n + 1))
        sh_ "sharp install routes $(addr $((k * each))) nexthop $net$(((k + $2) % neighbors + ${V6:-0} + 1)) $each"
        finished Installed $n
    done
    report "$1" $(($(ms) - t))
}
all install 0
sleep 1
awk -v a="$(rss VmRSS)" -v p="$(rss VmHWM)" -v b="$rss0" 'BEGIN{printf "%-34s %.1f MiB (peak %.1f MiB)\n", "process memory for the routes", (a-b)/1024, (p-b)/1024}'
awk -v a="$(slab)" -v b="$slab0" 'BEGIN{printf "%-34s %.1f MiB\n", "kernel memory for the routes", (a-b)/1024}'
echo "routes in the kernel: $(ip ${V6:+-6} route show proto sharp 2>/dev/null | wc -l) (proto sharp), $(ip ${V6:+-6} route | wc -l) (all)"
all 'other next hop for every route' 1
t=$(ms)
for ((k = 0; k < neighbors; k++)); do
    sh_ "sharp remove routes $(addr $((k * each))) $each"
    finished Removed $((k + 1))
done
report 'withdraw everything' $(($(ms) - t))
sleep 1
awk -v a="$(rss VmRSS)" -v b="$rss0" 'BEGIN{printf "%-34s %.1f MiB\n", "process memory left", (a-b)/1024}'
