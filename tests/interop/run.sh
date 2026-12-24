#!/bin/bash
# Compare frr-bgpd with FRR's bgpd: run each scenario against both and diff
# what they advertise. Needs root and an FRR tree built in place.
#   FRR_BUILD=/path/to/frr tests/interop/run.sh [scenario...]
# FRR_BMP is FRR's bgpd_bmp.so, if it is not in the default place.
# FRR_RUN is the directory for sockets it was configured with.
# A scenario is <configuration>, a line "---", and a script for bgp-diff.
set -u
here=$(cd "$(dirname "$0")" && pwd)
bin=$(cd "${BIN:-$here/../../target/release}" && pwd)
out=${OUT:-/tmp/bgp-interop}; mkdir -p "$out"; chmod 755 "$out"
run=${FRR_RUN:-/var/run/frr}
one() { # scenario implementation
  local s=$1 w=$2 id="$(printf %s "$1$2" | md5sum | cut -c1-6)" d="$out/$1.$2"
  local D=d$id G=g$id
  rm -rf "$d"; mkdir -p "$d"
  sed '/^---$/,$d' "$here/scenarios/$s" > "$d/conf"; sed '1,/^---$/d' "$here/scenarios/$s" > "$d/script"
  ip netns add $D; ip netns add $G
  ip link add vd netns $D type veth peer name vg netns $G
  ip -n $D addr add 10.0.0.1/24 dev vd; ip -n $D link set lo up; ip -n $D link set vd up; ip -n $G link set vg up
  for i in $(seq 2 30); do ip -n $G addr add 10.0.0.$i/24 dev vg; done
  local pids=()
  if [ $w = frr ]; then
    chown frr:frr "$d"
    # Route map changes apply after 5 s by default, also while starting.
    grep -q ^route-map "$d/conf" && { echo "bgp route-map delay-timer 1" >> "$d/conf"; sleep 1; }
    # VRFs are network namespaces: the kernel may lack VRF devices.
    local vrfs=(); vrfs=($(sed -n 's/^router bgp .* vrf //p' "$d/conf"))
    local ns=(); [ ${#vrfs[@]} = 0 ] || ns=(-n)
    for v in "${vrfs[@]}"; do ip netns add $v; ip -n $v link set lo up; done
    # "!locator NAME PREFIX BLOCK NODE FUNCTION [usid|FORMAT]" in the configuration
    sed -nE 's/^!locator (\S+) (\S+) (\S+) (\S+) (\S+) ?(.*)/segment-routing\n srv6\n  locators\n   locator \1\n    prefix \2 block-len \3 node-len \4 func-bits \5\n    behavior \6/p' "$d/conf" | sed -E '/behavior $/d; s/ behavior (usid-.*)/ format \1/' > "$d/zebra.conf"
    # "!vni VNI ADDRESS [VRF [l3]]" and "!host VNI MAC [IP]"
    local v a r l
    while read -r _ v a r l; do
      local N=${r:-$D}
      ip -n $D link add vx$v type vxlan id $v local $a dstport 4789 nolearning
      [ -z "$r" ] || ip -n $D link set vx$v netns $N
      ip -n $N link add br$v address 02:00:00:00:02:$(printf %02x $v) type bridge
      ip -n $N link set vx$v master br$v; ip -n $N link set vx$v up; ip -n $N link set br$v up
      ip -n $N link add h$v type veth peer name i$v; ip -n $N link set h$v master br$v; ip -n $N link set h$v up; ip -n $N link set i$v up
      [ -z "$l" ] || printf 'vrf %s\n vni %s\nexit-vrf\n' $r $v >> "$d/mgmtd.conf"
    done < <(grep '^!vni ' "$d/conf")
    while read -r _ v a r; do
      local N=$(sed -n "s/^!vni $v [^ ]* \([^ ]*\).*/\1/p" "$d/conf"); N=${N:-$D}
      bridge -n $N fdb add $a dev h$v master dynamic
      [ -z "$r" ] || ip -n $N neigh add $r lladdr $a dev br$v nud reachable
    done < <(grep '^!host ' "$d/conf")
    if [ -f "$d/mgmtd.conf" ]; then # VNIs of VRFs are configured there
      ns+=(-N $id); mkdir -p "$run/$id"; chown frr:frr "$run/$id"
      ip netns exec $D $FRR_BUILD/mgmtd/mgmtd "${ns[@]}" -A 127.0.0.1 -i "$d/mgmtd.pid" --vty_socket "$d" >"$d/log" 2>&1 & pids+=($!)
    fi
    ip netns exec $D $FRR_BUILD/zebra/zebra "${ns[@]}" -A 127.0.0.1 -z "$d/zserv" -i "$d/zebra.pid" -f "$d/zebra.conf" --vty_socket "$d" >>"$d/log" 2>&1 & pids+=($!)
    sleep 2
    [ ! -f "$d/mgmtd.conf" ] || $FRR_BUILD/vtysh/vtysh --vty_socket "$d" -f "$d/mgmtd.conf" >>"$d/log" 2>&1
    local mod=(); grep -q "bmp targets" "$d/conf" && mod=(-M "${FRR_BMP:-$FRR_BUILD/bgpd/.libs/bgpd_bmp.so}")
    ip netns exec $D $FRR_BUILD/bgpd/bgpd "${mod[@]}" -A 127.0.0.1 -n -z "$d/zserv" -i "$d/bgpd.pid" -f "$d/conf" --vty_socket "$d" >>"$d/log" 2>&1 & pids+=($!)
    sleep 3
    local c="cat > $d/x; $FRR_BUILD/vtysh/vtysh --vty_socket $d -f $d/x >>$d/log 2>&1; sleep 2"
  else
    local loc=(); loc=($(sed -n 's/^!locator //p' "$d/conf" | tr ' ' , | sed 's/,usid-.*/,usid/; s/^/--locator /'))
    loc+=($(sed -nE 's/^!(vni|host) /--\1 /p' "$d/conf" | awk '{o = $1 " " $2; for (i = 3; i <= NF; i++) o = o "," $i; print o}'))
    ip netns exec $D "$bin/frr-bgpd" "${loc[@]}" -f "$d/conf" --socket "$d/sock" >"$d/log" 2>&1 & pids+=($!)
    sleep 1
    local c="(echo configure; cat) > $d/x; $bin/frr-bgpd --socket $d/sock -c \"\$(cat $d/x)\" >>$d/log 2>&1"
  fi
  ip netns exec $G timeout 120 "$bin/bgp-diff" "$d/script" "$c" 2>&1 | sed -E 's/ label=(1[6-9]|[2-4][0-9])$/ label=dynamic/' > "$out/$s.$w.txt"
  kill "${pids[@]}" 2>/dev/null; wait "${pids[@]}" 2>/dev/null
  rm -rf "${run:?}/$id"
  ip netns del $D; ip netns del $G
  [ $w = rust ] || for v in "${vrfs[@]}"; do ip netns del $v; done
}
if [ "${1:-}" = --one ]; then
  # With names of its own for network namespaces: scenarios have VRFs of the same name.
  mount -t tmpfs none /run/netns
  one "$2" "$3"; exit
fi
mkdir -p /run/netns
cd "$here/scenarios"; list=("$@"); [ $# = 0 ] && list=(*)
n=0
for s in "${list[@]}"; do for w in frr rust; do
  unshare -m "$here/run.sh" --one $s $w & n=$((n+1)); [ $((n % ${JOBS:-12})) = 0 ] && wait
done; done; wait
bad=0
for s in "${list[@]}"; do
  if diff -U2 "$out/$s.frr.txt" "$out/$s.rust.txt" > "$out/$s.diff"; then echo "same  $s ($(grep -c '^  ' "$out/$s.frr.txt") routes)"
  elif [ -f "$here/known/$s" ] && diff <(grep '^[-+] ' "$out/$s.diff") <(grep '^[-+] ' "$here/known/$s") >/dev/null; then
    echo "known $s: $(grep '^#' "$here/known/$s" | tr -d '#\n')"
  else echo "DIFF  $s"; cat "$out/$s.diff"; bad=1; fi
done
exit $bad
