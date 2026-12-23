#!/bin/bash
# Two complete routers with VRFs that are connected by MPLS, SRv6 and EVPN (each with
# a VNI of its own on a single VXLAN device). Needs root and a kernel with all of that,
# see tools/vmroot.sh. Usage: vpn.sh [DIRECTORY OF frr AND vtysh]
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
for i in 1 2; do
    n=$a; [ $i = 2 ] && n=$b
    o=$((3 - i))
    in_ns $n sysctl -qw net.mpls.platform_labels=100000 net.vrf.strict_mode=1
    ip -n $n link set lo up
    ip -n $n link set v0 up
    ip -n $n link add br0 type bridge vlan_filtering 1 vlan_default_pvid 0
    ip -n $n link add vx0 type vxlan external local 10.0.0.$i dstport 4789 nolearning
    ip -n $n link set vx0 master br0
    in_ns $n bridge link set dev vx0 vlan_tunnel on learning off neigh_suppress on
    in_ns $n bridge vlan add dev vx0 vid 50
    in_ns $n bridge vlan add dev vx0 vid 50 tunnel_info id 50$i
    in_ns $n bridge vlan add dev br0 vid 50 self
    ip -n $n link add link br0 name br0.50 type vlan id 50
    for d in br0 vx0 br0.50; do ip -n $n link set $d up; done
    {
        echo "ip forwarding"
        echo "ipv6 forwarding"
        for v in "LAB 11 1" "SEG 12 2" "TUN 13 3"; do
            set -- $v
            printf 'vrf %s\n table %s\n' $1 $2
            [ $1 = TUN ] && echo " vni 50$i"
            printf 'exit-vrf\n'
            printf 'interface d%s\n type dummy\n master %s\n ip address 172.16.%s%s.1/24\n ipv6 address 2001:db8:%s%s::1/64\nexit\n' $1 $1 $3 $i $3 $i
        done
        cat <<X
interface v0
 ip address 10.0.0.$i/24
 ipv6 address fd00::$i/64
 mpls enable
 mpls bgp forwarding
exit
interface br0.50
 master TUN
exit
ipv6 route fc00:0:$o::/48 fd00::$o
segment-routing
 srv6
  encapsulation
   source-address fd00::$i
  exit
  locators
   locator MAIN
    prefix fc00:0:$i::/48 block-len 32 node-len 16 func-bits 16
    behavior usid
   exit
  exit
 exit
exit
router bgp 6500$i
 bgp router-id 10.0.0.$i
 no bgp ebgp-requires-policy
 no bgp default ipv4-unicast
 neighbor 10.0.0.$o remote-as external
 neighbor 10.0.0.$o timers 3 9
 segment-routing srv6
  locator MAIN
 exit
 address-family ipv4 vpn
  neighbor 10.0.0.$o activate
 exit-address-family
 address-family ipv6 vpn
  neighbor 10.0.0.$o activate
 exit-address-family
 address-family l2vpn evpn
  neighbor 10.0.0.$o activate
  advertise-all-vni
 exit-address-family
exit
X
        for v in LAB SEG; do
            how="label vpn export auto"; t=1
            [ $v = SEG ] && { how="sid vpn export auto"; t=2; }
            echo "router bgp 6500$i vrf $v"
            # Else it would export segments only, as there is a locator.
            [ $v = LAB ] && printf ' segment-routing srv6\n  no srv6-only\n exit\n'
            for f in ipv4 ipv6; do
                printf ' address-family %s unicast\n  redistribute connected\n  rd vpn export 10.0.0.%s:%s\n  rt vpn both 65000:%s\n  %s\n  export vpn\n  import vpn\n exit-address-family\n' $f $i $t $t "$how"
            done
            echo exit
        done
        cat <<X
router bgp 6500$i vrf TUN
 address-family ipv4 unicast
  redistribute connected
 exit-address-family
 address-family ipv6 unicast
  redistribute connected
 exit-address-family
 address-family l2vpn evpn
  route-target both 65000:50
  advertise ipv4 unicast
  advertise ipv6 unicast
 exit-address-family
exit
X
    } >"$dir/$n.conf"
done
others=$(for m in bfd ldp rip ripng ospf ospf6 isis openfabric vrrp pim pim6 nhrp eigrp babel srte; do echo "-x $m"; done)
start() {
    mkdir -p "$dir/$1.state"
    # Not through in_ns: $! must be the program itself.
    ip netns exec "$1" "$bin/frr" $others -f "$dir/$1.conf" -s "$dir/$1.sock" -d "$dir/$1.state" >>"$dir/$1.log" 2>&1 &
    pids+=($!)
}
start $a; start $b
pings() {
    for v in "LAB 1" "SEG 2" "TUN 3"; do
        set -- $v "$@"
        want "$1 IPv4" "1 received" ip -n $a vrf exec $1 ping -c1 -W1 -I 172.16.${2}1.1 172.16.${2}2.1
        want "$1 IPv6" "1 received" ip -n $a vrf exec $1 ping -c1 -W1 -I 2001:db8:${2}1::1 2001:db8:${2}2::1
        shift 2
    done
}
pings
want "labels" "encap mpls +[0-9]+ via 10.0.0.2" ip -n $a route show vrf LAB
want "segments" "encap seg6 .*fc00:0:2:" ip -n $a route show vrf SEG
want "the VNI of the other router" "encap ip id 502" ip -n $a route show vrf TUN
routes() { for v in LAB SEG TUN; do ip -n $1 route show vrf $v; ip -n $1 -6 route show vrf $v; done | grep bgp | sed 's/nhid [0-9]*//' | sort; }
# same NAMESPACE ROUTES: soon there are these again
same() {
    for _ in $(seq 75); do [ "$(routes $1)" = "$2" ] && { ok "same routes"; return; }; sleep 0.2; done
    bad "other routes"; diff <(echo "$2") <(routes $1)
}
zebra() { pgrep -P "${pids[$1]}" -x frr-zebra; }
for i in 0 1; do
    n=$a; [ $i = 1 ] && n=$b
    before=$(routes $n)
    old=$(zebra $i)
    kill -9 "$old"
    want "zebra is back" "^[0-9]+$" bash -c "pgrep -P ${pids[$i]} -x frr-zebra | grep -v '^$old$'"
    want "BGP is connected to it" "1" bash -c "grep -c 'connected to the RIB again' $dir/$n.log"
    pings
    same $n "$before"
done
want "the same session" "Connections established 1; dropped 0" sh_ $a -c "show bgp neighbors 10.0.0.2"
# BGP dies and comes back.
old=$(pgrep -P "${pids[1]}" -x frr-bgp)
kill -9 "$old"
want "BGP is back" "^[0-9]+$" bash -c "pgrep -P ${pids[1]} -x frr-bgp | grep -v '^$old$'"
want "new session" "Connections established 2; dropped 1" sh_ $a -c "show bgp neighbors 10.0.0.2"
pings
same $b "$before"
sh_ $b -c "configure terminal" -c "no router bgp 65002 vrf LAB" -c "no router bgp 65002 vrf SEG" -c "no router bgp 65002 vrf TUN" -c "no router bgp 65002" -c "end" || bad "configure"
want "nothing left there" "^$" routes $b
want "nothing left here" "^$" routes $a
gone "no label left" "proto bgp" ip -n $b -f mpls route
gone "no segment left" "proto bgp" ip -n $b -6 route show table main
kill "${pids[@]}"
for p in "${pids[@]}"; do timeout 10 tail --pid="$p" -f /dev/null && ok "ends" || bad "does not end"; done
[ $fail = 0 ] && echo "all ok"
exit $fail
