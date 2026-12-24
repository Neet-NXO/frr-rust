#!/bin/sh
# Four complete routers, with all protocols at once. Needs root.
#   routers.sh [DIRECTORY OF frr AND vtysh]
# tools/vmroot.sh runs it with a kernel that has IPv6 and MPLS; see there.
#
#   r1 ---- r2 ---- r3 ---- r4
#
# r1, r2, r3: OSPF, OSPFv3 and IS-IS on the same links, all with BFD, LDP and PIM.
# r1, r3: iBGP between their loopbacks. With MPLS, r2 has no BGP routes at all.
# r1, r2: VRRP on another link.   r3, r4: RIP (and RIPng), passed on to BGP.
set -u
bin=${1:-target/release}
dir=$(mktemp -d)
fail=0 pids=
n() { echo "rt$$-$1"; }
on() { r=$(n "$1"); shift; ip netns exec "$r" "$@"; }
vt() { r=$1; shift; "$bin/vtysh" -s "$dir/$r.sock" "$@"; }
cleanup() {
    kill $pids 2>/dev/null; wait
    for r in 1 2 3 4; do ip netns del "$(n $r)"; done
    if [ $fail = 0 ]; then rm -rf "$dir"; echo "all ok"; else echo "logs in $dir"; fi
    exit $fail
}
trap cleanup EXIT
trap 'fail=1; exit' INT TERM
ms() { sed 's/\([0-9]*\)\.\([0-9]*\) .*/\1\20/' /proc/uptime; }
# want [!] NAME PATTERN COMMAND...: until the output has (or has not) the pattern
want() {
    not=; [ "$1" = ! ] && { not=1; shift; }
    name=$1 pat=$2; shift 2
    t=$(ms)
    while :; do
        o=$("$@" 2>&1)
        if echo "$o" | grep -qE -- "$pat"; then f=1; else f=; fi
        [ "$f" != "$not" ] && { echo "ok: $name ($(($(ms) - t)) ms)"; return; }
        [ $(($(ms) - t)) -gt ${WAIT:-60000} ] && break
        sleep 0.1
    done
    echo "FAILED: $name"; echo "$o" | head -30; fail=1
}

has() { [ -e "/proc/sys/net/$1" ]; }
v6() { if has ipv6; then cat; else cat >/dev/null; fi; }
mcast() { if [ -e /proc/net/ip_mr_vif ]; then cat; else cat >/dev/null; fi; }
mpls() { if has mpls; then cat; else cat >/dev/null; fi; }
for r in 1 2 3 4; do ip netns add "$(n $r)"; done
for l in "1 e2 2 e1" "2 e3 3 e2" "3 e4 4 e3" "1 lan 2 lan"; do
    set -- $l
    ip link add "$2" netns "$(n $1)" type veth peer name "$4" netns "$(n $3)"
done
for r in 1 2 3 4; do
    for i in $(ip -n "$(n $r)" -o link | sed 's/^[0-9]*: \([a-z0-9]*\).*/\1/'); do ip -n "$(n $r)" link set "$i" up; done
    on $r sh -c 'echo 1 >/proc/sys/net/ipv4/ip_forward; [ ! -e /proc/sys/net/ipv6 ] || echo 1 >/proc/sys/net/ipv6/conf/all/forwarding
        [ ! -e /proc/sys/net/mpls ] || echo 100000 >/proc/sys/net/mpls/platform_labels'
done

for r in 1 2; do # The virtual router's address has its own interface with its MAC.
    ip -n "$(n $r)" link add vip link lan address 00:00:5e:00:01:05 type macvlan mode bridge; ip -n "$(n $r)" link set vip up
done 2>/dev/null
for r in 1 4; do ip -n "$(n $r)" link add host type veth peer name host1; ip -n "$(n $r)" link set host up; ip -n "$(n $r)" link set host1 up; done

core() { # ROUTER INTERFACE ADDRESS NETWORK: a link where all of them run
    cat <<X
interface $2
 ip address $3/24
 ip ospf area 0
 ip ospf network point-to-point
 ip ospf bfd
 ip router isis CORE
 isis network point-to-point
 isis bfd
X
    mpls <<X
 mpls enable
X
    mcast <<X
 ip pim
X
    v6 <<X
 ipv6 address 2001:db8:$4::$1/64
 ipv6 ospf6 area 0
 ipv6 ospf6 network point-to-point
 ipv6 ospf6 bfd
 ipv6 router isis CORE
X
    echo exit
}
router() { # ROUTER INTERFACES: what does not depend on the link
    cat <<X
interface lo
 ip address $1.$1.$1.$1/32
 ip ospf area 0
 ip router isis CORE
X
    v6 <<X
 ipv6 address 2001:db8::$1/128
 ipv6 ospf6 area 0
 ipv6 router isis CORE
X
    cat <<X
exit
router ospf
 ospf router-id $1.$1.$1.$1
 mpls ldp-sync
 mpls-te on
 mpls-te export
exit
router isis CORE
 net 49.0001.0000.0000.000$1.00
 is-type level-2-only
 mpls-te on
 mpls-te export
exit
mpls ldp
 router-id $1.$1.$1.$1
 address-family ipv4
  discovery transport-address $1.$1.$1.$1
X
    for i in $2; do printf '  interface %s\n  exit\n' "$i"; done
    cat <<X
 exit-address-family
exit
X
    mcast <<X
interface lo
 ip pim
exit
router pim
 rp 2.2.2.2
exit
X
    v6 <<X
router ospf6
 ospf6 router-id $1.$1.$1.$1
exit
X
}
bgp() { # ROUTER NEIGHBOURS WHAT
    echo "router bgp 65000"
    for p in $2; do printf ' neighbor %s remote-as 65000\n neighbor %s update-source lo\n neighbor %s timers connect 1\n' $p.$p.$p.$p $p.$p.$p.$p $p.$p.$p.$p; done
    v6 <<X
 neighbor 2001:db8::$2 remote-as 65000
 neighbor 2001:db8::$2 update-source lo
 neighbor 2001:db8::$2 timers connect 1
X
    echo " address-family ipv4 unicast"
    for p in $2; do echo "  neighbor $p.$p.$p.$p next-hop-self"; done
    printf "$3"; echo " exit-address-family"
    printf ' address-family link-state link-state\n  distribute bgp-fabric-link-state\n'
    for p in $2; do echo "  neighbor $p.$p.$p.$p activate"; done
    echo " exit-address-family"
    v6 <<X
 address-family ipv6 unicast
  neighbor 2001:db8::$2 activate
  neighbor 2001:db8::$2 next-hop-self
$(printf "$4")
 exit-address-family
X
    echo exit
}
edge() { # ROUTER INTERFACE
    printf 'interface %s\n ip address 10.0.34.%s/24\n' $2 $1
    v6 <<X
 ipv6 address 2001:db8:34::$1/64
X
    printf 'exit\nrouter rip\n timers basic 5 15 10\n network %s\n' $2
}
lan() { # ROUTER PRIORITY
    ip -n "$(n $1)" link show vip >/dev/null 2>&1 && cat <<X
interface vip
 ip address 10.0.100.254/24
exit
interface lan
 ip address 10.0.100.$1/24
 vrrp 5
 vrrp 5 priority $2
 vrrp 5 advertisement-interval 100
 vrrp 5 ip 10.0.100.254
exit
X
}
{
    core 1 e2 10.0.12.1 12; router 1 e2; lan 1 200
    cat <<X
interface host
 ip address 10.1.0.1/24
$(echo ' ipv6 address 2001:db8:1::1/64' | v6)
exit
X
    bgp 1 3 '  network 10.1.0.0/24\n' '  network 2001:db8:1::/64'
} >"$dir/1.conf"
{ core 2 e1 10.0.12.2 12; core 2 e3 10.0.23.2 23; router 2 "e1 e3"; lan 2 100; } >"$dir/2.conf"
{
    core 3 e2 10.0.23.3 23; router 3 e2
    mcast <<X
interface e4
 ip pim
 ip igmp
exit
X
    edge 3 e4; printf ' default-information originate\nexit\n'
    v6 <<X
router ripng
 network e4
 timers basic 5 15 10
 default-information originate
exit
X
    bgp 3 1 '  redistribute rip\n' '  redistribute ripng'
} >"$dir/3.conf"
{
    edge 4 e3; printf ' redistribute connected\nexit\n'
    v6 <<X
router ripng
 network e3
 timers basic 5 15 10
 redistribute connected
exit
X
    cat <<X
interface host
 ip address 10.4.0.1/24
$(echo ' ipv6 address 2001:db8:4::1/64' | v6)
exit
X
} >"$dir/4.conf"
for r in 1 2 3 4; do
    ip netns exec "$(n $r)" "$bin/frr" -f "$dir/$r.conf" -s "$dir/$r.sock" -d "$dir/$r.state" >"$dir/$r.log" 2>&1 &
    pids="$pids $!"
done

# r4 is also a multicast receiver. The group must not be its first address, which
# is the source of what it sends.
want "r4: an address" "10.0.34.4" ip -n "$(n 4)" addr show e3
ip -n "$(n 4)" addr add 239.1.1.1/32 dev e3 autojoin
on 4 sh -c 'echo 0 >/proc/sys/net/ipv4/icmp_echo_ignore_broadcasts'
r1=$(n 1) r2=$(n 2) r3=$(n 3)
up() { # after each change
    want "$1: OSPF" "2.2.2.2 .*Full" vt 1 -c "show ip ospf neighbor"
    want "$1: IS-IS" "e2 .*Up" vt 1 -c "show isis neighbor"
    want "$1: BFD" "10.0.12.2.* up" vt 1 -c "show bfd peers brief"
    want "$1: LDP" "2.2.2.2 .*OPERATIONAL" vt 1 -c "show mpls ldp neighbor"
    want "$1: route to r4 by OSPF and BGP" "^10.4.0.0/24 .*10.0.12.2" ip -n $r1 route
    # Its own database of OSPF, that of IS-IS from r3, and BGP itself.
    want "$1: BGP-LS: OSPF" "\[E\]\[O\].*\[N\[r2.2.2.2\]\]\[R\[r3.3.3.3\]\]" vt 1 -c "show bgp link-state link-state"
    want "$1: BGP-LS: IS-IS" "\[E\]\[L2\].*\[N\[s0000.0000.0002.00\]\]\[R\[s0000.0000.0001.00\]\]" vt 3 -c "show bgp link-state link-state"
    want "$1: BGP-LS: BGP" "\[E\]\[B\].*\[N\[c65000\]\[q1.1.1.1\]\]\[R\[c65000\]\[q3.3.3.3\]\]" vt 3 -c "show bgp link-state link-state"
    if has mpls; then
        want "$1: BGP on LDP's label" "10.4.0.0/24 .*encap mpls +[0-9]+ .*10.0.12.2" ip -n $r1 route
        want ! "$1: r2 without BGP" "10.4.0.0" ip -n $r2 route
        want "$1: ping r1-r4" " 0% packet loss" on 1 ping -c1 -W1 -I 10.1.0.1 10.4.0.1
    fi
    if [ -e /proc/net/ip_mr_vif ]; then
        want "$1: multicast r1-r4" "from 10.0.34.4" on 1 ping -c1 -W1 -t8 -I e2 239.1.1.1
    fi
    if has ipv6; then
        want "$1: OSPFv3" "2.2.2.2 .*Full" vt 1 -c "show ipv6 ospf6 neighbor"
        want "$1: OSPFv3 and BGP: IPv6 route to r4" "^2001:db8:4::/64 .*proto bgp" ip -n $r1 -6 route
    fi
}
up start
want "RIP: a default route" "^default .*10.0.34.3" ip -n "$(n 4)" route
# Not where the kernel has no macvlan.
ip -n $r1 link show vip >/dev/null 2>&1 && want "VRRP: r1 is master" "Status \(v4\) +Master" vt 1 -c "show vrrp"
ip -n $r2 link show vip >/dev/null 2>&1 && want "VRRP: r2 is backup" "Status \(v4\) +Backup" vt 2 -c "show vrrp"
if [ "$(vt 1 -c 'show running-config' | tee "$dir/run1" | grep -c '^router ')" != "$(grep -c '^router ' "$dir/1.conf")" ]; then echo "FAILED: configuration"; fail=1; fi

vt 1 -c "configure terminal" -c "no router ospf"
want "without OSPF: IS-IS takes over" "^I>?\*? *3.3.3.3/32.*|^I.*3.3.3.3/32" vt 1 -c "show ip route"
want "without OSPF: the route stays" "^10.4.0.0/24 .*10.0.12.2" ip -n $r1 route
grep -v '^!' "$dir/1.conf" | sed -n '/^router ospf$/,/^exit/p;/^interface \(lo\|e2\)$/,/^exit/p' >"$dir/again"
{ echo "configure terminal"; cat "$dir/again"; } | vt 1 >/dev/null
up "OSPF again"

for r in 1 2 3 4; do grep "conf line" "$dir/$r.log" && fail=1; done

for p in ospf isis bfd ldp bgp pim mgmt zebra; do
    # Without multicast routing in the kernel it is not configured, so there is no process.
    [ $p = pim ] && [ -z "$(echo x | mcast)" ] && continue
    old=$(vt 1 -c "show memory" | awk -v p=$p '$1 == p { print $2 }')
    [ -n "$old" ] && kill -9 "$old" || { echo "FAILED: no process $p"; fail=1; continue; }
    want "$p was killed: a new process" "^$p +[0-9]+" sh -c "'$bin/vtysh' -s '$dir/1.sock' -c 'show memory' | grep -v ' $old '"
    up "$p was killed"
done
