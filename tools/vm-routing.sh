#!/bin/bash
# The whole program on another kernel: two routers with OSPF, OSPFv3 and BGP, each in a
# network namespace of its own; OSPF and OSPFv3 in a VRF as well, if there are any. See vmtest.sh:
#
#   VMTEST_PARTIAL=1 VMTEST_EXTRA="/bin/bash target/debug/frr target/debug/vtysh" \
#       tools/vmtest.sh KERNEL MODULE_ROOT tools/vm-routing.sh
fail() { echo "FAILED: $*"; for i in 1 2; do sh1 $i "show ip route" "show bgp summary"; ip netns exec r$i ip route; [ -z "$vrf" ] || { ip netns exec r$i ip route show table 100; ip netns exec r$i ip -6 route show table 100; sh1 $i "show ipv6 ospf6 vrf RED neighbor" "show ipv6 route vrf RED"; }; cat /tmp/r$i/log; done; exit 1; }
sh1() { local n=$1 a=() c; shift; for c; do a+=(-c "$c"); done; vtysh -s /tmp/r$n/v.sock "${a[@]}"; }
until_ok() { what=$1; shift; i=0; while ! "$@" >/dev/null 2>&1; do i=$((i + 1)); [ $i -lt 90 ] || fail "$what"; sleep 1; done; echo "ok: $what"; }
has() { n=$1 p=$2; shift 2; ip netns exec r$n "$@" | grep -q -- "$p"; }
hasnt() { ! has "$@"; }
says() { sh1 $1 "$2" | grep -q -- "$3"; }

uname -r
mkdir -p /var/run/netns /run/netns /etc; echo root:x:0:0::/:/bin/sh >/etc/passwd; echo root:x:0: >/etc/group
ip netns add r1 && ip netns add r2 || fail "network namespaces"
ip link add a1 type veth peer name a2; ip link add b1 type veth peer name b2
ip link add c1 type veth peer name c2
for i in 1 2; do
    ip link set a$i netns r$i; ip link set b$i netns r$i
    for l in lo a$i b$i; do ip netns exec r$i ip link set $l up; done
    ip link set c$i netns r$i
    ip netns exec r$i sh -c "ip link add d$i type veth peer name e$i; ip link set c$i up; ip link set d$i up; ip link set e$i up"
    vrf=
    if ip netns exec r$i sh -c "ip link add RED type vrf table 100 && ip link set RED up && ip link set c$i master RED && ip link set d$i master RED"; then vrf=1; fi
    mkdir -p /tmp/r$i
    o=$((3 - i))
    cat >/tmp/r$i/frr.conf <<EOF
hostname r$i
ip forwarding
ipv6 forwarding
interface lo
 ip address 10.255.0.$i/32
 ipv6 address 2001:db8:255::$i/128
 ip ospf area 0
 ipv6 ospf6 area 0
exit
interface a$i
 ip address 10.0.1.$i/24
 ipv6 address 2001:db8:1::$i/64
 ip ospf area 0
 ip ospf hello-interval 1
 ip ospf dead-interval 3
 ipv6 ospf6 area 0
 ipv6 ospf6 hello-interval 1
 ipv6 ospf6 dead-interval 3
exit
interface b$i
 ip address 10.0.2.$i/24
 ipv6 address 2001:db8:2::$i/64
 ip ospf area 0
 ip ospf hello-interval 1
 ip ospf dead-interval 3
 ipv6 ospf6 area 0
 ipv6 ospf6 hello-interval 1
 ipv6 ospf6 dead-interval 3
exit
interface c$i vrf RED
 ip address 10.0.3.$i/24
 ipv6 address 2001:db8:3::$i/64
 ip ospf area 0
 ip ospf hello-interval 1
 ip ospf dead-interval 3
 ipv6 ospf6 area 0
 ipv6 ospf6 hello-interval 1
 ipv6 ospf6 dead-interval 3
exit
interface d$i vrf RED
 ip address 10.66.$i.1/24
 ipv6 address 2001:db8:66:$i::1/64
 ip ospf area 0
 ipv6 ospf6 area 0
exit
vrf RED
 ip route 10.77.0.0/16 blackhole
exit-vrf
router ospf vrf RED
 ospf router-id 10.66.0.$i
exit
router ospf6 vrf RED
 ospf6 router-id 10.66.0.$i
exit
ip route 172.16.$i.0/24 blackhole
ipv6 route 2001:db8:f$i::/48 blackhole
router ospf
 ospf router-id 10.255.0.$i
exit
router ospf6
 ospf6 router-id 10.255.0.$i
exit
router bgp 65000
 neighbor 10.255.0.$o remote-as 65000
 neighbor 10.255.0.$o update-source lo
 address-family ipv4 unicast
  redistribute static
 exit-address-family
 address-family ipv6 unicast
  redistribute static
  neighbor 10.255.0.$o activate
  neighbor 10.255.0.$o route-map V6 in
 exit-address-family
exit
route-map V6 permit 10
 set ipv6 next-hop global 2001:db8:255::$o
exit
router bgp 65000 vrf RED
 bgp router-id 10.66.0.$i
 neighbor c$i interface remote-as 65000
 neighbor c$i bfd
 address-family ipv4 unicast
  redistribute connected
 exit-address-family
 address-family ipv6 unicast
  neighbor c$i activate
 exit-address-family
exit
interface c$i vrf RED
 ipv6 nd ra-interval 3
 no ipv6 nd suppress-ra
exit
EOF
    ip netns exec r$i frr -f /tmp/r$i/frr.conf -s /tmp/r$i/v.sock -d /tmp/r$i/state >/tmp/r$i/log 2>&1 &
    eval p$i=$!
done
until_ok "command line" says 1 "show version" frr-rust
sh1 1 "show version"
until_ok "BGP over both links" has 1 "172.16.2.0/24" ip route
until_ok "two next hops" has 1 "via 10.0.2.2 dev b1" ip route show 10.255.0.2
until_ok "IPv6 route of BGP" has 1 "2001:db8:f2::/48" ip -6 route
until_ok "IPv6 with two next hops" has 1 "dev b1" ip -6 route show 2001:db8:255::2
ip netns exec r1 ip route show 172.16.2.0/24
ip netns exec r1 ip -6 route show 2001:db8:255::2
ip netns exec r1 ping -c 3 -W 2 10.255.0.2 >/dev/null || fail ping
if [ -n "$vrf" ]; then
    says 1 "show version" "in VRFs (Linux 4.10)" || until_ok "OSPF in a VRF" has 1 "10.66.2.0/24 .*dev c1" ip route show table 100
    until_ok "OSPFv3 in a VRF" has 1 "2001:db8:66:2::/64 .*proto ospf" ip -6 route show table 100
    until_ok "BGP over link-local addresses in a VRF" says 1 "show bgp vrf RED neighbors" "BGP state = Established"
    until_ok "BFD over link-local addresses in a VRF" says 1 "show bfd vrf RED peers" "Status: up"
    ip netns exec r1 ping -c 3 -W 2 -I RED $(has 1 "10.66.2.0/24" ip route show table 100 && echo 10.66.2.1 || echo 10.0.3.2) >/dev/null || fail "ping in a VRF"
fi
hasnt 1 "10.66.2.0" ip route || fail "a route left its VRF"
ip netns exec r1 ip link set a1 down
until_ok "one link left" hasnt 1 "dev a1" ip route show 172.16.2.0/24
until_ok "one link left, IPv6" hasnt 1 "dev a1" ip -6 route show 2001:db8:255::2
has 1 "dev b1" ip route show 172.16.2.0/24 || until_ok "through the other" has 1 "dev b1" ip route show 172.16.2.0/24
ip netns exec r1 ping -c 3 -W 2 10.255.0.2 >/dev/null || fail "ping over one link"
ip netns exec r1 ip link set a1 up
until_ok "both again" has 1 "dev a1" ip route show 172.16.2.0/24
sh1 1 "configure transaction" "router bgp 65000" "neighbor 10.99.0.1 remote-as 5" "do show | compare" "commit check" "commit confirmed 5" "commit cancel"
grep "not read, as this kernel" /tmp/r1/log
echo "--- a VRF:"; sh1 1 "show ip route vrf RED"
kill $p2
until_ok "all gone in the kernel" hasnt 2 "proto \(ospf\|bgp\|static\|1[89][0-9]\)" ip route
hasnt 2 "proto \(ospf\|bgp\|static\|1[89][0-9]\)" ip -6 route || fail "IPv6 routes left"
until_ok "withdrawn" hasnt 1 "172.16.2.0/24" ip route
kill $p1; sleep 3
