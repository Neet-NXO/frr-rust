#!/bin/bash
# Segment routing policies whose labels are from the database of IS-IS or OSPF, with
# EIGRP and NHRP behind them, in complete routers. Needs root and a kernel with MPLS;
# tools/vmroot.sh provides one.
#   policies.sh [isis|ospf] [DIRECTORY OF frr AND vtysh]
#
#       r2
#      /  \            r1 - r4: IS-IS or OSPF with segment routing. r4 is the longer way.
#   r1      r3 -- r5   r1, r3: BGP. r1 sends what it learns that way over a policy by r4.
#      \  /            r3, r5: EIGRP, which has the routes of the others, and BGP its routes.
#       r4             r1, r5: NHRP over GRE, whose packets take all of these.
set -u
igp=${1:-isis}
bin=${2:-target/release}
dir=$(mktemp -d)
fail=0 pids=
n() { echo "po$$-$1"; }
on() { local r; r=$(n "$1"); shift; ip netns exec "$r" "$@"; }
vt() { local r=$1; shift; "$bin/vtysh" -s "$dir/$r.sock" "$@"; }
cleanup() {
    kill $pids 2>/dev/null; wait
    for r in 1 2 3 4 5; do ip netns del "$(n $r)"; done
    if [ $fail = 0 ]; then rm -rf "$dir"; echo "$igp: all ok"; else echo "logs in $dir"; fi
    exit $fail
}
trap cleanup EXIT
trap 'fail=1; exit' INT TERM
ms() { sed 's/\([0-9]*\)\.\([0-9]*\) .*/\1\20/' /proc/uptime; }
# want NAME PATTERN COMMAND...: until the output has the pattern
want() {
    local name=$1 pat=$2 t o; shift 2
    t=$(ms)
    while :; do
        o=$("$@" 2>&1)
        grep -qE -- "$pat" <<<"$o" && { echo "ok: $name ($(($(ms) - t)) ms)"; return; }
        [ $(($(ms) - t)) -gt "${WAIT:-60000}" ] && break
        sleep 0.1
    done
    echo "FAILED: $name"; head -30 <<<"$o"; fail=1
}

for r in 1 2 3 4 5; do ip netns add "$(n $r)"; done
for l in "1 2" "2 3" "1 4" "3 4" "3 5"; do
    set -- $l
    ip link add "e$2" netns "$(n "$1")" type veth peer name "e$1" netns "$(n "$2")"
done
for r in 1 5; do ip -n "$(n $r)" link add host type veth peer name host1; done
ip -n "$(n 1)" tunnel add gre1 mode gre key 42 ttl 64 local 1.1.1.1
ip -n "$(n 5)" tunnel add gre1 mode gre key 42 ttl 64 local 10.5.0.1
for r in 1 2 3 4 5; do
    on $r sh -c 'for i in $(ls /sys/class/net | grep -v 0$); do ip link set "$i" up; done
        sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0 net.mpls.platform_labels=100000
        for i in /proc/sys/net/ipv4/conf/*/rp_filter; do echo 0 >$i; done'
done

core() { # ROUTER OTHERS...
    local r=$1 o net m block="16000 23999"; shift
    [ $r = 4 ] && block="21000 21999"
    for o in "$@"; do
        net=$((r < o ? r * 10 + o : o * 10 + r)); m=10; [ $r = 4 ] || [ "$o" = 4 ] && m=100
        printf 'interface e%s\n ip address 10.0.%s.%s/24\n mpls enable\n' "$o" $net "$r"
        if [ "$igp" = isis ]; then
            printf ' ip router isis A\n isis network point-to-point\n isis hello-interval 1\n isis metric %s\nexit\n' $m
        else
            printf ' ip ospf area 0\n ip ospf network point-to-point\n ip ospf hello-interval 1\n ip ospf dead-interval 4\n ip ospf cost %s\nexit\n' $m
        fi
    done
    printf 'interface lo\n ip address %s/32\n' "$r.$r.$r.$r"
    if [ "$igp" = isis ]; then
        printf ' ip router isis A\nexit\nrouter isis A\n net 49.0001.0000.0000.000%s.00\n is-type level-2-only\n lsp-gen-interval 1\n' "$r"
    else
        printf ' ip ospf area 0\nexit\nrouter ospf\n ospf router-id %s\n capability opaque\n router-info area\n' "$r.$r.$r.$r"
    fi
    printf ' mpls-te on\n mpls-te router-address %s\n mpls-te export\n segment-routing on\n segment-routing global-block %s\n segment-routing node-msd 8\n segment-routing prefix %s/32 index %s\nexit\n' \
        "$r.$r.$r.$r" "$block" "$r.$r.$r.$r" "$r"
}
bgp() { # OTHER FAMILY
    printf 'router bgp 65000\n no bgp ebgp-requires-policy\n neighbor %s remote-as 65000\n neighbor %s update-source lo\n neighbor %s timers connect 1\n address-family ipv4 unicast\n%s\n exit-address-family\nexit\n' \
        "$1" "$1" "$1" "$2"
}
metric="metric 1000000 1 255 1 1500"
{
    core 1 2 4
    cat <<X
interface host
 ip address 10.1.0.1/24
exit
interface gre1
 ip address 10.255.0.1/32
 ip nhrp network-id 42
 ip nhrp holdtime 10
exit
segment-routing
 traffic-eng
  mpls-te on
  mpls-te import $([ "$igp" = isis ] && echo isis || echo ospfv2)
  segment-list LINKS
   index 10 nai adjacency 10.0.14.1 10.0.14.4
   index 20 nai adjacency 10.0.34.4 10.0.34.3
  exit
  segment-list NODES
   index 10 nai prefix 4.4.4.4/32 algorithm 0
   index 20 nai prefix 3.3.3.3/32 algorithm 0
  exit
  policy color 7 endpoint 3.3.3.3
   name BY-R4
   binding-sid 1111
   candidate-path preference 100 name nodes explicit segment-list NODES
   candidate-path preference 200 name links explicit segment-list LINKS
  exit
 exit
exit
ip prefix-list FAR permit 10.9.0.0/24
route-map COLOR permit 5
 match ip address prefix-list FAR
 set ip next-hop 9.9.9.9
 set sr-te color 8
exit
route-map COLOR permit 10
 set sr-te color 7
exit
X
    bgp 3.3.3.3 "  network 10.1.0.0/24
  neighbor 3.3.3.3 route-map COLOR in"
} >"$dir/1.conf"
core 2 1 3 >"$dir/2.conf"
{
    core 3 2 4
    cat <<X
interface e5
 ip address 10.0.35.3/24
exit
router eigrp 1
 network 10.0.35.0/24
 redistribute $igp $metric
 redistribute bgp $metric
exit
ip route 10.9.0.0/24 blackhole
X
    bgp 1.1.1.1 "  neighbor 1.1.1.1 next-hop-self
  network 10.9.0.0/24
  redistribute eigrp"
} >"$dir/3.conf"
core 4 1 3 >"$dir/4.conf"
cat >"$dir/5.conf" <<X
interface e3
 ip address 10.0.35.5/24
exit
interface host
 ip address 10.5.0.1/24
exit
interface gre1
 ip address 10.255.0.5/32
 ip nhrp network-id 42
 ip nhrp holdtime 10
 ip nhrp nhs dynamic nbma 1.1.1.1
exit
router eigrp 1
 network 10.0.35.0/24
 network 10.5.0.0/24
exit
X
for r in 1 2 3 4 5; do
    on $r "$bin/frr" -f "$dir/$r.conf" -s "$dir/$r.sock" -d "$dir/$r.state" >"$dir/$r.log" 2>&1 &
    pids="$pids $!"
done
for r in 1 2 3 4; do # Interfaces that MPLS may come in on.
    want "r$r: MPLS" 1 on $r sh -c 'cat /proc/sys/net/mpls/conf/e*/input | sort -u | grep -vx 0'
done

r1=$(n 1)
policy() { vt 1 -c "show sr-te policy detail"; }
up() { # WHAT PATH LABELS: r1 uses this path
    want "$1: EIGRP between r3 and r5" "10.0.35.3 .*e3" vt 5 -c "show ip eigrp neighbor"
    want "$1: path $2" "\* Preference: [0-9]+ +Name: $2 " policy
    want "$1: the policy is active" "Color: 7 .*Status: Active" policy
    want "$1: the binding SID" "^1111 .*via inet 10.0.14.4" ip -n "$r1" -f mpls route
    want "$1: BGP over the policy" "^10.5.0.0/24 .*encap mpls +$3 .*via 10.0.14.4" ip -n "$r1" route
    want "$1: ping r1-r5" " 0% packet loss" on 1 ping -c1 -W1 -I 10.1.0.1 10.5.0.1
    want "$1: NHRP" "10.255.0.5 .*10.5.0.1" vt 1 -c "show ip nhrp cache"
    want "$1: ping over GRE" " 0% packet loss" on 1 ping -c1 -W1 -I 10.255.0.1 10.255.0.5
}
up start links "[0-9]+"
if [ "$(vt 1 -c "show sr-te policy detail" | grep -c Preference)" != 2 ]; then echo "FAILED: two paths"; fail=1; fi
# Only by r4: r2 would not know the way.
want "the longer way" "10.0.14.4" ip -n "$r1" route get 10.5.0.1 from 10.1.0.1

# The link that a segment stands for is gone. r4 sends the rest by r1 and r2. 21003 is
# r3 in the block of r4.
ip -n "$(n 4)" link set e3 down
up "r4 - r3 down" nodes 21003
ip -n "$(n 4)" link set e3 up
up "r4 - r3 up" links "[0-9]+"

for p in "1 srte" "1 $igp" "4 $igp" "1 zebra" "1 mgmt" "3 eigrp" "5 eigrp" "1 nhrp" "5 nhrp"; do
    set -- $p
    old=$(vt "$1" -c "show memory" | awk -v p="$2" '$1 == p { print $2 }')
    [ -n "$old" ] && kill -9 "$old" || { echo "FAILED: r$1 has no process $2"; fail=1; continue; }
    want "r$1's $2 was killed: a new process" "^$2 +[0-9]+" sh -c "'$bin/vtysh' -s '$dir/$1.sock' -c 'show memory' | grep -v ' $old '"
    up "r$1's $2 was killed" links "[0-9]+"
done
# Only a policy leads to 9.9.9.9.
want "a next hop without a route" "10.9.0.0/24.*9.9.9.9|9.9.9.9 .*inaccessible" vt 1 -c "show bgp ipv4 unicast 10.9.0.0/24"
want "and no route over it" "^$" ip -n "$r1" route show 10.9.0.0/24
vt 1 -c "configure terminal" -c "segment-routing" -c "traffic-eng" -c "policy color 8 endpoint 9.9.9.9" -c "candidate-path preference 100 name links explicit segment-list LINKS"
want "a next hop that a policy leads to" "^10.9.0.0/24 .*encap mpls .*via 10.0.14.4" ip -n "$r1" route
vt 1 -c "configure terminal" -c "segment-routing" -c "traffic-eng" -c "no policy color 8 endpoint 9.9.9.9"
want "without the policy" "^$" ip -n "$r1" route show 10.9.0.0/24

vt 1 -c "configure terminal" -c "segment-routing" -c "traffic-eng" -c "no policy color 7 endpoint 3.3.3.3"
want "without the policy: the shorter way" "^10.5.0.0/24 .*via 10.0.12.2" ip -n "$r1" route
want "without the policy: ping" " 0% packet loss" on 1 ping -c1 -W1 -I 10.1.0.1 10.5.0.1
for r in 1 2 3 4 5; do grep -H "conf line\|panicked" "$dir/$r.log" && fail=1; done
[ $fail = 0 ] || for r in 1 3 4 5; do echo "--- r$r"; grep -v " info: " "$dir/$r.log" | tail -${LOG:-15}; done
