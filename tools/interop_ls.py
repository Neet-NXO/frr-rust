#!/usr/bin/env python3
"""What BGP-LS makes of IS-IS or OSPF must be accepted by another implementation.

    interop_ls.py isis|ospf [igp|all ...]

    r1, r2, r3 in a triangle run the IGP; r1 also gives it to r4 with BGP-LS.
    `igp`: r4 is FRR, `all`: it is ours, too.

FRR_PREFIX must have a bgpd. Needs a kernel with IPv6 and MPLS (see vm.sh).
"""
import sys
from interop import *

PROTO = sys.argv[1]
ISIS = PROTO == "isis"
RUNS = sys.argv[2:] or ["all", "igp"]
OURS = {"igp": (1, 2, 3), "all": (1, 2, 3, 4)}
V6 = os.path.exists("/proc/net/if_inet6")


def conf(i):
    c = f"hostname r{i}\n"
    if i == 4:
        return c + "router bgp 65004\n bgp router-id 4.4.4.4\n no bgp ebgp-requires-policy\n neighbor 10.1.4.1 remote-as 65001\n address-family link-state link-state\n  neighbor 10.1.4.1 activate\n exit-address-family\nexit\n"
    c += "affinity-map red bit-position 3\naffinity-map far bit-position 40\n"
    for j in (1, 2, 3):
        d = "lo" if i == j else f"eth{j}"
        c += f"interface {d}\n"
        if ISIS:
            c += " ip router isis A\n" + (" ipv6 router isis A\n" if V6 else "")
            if d != "lo":
                c += " isis hello-interval 1\n" + (" isis network point-to-point\n" if i + j != 3 else "") + f" isis metric {10 * i + j}\n"
        else:
            c += " ip ospf area 0\n"
            if d != "lo":
                c += " ip ospf hello-interval 1\n ip ospf dead-interval 4\n" + (" ip ospf network point-to-point\n" if i + j != 3 else "") + f" ip ospf cost {10 * i + j}\n"
        if d != "lo":
            c += " link-params\n  affinity red\n  max-bw 1e+08\n  max-rsv-bw 5e+07\n" + "".join(f"  unrsv-bw {k} {k + 1}e+06\n" for k in range(8)) + ("  metric 7\n  delay 100 min 90 max 110\n  delay-variation 5\n  packet-loss 0.3\n  ava-bw 4e+07\n  res-bw 4e+07\n  use-bw 1e+07\n" if i + j == 4 else "") + " exit-link-params\n"
        c += (" mpls enable\n" if d != "lo" else "") + "exit\n"
    lo = f"{i}.{i}.{i}.{i}"
    block = "21000 21999" if i == 2 else "16000 23999"
    sr = f" segment-routing on\n segment-routing global-block {block}\n segment-routing node-msd 8\n segment-routing prefix {lo}/32 index {i}\n"
    if ISIS:
        c += f"router isis A\n net 49.0001.0000.0000.000{i}.00\n is-type level-2-only\n lsp-gen-interval 1\n mpls-te on\n mpls-te router-address {lo}\n mpls-te export\n" + sr + "exit\n"
    else:
        c += f"router ospf\n ospf router-id {lo}\n capability opaque\n mpls-te on\n mpls-te router-address {lo}\n mpls-te export\n router-info area\n" + sr + "exit\n"
    if i == 1:
        c += "router bgp 65001\n bgp router-id 1.1.1.1\n no bgp ebgp-requires-policy\n neighbor 10.1.4.4 remote-as 65004\n address-family link-state link-state\n  neighbor 10.1.4.4 activate\n exit-address-family\nexit\n"
    return c


def run(kind):
    tag = "xy"[list(OURS).index(kind)]
    r = {i: Router(f"{tag}{i}", i in OURS[kind], ([] if i == 4 else ["isisd" if ISIS else "ospfd"]) + (["bgpd"] if i in (1, 4) else [])) for i in range(1, 5)}
    for a, b in ((1, 2), (1, 3), (2, 3), (1, 4)):
        link(r[a], f"eth{b}", r[b], f"eth{a}")
        for x, y in ((a, b), (b, a)):
            r[x].addr(f"eth{y}", f"10.{a}.{b}.{x}/24", *([f"2001:db8:{a}{b}::{x}/64"] if V6 else []))
    for i in (1, 2, 3):
        r[i].addr("lo", f"{i}.{i}.{i}.{i}/32", *([f"2001:db8:ffff::{i}/128"] if V6 else []))
    for x in r.values():
        sh(f"ip netns exec {x.name} sysctl -qw net.mpls.platform_labels=100000", check=False)
    start(*((r[i], conf(i)) for i in r))
    seen, since, end = None, time.time(), time.time() + 200
    while time.time() < end:
        now = sorted(r[4].json("show bgp link-state link-state").get("routes") or {})
        if now != seen:
            seen, since = now, time.time()
        if time.time() - since > 15 and len(now) > 8:
            break
        time.sleep(1)
    print(f"{kind}: {len(seen)} routes", flush=True)
    return seen


want, bad = None, 0
for kind in RUNS:
    try:
        got = run(kind)
    finally:
        cleanup()
    want = want or got
    for n in sorted(set(want) ^ set(got)):
        bad += 1
        print(f"  only {RUNS[0] if n in want else kind}: {n}")
print("differences:", bad)
sys.exit(bad != 0 or not want)
