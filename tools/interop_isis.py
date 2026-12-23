#!/usr/bin/env python3
"""IS-IS among routers of both kinds: the kernel's routes must be the same as
when all of them are FRR.

    interop_isis.py std|mt [none|odd|even|all ...]

Each run is a network of eight routers in which the named ones are ours. With
`mt` IPv6 has a topology of its own. IPv6 is tested if the kernel has it (see
vm.sh).

    area 1               level 2             area 2
    r8 --L1-- r1 --lan-- r2 --p2p-- r4 --L1-- r5 --L1-- r6 --L2-- r7
                    |                                   |
                    r3 ----------------L2---------------'
"""
import sys
from interop import *

MT = sys.argv[1] == "mt"
RUNS = sys.argv[2:] or ["none", "odd", "even", "all"]
CHOICE = {"none": lambda i: False, "odd": lambda i: i % 2 == 1, "even": lambda i: i % 2 == 0, "all": lambda i: True}
V6 = os.path.exists("/proc/net/if_inet6")


def nets(a, b, host):
    return [f"10.{a}.{b}.{host}/24"] + ([f"2001:db8:{a}{b}::{host}/64"] if V6 else [])


def loop(i):
    return [f"{i}.{i}.{i}.{i}/32"] + ([f"2001:db8:ffff::{i}/128"] if V6 else [])


def iface(dev, *more):
    return "".join([f"interface {dev}\n ip router isis A\n ipv6 router isis A\n"]
                   + ([] if dev == "lo" else [" isis hello-interval 1\n isis hello-multiplier 4\n isis csnp-interval 3\n"])
                   + [f" {'' if m.startswith('no ') else 'isis '}{m}\n" for m in more]) + "exit\n"


def router(i, area, *more):
    mt = ["lsp-gen-interval 1"] + (["topology ipv6-unicast"] if MT else [])
    return "".join([f"router isis A\n net 49.000{area}.0000.0000.000{i}.00\n"] + [f" {m}\n" for m in mt + list(more)]) + "exit\n"


def confs():
    p2p = "network point-to-point"
    pw = "password md5 secret"
    not6 = ["no isis topology ipv6-unicast"] if MT else []
    static = lambda i, *n: "".join(f"ip route 172.{16 + i}.{k}.0/24 blackhole\n" + (f"ipv6 route 2001:db8:e{i}{k}::/48 blackhole\n" if V6 else "") for k in n)
    red = lambda proto, l, more="": [f"redistribute {f} {proto} {l}{more}" for f in ("ipv4", "ipv6")]
    c = {
        1: iface("eth0", "circuit-type level-2-only", pw) + iface("eth8", "circuit-type level-1") + iface("lo")
        + static(1, 0, 1, 2) + "ip prefix-list NOT2 deny 172.17.2.0/24\nip prefix-list NOT2 permit any\n"
        + "route-map RM permit 10\n match ip address prefix-list NOT2\n set metric 77\nexit\n"
        + router(1, 1, "redistribute ipv4 static level-2 route-map RM", "redistribute ipv6 static level-2 metric 9"),
        2: iface("eth0", "circuit-type level-2-only", "metric 3", "priority 100", pw) + iface("eth4", p2p, *not6) + iface("lo")
        + router(2, 1, "domain-password md5 dom authenticate snp validate"),
        3: iface("eth0", "circuit-type level-2-only", pw) + iface("eth6", p2p, "metric 25") + iface("lo") + router(3, 1, "is-type level-2-only", "domain-password md5 dom authenticate snp validate"),
        4: iface("eth2", p2p, *not6) + iface("eth5", "circuit-type level-1") + iface("lo") + static(4, 0)
        + router(4, 2, "area-password clear area", *red("static", "level-1"), "domain-password md5 dom authenticate snp validate"),
        5: iface("eth4") + iface("eth6", p2p) + iface("lo") + router(5, 2, "is-type level-1", "area-password clear area", *([] if MT else ["metric-style transition"])),
        6: iface("eth3", p2p) + iface("eth5", p2p, "circuit-type level-1") + iface("eth7", "circuit-type level-2-only", "metric 7") + iface("lo", "metric 5")
        + router(6, 2, "area-password clear area", "lsp-mtu 1400", "domain-password md5 dom authenticate snp validate"),
        7: iface("eth6") + iface("lo") + static(7, 0, 1)
        + router(7, 3, "is-type level-2-only", *red("static", "level-2", " metric 100"), "default-information originate ipv4 level-2 always metric 5",
                 "default-information originate ipv6 level-2 always", "domain-password md5 dom authenticate snp validate"),
        8: iface("eth1") + iface("lo") + router(8, 1, "is-type level-1"),
    }
    c[1] = c[1].replace("router isis A\n net", "router isis A\n domain-password md5 dom authenticate snp validate\n net")
    return c


def run(kind):
    tag = "nxyz"[list(CHOICE).index(kind)]
    r = {i: Router(f"{tag}{i}", CHOICE[kind](i), ["isisd"]) for i in range(1, 9)}
    lan(f"{tag}sw", (r[1], "eth0"), (r[2], "eth0"), (r[3], "eth0"))
    for i in (1, 2, 3):
        r[i].addr("eth0", *nets(0, 0, i))
    for a, b in ((1, 8), (2, 4), (3, 6), (4, 5), (5, 6), (6, 7)):
        link(r[a], f"eth{b}", r[b], f"eth{a}")
        r[a].addr(f"eth{b}", *nets(a, b, a))
        r[b].addr(f"eth{a}", *nets(a, b, b))
    for i in r:
        r[i].addr("lo", *loop(i))
    conf = confs()
    t0 = time.time()
    start(*((r[i], f"hostname r{i}\n" + conf[i]) for i in r))
    seen, since = None, time.time()
    while time.time() - t0 < 90:
        now = {i: {**r[i].routes(), **(r[i].routes(True) if V6 else {})} for i in r}
        if now != seen:
            seen, since = now, time.time()
        if time.time() - since > 8 and sum(map(len, now.values())) > 100 * (1 + V6):
            break
        time.sleep(0.5)
    for c in filter(None, os.environ.get("SHOW", "").split(";")):
        for i in r:
            d = f"{RUN}/show/{kind}"
            os.makedirs(d, exist_ok=True)
            open(f"{d}/r{i}.{c.replace(' ', '_').replace('/', '-')}", "w").write(r[i].cmd(c))
    return seen, round(since - t0, 1)


def main():
    want, bad = None, 0
    for kind in RUNS:
        try:
            got, t = run(kind)
        finally:
            if not os.environ.get("KEEP"):
                cleanup()
        print(f"{kind}: {sum(map(len, got.values()))} routes, stable after {t} s", flush=True)
        if want is None:
            want = got
            continue
        for i in want:
            for p in sorted(want[i].keys() | got[i].keys()):
                a, b = want[i].get(p), got[i].get(p)
                if a != b:
                    bad += 1
                    print(f"  r{i} {p}: {RUNS[0]} {a}, {kind} {b}")
    print("differences:", bad)
    sys.exit(bad != 0)


main()
