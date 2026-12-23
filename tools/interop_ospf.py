#!/usr/bin/env python3
"""OSPF among routers of both kinds: the kernel's routes must be the same as
when all of them are FRR.

    interop_ospf.py v2|v3 [none|odd|even|all ...]

Each run is a network of eight routers in which the named ones are ours. v3
needs a kernel with IPv6 (see vm.sh).

    r8 --p2mp/nbma-- r1 --lan-- r2 --p2p, NSSA 1-- r4
                         |
                         r3 --stub 2-- r5
                         `--area 3-- r6 --area 4-- r7    (virtual link r3-r6, v2)
"""
import sys
from interop import *

V3 = sys.argv[1] == "v3"
RUNS = sys.argv[2:] or ["none", "odd", "even", "all"]
CHOICE = {"none": lambda i: False, "odd": lambda i: i % 2 == 1, "even": lambda i: i % 2 == 0, "all": lambda i: True}


def net(a, b, host):
    return f"2001:db8:{a}{b}::{host}/64" if V3 else f"10.{a}.{b}.{host}/24"


def loop(i):
    return f"2001:db8:ffff::{i}/128" if V3 else f"{i}.{i}.{i}.{i}/32"


def ext(i, n=0):
    return f"2001:db8:e{i}{n}::/48" if V3 else f"172.{16 + i}.{n}.0/24"


def iface(dev, area, *more):
    p = "ipv6 ospf6" if V3 else "ip ospf"
    return "".join([f"interface {dev}\n", f" {p} area {area}\n", f" {p} hello-interval 1\n {p} dead-interval 4\n"]
                   + [f" {p} {m}\n" for m in more]) + "exit\n"


def confs():
    if V3:
        lan_auth = ["authentication key-id 3 hash-algo hmac-sha-256 key secret"]
        p2p_auth = ["authentication keychain KC"]
    else:
        lan_auth = ["authentication message-digest", "message-digest-key 3 md5 secret"]
        p2p_auth = ["authentication key-chain KC"]
    head = ("key chain KC\n key 7\n  key-string longsecret\n  cryptographic-algorithm hmac-sha-256\n exit\nexit\n")
    router = "router ospf6\n" if V3 else "router ospf\n"
    ip = "ipv6" if V3 else "ip"
    static = lambda i, *n: "".join(f"{ip} route {ext(i, k)} blackhole\n" for k in n)
    vl = lambda peer: "" if V3 else f" area 3 virtual-link {peer} hello-interval 1 dead-interval 4\n"
    c = {
        1: iface("eth0", 0, *lan_auth) + iface("eth8", 0, "network point-to-multipoint") + iface("lo", 0)
        + static(1, 0, 1, 2) + f"{ip} prefix-list NOT2 deny {ext(1, 2)}\n{ip} prefix-list NOT2 permit any\n"
        + f"route-map RM permit 10\n match {ip} address prefix-list NOT2\n set metric 77\nexit\n"
        + router + " redistribute static metric-type 1 route-map RM\nexit\n",
        2: head + iface("eth0", 0, "cost 3", "priority 200", *lan_auth) + iface("eth4", 1, "network point-to-point", *p2p_auth) + iface("lo", 0)
        + router + f" area 1 nssa\n area 1 range {net(2, 4, 0)}\nexit\n",
        3: iface("eth0", 0, *lan_auth) + iface("eth5", 2) + iface("eth6", 3) + iface("lo", 0)
        + router + " area 2 stub no-summary\n" + vl("6.6.6.6") + "exit\n",
        4: head + iface("eth2", 1, "network point-to-point", *p2p_auth) + iface("lo", 1) + static(4, 0)
        + router + " area 1 nssa\n redistribute static\nexit\n",
        5: iface("eth3", 2) + iface("lo", 2) + router + " area 2 stub\nexit\n",
        6: iface("eth3", 3) + iface("eth7", 3 if V3 else 4) + iface("lo", 3) + router + ("" if V3 else " ospf abr-type standard\n") + vl("3.3.3.3") + "exit\n",
        7: iface("eth6", 3 if V3 else 4) + iface("lo", 3 if V3 else 4) + static(7, 0, 1)
        + router + (f" redistribute static\n summary-address {'2001:db8:e70::/44' if V3 else '172.23.0.0/16'}\nexit\n"),
        8: iface("eth1", 0, "network point-to-multipoint") + iface("lo", 0) + router + " default-information originate always metric 5\nexit\n",
    }
    return c


def run(kind):
    tag = "nxyz"[list(CHOICE).index(kind)]
    r = {i: Router(f"{tag}{i}", CHOICE[kind](i), ["ospf6d" if V3 else "ospfd"]) for i in range(1, 9)}
    lan(f"{tag}sw", (r[1], "eth0"), (r[2], "eth0"), (r[3], "eth0"))
    for i in (1, 2, 3):
        r[i].addr("eth0", net(0, 0, i))
    for a, b in ((1, 8), (2, 4), (3, 5), (3, 6), (6, 7)):
        link(r[a], f"eth{b}", r[b], f"eth{a}")
        r[a].addr(f"eth{b}", net(a, b, a))
        r[b].addr(f"eth{a}", net(a, b, b))
    for i in r:
        r[i].addr("lo", loop(i), *([f"{i}.{i}.{i}.{i}/32"] if V3 else []))
    c = confs()
    start(*((r[i], c[i]) for i in r))
    # FRR refuses virtual links until it is a border router.
    for i in (3, 6):
        for line in c[i].splitlines():
            if "virtual-link" in line and not r[i].ours:
                r[i].wait(lambda: "not allowed" not in r[i].cmd("configure terminal", "router ospf", line))
    # FRR's ospf6d sometimes loses "originate always" when it is configured at
    # start: its own database then has no default route. Say it again.
    if V3 and not r[8].ours:
        line = "default-information originate always metric 5"
        time.sleep(5)
        if not any(x.startswith("ASE") and "8.8.8.8" in x for x in r[8].cmd("show ipv6 ospf6 database as-external").splitlines()):
            r[8].cmd("configure terminal", "router ospf6", "no default-information originate", line)
    return r


def result(r):
    drop = lambda d: d.startswith("fe80") or d.startswith("ff00")
    return {i: {k: v for k, v in x.routes(V3).items() if not drop(k)} for i, x in r.items()}


def settle(r):
    """Routes once they have not changed for some seconds."""
    old, since, end = None, 0, time.time() + 90
    while time.time() < end:
        new = result(r)
        if new != old:
            old, since = new, time.time()
        if time.time() - since > 8 and len(new[7]) > 5:
            break
        time.sleep(1)
    return old


# FRR does not flood ASBR summaries over a virtual link to FRR, so that r7's
# externals are missing beyond it.
KNOWN = {"172.23.0.0/16"}

bad = 0
got = {}
nets = {}


def one(k):
    nets[k] = run(k)
    got[k] = settle(nets[k])


AT_ONCE = int(os.environ.get("AT_ONCE", 4))
for pair in [RUNS[i:i + AT_ONCE] for i in range(0, len(RUNS), AT_ONCE)]:
    ts = [threading.Thread(target=one, args=(k,)) for k in pair]
    [t.start() for t in ts]
    [t.join() for t in ts]
    for k in pair:
        for x in nets[k].values():
            if x.ours and "panicked" in open(f"{x.dir}/log").read():
                print(f"{k}: r{x.name[1:]} panicked")
                bad += 1
        if os.environ.get("SHOW"):
            for i in map(int, os.environ["SHOW"].split(",")):
                for c in os.environ["CMDS"].split(";"):
                    print(f"## {k} r{i}: {c}\n{nets[k][i].cmd(c)}")
    cleanup()
first = RUNS[0]
print(f"{first}: {sum(len(x) for x in got[first].values())} routes")
for k in RUNS[1:]:
    n = 0
    for i in range(1, 9):
        a, b = got[first][i], got[k][i]
        for p in sorted(a.keys() | b.keys()):
            if a.get(p) != b.get(p) and not (p in KNOWN and p not in a):
                print(f"{k} r{i} {p}: {first} has {a.get(p)}, here {b.get(p)}")
                n += 1
    print(f"{k}: {n} differences")
    bad += n
sys.exit(bad > 0)
