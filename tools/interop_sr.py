#!/usr/bin/env python3
"""Segment routing with MPLS among routers of both kinds: routes, label stacks
and incoming labels in the kernel must be the same as when all are FRR.

    interop_sr.py isis|ospf [none|odd|even|all ...]

Needs a kernel with MPLS (see vm.sh).

    r5 --lan-- r1 --red-- r4
                |          |        algorithm 128 (IS-IS) avoids red
               lan        p2p
                |          |
                r2 --p2p-- r3
"""
import re
import sys
from interop import *

PROTO = sys.argv[1]
ISIS = PROTO == "isis"
RUNS = sys.argv[2:] or ["none", "odd", "even", "all"]
CHOICE = {"none": lambda i: False, "odd": lambda i: i % 2 == 1, "even": lambda i: i % 2 == 0, "all": lambda i: True}
LINKS = [(2, 3), (3, 4), (1, 4)]
EXTRA = os.environ.get("EXTRA", "")


def conf(i):
    lan = ["eth0"] if i in (1, 2, 5) else []
    p2p = [f"eth{a + b - i}" for a, b in LINKS if i in (a, b)]
    c = f"hostname r{i}\naffinity-map red bit-position 3\naffinity-map far bit-position 40\n"
    how = {3: " no-php-flag", 4: " explicit-null"}.get(i, "")
    for d in lan + p2p + ["lo"]:
        c += f"interface {d}\n" + (" mpls enable\n" if d != "lo" else "")
        if ISIS:
            c += " ip router isis A\n ipv6 router isis A\n"
            c += " isis hello-interval 1\n" if d != "lo" else ""
            c += " isis network point-to-point\n" if d in p2p else ""
            c += "".join(f" isis {x}\n" for x in EXTRA.split(";") if x and d in p2p)
        else:
            c += " ip ospf area 0\n"
            c += " ip ospf hello-interval 1\n ip ospf dead-interval 4\n" if d != "lo" else ""
            c += " ip ospf network point-to-point\n" if d in p2p else ""
        if {d, f"eth{i}"} == {"eth1", "eth4"}:
            c += " link-params\n  affinity red\n  metric 7\n  delay 100\n exit-link-params\n"
        elif d in p2p:
            c += " link-params\n  affinity far\n  max-bw 1e+08\n exit-link-params\n"
        c += "exit\n"
    block = "21000 21999" if i == 2 else "16000 23999"
    if ISIS:
        c += f"router isis A\n net 49.0001.0000.0000.000{i}.00\n is-type level-1\n lsp-gen-interval 1\n mpls-te on\n mpls-te router-address {i}.{i}.{i}.{i}\n"
        c += f" segment-routing on\n segment-routing global-block {block}\n segment-routing node-msd 8\n"
        c += f" segment-routing prefix {i}.{i}.{i}.{i}/32 index {i}{how}\n segment-routing prefix 2001:db8:ffff::{i}/128 index 10{i}{how}\n"
        c += f" segment-routing prefix {i}.{i}.{i}.{i}/32 algorithm 128 index 20{i}{how}\n"
        c += " flex-algo 128\n" + ("  advertise-definition\n  priority 130\n  affinity exclude-any red\n" if i in (2, 3) else "") + "  dataplane sr-mpls\n exit\n"
    else:
        c += f"router ospf\n ospf router-id {i}.{i}.{i}.{i}\n capability opaque\n mpls-te on\n mpls-te router-address {i}.{i}.{i}.{i}\n router-info area\n"
        c += f" segment-routing on\n segment-routing global-block {block}\n segment-routing node-msd 8\n segment-routing prefix {i}.{i}.{i}.{i}/32 index {i}{how}\n"
        c += "".join(f" {x}\n" for x in EXTRA.split(";") if x)
    return c + "exit\n"


def hops(r):
    nh = r.get("nexthops") or [r]
    f = lambda n: (n.get("gateway", "") or n.get("via", {}).get("host", ""), n.get("dev", ""), str(n.get("to") or n.get("dst") or "") if "encap" in n or "to" in n else "")
    return sorted(f(n) for n in nh)


def first(pairs):
    """`ip` puts the label stack of an IPv6 route in a second `dst`."""
    out = {}
    for k, v in pairs:
        out.setdefault("to" if k == "dst" and k in out else k, v)
    return out


def state(x):
    out = {}
    for fam in ("-4", "-6"):
        for r in json.loads(sh(f"ip -n {x.name} -j {fam} route show") or "[]", object_pairs_hook=first):
            if not r["dst"].startswith(("fe80", "ff00")):
                out[r["dst"]] = hops(r)
    adj = []
    for r in json.loads(sh(f"ip -n {x.name} -j -f mpls route show") or "[]"):
        l = int(r["dst"])
        # Which adjacency has which label is up to the order of events.
        if l < 16000:
            adj.append(hops(r))
        else:
            out[f"label {l}"] = hops(r)
    if not ISIS:
        # FRR has two for each, and on a LAN only one for the last neighbour.
        adj = {str(a): a for a in adj if a[0][1] != "eth0"}.values()
    out["adjacencies"] = sorted(adj)
    return out


def run(kind):
    tag = "nxyz"[list(CHOICE).index(kind)]
    r = {i: Router(f"{tag}{i}", CHOICE[kind](i), ["isisd" if ISIS else "ospfd"]) for i in range(1, 6)}
    lan(f"{tag}sw", (r[1], "eth0"), (r[2], "eth0"), (r[5], "eth0"))
    for i in (1, 2, 5):
        r[i].addr("eth0", f"10.0.0.{i}/24", f"2001:db8::{i}/64")
    for a, b in LINKS:
        link(r[a], f"eth{b}", r[b], f"eth{a}")
        for x, y in ((a, b), (b, a)):
            r[x].addr(f"eth{y}", f"10.{a}.{b}.{x}/24", f"2001:db8:{a}{b}::{x}/64")
    for i, x in r.items():
        x.addr("lo", f"{i}.{i}.{i}.{i}/32", f"2001:db8:ffff::{i}/128")
        sh(f"ip netns exec {x.name} sysctl -qw net.mpls.platform_labels=100000")
    start(*((r[i], conf(i)) for i in r))
    seen, since, end = None, time.time(), time.time() + 70
    while time.time() < end:
        now = {i: state(r[i]) for i in r}
        if now != seen:
            seen, since = now, time.time()
        if time.time() - since > 8 and all(len(v["adjacencies"]) >= 2 * ISIS for v in now.values()) and all(f"{j}.{j}.{j}.{j}" in now[i] for i in r for j in r if i != j):
            break
        time.sleep(0.5)
    for c in filter(None, os.environ.get("SHOW", "").split(";")):
        for i in r:
            d = f"{RUN}/show/{kind}"
            os.makedirs(d, exist_ok=True)
            open(f"{d}/r{i}.{c.replace(' ', '_').replace('/', '-')}", "w").write(r[i].cmd(c))
    if os.environ.get("LOGS"):
        for x in r.values():
            print(x.name, open(f"{x.dir}/log").read()[-1500:])
    return seen


got = {}


def one(k):
    got[k] = run(k)


ts = [threading.Thread(target=one, args=(k,)) for k in RUNS]
[t.start() for t in ts]
[t.join() for t in ts]
cleanup()
if len(got) < len(RUNS):
    sys.exit(1)
want, bad = got[RUNS[0]], 0
if os.environ.get("VERBOSE"):
    for i, w in want.items():
        print(f"r{i}", *(f"  {k}: {v}" for k, v in w.items()), sep="\n")
print(f"{RUNS[0]}: {sum(map(len, want.values()))} routes and labels")
for k in RUNS[1:]:
    n = 0
    for i in want:
        for p in sorted(want[i].keys() | got[k][i].keys()):
            a, b = want[i].get(p), got[k][i].get(p)
            # FRR's flexible algorithms do not get past a LAN.
            if a is None and re.fullmatch(r"label \d\d2\d\d", p):
                continue
            if a != b:
                n += 1
                print(f"  r{i} {p}: {RUNS[0]} {a}, {k} {b}")
    print(f"{k}: {n} differences")
    bad += n
sys.exit(bad > 0)
