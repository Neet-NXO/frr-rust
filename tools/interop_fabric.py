#!/usr/bin/env python3
"""OpenFabric among routers of both kinds: routes and tiers must be the same as when
all of them are FRR.

    interop_fabric.py [none|odd|even|all ...]

    fabricd 10.7.1 never finds its tier (isis_run_hopcount_spf() does not build the list
    of adjacencies, so its tree is empty): it is configured there, and found by ours. For the same reason it
    does not relay news at once, but with the next CSNP. So what goes on in flooding is
    compared with what must be, not with fabricd.

    Spines r1, r2; leaves r3 to r6, each linked to both. The links have no addresses.
"""
import re, sys
from interop import *

RUNS = sys.argv[1:] or ["none", "odd", "even", "all"]
CHOICE = {"none": lambda i: False, "odd": lambda i: i % 2 == 1, "even": lambda i: i % 2 == 0, "all": lambda i: True}
V6 = os.path.exists("/proc/net/if_inet6")
SPINES, LEAVES = (1, 2), (3, 4, 5, 6)


def conf(i, ours):
    devs = [f"eth{k}" for k in (LEAVES if i in SPINES else SPINES)]
    out = f"hostname r{i}\n"
    for d in ["lo"] + devs:
        out += f"interface {d}\n ip router openfabric F\n" + (" ipv6 router openfabric F\n" if V6 else "")
        out += ("" if d == "lo" else " openfabric hello-interval 1\n openfabric csnp-interval 3\n") + "exit\n"
    # The tier can be found only when the topology has settled.
    return out + f"router openfabric F\n net 49.0001.0000.0000.000{i}.00\n lsp-gen-interval 5\n" + (" fabric-tier 0\n" if i in LEAVES else "" if ours else " fabric-tier 1\n") + "exit\n"


def news(r, id):
    """Who sent r3's last LSA on to whom, by `show openfabric flooding`."""
    t = r.cmd(f"show openfabric flooding {id}")
    return [re.sub(r"\(.* ago\)", "", l).strip() for l in t.splitlines() if l.strip()]


def run(kind):
    tag = "nxyz"[list(CHOICE).index(kind)]
    r = {i: Router(f"{tag}{i}", CHOICE[kind](i), ["fabricd"]) for i in range(1, 7)}
    for s in SPINES:
        for l in LEAVES:
            link(r[s], f"eth{l}", r[l], f"eth{s}")
    for i in r:
        r[i].addr("lo", f"10.0.0.{i}/32", *([f"2001:db8::{i}/128"] if V6 else []))
    start(*((r[i], conf(i, r[i].ours)) for i in r))
    tier = lambda i: "".join(re.findall(r"Tier: (\w+)", r[i].cmd("show openfabric summary")))
    hosts = lambda i: all(f"10.0.0.{j}" in r[i].routes() for j in r if j != i)
    r[1].wait(lambda: all(map(hosts, r)), 90, "routes")
    r[1].wait(lambda: tier(1) == tier(2) == "1", 90, "the tiers of the spines")
    r[1].wait(lambda: all(len(r[i].routes().get(f"10.0.0.{j}", [])) == 2 for i in LEAVES for j in LEAVES if i != j), 60, "both ways")
    routes = {i: {**r[i].routes(), **(r[i].routes(True) if V6 else {})} for i in r}
    topology = {i: [l.split() for l in r[i].cmd("show openfabric topology").split("hop-by-hop metric")[-1].splitlines() if l.strip() and "---" not in l] for i in r}
    # News from a leaf.
    r[3].addr("lo", "10.9.9.9/32")
    t0 = time.time()
    r[1].wait(lambda: all("10.9.9.9" in r[i].routes() for i in r if i != 3), 40, "a new network")
    took = time.time() - t0
    time.sleep(1)
    flaws = [f"r{i}: no tree" for i in r if r[i].ours and {l[0] for l in topology[i] if l[1:2] == ["TE-IS"]} != {f"r{j}" for j in r if j != i}]
    if r[3].ours:
        # One of the spines passes it on, the other one does not have to.
        t = news(r[3], "r3.00-00")
        if len(t[t.index("RF:") + 1:t.index("DNR:")]) != 1:
            flaws.append(f"flooding of r3: {t}")
    out = {"routes": routes, "tiers": {i: tier(i) for i in r}, "flaws": flaws}
    if not all(r[3].ping(f"-I 10.0.0.3 10.0.0.{i}") for i in r if i != 3):
        out["ping"] = "fails"
    # One spine less.
    for l in LEAVES:
        sh(f"ip -n {r[1].name} link set eth{l} down")
    r[3].wait(lambda: all(len(r[i].routes().get(f"10.0.0.{j}", [])) == 1 for i in LEAVES for j in LEAVES if i != j), 40, "the way by the other spine")
    print(f"{kind}: news took {took:.1f} s", flush=True)
    return out


want, bad = None, 0
for kind in RUNS:
    try:
        got = run(kind)
    finally:
        if not os.environ.get("KEEP"):
            cleanup()
    if want is None:
        want = got
        print(json.dumps({k: got[k] for k in ("tiers", "flaws")}, indent=1))
        continue
    for k in sorted(want.keys() | got.keys()):
        a, b = want.get(k), got.get(k)
        for i in a if isinstance(a, dict) else [None]:
            x, y = (a[i], b[i]) if i else (a, b)
            if x != y:
                bad += 1
                print(f"  {k} r{i}:\n    {RUNS[0]} {x}\n    {kind} {y}")
print("differences:", bad)
sys.exit(bad != 0)
