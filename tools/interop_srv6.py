#!/usr/bin/env python3
"""SRv6 of IS-IS among routers of both kinds: routes, segments in the kernel and
what the routers announce must be the same as when all are FRR, and packets must
follow segments of all routers. Kernels that do not take the interface of End.X
cannot send packets for a segment to a link-local address: there, "neighbours"
fails for all.

    interop_srv6.py [none|odd|even|all ...]

Needs a kernel with IPv6 and SRv6 (see vm.sh).

    r5 --lan-- r1 --p2p-- r4
                |          |
               lan        p2p
                |          |
                r2 --p2p-- r3
"""
import re
import sys
from interop import *

RUNS = sys.argv[1:] or ["none", "odd", "even", "all"]
CHOICE = {"none": lambda i: False, "odd": lambda i: i % 2 == 1, "even": lambda i: i % 2 == 0, "all": lambda i: True}
LINKS = [(2, 3), (3, 4), (1, 4)]


def conf(i):
    c = f"hostname r{i}\n"
    lan = ["eth0"] if i in (1, 2, 5) else []
    p2p = [f"eth{a + b - i}" for a, b in LINKS if i in (a, b)]
    for d in lan + p2p + ["lo"]:
        c += f"interface {d}\n ip router isis A\n ipv6 router isis A\n"
        c += " isis hello-interval 1\n" if d != "lo" else ""
        c += (" isis network point-to-point\n" if d in p2p else "") + "exit\n"
    c += f"router isis A\n net 49.0001.0000.0000.000{i}.00\n is-type level-1\n lsp-gen-interval 1\n topology ipv6-unicast\n"
    c += f" segment-routing srv6\n  locator L\n  node-msd\n   max-segs-left {i}\n   max-end-d 7\n  exit\n exit\nexit\n"
    # One without micro-segments, one with another flavor.
    kind = {2: "", 3: "    behavior usid\n    flavor psp\n"}.get(i, "    behavior usid\n")
    c += f"segment-routing\n srv6\n  locators\n   locator L\n    prefix fc00:0:{i}::/48 block-len 32 node-len 16 func-bits 16\n{kind}   exit\n  exit\n exit\nexit\n"
    return c


def state(x):
    """Routes, segments without their functions, and the segments themselves."""
    out, sids = {}, {}
    for r in json.loads(sh(f"ip -n {x.name} -j -6 route show") or "[]"):
        if r.get("encap") == "seg6local":
            # As a neighbour's segment they have the interface to it.
            key = f"{r['action']} {r.get('nh6', '')} {r['dev']}"
            # What follows a neighbour's micro-segment starts after the function.
            # FRR shifts out the node's part only, and loses the way.
            drop = {"nflen"} if r["action"] == "End.X" else set()
            keep = {k: v for k, v in r.items() if k in ("flavors", "lblen", "nflen", "oif") and k not in drop}
            length = r["dst"].partition("/")[2]
            out[key] = (length, sorted(keep.items(), key=str))
            sids[key] = r["dst"].partition("/")[0]
        elif not r["dst"].startswith(("fe80", "ff00")):
            nh = r.get("nexthops") or [r]
            out[r["dst"]] = sorted((n.get("gateway", ""), n.get("dev", "")) for n in nh)
    return out, sids


def database(x):
    """Lines about SRv6, by the system that says them."""
    out, who = {}, ""
    for l in x.cmd("show isis database detail").splitlines():
        if m := re.match(r"(\S+)\.(\d\d)-\d\d ", l):
            who = f"{m[1]}.{m[2]}"
        if re.search("SRv6|Locator Block|SID Structure|MT Router Info|fc00:", l):
            out.setdefault(who, []).append(re.sub(r"(End\.X SID: fc00:0:\d+):[0-9a-f]+::", r"\1:F::", l.strip()))
    # FRR does not send, or show, a router's own segment with PSP.
    return {k: sorted(l for l in v if "uN PSP" not in l and "SID Structure" not in l) for k, v in out.items()}


def follow(r, sids, hops):
    """Can r5 reach r4 through these segments?"""
    segs = ",".join(hops)
    sh(f"ip -n {r[5].name} -6 route replace 2001:db8:ffff::4/128 encap seg6 mode inline segs {segs} dev eth0 via 2001:db8::1 metric 1")
    ok = any(r[5].ping("2001:db8:ffff::4") for _ in range(5))
    sh(f"ip -n {r[5].name} -6 route del 2001:db8:ffff::4/128 metric 1")
    return ok


def run(kind):
    tag = "nxyz"[list(CHOICE).index(kind)]
    r = {i: Router(f"{tag}{i}", CHOICE[kind](i), ["isisd"]) for i in range(1, 6)}
    lan(f"{tag}sw", (r[1], "eth0"), (r[2], "eth0"), (r[5], "eth0"))
    for a, b in LINKS:
        link(r[a], f"eth{b}", r[b], f"eth{a}")
        for x, y in ((a, b), (b, a)):
            r[x].addr(f"eth{y}", f"10.{a}.{b}.{x}/24", f"2001:db8:{a}{b}::{x}/64")
    for i in (1, 2, 5):
        r[i].addr("eth0", f"10.0.0.{i}/24", f"2001:db8::{i}/64")
    for i, x in r.items():
        x.addr("lo", f"{i}.{i}.{i}.{i}/32", f"2001:db8:ffff::{i}/128")
        devs = "all default eth0 lo" if i in (1, 2, 5) else "all default lo"
        devs += "".join(f" eth{a + b - i}" for a, b in LINKS if i in (a, b))
        sh(f"for d in {devs}; do ip netns exec {x.name} sysctl -qw net.ipv6.conf.$d.seg6_enabled=1; done")
        if not x.ours:
            # Ours makes it when it is needed.
            sh(f"ip -n {x.name} link add sr0 type dummy; ip -n {x.name} link set sr0 up")
    start(*((r[i], conf(i)) for i in r))
    seen, since, end = None, time.time(), time.time() + 90
    links = {1: 3, 2: 3, 3: 2, 4: 2, 5: 2}
    while time.time() < end:
        now = {i: state(r[i]) for i in r}
        if now != seen:
            seen, since = now, time.time()
        ready = all(len(now[i][1]) == links[i] + 1 and all(f"fc00:0:{j}::/48" in now[i][0] for j in r if j != i) for i in r)
        if time.time() - since > 8 and ready:
            break
        time.sleep(0.5)
    if os.environ.get("LOGS"):
        for x in r.values():
            print(x.name, open(f"{x.dir}/log").read()[-1500:])
    if os.environ.get("SHOW"):
        print(r[1].cmd(os.environ["SHOW"]))
    end_x = lambda i, d: next(s for k, s in seen[i][1].items() if k.startswith("End.X") and k.endswith(d))
    end = {i: f"fc00:0:{i}::" for i in r}
    ways = {
        "nodes": [end[1], end[2], end[3]],
        "neighbours": [end_x(1, "eth4"), end_x(4, "eth3"), end_x(3, "eth2"), end_x(2, "eth3"), end_x(3, "eth4")],
    }
    return {
        **{f"r{i}": v[0] for i, v in seen.items()},
        **{f"database of r{i}": database(r[i]) for i in (1, 2)},
        **{f"nodes of r{i}": {l.split()[0]: l.split()[1:] for l in r[i].cmd("show isis segment-routing srv6 node").splitlines() if re.match(r" \S+\.\S+\.\S+ ", l)} for i in (1, 2)},
        "packets": {k: follow(r, seen, v) for k, v in ways.items()},
    }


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
        print(i, *(f"  {k}: {v}" for k, v in w.items()), sep="\n")
print(f"{RUNS[0]}: {sum(map(len, want.values()))} entries, packets {want['packets']}")
for k in RUNS[1:]:
    n = 0
    for i in want:
        for p in sorted(want[i].keys() | got[k][i].keys()):
            a, b = want[i].get(p), got[k][i].get(p)
            if a != b:
                n += 1
                print(f"  {i} {p}:\n    {RUNS[0]} {a}\n    {k} {b}")
    print(f"{k}: {n} differences")
    bad += n
sys.exit(bad > 0)
