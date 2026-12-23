#!/usr/bin/env python3
"""Backup paths among routers of both kinds: when a link fails, the routers next to
it must get packets through at once, before anybody has calculated new paths.

    interop_lfa.py tilfa|rlfa|ospf [none|odd|even|all ...]

`tilfa` and `ospf` use segments (IS-IS and OSPF), `rlfa` tunnels of LDP. Needs a
kernel with MPLS (see vm.sh). Six routers in a ring, all links point-to-point, and
one of them more expensive.
"""
import re
import sys
from interop import *

MODE = sys.argv[1]
RUNS = sys.argv[2:] or ["none", "odd", "even", "all"]
CHOICE = {"none": lambda i: False, "odd": lambda i: i % 2 == 1, "even": lambda i: i % 2 == 0, "all": lambda i: True}
N = 6
LINKS = [(i, i % N + 1) for i in range(1, N + 1)]
FAST, SLOW = "50 100 1000", "40000 40000 40000"


def spf(times):
    a, b, c = times.split()
    if MODE == "ospf":
        return "router ospf", f"timers throttle spf {a} {b} {c}"
    return "router isis A", f"spf-delay-ietf init-delay {a} short-delay {b} long-delay {c} holddown 2000 time-to-learn 500"


def conf(i):
    c = f"hostname r{i}\n"
    for a, b in LINKS:
        if i not in (a, b):
            continue
        cost = 12 if (a, b) == (3, 4) else 10
        c += f"interface eth{a + b - i}\n mpls enable\n"
        if MODE == "ospf":
            c += f" ip ospf area 0\n ip ospf hello-interval 1\n ip ospf dead-interval 4\n ip ospf network point-to-point\n ip ospf cost {cost}\n"
        else:
            c += f" ip router isis A\n isis network point-to-point\n isis hello-interval 1\n isis metric {cost}\n"
            c += " isis fast-reroute ti-lfa\n" if MODE == "tilfa" else " isis fast-reroute lfa\n isis fast-reroute remote-lfa tunnel mpls-ldp\n"
        c += "exit\n"
    if MODE == "ospf":
        c += f"interface lo\n ip ospf area 0\nexit\nrouter ospf\n ospf router-id {i}.{i}.{i}.{i}\n capability opaque\n mpls-te on\n mpls-te router-address {i}.{i}.{i}.{i}\n router-info area\n fast-reroute ti-lfa\n"
    else:
        c += f"interface lo\n ip router isis A\nexit\nrouter isis A\n net 49.0001.0000.0000.000{i}.00\n is-type level-1\n lsp-gen-interval 1\n mpls-te on\n mpls-te router-address {i}.{i}.{i}.{i}\n"
    c += f" {spf(FAST)[1]}\n"
    if MODE != "rlfa":
        c += f" segment-routing on\n segment-routing node-msd 8\n segment-routing prefix {i}.{i}.{i}.{i}/32 index {i}\n"
    c += "exit\n"
    if MODE == "rlfa":
        c += f"mpls ldp\n router-id {i}.{i}.{i}.{i}\n address-family ipv4\n  label local allocate host-routes\n  discovery targeted-hello accept\n  discovery transport-address {i}.{i}.{i}.{i}\n"
        c += "".join(f"  interface eth{a + b - i}\n  exit\n" for a, b in LINKS if i in (a, b)) + " exit-address-family\nexit\n"
    return c


def protected(x):
    """The backups of the routes to the other routers: gateway and number of labels."""
    out = {}
    for p, rs in x.json("show ip route").items():
        r = next((r for r in rs if r.get("selected") and r["protocol"] in ("isis", "ospf")), None)
        if r and re.fullmatch(r"(\d)\.\1\.\1\.\1/32", p):
            out[p] = sorted((b.get("ip"), len([l for l in b.get("labels", []) if l != 3])) for b in r.get("backupNexthops") or [n for n in r["nexthops"] if n.get("backup")])
    return out


def echos(x):
    """Pings that have arrived."""
    keys, values = [l.split() for l in sh(f"ip netns exec {x.name} cat /proc/net/snmp").splitlines() if l.startswith("Icmp:")]
    return int(values[keys.index("InEchos")])


def run(kind):
    tag = "nxyz"[list(CHOICE).index(kind)]
    daemons = {"ospf": ["ospfd"], "tilfa": ["isisd"], "rlfa": ["isisd", "ldpd"]}[MODE]
    r = {i: Router(f"{tag}{i}", CHOICE[kind](i), daemons) for i in range(1, N + 1)}
    for a, b in LINKS:
        link(r[a], f"eth{b}", r[b], f"eth{a}")
        for x, y in ((a, b), (b, a)):
            r[x].addr(f"eth{y}", f"10.{a}.{b}.{x}/24")
    for i, x in r.items():
        x.addr("lo", f"{i}.{i}.{i}.{i}/32")
        sh(f"ip netns exec {x.name} sysctl -qw net.mpls.platform_labels=100000")
    start(*((r[i], conf(i)) for i in r))

    def settled(want=None, secs=90):
        last, since, end = None, time.time(), time.time() + secs
        while time.time() < end:
            # Labels of LDP are others after each failure.
            now = {i: ({p: v for p, v in x.routes().items() if "/" in p or "." in p}, protected(x)) for i, x in r.items()}
            if now != last:
                last, since = now, time.time()
            if all(len(v[1]) == N - 1 for v in now.values()) and (now == want or want is None and time.time() - since > 12):
                break
            time.sleep(0.5)
        return last

    def slow(times):
        for x in r.values():
            x.cmd("configure terminal", *spf(times))

    t0 = time.time()
    base = settled()
    failed, theirs = [], []
    for a, b in LINKS[:int(os.environ.get("MAX", N))]:
        t1 = time.time()
        slow(SLOW)
        time.sleep(1)
        sh(f"ip -n {r[a].name} link set eth{b} down")
        time.sleep(1.5)
        # The answers would have to pass the other end of the link, so count what arrives.
        for i in (a, b):
            far = [j for j in r if j != i]
            before = {j: echos(r[j]) for j in far}
            ps = [subprocess.Popen(["ip", "netns", "exec", r[i].name, "ping", "-qc3", "-i0.2", "-W1", "-I", f"{i}.{i}.{i}.{i}", f"{j}.{j}.{j}.{j}"], stdout=subprocess.DEVNULL) for j in far]
            [p.wait() for p in ps]
            (failed if r[i].ours else theirs).extend(f"r{i} to r{j} without {a}-{b}: {n} of 3 arrive" for j in far for n in [echos(r[j]) - before[j]] if n < 3)
        if os.environ.get("VERBOSE"):
            print(f"{kind}: {a}-{b} tested {time.time() - t1:.0f} s after the change of timers")
        sh(f"ip -n {r[a].name} link set eth{b} up")
        slow(FAST)
        time.sleep(5)
        dead = [f"r{i}: {p.args[-1].split()[7]} ended with {p.returncode}" for i, x in r.items() for p in x.procs if p.poll() is not None]
        if dead:
            print(f"{kind}: stopped after {a}-{b}:", *dead, sep="\n  ")
            break
        # FRR's ospfd forgets the labels of its backups after a change.
        now = settled(base if MODE != "ospf" or kind == "all" else None, 90)
        if now != base and os.environ.get("VERBOSE"):
            print(*(f"r{i}: {base[i]}\n  now {now[i]}" for i in now if now[i] != base[i]), sep="\n")
        if os.environ.get("VERBOSE"):
            print(f"{kind}: {a}-{b} after {time.time() - t0:.0f} s, {len(failed)} pings of ours failed, {len(theirs)} of FRR's")
    for c in filter(None, os.environ.get("SHOW", "").split(";")):
        for i in r:
            print(f"--- {kind} r{i} {c}\n{r[i].cmd(c)}")
    if os.environ.get("LOGS"):
        for x in r.values():
            print(x.name, open(f"{x.dir}/log").read()[-5000:])
    return {i: v[1] for i, v in base.items()}, failed, theirs


got = {}


def one(k):
    got[k] = run(k)


ts = [threading.Thread(target=one, args=(k,)) for k in RUNS]
[t.start() for t in ts]
[t.join() for t in ts]
cleanup()
bad = len(RUNS) - len(got)
for k, (backups, failed, theirs) in got.items():
    n = sum(1 for v in backups.values() for b in v.values() if b)
    print(f"{k}: {n} of {sum(map(len, backups.values()))} routes have backups; {len(failed)} pings of ours failed, {len(theirs)} of FRR's")
    print(*(f"  {f}" for f in failed), sep="\n", end="\n" if failed else "")
    bad += len(failed)
    for i in backups:
        for p, b in backups[i].items():
            if b != got[RUNS[0]][0][i].get(p):
                print(f"  r{i} {p}: {RUNS[0]} {got[RUNS[0]][0][i].get(p)}, {k} {b}")
sys.exit(bad != 0)
