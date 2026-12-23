#!/usr/bin/env python3
"""BFD and LDP synchronisation of OSPF and IS-IS between one of our routers and
one of FRR, each with bfdd and ldpd.

    interop_sync.py

Both ends show the same state, a failure behind a switch is noticed by BFD, and
the metrics are the highest as long as LDP is not ready.
"""
import sys
from interop import *

r = {1: Router("y1", True, []), 2: Router("y2", False, ["ospfd", "isisd", "bfdd", "ldpd"])}
lan("yl", (r[1], "eth0"), (r[2], "eth0"))
lan("ym", (r[1], "eth1"), (r[2], "eth1"))


def conf(i):
    return f"""interface lo
 ip ospf area 0
 ip router isis 1
exit
interface eth0
 ip ospf area 0
 ip ospf network point-to-point
 ip ospf bfd
 ip ospf mpls ldp-sync
exit
interface eth1
 ip router isis 1
 isis network point-to-point
 isis bfd
exit
router ospf
 ospf router-id {i}.{i}.{i}.{i}
 mpls ldp-sync
exit
router isis 1
 net 49.0001.0000.0000.000{i}.00
 metric-style wide
 mpls ldp-sync
 mpls ldp-sync holddown 200
 lsp-gen-interval 1
exit
bfd
exit
mpls ldp
 router-id {i}.{i}.{i}.{i}
 address-family ipv4
  discovery transport-address {i}.{i}.{i}.{i}
  interface eth0
  exit
  interface eth1
  exit
 exit-address-family
exit
"""


for i, x in r.items():
    x.addr("lo", f"{i}.{i}.{i}.{i}/32")
    x.addr("eth0", f"10.0.0.{i}/24")
    x.addr("eth1", f"10.0.1.{i}/24")
start(*[(x, conf(i)) for i, x in r.items()])

SHOW = ["show ip ospf mpls ldp-sync", "show isis mpls ldp-sync"]
bad = 0


def check(what, ok, more=""):
    global bad
    bad += not ok
    print(f"{what}: {'ok' if ok else 'FAILED'}", flush=True)
    if not ok:
        print(more)


def both(what, f, secs=60):
    """The condition holds on both routers."""
    for i, x in r.items():
        try:
            x.wait(lambda: f(x), secs, what)
            check(f"{what} (r{i})", True)
        except RuntimeError as e:
            check(f"{what} (r{i})", False, "\n".join([str(e)] + [x.cmd(c) for c in SHOW + ["show ip ospf neighbor", "show isis neighbor", "show bfd peers brief", "show mpls ldp neighbor", "show ip ospf interface eth0"]]))


def state(x, c, s):
    return f"State: {s}" in x.cmd(c)


def cost(x):
    return x.json("show ip ospf interface eth0")["interfaces"]["eth0"]["cost"]


def same(what):
    """The same output, but for the time that is left."""
    a, b = ([x.json(SHOW[0])] + [[l for l in x.cmd(c).splitlines() if "running" not in l] for c in SHOW + ["show ip ospf mpls ldp-sync interface eth1", "show isis mpls ldp-sync interface eth1"]] for x in r.values())
    check(f"same output, {what}", a == b, "\n".join(map(str, zip(a, b))))


def bfd(x):
    return x.cmd("show bfd peers brief").count(" up")


both("OSPF is synchronised", lambda x: state(x, SHOW[0], "Sync achieved"), 90)
both("IS-IS is synchronised", lambda x: state(x, SHOW[1], "Sync achieved"))
both("both BFD sessions are up", lambda x: bfd(x) == 2)
same("synchronised")
check("OSPF's cost is the usual one", [cost(x) for x in r.values()] == [cost(r[2])] * 2 and cost(r[1]) < 65535)

# LDP goes away on one side.
r[2].cmd("configure terminal", "no mpls ldp")
r[1].wait(lambda: state(r[1], SHOW[0], "Sync not achieved"), 60, "OSPF notices that LDP is gone")
r[1].wait(lambda: state(r[1], SHOW[1], "Holding down until Sync"), 60, "IS-IS notices that LDP is gone")
check("OSPF's cost is the highest", cost(r[1]) == 65535)
r[2].wait(lambda: "Metric: 65535" in r[2].cmd("show ip ospf database router 1.1.1.1") or "Metrics: 65535" in r[2].cmd("show ip ospf database router 1.1.1.1"), 15, "the highest metric in the LSA")
print("the neighbour sees it: ok")
r[2].cmd("configure terminal", *conf(2)[conf(2).index("mpls ldp\n"):].splitlines())
both("OSPF is synchronised again", lambda x: state(x, SHOW[0], "Sync achieved"), 90)
both("IS-IS is synchronised again", lambda x: state(x, SHOW[1], "Sync achieved"))
check("OSPF's cost is the usual one again", cost(r[1]) < 65535)

# The link stays up on both sides, so only BFD can see this.
nbrs = lambda x: ("Full/" in x.cmd("show ip ospf neighbor"), " Up " in x.cmd("show isis neighbor"))
check("neighbours", nbrs(r[1]) == nbrs(r[2]) == (True, True), str([nbrs(x) for x in r.values()]))
for l in LANS:
    sh(f"ip -n {l} link set p1 nomaster")
t = time.time()
both("BFD takes the neighbours down", lambda x: nbrs(x) == (False, False), 5)
print(f"  after {time.time() - t:.1f} s; holds are 40 s and 30 s")
for l in LANS:
    sh(f"ip -n {l} link set p1 master br0")
both("they come back", lambda x: nbrs(x) == (True, True) and bfd(x) == 2, 90)
sys.exit(bad > 0)
