#!/usr/bin/env python3
"""Clients of FRR's OSPF API with our server, and ours with FRR's: each router must see
what a client of the other one originates, changes and withdraws.

    interop_api.py [OSPFCLIENT]     FRR's `ospfclient`, which it does not install

    r1 (ours) --p2p-- r2 (FRR)
"""
import sys
from interop import *

CONF = """interface p2p
 ip ospf area 0
 ip ospf network point-to-point
 ip ospf hello-interval 1
 ip ospf dead-interval 4
exit
router ospf
 capability opaque
exit
"""

r = {1: Router("a1", True, ["ospfd"]), 2: Router("a2", False, ["ospfd"])}
r[1].args = "-M ospfapi"
r[2].args = "-a"
link(r[1], "p2p", r[2], "p2p")
for i in r:
    r[i].addr("p2p", f"10.0.1.{i}/24")
start(*((x, CONF) for x in r.values()))
r[1].wait(lambda: "Full" in r[1].cmd("show ip ospf neighbor") and "Full" in r[2].cmd("show ip ospf neighbor"), what="adjacency")


def client(i, *argv):
    log = open(f"{r[i].dir}/client", "w+")
    p = subprocess.Popen(["ip", "netns", "exec", r[i].name, *argv], stdout=log, stderr=log)
    r[i].procs.append(p)
    return p, log


def text(log):
    log.seek(0)
    return log.read()


def seen(i, kind, adv):
    return r[i].cmd(f"show ip ospf database opaque-{kind} adv-router 10.0.1.{adv}")


def check(what, ok, more=""):
    print("ok  " if ok else "BAD ", what, "" if ok else more)
    global failed
    failed |= not ok


failed = False
py = f"{PREFIX}/sbin/ospfclient.py"
p, log = client(1, "python3", "-u", py, "-v", "--exit", "--server", "127.0.0.1", "ADD,10,0.0.0.0,200,1,cafebabe", "WAIT,8", "ADD,10,0.0.0.0,200,1,deadbeef", "WAIT,8", "DEL,10,0.0.0.0,200,1", "WAIT,3")
r[2].wait(lambda: "200.0.0.1" in seen(2, "area", 1), 20, "an LSA of ospfclient.py")
t = r[1].cmd("show ip ospf database opaque-area self-originate")
check("our display", "Added using OSPF API: 4 octets of opaque data" in t and "0xca 0xfe 0xba 0xbe" in t, t)
r[2].wait(lambda: "80000002" in seen(2, "area", 1), 20, "the change")
r[2].wait(lambda: "200.0.0.1" not in seen(2, "area", 1) or "3600" in seen(2, "area", 1), 30, "the withdrawal")
p.wait(20)
check("ospfclient.py ends well", p.returncode == 0, text(log)[-2000:])
if len(sys.argv) > 1:
    p, log = client(1, "stdbuf", "-oL", sys.argv[1], "127.0.0.1", "11", "201", "7", "0.0.0.0", "0.0.0.0")
    r[2].wait(lambda: "201.0.0.7" in seen(2, "as", 1), 20, "an LSA of ospfclient")
    p.terminate()
    r[2].wait(lambda: "201.0.0.7" not in seen(2, "as", 1) or "3600" in seen(2, "as", 1), 20, "nothing left of a client that is gone")
    check("ospfclient", "return code is 0" in text(log) and "lsa_update_callback" in text(log), text(log)[-2000:])

for i, kind, word in ((1, "10", "area"), (2, "10", "area"), (2, "9", "link")):
    p, log = client(i, f"{BIN}/ospfclient", "127.0.0.1", kind, "202", "9", f"10.0.1.{i}", "0.0.0.0")
    other = 3 - i
    r[i].wait(lambda: "202.0.0.9" in seen(other, word, i), 20, "an LSA of ours")
    r[i].wait(lambda: "originated with 2" in text(log), 20, "a change")
    r[i].wait(lambda: "80000002" in seen(other, word, i), 20, "the change")
    p.terminate()
    r[i].wait(lambda: "202.0.0.9" not in seen(other, word, i) or "3600" in seen(other, word, i), 20, "nothing left")
    t = text(log)
    check(f"our client at r{i}, type {kind}", all(x in t for x in ("Ready {", "Ism {", "Nsm {", "RouterId(", "Reachable {", "router-LSA")), t)
sys.exit(failed)
