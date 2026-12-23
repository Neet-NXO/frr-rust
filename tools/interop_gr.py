#!/usr/bin/env python3
"""Graceful restart of OSPF routers of both kinds, each helped by the others: no
route may change in any kernel meanwhile, and the helpers must call it a success.

    interop_gr.py v2|v3        (v3 needs a kernel with IPv6, see vm.sh)

    r4 --p2p-- r1 --lan-- r2, r3        r1, r3: ours; r2, r4: FRR
"""
import sys
from interop import *

V3 = sys.argv[1] == "v3"
P, SHOW = ("ipv6 ospf6", "ipv6 ospf6") if V3 else ("ip ospf", "ip ospf")


def net(n, host):
    return f"2001:db8:{n}::{host}/64" if V3 else f"10.0.{n}.{host}/24"


def loop(i):
    return f"2001:db8:ffff::{i}/128" if V3 else f"{i}.{i}.{i}.{i}/32"


def ext(i):
    return f"2001:db8:e{i}::/48" if V3 else f"172.{16 + i}.0.0/24"


def conf(i):
    out = f"{'ipv6' if V3 else 'ip'} route {ext(i)} blackhole\n"
    for dev, more in {"lan": [f"priority {50 - 10 * i}"], "p2p": ["network point-to-point"], "lo": []}.items():
        if dev == "lan" and i == 4 or dev == "p2p" and i in (2, 3):
            continue
        out += f"interface {dev}\n {P} area 0\n"
        if dev != "lo":
            out += "".join(f" {P} {m}\n" for m in more + ["hello-interval 1", "dead-interval 4", "graceful-restart hello-delay 3"])
        out += "exit\n"
    out += f"router ospf{'6' if V3 else ''}\n redistribute static\n graceful-restart\n graceful-restart helper enable\n"
    return out + ("" if V3 else " capability opaque\n") + "exit\n"


r = {i: Router(f"g{i}", i in (1, 3), ["ospf6d" if V3 else "ospfd"]) for i in range(1, 5)}
lan("gsw", (r[1], "lan"), (r[2], "lan"), (r[3], "lan"))
link(r[1], "p2p", r[4], "p2p")
for i in (1, 2, 3):
    r[i].addr("lan", net(1, i))
for i in (1, 4):
    r[i].addr("p2p", net(2, i))
for i in r:
    r[i].addr("lo", loop(i), *([f"{i}.{i}.{i}.{i}/32"] if V3 else []))
start(*((r[i], conf(i)) for i in r))
daemon = "ospf6" if V3 else "ospf"


def everything():
    return {i: x.routes(V3) for i, x in r.items()}


def complete():
    have = everything()
    return all(ext(j) in have[i] and (i == j or loop(j).split("/")[0] in have[i]) for i in r for j in r)


r[1].wait(complete, 90, "all routes")
time.sleep(6)
want = everything()


def pid(x):
    if not x.ours:
        return int(open(f"{x.dir}/{daemon}d.pid").read())
    ps = sh(f"ip netns pids {x.name} | xargs ps -o pid=,args= -p").splitlines()
    return next((int(l.split()[0]) for l in ps if f"frr-{daemon} --child" in l), 0)


def restart(x, how):
    old = pid(x)
    if how == "crash":
        sh(f"kill -9 {old}")
    elif x.ours:
        print(x.cmd(f"module restart {daemon}"), end="")
    else:
        print(x.cmd(f"graceful-restart prepare {P.split()[0]} ospf"), end="")
        sh(f"kill {old}")
    if not x.ours:
        time.sleep(2)
        log = open(f"{x.dir}/log", "a")
        d = f"{daemon}d"
        x.procs.append(subprocess.Popen(
            f"exec unshare -u sh -c 'hostname r{x.name[1:]}; exec ip netns exec {x.name} {PREFIX}/sbin/{d} -A 127.0.0.1 -i {x.dir}/{d}.pid --log stdout --log-level info -u root -g root -N {x.name}'",
            shell=True, stdout=log, stderr=log))
        x.wait(lambda: pid(x) != old and "restart" or False, what="the daemon")
        time.sleep(0.5)
        sh(f"ip netns exec {x.name} {PREFIX}/bin/vtysh -N {x.name} -b 2>&1", check=False)
    else:
        x.wait(lambda: pid(x) not in (0, old), what="the process")


bad = 0
CASES = [(1, "planned"), (1, "crash"), (2, "planned"), (3, "crash"), (4, "planned")]
for i, how in [CASES[int(n)] for n in os.environ.get("CASES", "0,1,2,3,4").split(",")]:
    x = r[i]
    logs = {j: open(f"{y.dir}/monitor", "w") for j, y in r.items()}
    mon = [subprocess.Popen(["ip", "-n", y.name, "-6" if V3 else "-4", "monitor", "route"], stdout=logs[j]) for j, y in r.items()]
    [atexit.register(m.kill) for m in mon]
    # FRR's ospf6d may take itself for no backup after a restart: such do not help.
    full = lambda j: any(l.startswith(f"{i}.{i}.{i}.{i}") and " Full/" in l for l in r[j].cmd(f"show {SHOW} neighbor").splitlines())
    near = [j for j in r if j != i and full(j)]
    t0 = time.time()
    restart(x, how)
    helped, over = set(), {}
    while time.time() < t0 + 60 and (len(over) < len(near) or time.time() < t0 + 12):
        for j in near:
            o = r[j].cmd(f"show {SHOW} graceful-restart helper detail")
            if "Number of Active" in o:
                # A slow machine may miss it.
                helped.add(j)
                over.pop(j, None)
            else:
                over[j] = next((l.split(":")[1] for l in o.splitlines() if "Last Helper exit" in l), "?")
        time.sleep(0.2)
    # Whatever is left over goes with the end of the restart.
    time.sleep(8)
    [m.kill() for m in mon]
    [m.wait() for m in mon]
    [f.close() for f in logs.values()]
    mine = lambda l: not any(s in l for s in ("fe80", "ff00", "local", "multicast", "blackhole"))
    changes = {j: [l for l in open(f"{y.dir}/monitor").read().splitlines() if mine(l)] for j, y in r.items()}
    ok = everything() == want and set(over.values()) == {"Successful graceful restart"} and len(over) == len(near) and not any(changes.values())
    bad += not ok
    print(f"r{i} ({'ours' if x.ours else 'FRR'}) {how}: seen helping: {sorted(helped)}, {'ok' if ok else 'FAILED'}", flush=True)
    if not ok:
        print("  exits:", over)
        for j in near:
            print(r[j].cmd(f"show {SHOW} neighbor"))
        for j in changes:
            print(f"  r{j}:", *changes[j][:6], sep="\n    ")
            now = r[j].routes(V3)
            print("   ", {p: (want[j].get(p), now.get(p)) for p in want[j].keys() | now.keys() if want[j].get(p) != now.get(p)})
sys.exit(bad > 0)
