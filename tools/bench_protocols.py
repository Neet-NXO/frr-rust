#!/usr/bin/env python3
"""Speed and memory of the protocols besides BGP, against FRR on the same machine.

    bench_protocols.py [idle] [rip] [eigrp] [bfd] ...

Build with --release and set BIN=target/release. FRR is in FRR_PREFIX. Prints one line
per run: memory is the proportional set size of all processes of the router, CPU time
is that of all of them.

  idle   nothing is configured; FRR has all its daemons, ours starts them when needed
  rip    10000 routes from a neighbor, which is the same (ours) for both
  eigrp  the same with networks of the neighbor's, as FRR does not take external routes
  bfd    300 sessions with the default 300 ms, with ours at the other end
"""
import sys
from interop import *

ROUTES = int(os.environ.get("ROUTES", 10000))
SESSIONS = int(os.environ.get("SESSIONS", 300))
RUNS = int(os.environ.get("RUNS", 2))
TICK = os.sysconf("SC_CLK_TCK")
ALL = "ripd ripngd ospfd ospf6d isisd fabricd ldpd bfdd nhrpd eigrpd babeld pathd vrrpd".split()
# Those that have no daemon in this FRR.
WITHOUT = "bgp pim pim6".split()


def pids(r):
    # Not the shells that have started them.
    v = sh(f"ip netns pids {r.name}").split()
    return [p for p in v if open(f"/proc/{p}/comm").read().strip() not in ("sh", "ip")]


def memory(r):
    n = 0
    for p in pids(r):
        n += sum(int(l.split()[1]) for l in open(f"/proc/{p}/smaps_rollup") if l.startswith("Pss:"))
    return n / 1024


def cpu(r):
    t = 0
    for p in pids(r):
        f = open(f"/proc/{p}/stat").read().rsplit(")", 1)[1].split()
        t += int(f[11]) + int(f[12])
    return t / TICK


def protocol(r, proto):
    return int(sh(f"ip -n {r.name} route show proto {proto} | wc -l"))


def pair(ours, daemons):
    a, b = Router("b1", True, daemons), Router("b2", ours, daemons)
    link(a, "eth0", b, "eth0")
    a.addr("eth0", "10.0.0.1/16")
    b.addr("eth0", "10.0.0.2/16")
    return a, b


def idle(ours):
    r = Router("b2", ours, ALL)
    r.args = " ".join(f"-x {m}" for m in WITHOUT) if ours else ""
    r.start("hostname r\n")
    time.sleep(10)
    c = cpu(r)
    m = memory(r)
    n = len(pids(r))
    time.sleep(20)
    print(f"  {n} processes, {m:.1f} MB, CPU {(cpu(r) - c) / 20 * 100:.2f} %")
    r.stop()


def routes(ours, name, conf, proto):
    a, b = pair(ours, [name])
    with open(f"{RUN}/batch", "w") as f:
        nets = (f"20.{i >> 8}.{i & 255}" for i in range(ROUTES))
        f.writelines(f"addr add {n}.1/24 dev eth1\n" if name == "eigrpd" else f"route add {n}.0/24 via 10.0.9.9\n" for n in nets)
    sh(f"ip -n b1 link add eth1 type veth peer name eth2; ip -n b1 link set eth1 up; ip -n b1 link set eth2 up; ip -n b1 -batch {RUN}/batch")
    b.start(conf)
    time.sleep(3)
    m0, c0 = memory(b), cpu(b)
    a.start(conf + (" network 20.0.0.0/8\n" if name == "eigrpd" else " redistribute kernel\n"))
    t = time.time()
    # From the first route on, as neighbors take their time.
    first = None
    peak = m0
    while True:
        n = protocol(b, proto)
        if n > 1 and first is None:
            first = time.time()
        if n >= ROUTES:
            break
        if time.time() - t > 240:
            print(f"  only {n} routes")
            break
        time.sleep(0.05)
    took = time.time() - first if first else 0
    peak = memory(b)
    c1 = cpu(b)
    time.sleep(30)
    print(f"  all after {took:.2f} s, CPU {c1 - c0:.2f} s; memory {m0:.1f} -> {peak:.1f} MB, 30 s later {memory(b):.1f} MB; then CPU {(cpu(b) - c1) / 30 * 100:.2f} %")
    # And all gone.
    t = time.time()
    a.stop()
    a.procs = []
    b.stop()


def rip(ours):
    routes(ours, "ripd", "router rip\n network eth0\n timers basic 5 15 10\n", "rip")


def eigrp(ours):
    routes(ours, "eigrpd", "router eigrp 1\n network 10.0.0.0/16\n", "eigrp")


def bfd(ours):
    a, b = pair(ours, ["bfdd"])
    for i in range(SESSIONS):
        for x, n in ((a, 1), (b, 2)):
            x.addr("eth0", f"10.0.{i // 100 + 1}{n}.{i % 100 + 1}/16")
    conf = lambda n: "bfd\n" + "".join(f" peer 10.0.{i // 100 + 1}{3 - n}.{i % 100 + 1} local-address 10.0.{i // 100 + 1}{n}.{i % 100 + 1} interface eth0\n exit\n" for i in range(SESSIONS)) + "exit\n"
    start((a, conf(1)), (b, conf(2)))
    up = lambda: sum(p["status"] == "up" for p in a.json("show bfd peers"))
    b.wait(lambda: up() == SESSIONS, 60, "sessions")
    time.sleep(10)
    c, m = cpu(b), memory(b)
    time.sleep(30)
    lost = SESSIONS - up()
    print(f"  {SESSIONS} sessions, {m:.1f} MB, CPU {(cpu(b) - c) / 30 * 100:.1f} %, lost {lost}")
    a.stop()
    b.stop()


for name in sys.argv[1:] or ["idle", "rip", "eigrp", "bfd"]:
    for run in range(RUNS):
        for ours in (False, True):
            print(f"{name}, {'ours' if ours else 'FRR'}:", flush=True)
            try:
                globals()[name](ours)
            except RuntimeError as e:
                print(f"  failed: {e}")
                [r.stop() for r in RUNNING]
