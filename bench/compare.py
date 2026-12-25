#!/usr/bin/env python3
"""frr-rust against the packages of FRR: CPU time, time and memory of whole routers.

    compare.py [--runs N] [--out FILE] [frr] [rust] [SCENARIO] ...

The scenarios are the functions below that are marked so; by default, all of them.
Both run on this machine, one after the other, each in a network namespace, with the
same configuration, neighbours and routes. FRR is started as its package does it, by
frrinit.sh with watchfrr. What is measured is all processes of the router together,
which are in a control group of their own:

  cpu      seconds of CPU time, until nothing is left to be done
  seconds  until the last effect is visible to others: a route in the kernel or an
           UPDATE at a neighbour; none where timers or the neighbour decide it
  mb       proportional set size when nothing is left to be done
  peak_mb  the most of private memory at any time during the workload

Results are added to FILE (JSON, one object per line). Needs root, the package `frr` of
https://deb.frrouting.org, and `cargo build --release --workspace --bins`; see README.md. Nothing else should run.
"""
import argparse, datetime, json, multiprocessing, os, random, re, shutil, signal, subprocess, sys, threading, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "../tools"))
BIN = os.environ.get("BIN", os.path.join(HERE, "../target/release"))
RUN = "/tmp/frr-compare"
SCENARIOS, OUT, RUNNING = {}, [], []
END = "ip prefix-list END seq 5 permit 192.0.2.0/24"  # The last line of each configuration.


def sh(cmd, check=True):
    r = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    if check and r.returncode:
        raise RuntimeError(f"{cmd}: {r.stderr or r.stdout}")
    return r.stdout


def until(f, secs, what, every=0.02):
    end = time.time() + secs
    while time.time() < end:
        t = time.time()
        if f():
            return t
        # Counting a million routes takes 0.1 s: leave the CPU to others for as long.
        time.sleep(max(every, time.time() - t))
    raise RuntimeError(f"timeout: {what}")


class Group:
    """A control group, of version 1 or 2."""

    def __init__(self, name):
        v1 = "/sys/fs/cgroup/cpuacct"
        self.v1 = os.path.isdir(v1)
        self.dir = f"{v1 if self.v1 else '/sys/fs/cgroup'}/{name}"
        os.makedirs(self.dir, exist_ok=True)

    def cpu(self):
        if self.v1:
            return int(open(f"{self.dir}/cpuacct.usage").read()) / 1e9
        return int(open(f"{self.dir}/cpu.stat").read().split()[1]) / 1e6

    def pids(self):
        return open(f"{self.dir}/cgroup.procs").read().split()


class Net:
    """A network namespace, with a process that holds it."""

    def __init__(self, name):
        self.name = name
        sh(f"ip netns del {name}", check=False)
        sh(f"ip netns add {name}; ip -n {name} link set lo up")
        sh(f"ip netns exec {name} sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0 net.ipv4.igmp_max_memberships=1000")
        self.holder = subprocess.Popen(["ip", "netns", "exec", name, "sleep", "infinity"])
        time.sleep(0.1)
        self.base = self.routes()
        RUNNING.append(self)

    def routes(self):
        """The number of prefixes in the kernel's main table."""
        # The table `local` comes second, and is the same unless there are rules.
        return int(re.search(r"Prefixes:\s+(\d+)", open(f"/proc/{self.holder.pid}/net/fib_triestat").read())[1])

    def ip(self, *lines):
        subprocess.run(["ip", "-n", self.name, "-batch", "-"], input="\n".join(lines) + "\n", text=True, check=True)

    def stop(self):
        self.holder.kill()
        self.holder.wait()
        sh(f"ip netns del {self.name}", check=False)


def link(a, ia, b, ib):
    sh(f"ip link add {ia} netns {a.name} type veth peer name {ib} netns {b.name}; ip -n {a.name} link set {ia} up; ip -n {b.name} link set {ib} up")


class Router(Net):
    def __init__(self, name, who, daemons):
        super().__init__(name)
        self.who, self.daemons = who, daemons
        self.group = Group(name)
        self.dir = f"{RUN}/{name}"
        self.peak, self.measuring = 0, False
        self.proc = None

    def exec(self, cmd, **k):
        """In the namespace and the control group, as root."""
        return subprocess.Popen(["sh", "-c", f"echo $$ >{self.group.dir}/cgroup.procs; exec ip netns exec {self.name} {cmd}"], **k)

    def start(self, conf, wait=True):
        conf += END + "\n"
        shutil.rmtree(self.dir, ignore_errors=True)
        os.makedirs(self.dir)
        log = open(f"{self.dir}/log", "a")
        at = time.time()
        if self.who == "rust":
            with open(f"{self.dir}/frr.conf", "w") as f:
                f.write(conf)
            # As in tools/frr.service.
            env = dict(os.environ, MIMALLOC_PURGE_DELAY="0", MIMALLOC_ALLOW_THP="0")
            at = time.time()
            self.proc = self.exec(f"{BIN}/frr -f {self.dir}/frr.conf -s {self.dir}/vtysh.sock -d {self.dir}/state -r", stdout=log, stderr=log, env=env)
        else:
            etc = f"/etc/frr/{self.name}"
            for d in (etc, f"/var/run/frr/{self.name}", f"/var/lib/frr/{self.name}"):
                shutil.rmtree(d, ignore_errors=True)
            os.makedirs(etc)
            daemons = open("/etc/frr/daemons").read()
            for d in self.daemons:
                daemons, n = re.subn(rf"^{d}=no$", f"{d}=yes", daemons, flags=re.M)
                assert n == 1, d
            for name, text in (("daemons", daemons), ("frr.conf", conf), ("vtysh.conf", "")):
                with open(f"{etc}/{name}", "w") as f:
                    f.write(text)
            sh(f"chown -R frr:frr {etc}; chmod 640 {etc}/*")
            at = time.time()
            self.proc = self.exec(f"/usr/lib/frr/frrinit.sh start {self.name}", stdout=log, stderr=log)
        if wait:
            until(lambda: END in self.cmd("show running-config"), 60, f"{self.name}: configuration", 0.5)
            self.settle()
        return at

    def vtysh(self, cmd):
        a = f"-s {self.dir}/vtysh.sock" if self.who == "rust" else f"-N {self.name}"
        return f"{BIN + '/vtysh' if self.who == 'rust' else '/usr/bin/vtysh'} {a} -c '{cmd}'"

    def cmd(self, c):
        return sh(f"ip netns exec {self.name} {self.vtysh(c)}", check=False)

    def memory(self):
        n = 0
        for p in self.group.pids():
            n += sum(int(l.split()[1]) for l in open(f"/proc/{p}/smaps_rollup") if l.startswith("Pss:"))
        return n / 1024

    def watch(self):
        """Keeps the peak of what all processes have for themselves."""
        while self.measuring:
            n = 0
            for p in self.group.pids():
                try:
                    n += int(re.search(r"RssAnon:\s+(\d+)", open(f"/proc/{p}/status").read())[1])
                except (OSError, TypeError):
                    pass
            self.peak = max(self.peak, n / 1024)
            time.sleep(0.05)

    def settle(self, quiet=3, secs=600, also=lambda: 0, limit=0.02):
        """Until the router has used less than `limit` of a CPU for a while and `also` did not change."""
        since, last, state = time.time(), self.group.cpu(), also()
        end = since + secs
        while time.time() - since < quiet:
            if time.time() > end:
                raise RuntimeError(f"{self.name} does not settle")
            time.sleep(0.25)
            c, s = self.group.cpu(), also()
            if c - last > 0.25 * limit or s != state:
                since = time.time()
            last, state = c, s

    def measure(self, item, act, done=None, fixed=0, feed=None, timed=True, since=None, **info):
        """`act` starts it and returns when that was; `done` waits for the effect and returns when it was there.

        `fixed`: go on for so many seconds, instead of until nothing is left to be done. `since`: the CPU
        time before, if it is not that of now."""
        c0 = self.group.cpu() if since is None else since
        self.peak, self.measuring = 0, True
        w = threading.Thread(target=self.watch)
        w.start()
        try:
            t0 = act() or time.time()
            t1 = done() if done else t0
            if fixed:
                time.sleep(max(0, t0 + fixed - time.time()))
            else:
                if feed:
                    # The KEEPALIVEs that the feed sends take some time, too.
                    self.settle(also=lambda: feed("stat"), limit=0.1)
                    feed("quiet")
                self.settle()
            cpu = self.group.cpu() - c0
        finally:
            self.measuring = False
            w.join()
        if feed:
            s = feed("stat")
            t1 = max(t1, s["last"])
            info["holds"] = sorted(set(s["holds"]))
        r = {"item": item, "who": self.who, "cpu": round(cpu, 4), "seconds": round(t1 - t0, 3) if timed else None,
             "mb": round(self.memory(), 1), "peak_mb": round(self.peak, 1), "kernel": self.routes() - self.base, **info}
        OUT.append(r)
        print(f"  {item:<14} {self.who:<5} CPU {r['cpu']:8.3f} s   time {r['seconds'] if timed else '-':>8} s   {r['mb']:7.1f} MB (peak {r['peak_mb']:7.1f})  kernel {r['kernel']}  {info or ''}", flush=True)
        return r

    def stop(self):
        self.measuring = False
        # An orderly end takes FRR minutes, and nothing is measured any more.
        def ended():
            for p in self.group.pids():
                try:
                    os.kill(int(p), signal.SIGKILL)
                except ProcessLookupError:
                    pass
            return not self.group.pids()
        until(ended, 60, "end", 0.05)
        if self.proc:
            self.proc.wait()
        super().stop()


class Feed:
    """The BGP neighbours: bgp-bench --control."""

    def __init__(self, net, feeds, *more):
        self.p = subprocess.Popen(["ip", "netns", "exec", net.name, f"{BIN}/bgp-bench", "--control", "1", "--feeds", feeds, *more],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        assert "ready" in self.p.stdout.readline()

    def __call__(self, order):
        self.p.stdin.write(order + "\n")
        self.p.stdin.flush()
        r = json.loads(self.p.stdout.readline())
        return r if order == "stat" else r["at"]

    def stop(self):
        self.p.stdin.close()
        self.p.wait()


def scenario(f):
    SCENARIOS[f.__name__] = f
    return f


def neighbours(n, more="", family=""):
    """A BGP speaker with n external neighbours, 10.0.0.11 and up."""
    ip = [f"10.0.0.{11 + i}" for i in range(n)]
    return ("router bgp 65000\n bgp router-id 10.0.0.1\n no bgp ebgp-requires-policy\n"
            + "".join(f" neighbor {a} remote-as {65001 + i}\n neighbor {a} timers 0 0\n" + more.replace("X", a) for i, a in enumerate(ip))
            + " !\n address-family ipv4 unicast\n" + "".join(f"  neighbor {a} activate\n" + family.replace("X", a) for a in ip) + " exit-address-family\nexit\n")


def bgp_net(who, n):
    d, g = Router("cdut", who, ["bgpd"]), Net("cgen")
    link(d, "eth0", g, "eth0")
    d.ip("addr add 10.0.0.1/24 dev eth0")
    g.ip(*(f"addr add 10.0.0.{11 + i}/24 dev eth0" for i in range(n)))
    d.base = d.routes()
    return d, g


@scenario
def bgp(who):
    """1,000,000 routes from one neighbour and 100,000 from each of four others, all into the kernel."""
    d, g = bgp_net(who, 6)
    d.start(neighbours(6))
    f = Feed(g, "1000000,100000x4")
    f("connect")
    d.settle()
    kernel = lambda n: lambda: until(lambda: d.routes() - d.base == n, 300, f"{n} routes")
    d.measure("bgp-receive", lambda: f("announce"), kernel(1000000), feed=f)
    d.measure("bgp-advertise", lambda: f("collector"), feed=f)
    d.measure("bgp-update", lambda: f("update 100000"), feed=f)
    out = f"{d.dir}/show"
    def show():
        t = time.time()
        d.exec(f"{d.vtysh('show bgp ipv4 unicast')} >{out}").wait()
        return t
    ended = []
    d.measure("bgp-show", lambda: (show(), ended.append(time.time()))[0], lambda: ended[0])
    OUT[-1]["lines"] = int(sh(f"wc -l <{out}"))
    OUT[-1]["bytes"] = os.path.getsize(out)
    os.unlink(out)
    d.measure("bgp-loss", lambda: f("close"), kernel(400000), feed=f)
    d.measure("bgp-withdraw", lambda: f("withdraw"), kernel(0), feed=f)
    f.stop()


@scenario
def peers(who):
    """100 neighbours with 1000 routes each, all of which go to all the others."""
    d, g = bgp_net(who, 100)
    d.start(neighbours(100))
    f = Feed(g, "1000x100", "--disjoint", "1")
    f("connect")
    d.settle()
    d.measure("bgp-peers", lambda: f("announce"), lambda: until(lambda: d.routes() - d.base == 100000, 300, "routes"), feed=f)
    f.stop()


@scenario
def policy(who):
    """Four neighbours with 100,000 routes each, through a route map with 10,000 prefixes."""
    r = random.Random(1)
    nets = sorted(r.sample([(a, b) for a in range(1, 223) if a not in (10, 127) for b in range(256)], 10000))
    conf = ("".join(f"ip prefix-list CUSTOMERS seq {5 * i + 5} permit {a}.{b}.0.0/16 le 24\n" for i, (a, b) in enumerate(nets))
            + "bgp as-path access-list UNWANTED seq 5 permit _(1[0-4]|2[0-4])[0-9]_\n"
            + "bgp community-list standard MARKED seq 5 permit 300:100\n"
            + neighbours(4, family="  neighbor X route-map IN in\n")
            + "route-map IN deny 10\n match as-path UNWANTED\nexit\n"
            + "route-map IN permit 20\n match ip address prefix-list CUSTOMERS\n set local-preference 200\n set community 65000:200 additive\nexit\n"
            + "route-map IN permit 30\n match community MARKED\n set metric 50\nexit\n"
            + "route-map IN permit 40\n set local-preference 90\nexit\n")
    d, g = bgp_net(who, 4)
    d.start(conf)
    f = Feed(g, "100000x4")
    f("connect")
    d.settle()
    seen = lambda: until(lambda: d.routes() - d.base == 100000, 300, "routes")
    d.measure("bgp-policy", lambda: f("announce"), seen, feed=f)
    f.stop()


@scenario
def failover(who):
    """The next hop of 1,000,000 BGP routes is reached another way when a link fails."""
    d, g = bgp_net(who, 1)
    for i in (1, 2):
        link(d, f"eth{i}", g, f"eth{i}")
        d.ip(f"addr add 10.0.{i}.1/24 dev eth{i}")
        g.ip(f"addr add 10.0.{i}.2/24 dev eth{i}")
    d.base = d.routes()
    d.start("ip route 10.9.0.1/32 10.0.1.2\nip route 10.9.0.1/32 10.0.2.2 200\n" + neighbours(1, " neighbor X ebgp-multihop 2\n"))
    f = Feed(g, "1000000", "--nexthop", "10.9.0.1")
    f("connect")
    f("announce")
    until(lambda: d.routes() - d.base == 1000001, 300, "routes")
    d.settle()
    some = [l.split()[0] for l in sh("ip -n cdut route show proto bgp").splitlines()[::5000]]
    assert len(some) == 200
    gets = "\n".join("route get " + p.split("/")[0] for p in some) + "\n"
    def over():
        r = subprocess.run(["ip", "-n", "cdut", "-force", "-batch", "-"], input=gets, capture_output=True, text=True).stdout
        return r.count("via 10.0.2.2") >= 200
    assert not over()
    def cut():
        t = time.time()
        g.ip("link set eth1 down")
        return t
    d.measure("failover", cut, lambda: until(over, 300, "the other way"))
    f.stop()


@scenario
def startup(who):
    """20,000 static routes and 20,000 entries of prefix lists in the configuration."""
    d, g = bgp_net(who, 1)
    conf = ("".join(f"ip route 100.{i >> 8}.{i & 255}.0/24 10.0.0.11\n" for i in range(20000))
            + "".join(f"ip prefix-list L{i // 100} seq {i % 100 * 5 + 5} permit 100.{i >> 8}.{i & 255}.0/24\n" for i in range(20000)) + neighbours(1))
    def done():
        # The routes, then everything else.
        until(lambda: d.routes() - d.base == 20000, 300, "routes")
        return until(lambda: END in d.cmd("show running-config") and "65001" in d.cmd("show bgp summary"), 300, "configuration", 0.1)
    d.measure("startup", lambda: d.start(conf, wait=False), done, since=d.group.cpu())


@scenario
def learn(who):
    """200,000 routes that another program writes to the kernel."""
    d, g = bgp_net(who, 1)
    d.start(neighbours(1))
    with open(f"{RUN}/batch", "w") as f:
        f.writelines(f"route add {20 + (i >> 16)}.{i >> 8 & 255}.{i & 255}.0/24 via 10.0.0.11 proto 99\n" for i in range(200000))
    def write():
        t = time.time()
        sh(f"ip -n cdut -batch {RUN}/batch")
        return t
    d.measure("kernel-learn", write, lambda: until(lambda: "10.0.0.11" in d.cmd("show ip route 23.13.63.0/24"), 300, "last route", 0.05))


def igp(who, proto):
    """2500 routers and 20,000 external prefixes behind a neighbour, which is FRR's."""
    import igp_bench
    name = proto + "d"
    d, h, x = Router("cdut", who, [name]), Router("chub", "frr", [name]), Net("cgen")
    link(d, "eth0", h, "eth0")
    link(h, "eth2", x, "eth1")
    d.ip("link set eth0 down", "addr add 10.0.1.1/24 dev eth0", "addr add 2.2.2.2/32 dev lo")
    h.ip("addr add 10.0.1.2/24 dev eth0", "addr add 10.0.0.1/24 dev eth2", "addr add 1.1.1.1/32 dev lo")
    x.ip("addr add 10.0.0.2/24 dev eth1")
    d.base = d.routes()
    if proto == "ospf":
        conf = lambda id, *devs: ("interface lo\n ip ospf area 0\nexit\n" + "".join(f"interface {i}\n ip ospf area 0\n ip ospf network point-to-point\n ip ospf hello-interval 1\n ip ospf dead-interval 10\nexit\n" for i in devs)
                                  + f"router ospf\n ospf router-id {id}.{id}.{id}.{id}\nexit\n")
    else:
        conf = lambda id, *devs: ("interface lo\n ip router isis A\nexit\n" + "".join(f"interface {i}\n ip router isis A\n isis network point-to-point\n isis hello-interval 1\n isis hello-multiplier 10\nexit\n" for i in devs)
                                  + f"router isis A\n net 49.0001.0000.0000.000{id}.00\n is-type level-2-only\nexit\n")
    h.start(conf(1, "eth0", "eth2"))
    go, changes = multiprocessing.Event(), multiprocessing.Value("i", 0)
    p = multiprocessing.Process(target=igp_bench.feeder, args=(proto, x.name, go, changes), daemon=True)
    p.start()
    go.wait()
    total = igp_bench.total()
    until(lambda: h.routes() - h.base >= total, 120, "routes of the neighbour", 0.5)
    h.settle()
    d.start(conf(2, "eth0"))
    def up():
        t = time.time()
        d.ip("link set eth0 up")
        return t
    # Two links and the neighbour's address more than what the script has.
    d.measure(f"{proto}-sync", up, lambda: until(lambda: d.routes() - d.base >= total, 120, "routes"))
    def flap():
        t = time.time()
        for _ in range(20):
            changes.value += 1
            time.sleep(2)
        return t
    d.measure(f"{proto}-change", flap, fixed=45, timed=False)
    p.terminate()


@scenario
def ospf(who):
    igp(who, "ospf")


@scenario
def isis(who):
    igp(who, "isis")


def pair(who, daemons):
    d, g = Router("cdut", who, daemons), Router("cgen", "rust", daemons)
    link(d, "eth0", g, "eth0")
    d.ip("addr add 10.0.0.1/16 dev eth0")
    g.ip("addr add 10.0.0.2/16 dev eth0")
    d.base = d.routes()
    return d, g


@scenario
def rip(who):
    """10,000 routes from a neighbour, and two of its periodic updates."""
    d, g = pair(who, ["ripd"])
    g.ip("link add eth1 type veth peer name eth2", "link set eth1 up", "link set eth2 up", *(f"route add 20.{i >> 8}.{i & 255}.0/24 dev eth1 proto 99" for i in range(10000)))
    conf = "router rip\n network eth0\n"
    d.start(conf + "exit\n")
    g.start(conf + " redistribute kernel\nexit\n", wait=False)
    d.measure("rip", lambda: None, lambda: until(lambda: d.routes() - d.base >= 10000, 60, "routes"), fixed=75, timed=False)


@scenario
def bfd(who):
    """300 sessions with 300 ms for 30 seconds."""
    d, g = pair(who, ["bfdd"])
    addr = lambda i, n: f"10.0.{i // 100 + 1}{n}.{i % 100 + 1}"
    for r, n in ((d, 1), (g, 2)):
        r.ip(*(f"addr add {addr(i, n)}/16 dev eth0" for i in range(300)))
    d.base = d.routes()
    conf = lambda n: "bfd\n" + "".join(f" peer {addr(i, 3 - n)} local-address {addr(i, n)} interface eth0\n exit\n" for i in range(300)) + "exit\n"
    g.start(conf(2), wait=False)
    d.start(conf(1), wait=False)
    up = lambda: sum(p["status"] == "up" for p in json.loads(g.cmd("show bfd peers json") or "[]"))
    until(lambda: up() == 300, 60, "sessions", 1)
    time.sleep(10)
    d.measure("bfd", lambda: None, fixed=30, timed=False)
    OUT[-1]["up"] = up()


@scenario
def idle(who):
    """BGP, OSPF and BFD with one neighbour, and nothing happens for 60 seconds."""
    d, g = pair(who, ["bgpd", "ospfd", "bfdd"])
    conf = lambda a, b: (f"interface eth0\n ip ospf area 0\nexit\nrouter ospf\n ospf router-id 10.0.0.{a}\nexit\n"
                         f"router bgp 6500{a}\n no bgp ebgp-requires-policy\n neighbor 10.0.0.{b} remote-as 6500{b}\n neighbor 10.0.0.{b} bfd\nexit\n")
    g.start(conf(2, 1))
    d.start(conf(1, 2))
    until(lambda: "Full" in d.cmd("show ip ospf neighbor") and '"up"' in d.cmd("show bfd peers json").lower()
          and "established" in d.cmd("show bgp neighbors 10.0.0.2").lower(), 90, "neighbours", 1)
    time.sleep(15)
    d.measure("idle", lambda: None, fixed=60, timed=False)


def clean():
    for r in reversed(RUNNING):
        try:
            r.stop()
        except Exception as e:
            print(f"  {r.name}: {e}", file=sys.stderr)
    RUNNING.clear()


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument("--runs", type=int, default=1)
    a.add_argument("--out")
    a.add_argument("what", nargs="*")
    a = a.parse_args()
    who = [w for w in a.what if w in ("frr", "rust")] or ["frr", "rust"]
    names = [w for w in a.what if w not in ("frr", "rust")] or list(SCENARIOS)
    os.makedirs(RUN, exist_ok=True)
    versions = {"frr": sh("dpkg-query -W -f '${Version}' frr", check=False), "rust": sh(f"git -C {HERE}/.. log -1 --format=%h -- crates ':!*/bgp-bench.rs'", check=False).strip()}  # The last change of the program.
    failed = 0
    for run in range(a.runs):
        for name in names:
            # Whoever comes first changes with each run.
            for w in who if run % 2 == 0 else who[::-1]:
                print(f"{name}, {w}, run {run + 1}:", flush=True)
                OUT.clear()
                try:
                    SCENARIOS[name](w)
                except Exception as e:
                    failed += 1
                    print(f"  failed: {e!r}", flush=True)
                finally:
                    clean()
                if a.out:
                    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                    with open(a.out, "a") as f:
                        f.writelines(json.dumps({**r, "version": versions[w], "at": now}) + "\n" for r in OUT)
    sys.exit(bool(failed))


if __name__ == "__main__":
    main()
