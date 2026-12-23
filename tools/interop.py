"""Runs this implementation against FRR's own daemons in network namespaces.

A router is a namespace with either the `frr` binary of this repository or
FRR's zebra and protocol daemons (from FRR_PREFIX, by default /opt/frr).
Needs root.
"""
import atexit, json, os, shutil, subprocess, threading, time

PREFIX = os.environ.get("FRR_PREFIX", "/opt/frr")
BIN = os.environ.get("BIN", os.path.join(os.path.dirname(os.path.abspath(__file__)), "../target/debug"))
RUN = "/tmp/interop"
RUNNING = []


def sh(cmd, check=True):
    r = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    if check and r.returncode:
        raise RuntimeError(f"{cmd}: {r.stderr or r.stdout}")
    return r.stdout


class Router:
    def __init__(self, name, ours, daemons):
        self.name, self.ours, self.daemons = name, ours, daemons
        self.dir = f"{RUN}/{name}"
        self.procs = []
        # Shell commands before each daemon, and more arguments for those of FRR.
        self.before, self.args = "", ""
        shutil.rmtree(self.dir, ignore_errors=True)
        os.makedirs(self.dir)
        sh(f"ip netns del {name}", check=False)
        sh(f"ip netns add {name}")
        sh(f"ip -n {name} link set lo up")
        sh(f"ip netns exec {name} sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0")
        sh(f"ip netns exec {name} sysctl -qw net.ipv6.conf.all.forwarding=1 net.ipv6.conf.all.accept_dad=0 net.ipv6.conf.default.accept_dad=0", check=False)
        RUNNING.append(self)

    def addr(self, dev, *addrs):
        for a in addrs:
            sh(f"ip -n {self.name} addr add {a} dev {dev}")

    def start(self, conf):
        with open(f"{self.dir}/frr.conf", "w") as f:
            f.write(conf)
        log = open(f"{self.dir}/log", "a")
        def run(c):
            if self.before:
                c = f"sh -c '{self.before}; exec {c}'"
            self.procs.append(subprocess.Popen(["unshare", "-u", "sh", "-c", f"hostname r{self.name[1:]}; exec ip netns exec {self.name} {c}"], stdout=log, stderr=log))
        if self.ours:
            run(f"{BIN}/frr -f {self.dir}/frr.conf -s {self.dir}/vtysh.sock -d {self.dir}")
            self.wait(lambda: os.path.exists(f"{self.dir}/vtysh.sock"))
            return
        etc = f"/etc/frr/{self.name}"
        # Else ospfd believes that it comes back from a restart.
        shutil.rmtree(f"/var/lib/frr/{self.name}", ignore_errors=True)
        for d in (etc, f"/var/run/frr/{self.name}"):
            shutil.rmtree(d, ignore_errors=True)
            os.makedirs(d)
        open(f"{etc}/vtysh.conf", "w").close()
        shutil.copy(f"{self.dir}/frr.conf", f"{etc}/frr.conf")
        for d in ["zebra", "mgmtd", "staticd"] + self.daemons:
            run(f"{PREFIX}/sbin/{d} -A 127.0.0.1 -i {self.dir}/{d}.pid --log stdout --log-level info -u root -g root -N {self.name} {self.args if d in self.daemons else ''}")
            self.wait(lambda: os.path.exists(f"/var/run/frr/{self.name}/{d}.vty"), what=d)
        # Both have to know mgmtd, or static routes are lost.
        self.wait(lambda: open(f"{self.dir}/log").read().count("registers with mgmtd") >= 2, what="mgmtd's clients")
        out = sh(f"ip netns exec {self.name} {PREFIX}/bin/vtysh -N {self.name} -b 2>&1", check=False)
        bad = [l for l in out.splitlines() if l.strip() and not l.endswith(("] sending configuration", "] done")) and not l.startswith("Waiting for")]
        if bad:
            print(self.name, *bad, sep="\n  ")

    def cmd(self, *c):
        a = " ".join(f"-c '{x}'" for x in c)
        if self.ours:
            return sh(f"{BIN}/vtysh -s {self.dir}/vtysh.sock {a}", check=False)
        return sh(f"ip netns exec {self.name} {PREFIX}/bin/vtysh -N {self.name} {a}", check=False)

    def json(self, c):
        o = self.cmd(c + " json")
        try:
            return json.loads(o)
        except ValueError:
            raise RuntimeError(f"{self.name}: {c}: {o[:300]}")

    def routes(self, v6=False):
        """Routes in the kernel as {prefix: sorted [(via, dev)]}."""
        out = {}
        for r in json.loads(sh(f"ip -n {self.name} -j {'-6' if v6 else ''} route show") or "[]"):
            if r.get("type") == "blackhole":
                out[r["dst"]] = "blackhole"
                continue
            nh = r.get("nexthops") or [r]
            out[r["dst"]] = sorted((n.get("gateway", ""), n.get("dev", "")) for n in nh)
        return out

    def ping(self, dst, v6=False):
        return subprocess.run(f"ip netns exec {self.name} ping -c1 -W1 {dst}", shell=True, capture_output=True).returncode == 0

    def wait(self, f, secs=60, what="condition"):
        end = time.time() + secs
        while time.time() < end:
            if f():
                return
            time.sleep(0.3)
        raise RuntimeError(f"{self.name}: timeout: {what}")

    def stop(self):
        for p in self.procs:
            p.terminate()
        for p in self.procs:
            try:
                p.wait(5)
            except subprocess.TimeoutExpired:
                p.kill()
        self.procs = []


def start(*pairs):
    """Start several routers, each with its configuration, at the same time."""
    ts = [threading.Thread(target=r.start, args=(c,)) for r, c in pairs]
    [t.start() for t in ts]
    [t.join() for t in ts]


def mac(name, dev):
    """The same for the same numbers in the names, so that runs can be compared."""
    n, d = (int("".join(filter(str.isdigit, x)) or 0) for x in (name, dev))
    return f"address 02:00:00:00:{n % 256:02x}:{d % 256:02x}"


def link(a, ia, b, ib):
    sh(f"ip link add {ia} netns {a.name} {mac(a.name, ia)} type veth peer name {ib} netns {b.name} {mac(b.name, ib)}")
    sh(f"ip -n {a.name} link set {ia} up; ip -n {b.name} link set {ib} up")


def lan(name, *ends):
    """Several routers on a bridge in a namespace of its own."""
    sh(f"ip netns del {name}", check=False)
    sh(f"ip netns add {name}; ip -n {name} link add br0 type bridge mcast_snooping 0; ip -n {name} link set br0 up")
    LANS.append(name)
    for i, (r, dev) in enumerate(ends):
        sh(f"ip link add {dev} netns {r.name} {mac(r.name, dev)} type veth peer name p{i} netns {name}")
        sh(f"ip -n {name} link set p{i} master br0 up; ip -n {r.name} link set {dev} up")


LANS = []


def cleanup():
    for r in RUNNING:
        r.stop()
        sh(f"ip netns del {r.name}", check=False)
    for l in LANS:
        sh(f"ip netns del {l}", check=False)
    RUNNING.clear()
    LANS.clear()


atexit.register(cleanup)
