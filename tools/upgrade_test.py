#!/usr/bin/env python3
"""What neighbours and packets notice of an upgrade under load.

    upgrade_test.py [options] OLD NEW [NEXT...]

OLD and NEW are programs (`frr`). OLD runs as a router between two network namespaces, with
BGP neighbours that announce as many routes as a real one has. Packets go through it to
random addresses of these routes all the time. Then it is upgraded to NEW, and to those that
follow. Told is: whether a neighbour has seen its session end or has been sent anything
besides KEEPALIVEs, the longest time in which it heard nothing, how many packets are lost and
for how long at a time, how long the upgrade took, and how much memory it needed.

  --feeds N,N...   routes per neighbour (default 1000000,100000,100000,100000,100000)
  --config TEXT    more statements for the router, separated by `;`
  --rate N         packets per second (default 5000)
  --hold N         hold time of BGP in seconds (default 9)
  --all            replace all processes, though NEW has the same code
  --fail           an upgrade is to fail; then nobody may notice anything either
  --keep           leave everything as it is at the end, to look at it

Needs root, and the program bgp-bench (cargo build --release -p frr-bgp) in BENCH, or
beside OLD. One run at a time.
"""
import argparse, json, os, re, shutil, signal, socket, struct, subprocess, sys, tempfile, threading, time

DUT, FEED, HOST = "ut-dut", "ut-feed", "ut-host"


def sh(c, check=True):
    return subprocess.run(c, shell=True, check=check, text=True, capture_output=True).stdout


def in_ns(ns, args, **kw):
    return subprocess.Popen(["ip", "netns", "exec", ns, *args], **kw)


def clean():
    for ns in (DUT, FEED, HOST):
        for p in sh(f"ip netns pids {ns}", False).split():
            try:
                os.kill(int(p), signal.SIGKILL)
            except ProcessLookupError:
                pass
        sh(f"ip netns del {ns}", False)


def topology(n):
    for ns in (DUT, FEED, HOST):
        sh(f"ip netns add {ns}; ip -n {ns} link set lo up")
    for ns, net in ((FEED, "10.0.0"), (HOST, "10.0.1")):
        sh(f"ip link add ut0 type veth peer name ut1; ip link set ut0 netns {DUT} name {ns[3:]}; ip link set ut1 netns {ns} name eth0")
        sh(f"ip -n {DUT} addr add {net}.1/24 dev {ns[3:]}; ip -n {DUT} link set {ns[3:]} up")
        sh(f"ip -n {ns} link set eth0 up")
    # One more for the bench's own receiver.
    for i in range(n + 1):
        sh(f"ip -n {FEED} addr add 10.0.0.{11 + i}/24 dev eth0")
    sh(f"ip -n {HOST} addr add 10.0.1.2/24 dev eth0; ip -n {HOST} route add default via 10.0.1.1")
    # Whatever comes for the announced routes is for the receiver of the packets.
    sh(f"ip -n {FEED} route add local 0.0.0.0/0 dev lo table 9; ip -n {FEED} rule add iif eth0 lookup 9 priority 9")
    sh(f"ip -n {FEED} route add 10.0.1.0/24 via 10.0.0.1")
    for ns in (DUT, FEED):
        sh(f"ip netns exec {ns} sysctl -q net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0")
        sh(f"ip netns exec {ns} sh -c 'for f in /proc/sys/net/ipv4/conf/*/rp_filter; do echo 0 >$f; done'")


# ---- packets, in processes of their own ----

def sender(rate, targets):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 << 20)
    to = [(l.strip(), 9999) for l in open(targets)]
    n, t0 = 0, time.monotonic()
    stop = []
    signal.signal(signal.SIGTERM, lambda *_: stop.append(1))
    while not stop:
        due = int((time.monotonic() - t0) * rate)
        while n < due:
            try:
                s.sendto(struct.pack("!Qd", n, time.monotonic()), to[n % len(to)])
            except OSError:
                pass
            n += 1
        time.sleep(0.0005)
    print(n)


def receiver(file):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, 33, 64 << 20)  # SO_RCVBUFFORCE
    s.bind(("0.0.0.0", 9999))
    s.settimeout(0.5)
    stop = []
    signal.signal(signal.SIGTERM, lambda *_: stop.append(1))
    with open(file, "wb") as f:
        while True:
            try:
                f.write(s.recv(16)[:16] + struct.pack("!d", time.monotonic()))
            except TimeoutError:
                if stop:
                    return


def losses(file, sent, rate):
    """Lost packets, the longest run of lost ones in seconds, the longest delay."""
    b = open(file, "rb").read()
    seen = bytearray(sent)
    slow = 0
    for i in range(0, len(b) - 23, 24):
        n, t, r = struct.unpack_from("!Qdd", b, i)
        if n < sent:
            seen[n] = 1
        slow = max(slow, r - t)
    lost, run, longest = 0, 0, 0
    for x in seen:
        run = 0 if x else run + 1
        lost += not x
        longest = max(longest, run)
    return lost, longest / rate, slow


# ---- the router ----

class Router:
    def __init__(self, program, a):
        self.dir = tempfile.mkdtemp(prefix="upgrade-")
        self.sock = f"{self.dir}/v.sock"
        n = len(a.feeds.split(","))
        conf = ["router bgp 65000", " bgp router-id 10.0.0.1", " no bgp ebgp-requires-policy", " no bgp network import-check"]
        for i in range(n + 1):
            conf += [f" neighbor 10.0.0.{11 + i} remote-as {65001 + i}", f" neighbor 10.0.0.{11 + i} timers {max(a.hold // 3, 1)} {a.hold}"]
        conf += ["exit"] + [l for l in a.config.split(";") if l]
        open(f"{self.dir}/frr.conf", "w").write("\n".join(conf) + "\n")
        self.log = open(f"{self.dir}/log", "w")
        # As a package leaves it: the same path, another file.
        os.mkdir(f"{self.dir}/bin")
        self.program = f"{self.dir}/bin/frr"
        shutil.copy(program, self.program)
        env = dict(os.environ, PATH=f"{self.dir}/bin:" + os.environ["PATH"])
        self.p = in_ns(DUT, [self.program, "-f", f"{self.dir}/frr.conf", "-s", self.sock, "-d", f"{self.dir}/state", "-r"], stdout=self.log, stderr=self.log, env=env)
        while not os.path.exists(self.sock):
            time.sleep(0.1)
        self.vtysh = os.path.join(os.path.dirname(program), "vtysh")

    def install(self, program):
        shutil.copy(program, self.program + ".new")
        os.rename(self.program + ".new", self.program)

    def run(self, c):
        return subprocess.run([self.vtysh, "-s", self.sock, "-c", c], text=True, capture_output=True).stdout

    def pids(self):
        r = {}
        for l in self.run("show modules").splitlines()[1:]:
            f = l.split()
            if len(f) > 2 and f[1] == "running":
                r[f[0]] = int(f[2])
        return r

    def memory(self):
        n = 0
        for p in sh(f"ip netns pids {DUT}").split():
            try:
                n += sum(int(l.split()[1]) for l in open(f"/proc/{p}/smaps_rollup") if l.startswith("Pss:"))
            except OSError:
                pass
        return n / 1024

    def routes(self):
        return int(sh(f"ip -n {DUT} route show proto bgp | wc -l"))


def peak(router, stop, out):
    while not stop.is_set():
        out.append(router.memory())
        stop.wait(0.2)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("programs", nargs="+")
    p.add_argument("--feeds", default="1000000,100000,100000,100000,100000")
    p.add_argument("--config", default="")
    p.add_argument("--rate", type=int, default=5000)
    p.add_argument("--hold", type=int, default=9)
    for f in ("all", "fail", "keep"):
        p.add_argument("--" + f, action="store_true")
    a = p.parse_args()
    programs = [os.path.abspath(x) for x in a.programs]
    bench = os.environ.get("BENCH") or os.path.join(os.path.dirname(programs[0]), "bgp-bench")
    clean()
    topology(len(a.feeds.split(",")))
    r = Router(programs[0], a)
    ok = True
    try:
        go, over = f"{r.dir}/go", f"{r.dir}/over"
        hook = f"touch {go}; while [ ! -e {over} ]; do sleep 0.1; done"
        b = in_ns(FEED, [bench, "--dut", "10.0.0.1:179", "--local", "10.0.0.11", "--feeds", a.feeds, "--hold", str(a.hold), "--quiet", "5", "--hook", hook, "--load-only", "1"],
                  stdout=open(f"{r.dir}/bench", "w"), stderr=subprocess.STDOUT)
        while not os.path.exists(go):
            if b.poll() is not None:
                raise SystemExit("bgp-bench has ended: " + open(f"{r.dir}/bench").read())
            time.sleep(0.2)
        want = max(int(x) for x in a.feeds.split(","))
        for _ in range(600):
            if r.routes() >= want:
                break
            time.sleep(0.5)
        print(f"{r.routes()} routes in the kernel, {r.memory():.0f} MB")
        # An address in each of 20000 of them.
        lines = sh(f"ip -n {DUT} route show proto bgp").splitlines()
        targets = f"{r.dir}/targets"
        with open(targets, "w") as f:
            for l in lines[:: max(len(lines) // 20000, 1)]:
                net = struct.unpack("!I", socket.inet_aton(l.split()[0].split("/")[0]))[0]
                f.write(socket.inet_ntoa(struct.pack("!I", net + 1)) + "\n")
        for n in programs[1:]:
            me = [sys.executable, os.path.abspath(__file__)]
            rx = in_ns(FEED, me + ["receive", f"{r.dir}/packets"])
            time.sleep(0.5)
            tx = in_ns(HOST, me + ["send", str(a.rate), targets], stdout=subprocess.PIPE, text=True)
            time.sleep(3)
            before, main_pid, mem = r.pids(), r.p.pid, []
            stop = threading.Event()
            t = threading.Thread(target=peak, args=(r, stop, mem))
            t.start()
            r.install(n)
            t0 = time.monotonic()
            u = subprocess.run([r.program, "upgrade", *(["--all"] if a.all else []), "-s", r.sock], text=True, capture_output=True)
            took = time.monotonic() - t0
            time.sleep(3)
            stop.set()
            t.join()
            tx.send_signal(signal.SIGTERM)
            for p in sh(f"ip netns pids {HOST}").split():
                os.kill(int(p), signal.SIGTERM)
            sent = int(tx.communicate()[0])
            time.sleep(1)
            for p in sh(f"ip netns pids {FEED}").split():
                try:
                    if "receive" in open(f"/proc/{p}/cmdline").read():
                        os.kill(int(p), signal.SIGTERM)
                except (FileNotFoundError, ProcessLookupError):
                    pass  # a `sleep` that has ended
            rx.wait()
            lost, longest, slow = losses(f"{r.dir}/packets", sent, a.rate)
            print(u.stdout + u.stderr, end="")
            after = r.pids()
            print(f"it took {took:.1f} s and ended with {u.returncode}; other processes: {', '.join(k for k in after if after[k] != before.get(k)) or 'none'}")
            print(f"memory: {mem[0]:.0f} MB before, at most {max(mem):.0f} MB, {mem[-1]:.0f} MB after")
            print(f"packets: {sent} sent, {lost} lost, at most {longest * 1000:.0f} ms in a row; longest delay {slow * 1000:.0f} ms")
            print(f"routes in the kernel: {r.routes()}")
            ok &= (u.returncode != 0) == a.fail and lost == 0
        open(over, "w").close()
        b.wait(60)
        said = open(f"{r.dir}/bench").read()
        print(said[said.find("  neighbour 1"):], end="")
        ok &= "session closed" not in said and "NOTIFICATION" not in said and re.search(r"hook_updates +0\b", said) is not None
    finally:
        if a.keep:
            print(f"left as it is: {r.dir}, socket {r.sock}")
        else:
            clean()
            if ok:
                shutil.rmtree(r.dir, True)
            else:
                print(f"log of the router: {r.dir}/log")
    print("passed" if ok else "FAILED")
    sys.exit(not ok)


if __name__ == "__main__":
    if sys.argv[1:2] == ["send"]:
        sender(int(sys.argv[2]), sys.argv[3])
    elif sys.argv[1:2] == ["receive"]:
        receiver(sys.argv[2])
    else:
        main()
