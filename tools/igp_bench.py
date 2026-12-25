#!/usr/bin/env python3
"""CPU time, memory and speed of OSPF or IS-IS with a large network.

    igp_bench.py ospf|isis frr|rust [SIDE] [PREFIXES]

A single neighbour, played by this script, floods a grid of SIDE x SIDE routers
with one more prefix each, and PREFIXES external ones. Then a link in the grid
changes 20 times, once a second. Needs root; see interop.py for FRR_PREFIX and BIN.

Results of 2026-12-24, two runs each, the process of the protocol alone:

                               ospfd 10.7.1  OSPF        isisd 10.7.1  IS-IS
    CPU to take it in (s)      0.17-0.18     0.05-0.06   1.8-2.5       0.07-0.09
    CPU per change (ms)        91-100        31-32       263-344       54-58
    memory (MB)                41            14          560           28
    peak memory (MB)           64            29          576           52
    until the routes are there  *            0.3 s       12.3-12.9 s   0.9 s

* Not comparable: with this neighbour ospfd waits 5 s before it repeats a request.
isisd acknowledges LSPs every 2 s only, and the neighbour has 200 on the way at most.
"""
import ctypes, multiprocessing, os, re, select, socket, struct, sys, time
from interop import *
import interop

if "BIN" not in os.environ:
    interop.BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "../target/release")

SIDE, EXTRA = 50, 20000
if __name__ == "__main__":
    PROTO, WHO = sys.argv[1:3]
    SIDE = int((sys.argv[3:4] or [SIDE])[0])
    EXTRA = int((sys.argv[4:5] or [EXTRA])[0])
CHANGES = 20
N = SIDE * SIDE
total = lambda: N + 2 * SIDE * (SIDE - 1) + EXTRA  # Prefixes.
rid = lambda n: 0x0a800000 + n + 1  # 10.128.0.1 and up
host = lambda n: rid(n)
extra = lambda k: 0x14000000 + (k << 8)  # 20.0.0.0/24 and up


def net(a, b):
    """The /30 of a link, and the address of `a` there."""
    lo, right = min(a, b), abs(a - b) == 1
    base = 0x1e000000 + (lo * 2 + right) * 4
    return base, base + (1 if a == lo else 2)


def around(n):
    y, x = divmod(n, SIDE)
    return [y2 * SIDE + x2 for y2, x2 in ((y - 1, x), (y, x - 1), (y, x + 1), (y + 1, x)) if 0 <= y2 < SIDE and 0 <= x2 < SIDE]


def metric(a, b, change=0):
    # Not all the same, so that not all ways are equal.
    m = 10 + (min(a, b) * 7 + max(a, b)) % 5
    mid = N // 2 + SIDE // 2
    return m + 50 * (change % 2) if {a, b} == {mid, mid + 1} else m


def fletcher(d, at):
    """The checksum of ISO 8473 for `d`, whose two bytes at `at` are 0."""
    c0 = sum(d) % 255
    n = len(d)
    c1 = sum((n - i) * b for i, b in enumerate(d)) % 255
    x = ((n - at - 1) * c0 - c1) % 255 or 255
    y = (510 - c0 - x) % 255 or 255
    return bytes([x, y])


class Ospf:
    DUT = socket.inet_aton("1.1.1.1")

    def __init__(self, ns):
        self.s = socket.socket(socket.AF_INET, socket.SOCK_RAW, 89)
        self.s.setsockopt(socket.SOL_SOCKET, 33, 1 << 26)  # SO_RCVBUFFORCE
        self.s.setsockopt(socket.SOL_SOCKET, 32, 1 << 26)
        me = socket.inet_aton("10.0.0.2")
        self.s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, socket.inet_aton("224.0.0.5") + me)
        self.s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, me)
        self.s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 0)
        self.db = {}
        for n in range(N):
            self.add(self.router(n, 0))
        for k in range(EXTRA):
            self.add(self.lsa(5, extra(k), rid(k % N), struct.pack(">IIII", 0xffffff00, 0x80000014, 0, 0)))
        self.state, self.dd, self.heads = "down", 1000, list(self.db)
        self.sent, self.more = 0, True

    def add(self, l):
        self.db[l[3], l[4:8], l[8:12]] = l

    def lsa(self, t, id, adv, body, seq=0):
        l = struct.pack(">HBBIIIHH", 1, 2, t, id, adv, 0x80000001 + seq & 0xffffffff, 0, 20 + len(body)) + body
        return l[:16] + fletcher(l[2:], 14) + l[18:]

    def router(self, n, change):
        ls = []
        for m in around(n):
            base, a = net(n, m)
            ls += [(rid(m), a, 1, metric(n, m, change)), (base, 0xfffffffc, 3, metric(n, m, change))]
        if n == 0:
            ls += [(0x01010101, 0x0a000002, 1, 10), (0x0a000000, 0xffffff00, 3, 10)]
        ls.append((host(n), 0xffffffff, 3, 0))
        return self.lsa(1, rid(n), rid(n), struct.pack(">BBH", 2, 0, len(ls)) + b"".join(struct.pack(">IIBBH", i, d, t, 0, c) for i, d, t, c in ls), change)

    def send(self, t, body, to="224.0.0.5"):
        p = struct.pack(">BBHIIHH8x", 2, t, 24 + len(body), rid(0), 0, 0, 0) + body
        q = p + b"\0" * (len(p) % 2)
        c = sum(struct.unpack(f">{len(q) // 2}H", q))
        while c >> 16:
            c = (c & 0xffff) + (c >> 16)
        self.s.sendto(p[:12] + struct.pack(">H", ~c & 0xffff) + p[14:], (to, 0))

    def hello(self):
        self.send(1, struct.pack(">IHBBIII", 0xffffff00, 1, 2, 1, 10, 0, 0) + (self.DUT if self.state != "down" else b""))
        if self.state == "exstart":
            self.dbd()

    def dbd(self):
        if self.state == "exstart":
            return self.send(2, struct.pack(">HBBI", 1500, 2, 7, self.dd))
        part = self.heads[self.sent:self.sent + 70]
        self.more = self.sent + 70 < len(self.heads)
        self.send(2, struct.pack(">HBBI", 1500, 2, 1 | 2 * self.more, self.dd) + b"".join(self.db[k][:20] for k in part))

    def update(self, lsas):
        out, size = [], 0
        for l in lsas + [None]:
            if l is None or size + len(l) > 1440:
                if out:
                    self.send(4, struct.pack(">I", len(out)) + b"".join(out))
                out, size = [], 0
            if l is not None:
                out.append(l)
                size += len(l)

    def receive(self):
        p = self.s.recv(65535)
        p = p[(p[0] & 15) * 4:]
        if p[4:8] != self.DUT:
            return
        t, b = p[1], p[24:]
        if t == 1 and self.state == "down":
            self.state = "exstart"
            self.hello()
        elif t == 2 and self.state in ("exstart", "exchange"):
            seq, flags = struct.unpack(">I", b[4:8])[0], b[3]
            if flags & 1 or seq != self.dd:
                return
            if self.state == "exchange":
                self.sent += 70
                if not self.more and not flags & 2:
                    self.state = "full"
                    return
            self.state = "exchange"
            self.dd += 1
            self.dbd()
        elif t == 3:
            self.update([l for i in range(0, len(b), 12) if (l := self.db.get((b[i + 3], b[i + 4:i + 8], b[i + 8:i + 12])))])
        elif t == 4:
            at, heads = 4, b""
            for _ in range(struct.unpack(">I", b[:4])[0]):
                heads += b[at:at + 20]
                at += struct.unpack(">H", b[at + 18:at + 20])[0]
            self.send(5, heads)

    def change(self, k):
        mid = N // 2 + SIDE // 2
        self.update([self.router(mid, k), self.router(mid + 1, k)])

    def tick(self):
        pass


class Isis:
    def __init__(self, ns):
        self.s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(4))  # ETH_P_802_2
        self.s.setsockopt(socket.SOL_SOCKET, 33, 1 << 26)
        self.s.setsockopt(socket.SOL_SOCKET, 32, 1 << 26)
        self.s.bind(("eth1", 4))
        self.s.setsockopt(263, 1, struct.pack("iHH8s", socket.if_nametoindex("eth1"), 2, 0, b""))  # PACKET_MR_ALLMULTI
        self.mac = self.s.getsockname()[4]
        self.db = {}
        for n in range(N):
            for l in self.lsps(n, 0):
                self.db[l[12:20]] = l
        self.state, self.waits = 2, {}
        self.dut = None

    sys = staticmethod(lambda n: struct.pack(">HI", 1, n + 1))

    def lsps(self, n, change):
        tlv = lambda t, v: bytes([t, len(v)]) + v
        reach = lambda s, m: s + b"\0" + struct.pack(">I", m)[1:] + b"\0"
        nets = [(host(n), 32, 0)]
        first = tlv(1, b"\x03\x49\0\1") + tlv(129, b"\xcc") + tlv(132, struct.pack(">I", host(n))) + tlv(137, b"g%d" % n)
        for m in around(n):
            first += tlv(22, reach(self.sys(m), metric(n, m, change)))
            nets.append((net(n, m)[0], 30, metric(n, m, change)))
        if n == 0:
            first += tlv(22, reach(bytes.fromhex("000000000001"), 10))
            nets.append((0x0a000000, 24, 10))
        nets += [(extra(k), 24, 20) for k in range(n, EXTRA, N)]
        frags, cur = [], first
        for i in range(0, len(nets), 28):
            v = b"".join(struct.pack(">IB", m, l) + struct.pack(">I", a)[:(l + 7) // 8] for a, l, m in nets[i:i + 28])
            if len(cur) + len(v) > 1400:
                frags.append(cur)
                cur = b""
            cur += tlv(135, v)
        out = []
        for f, body in enumerate(frags + [cur]):
            id = self.sys(n) + bytes([0, f])
            p = id + struct.pack(">I", 1 + change) + b"\0\0\x03" + body
            p = p[:12] + fletcher(p, 12) + p[14:]
            out.append(b"\x83\x1b\x01\0\x14\x01\0\0" + struct.pack(">HH", 27 + len(body), 1200) + p)
        return out

    def send(self, p):
        self.s.send(bytes.fromhex("09002b000005") + self.mac + struct.pack(">H", len(p) + 3) + b"\xfe\xfe\x03" + p)

    def hello(self):
        three = bytes([self.state]) + struct.pack(">I", 1) + (self.dut or b"")
        t = b"\xf0" + bytes([len(three)]) + three + b"\x01\x04\x03\x49\0\1\x81\x01\xcc\x84\x04" + socket.inet_aton("10.0.0.2")
        self.send(b"\x83\x14\x01\0\x11\x01\0\0\x02" + self.sys(0) + struct.pack(">HHB", 10, 20 + len(t), 1) + t)

    def receive(self):
        p = self.s.recv(65535)
        if p[6:12] == self.mac or p[14:17] != b"\xfe\xfe\x03":
            return
        p = p[17:]
        t = p[4] & 31
        if t == 17:
            at, circuit, st = 20, None, 2
            while at + 2 <= len(p):
                if p[at] == 240:
                    st, circuit = p[at + 2], p[at + 3:at + 7]
                at += 2 + p[at + 1]
            self.dut = p[9:15] + circuit
            if self.state == 2:
                self.state = 1
                self.hello()
            elif st in (0, 1) and self.state == 1:
                self.state = 0
                self.hello()
                self.waits = {k: 0 for k in self.db}
                self.tick()
        elif t in (25, 27):  # CSNP, PSNP
            at = 33 if t == 25 else 17
            while at + 2 <= len(p):
                if p[at] == 9:
                    for i in range(at + 2, at + 2 + p[at + 1], 16):
                        k = p[i + 2:i + 10]
                        if k in self.waits and p[i + 10:i + 14] >= self.db[k][20:24]:
                            del self.waits[k]
                at += 2 + p[at + 1]
        elif t == 20:
            e = p[10:12] + p[12:20] + p[20:24] + p[24:26]
            self.send(b"\x83\x11\x01\0\x1b\x01\0\0" + struct.pack(">H", 17 + 18) + self.sys(0) + b"\0\x09\x10" + e)

    def tick(self):
        """At most 200 at a time are on the way."""
        now, sent = time.time(), 0
        for k, t in list(self.waits.items())[:200]:
            if now - t > 5:
                self.send(self.db[k])
                self.waits[k] = now

    def change(self, k):
        mid = N // 2 + SIDE // 2
        for n in (mid, mid + 1):
            l = self.lsps(n, k)[0]
            self.db[l[12:20]] = l
            self.waits[l[12:20]] = 0


def feeder(proto, ns, go, changes):
    fd = os.open(f"/run/netns/{ns}", os.O_RDONLY)
    assert ctypes.CDLL(None).setns(fd, 0x40000000) == 0
    f = {"ospf": Ospf, "isis": Isis}[proto](ns)
    go.set()
    last = done = 0
    while True:
        if select.select([f.s], [], [], 0.02)[0]:
            f.receive()
        f.tick()
        if time.time() - last > 1:
            last = time.time()
            f.hello()
        if done != changes.value:
            done = changes.value
            f.change(done)


def usage(pid):
    """CPU time in seconds; memory of its own and the peak in MB."""
    cpu = sum(int(open(f"/proc/{pid}/task/{t}/schedstat").read().split()[0]) for t in os.listdir(f"/proc/{pid}/task")) / 1e9
    m = dict(re.findall(r"(\w+):\s+(\d+)", open(f"/proc/{pid}/status").read()))
    return cpu, int(m["RssAnon"]) / 1024, int(m["VmHWM"]) / 1024


def main():
    name, daemon = {"ospf": ("ospfd", "ospf"), "isis": ("isisd", "isis")}[PROTO]
    d, x = Router("b1", WHO == "rust", [name]), Router("b2", True, [])
    link(d, "eth2", x, "eth1")
    d.addr("eth2", "10.0.0.1/24"), d.addr("lo", "1.1.1.1/32"), x.addr("eth1", "10.0.0.2/24")
    if PROTO == "ospf":
        c = "interface lo\n ip ospf area 0\nexit\ninterface eth2\n ip ospf area 0\n ip ospf network point-to-point\n ip ospf hello-interval 1\n ip ospf dead-interval 10\nexit\nrouter ospf\n ospf router-id 1.1.1.1\n timers throttle spf 50 50 50\nexit\n"
    else:
        c = "interface lo\n ip router isis A\nexit\ninterface eth2\n ip router isis A\n isis network point-to-point\n isis hello-interval 1\n isis hello-multiplier 10\nexit\nrouter isis A\n net 49.0001.0000.0000.0001.00\n is-type level-2-only\n lsp-gen-interval 1\n spf-interval 1\nexit\n"
    d.start("hostname r1\n" + c)
    # Else its own router LSA waits for MinLSInterval.
    time.sleep(10)
    ps = [l.split(None, 1) for l in sh(f"ps -eo pid,args").splitlines()]
    inside = set(sh("ip netns pids b1").split())
    pid = [p for p, a in ps if p in inside and (re.search(rf"\b{daemon}\b", a) if d.ours else name in a.split()[0])]
    assert len(pid) == 1, [a for p, a in ps if p in inside]
    pid = pid[0]
    zebra = [p for p, a in ps if p in inside and "zebra" in a][0]
    idle = usage(pid)
    go, changes = multiprocessing.Event(), multiprocessing.Value("i", 0)
    f = multiprocessing.Process(target=feeder, args=(PROTO, "b2", go, changes), daemon=True)
    f.start()
    go.wait()
    t0 = time.time()
    count = lambda: int(re.search(r"Prefixes:\s+(\d+)", sh("ip netns exec b1 cat /proc/net/fib_triestat"))[1])
    d.wait(lambda: count() >= total(), 300, f"{total()} routes")
    took = time.time() - t0
    time.sleep(3)
    full, z = usage(pid), usage(zebra)
    for _ in range(CHANGES):
        changes.value += 1
        time.sleep(1.3)  # Not before MinLSArrival.
    time.sleep(1)
    after = usage(pid)
    print(json.dumps({"proto": PROTO, "who": WHO, "routers": N, "routes": count(), "seconds": round(took, 2), "cpu": round(full[0] - idle[0], 3), "idle MB": round(idle[1], 1),
                      "MB": round(full[1], 1), "peak MB": round(after[2], 1), "ms per change": round((after[0] - full[0]) / CHANGES * 1000, 1), "zebra cpu": round(z[0], 3), "zebra MB": round(z[1], 1)}), flush=True)
    f.terminate()


if __name__ == "__main__":
    main()
