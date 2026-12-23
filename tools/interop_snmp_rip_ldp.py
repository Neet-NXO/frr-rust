#!/usr/bin/env python3
"""RIPv2-MIB and MPLS-LDP-STD-MIB of a router between two of FRR: what
snmpwalk shows, and LDP's notifications, must be the same as when it is FRR too.

    interop_snmp_rip_ldp.py

Needs snmpd, snmptrapd, and FRR with --enable-snmp=agentx in FRR_PREFIX.
Differences that are meant are listed in OK.

    r2 --eth2-- r1 --eth3-- r3
"""
import re
import socket
import sys
from interop import *

ROOTS = {"rip": "1.3.6.1.2.1.23", "ldp": "1.3.6.1.2.1.10.166.4"}
# What two runs of the same program do not agree on: times and counts of events.
# The time left is in seconds with FRR, against the MIB.
VOLATILE = r"""rip\.(1\.1\.0|2\.1\.[24]|4\.1\.3)
ldp\.(1\.2\.1\.0|1\.3\.3\.1\.[15]|1\.3\.5\.1\.1\.2)""".split()
# Where FRR is wrong, or cannot say.
OK = {
    r"rip\.1\.2\.0": "FRR does not count each of the requests",
    r"rip\.[23]\.1\.\d+\.127\.0\.0\.1": "only interfaces with RIP",
    r"rip\.2\.1\.5": "FRR says invalid(2)",
    r"rip\.3\.1\.8": "FRR says invalid(2)",
    r"rip\.3\.1\.3": "FRR's number of no authentication is not in the MIB",
    r"rip\.4\.1": "a domain has two octets in the index",
    r"ldp\.1\.2\.3\.1\.(17|18|19)": "FRR has a targeted peer: itself",
    r"ldp\.1\.2\.3\.1\.23": "FRR says createAndGo(4)",
    r"ldp\.1\.2\.3\.1\.10": "FRR says 0, which stands for the default",
}


def conf(i):
    c = f"hostname r{i}\n"
    nets = {1: ["eth2", "eth3"], 2: ["eth1"], 3: ["eth1"]}[i]
    c += "".join(f"interface {d}\n ip rip authentication mode text\n ip rip authentication string geheim\nexit\n" for d in nets if d == "eth3" or i == 3)
    c += f"router rip\n network 10.0.0.0/8\n network lo\n timers basic 5 30 20\nexit\n"
    c += f"mpls ldp\n router-id {i}.{i}.{i}.{i}\n address-family ipv4\n  discovery transport-address {i}.{i}.{i}.{i}\n"
    c += "".join(f"  interface {d}\n  exit\n" for d in nets) + " exit-address-family\nexit\n"
    return c + ("agentx\n" if i == 1 else "")


def snmp(x):
    """An agent for this router."""
    d = x.dir
    open(f"{d}/snmpd.conf", "w").write(f"master agentx\nagentXSocket {d}/agentx/master\nagentXPerms 0777 0777\nrocommunity public 127.0.0.1\n"
                                       "agentaddress udp:127.0.0.1:161\ntrap2sink 127.0.0.1:162 public\n")
    open(f"{d}/snmptrapd.conf", "w").write("disableAuthorization yes\n")
    os.makedirs(f"{d}/agentx")
    os.makedirs("/var/agentx", exist_ok=True)
    x.before, x.args = f"mount --bind {d}/agentx /var/agentx", "-M snmp"
    env = {**os.environ, "SNMP_PERSISTENT_DIR": f"{d}/snmp"}
    for c in (f"snmpd -f -Lf {d}/snmpd.log -C -c {d}/snmpd.conf", f"snmptrapd -f -Lf {d}/traps -On -Oe -Ox -F '%v\\n' -C -c {d}/snmptrapd.conf 127.0.0.1:162"):
        x.procs.append(subprocess.Popen(f"exec ip netns exec {x.name} {c}", shell=True, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))


def agentx(x):
    """vtysh of FRR forgets ldpd for this command."""
    s = socket.socket(socket.AF_UNIX)
    s.connect(f"/var/run/frr/{x.name}/ldpd.vty")
    for c in ("enable", "configure terminal file-lock", "agentx", "end"):
        s.sendall(c.encode() + b"\0")
        got = b""
        while len(got) < 4 or got[-4:-1] != b"\0\0\0":
            got += s.recv(1000)
        if got[-1] or got[:-4]:
            print(f"ldpd: {c}: {got}")


def walk(x):
    out = {}
    for name, root in ROOTS.items():
        for l in sh(f"ip netns exec {x.name} snmpbulkwalk -v2c -c public -On -Oe -Ox 127.0.0.1 {root}", check=False).replace("\n ", " ").splitlines():
            m = re.match(rf"\.{re.escape(root)}\.([\d.]+) = (.*)", l)
            if m:
                out[f"{name}.{m[1]}"] = m[2].strip()
    return out


def traps(x):
    """Without the time, and the final 0 that FRR adds to the index."""
    out = []
    for l in open(f"{x.dir}/traps").read().replace("\n ", " ").splitlines():
        if f"OID: .{ROOTS['ldp']}." in l:
            l = l[l.index("OID: ") + 5:].replace(f".{ROOTS['ldp']}.", "ldp.")
            l = re.sub(r"(ldp\.1\.3\.\d\.1\.\d(?:\.\d+){13})\.0 ", r"\1 ", l)
            out.append(re.sub(r"\s+", " ", l).strip())
    return out


def run(kind):
    ours = kind == "ours"
    t = kind[0]
    r = {i: Router(f"{t}{i}", ours and i == 1, ["ripd", "ldpd"]) for i in (1, 2, 3)}
    for i in (2, 3):
        link(r[1], f"eth{i}", r[i], "eth1")
        r[1].addr(f"eth{i}", f"10.0.{i}.1/24")
        r[i].addr("eth1", f"10.0.{i}.{i}/24")
    for i, x in r.items():
        x.addr("lo", f"{i}.{i}.{i}.{i}/32")
    snmp(r[1])
    start(*((r[i], conf(i)) for i in r))
    if not ours:
        agentx(r[1])
    up = lambda w: sum(bool(re.match(r"ldp\.1\.3\.3\.1\.2\.", k)) and v.endswith(" 5") for k, v in w.items()) == 2
    try:
        r[1].wait(lambda: up(walk(r[1])), 90, "sessions")
    except RuntimeError as e:
        print(e, open(f"{r[1].dir}/log").read()[-2000:])
    time.sleep(8)
    w = walk(r[1])
    before = traps(r[1])
    # One neighbour goes away.
    r[2].stop()
    time.sleep(5)
    open(f"{RUN}/{kind}.snmp", "w").write("\n".join([f"{k} = {v}" for k, v in w.items()] + ["", *traps(r[1])]) + "\n")
    if not ours:
        # The network instead of our address in the index.
        w = {re.sub(r"^(rip\.[23]\.1\.\d+\.10\.0\.\d)\.0$", r"\1.1", k): re.sub(r"^(IpAddress: 10\.0\.\d)\.0$", r"\1.1", v) for k, v in w.items()}
    return w, sorted(set(before)), sorted(set(traps(r[1])[len(before):]))


got = {}
ts = [threading.Thread(target=lambda k=k: got.update({k: run(k)})) for k in ("frr", "ours")]
[t.start() for t in ts]
[t.join() for t in ts]
cleanup()
if len(got) < 2:
    sys.exit(1)
(want, w1, w2), (have, h1, h2) = got["frr"], got["ours"]
print(f"{len(want)} objects of FRR, {len(have)} of ours")
key = lambda k: [int(x) if x.isdigit() else x for x in k.split(".")]
bad, meant = 0, {}
for k in sorted(want.keys() | have.keys(), key=key):
    a, b = want.get(k), have.get(k)
    if a == b or a and b and any(re.match(v + r"(\.|$)", k) for v in VOLATILE) and a.split(":")[0] == b.split(":")[0]:
        continue
    why = next((t for p, t in OK.items() if re.match(p + r"(\.|$)", k)), None)
    if why:
        meant[why] = meant.get(why, 0) + 1
        continue
    bad += 1
    print(f"  {k}: FRR {a}, ours {b}")
for name, a, b in (("start", w1, h1), ("loss of a neighbour", w2, h2)):
    print(f"  {len(a)} notifications at {name}")
    for t in sorted(set(a) ^ set(b)):
        print(f"  notification at {name}, only {'FRR' if t in a else 'ours'}: {t}")
        bad += 1
for w, n in meant.items():
    print(f"  as intended, {n} times: {w}")
print(f"{bad} differences")
sys.exit(bad > 0 or not want or not have)
