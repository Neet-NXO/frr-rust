#!/usr/bin/env python3
"""OSPF-MIB, OSPFV3-MIB and ISIS-MIB of one router among those of FRR: what
snmpwalk shows, and the notifications, must be the same as when it is FRR too.

    interop_snmp.py

Needs snmpd, snmptrapd, a kernel with IPv6 (see vm.sh), and FRR with
--enable-snmp=agentx in FRR_PREFIX. Differences that are meant are listed in OK.

    r2 --+--lan-- r1 --p2p, area 1-- r4     (virtual link r1-r4)
    r3 --'        `--- d2, stub area 2
"""
import re
import sys
from interop import *

ROOTS = {"ospf": "1.3.6.1.2.1.14", "isis": "1.3.6.1.2.1.138", "ospf6": "1.3.6.1.2.1.191"}
# What two runs of the same program do not agree on: times, counts of events, and
# LSAs with their sequence numbers.
VOLATILE = r"""ospf\.(1\.(7|9|10)\.0|2\.1\.[47]|4\.1\.[5678]|7\.1\.15|9\.1\.8|10\.1\.[78]|11\.1\.[67]|12\.1\.[4567])
isis\.(1\.5\.1\.1\.(9|12)|1\.3\.2\.1\.12|1\.5\.2\.1\.(2|10)|1\.6\.1\.1\.(9|11))
ospf6\.(1\.1\.(7|8|9)\.0|1\.2\.1\.[367]|1\.3\.1\.[4567]|1\.4\.1\.[5678]|1\.5\.1\.[6789]|1\.7\.1\.(15|20)|1\.9\.1\.(9|10))""".split()
# Where FRR is wrong, or cannot say.
OK = {
    r"isis\.1\.1\.1\.12": "a bit string must begin on the left",
    r"isis\.1\.1\.6\.1": "FRR's index of router names is mistaken",
    r"isis\.1\.3\.2\.1\.1[34]": "FRR does not show the three-way handshake",
    r"isis\.1\.4\.1\.1\.[57]": "other numbers of circuits",
    r"isis\.1\.4\.1\.1\.10": "hellos of designated routers are more frequent",
    r"isis\.1\.4\.1\.1\.1[12]": "FRR has the interval of SPF for that of LSPs",
    r"isis\.1\.6\.1\.1\.[458]": "FRR does not know MAC address, type and use on some circuits",
    r"isis\.1\.6\.3\.1\.\d\.\d+\.\d+\.3": "global IPv6 addresses",
    r"ospf\.5\.1\.3": "FRR shows no mask",
    r"ospf\.7\.1\.4": "FRR shows the type of the device",
    r"ospf\.8\.1": "FRR's index of metrics is mistaken",
    r"ospf\.(11|14)\.1": "FRR leaves the table empty",
    r"ospf6\.1\.1\.13": "FRR's value is not in the MIB",
    r"ospf6\.1\.7\.1\.4": "FRR does not know the type of loopbacks",
}


def conf(i):
    c = f"hostname r{i}\n"
    for d, area in {1: [("eth0", 0), ("eth4", 1), ("d2", 2)], 4: [("eth1", 1)]}.get(i, [("eth0", 0)]) + [("lo", 0)]:
        c += f"interface {d}\n ip ospf area {area}\n ipv6 ospf6 area {area}\n ip router isis A\n ipv6 router isis A\n"
        if d != "lo":
            c += " ip ospf hello-interval 1\n ip ospf dead-interval 4\n ipv6 ospf6 hello-interval 1\n ipv6 ospf6 dead-interval 4\n isis hello-interval 1\n"
        if d in ("eth4", "eth1"):
            c += " ip ospf network point-to-point\n ipv6 ospf6 network point-to-point\n isis network point-to-point\n isis metric 20\n"
        if d == "eth0":
            p = {1: 9, 2: 5, 3: 0}[i]
            c += f" ip ospf priority {p}\n ipv6 ospf6 priority {p}\n isis priority {60 + p}\n"
        c += "exit\n"
    if i < 3:
        c += f"ip route 172.16.{i}.0/24 blackhole\nipv6 route 2001:db8:e{i}::/48 blackhole\n"
    stub = " area 2 stub\n" if i == 1 else ""
    c += f"router ospf\n ospf router-id {i}.{i}.{i}.{i}\n redistribute static\n{stub}"
    if i in (1, 4):
        c += f" area 1 virtual-link {5 - i}.{5 - i}.{5 - i}.{5 - i} hello-interval 1 dead-interval 4\n area 1 range 10.1.0.0/16\n"
    c += f"exit\nrouter ospf6\n ospf6 router-id {i}.{i}.{i}.{i}\n redistribute static\n{stub}exit\n"
    c += f"router isis A\n net 49.0001.0000.0000.000{i}.00\n lsp-gen-interval 1\n" + (" is-type level-1\n" if i == 3 else "") + "exit\n"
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


def walk(x):
    out = {}
    for name, root in ROOTS.items():
        for l in sh(f"ip netns exec {x.name} snmpbulkwalk -v2c -c public -On -Oe -Ox 127.0.0.1 {root}", check=False).replace("\n ", " ").splitlines():
            m = re.match(rf"\.{re.escape(root)}\.([\d.]+) = (.*)", l)
            if m:
                out[f"{name}.{m[1]}"] = m[2].strip()
    return out


def tidy(w):
    """Numbers that depend on the order of events become others, and LSAs of others go."""
    out = {}
    adj = {k[15:]: v for k, v in w.items() if k.startswith("isis.1.6.1.1.6.")}
    same = {k: n for n, k in enumerate(sorted(adj, key=lambda k: (adj[k], w[f"isis.1.6.1.1.5.{k}"], k)), 1)}
    dead = {k.split(".", 4)[4] for k, v in w.items() if re.match(r"ospf\.4\.1\.6\.", k) and v.endswith((": 3600", ": 4110"))}
    for k, v in w.items():
        if m := re.match(r"(isis\.1\.(?:3\.2|4\.1|5\.2)\.1\.\d+)\.(\d+)(.*)", k):
            k = f"{m[1]}.{w['isis.1.3.2.1.2.' + m[2]][9:]}{m[3]}"
        elif m := re.match(r"(isis\.1\.6\.\d\.1\.\d+)\.(\d+\.\d+)(.*)", k):
            k = f"{m[1]}.{same[m[2]]}.0{m[3]}"
        elif re.match(r"ospf\.4\.1\.", k) and (k.split(".", 4)[4] in dead or not k.endswith(".1.1.1.1")):
            continue
        elif re.match(r"ospf6\.1\.4\.1\.\d+\.\d+\.8195\.", k):
            continue
        out[k] = v
    return out


def traps(x):
    """Without the time."""
    text = open(f"{x.dir}/traps").read().replace("\n ", " ")
    out = []
    for l in text.splitlines():
        for name, root in ROOTS.items():
            if f"OID: .{root}." in l:
                l = l[l.index("OID: ") + 5:]
                for n, r in ROOTS.items():
                    l = l.replace(f".{r}.", f"{n}.")
                l = re.sub(r"\s+", " ", l)
                # FRR gives the levels of the circuit.
                out.append(re.sub(r"(^isis.0.17 isis.1.10.1.1.0 = INTEGER:) \d", r"\1 3", l))
    return out


def run(kind):
    ours = kind == "ours"
    tag = kind[0]
    r = {i: Router(f"{tag}{i}", ours and i == 1, ["ospfd", "ospf6d", "isisd"]) for i in range(1, 5)}
    lan(f"{tag}sw", (r[1], "eth0"), (r[2], "eth0"), (r[3], "eth0"))
    link(r[1], "eth4", r[4], "eth1")
    sh(f"ip -n {r[1].name} link add d2 type dummy; ip -n {r[1].name} link set d2 up")
    r[1].addr("d2", "10.2.0.1/24", "2001:db8:2::1/64")
    r[1].addr("eth4", "10.1.4.1/24", "2001:db8:14::1/64")
    r[4].addr("eth1", "10.1.4.4/24", "2001:db8:14::4/64")
    for i, x in r.items():
        x.addr("lo", f"{i}.{i}.{i}.{i}/32", f"2001:db8:ffff::{i}/128")
        if i < 4:
            x.addr("eth0", f"10.0.0.{i}/24", f"2001:db8::{i}/64")
    snmp(r[1])
    start(*((r[i], conf(i)) for i in r))
    since, seen, end = time.time(), None, time.time() + 90
    while time.time() < end and (time.time() - since < 15 or not seen):
        time.sleep(1)
        w = walk(r[1])
        now = (w.keys(), [w[k] for k in w if re.match(r"ospf\.10\.1\.6|ospf6\.1\.9\.1\.8|isis\.1\.6\.1\.1\.2", k)])
        if now != seen or len(now[1]) < 9:
            since, seen = time.time(), now
    before = traps(r[1])
    # One neighbour goes away.
    r[2].stop()
    time.sleep(12)
    out = walk(r[1]), sorted(set(before)), sorted(set(traps(r[1])[len(before):]))
    if os.environ.get("LOGS"):
        print(kind, open(f"{r[1].dir}/log").read()[-3000:])
    open(f"{RUN}/{kind}.snmp", "w").write("\n".join([f"{k} = {v}" for k, v in w.items()] + ["", *traps(r[1])]) + "\n")
    return w, *out[1:]


got = {}
ts = [threading.Thread(target=lambda k=k: got.update({k: run(k)})) for k in ("frr", "ours")]
[t.start() for t in ts]
[t.join() for t in ts]
cleanup()
if len(got) < 2:
    sys.exit(1)
(want, w1, w2), (have, h1, h2) = got["frr"], got["ours"]
want, have = tidy(want), tidy(have)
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
    # FRR leaves out what is about virtual links.
    about = lambda s: {t for t in s if not t.startswith(("ospf.16.2.1 ", "ospf.16.2.3 "))}
    for t in sorted(about(a) ^ about(b)):
        print(f"  notification at {name}, only {'FRR' if t in a else 'ours'}: {t}")
        bad += 1
for w, n in meant.items():
    print(f"  as intended, {n} times: {w}")
print(f"{bad} differences")
sys.exit(bad > 0)
