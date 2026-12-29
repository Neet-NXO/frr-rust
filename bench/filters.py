#!/usr/bin/env python3
"""What filters cost: frr-rust against the packages of FRR.

    filters.py [--runs N] [--out FILE] [frr] [rust] [WORKLOAD] ...
    filters.py --table FILE    the results, as in README.md

Four neighbours announce 100,000 routes each, as in compare.py, which has the requirements and
says what is measured. The workloads differ only in what the routes have to get through. In
nearly all of them nearly every route goes through all rules and is accepted by the last one,
so that the difference to `none` is the cost of the rules: for each path in the last column, in
microseconds of CPU time. The workloads with `out` send the 100,000 best routes to a fifth
neighbour through its outbound filter.
"""
import argparse, datetime, json, os, random, sys

import compare
from compare import Feed, bgp_net, neighbours, sh, until

PATHS = 400000
WORKLOADS = {}


def workload(name):
    def add(f):
        WORKLOADS[name] = f
    return add


def nets(n, seed):
    """Prefixes of the kind that the routes have, all different."""
    r, s = random.Random(seed), set()
    while len(s) < n:
        l = r.choice([16, 20, 22, 22, 23, 24, 24, 24, 24])
        a = r.randrange(1, 223) << 24 | r.getrandbits(24)
        a &= -1 << (32 - l)
        if a >> 24 not in (10, 127):
            s.add((a, l))
    return ["%d.%d.%d.%d/%d" % (a >> 24, a >> 16 & 255, a >> 8 & 255, a & 255, l) for a, l in sorted(s)]


def prefix_list(name, rules, last="permit any"):
    return "".join(f"ip prefix-list {name} seq {5 * i + 5} {x}\n" for i, x in enumerate([*rules, *([last] if last else [])]))


def through(rm):
    return neighbours(4, family="  neighbor X route-map IN in\n") + rm


def entries(matches):
    """A route map with an entry for each, and one for the others."""
    return "".join(f"route-map IN permit {10 * i + 10}\n match {m}\n set local-preference {200 + i % 100}\nexit\n" for i, m in enumerate(matches)) + "route-map IN permit 65000\nexit\n"


@workload("none")
def none():
    return neighbours(4)


def of_prefixes(n):
    return lambda: prefix_list("P", [f"deny {p}" for p in nets(n, 1)]) + neighbours(4, family="  neighbor X prefix-list P in\n")


for n in (10, 100, 1000, 10000):
    workload(f"prefix-list-{n}")(of_prefixes(n))


def of_entries(n):
    """A route map in which each entry has a prefix list of its own with 10 rules, as for customers."""
    p = nets(10 * n, 2)
    random.Random(3).shuffle(p)
    return "".join(prefix_list(f"P{i}", [f"permit {x} le 24" for x in p[10 * i:10 * i + 10]], None) for i in range(n)) + entries(f"ip address prefix-list P{i}" for i in range(n))


for n in (10, 100, 1000):
    workload(f"route-map-{n}")(lambda n=n: through(of_entries(n)))


@workload("as-path-100")
def as_path():
    """A list with 100 AS numbers that are not wanted anywhere in the path."""
    return "".join(f"bgp as-path access-list A seq {5 * i + 5} deny _{200000 + i}_\n" for i in range(100)) + "bgp as-path access-list A seq 9999 permit .*\n" + neighbours(4, family="  neighbor X filter-list A in\n")


@workload("as-path-origins-100")
def origins():
    """The AS numbers that a customer may announce, 100 rules with 5 each as bgpq4 makes them. Most routes are denied."""
    r = random.Random(4)
    rule = lambda: "|".join(str(r.randrange(1000, 76000)) for _ in range(5))
    return "".join(f"bgp as-path access-list A seq {5 * i + 5} permit ^[0-9]+(_[0-9]+)*_({rule()})$\n" for i in range(100)) + through("route-map IN permit 10\n match as-path A\n set local-preference 200\nexit\nroute-map IN permit 20\nexit\n")


@workload("community-list-1000")
def communities():
    """One list with 1000 rules."""
    return "".join(f"bgp community-list standard C seq {5 * i + 5} permit 65010:{i}\n" for i in range(1000)) + through(entries(["community C"]))


@workload("community-entries-100")
def community_entries():
    """100 entries of a route map, each with a list of one rule."""
    return "".join(f"bgp community-list standard C{i} seq 5 permit 65010:{i}\n" for i in range(100)) + through(entries(f"community C{i}" for i in range(100)))


@workload("community-regex-20")
def regex():
    """20 entries of a route map, each with a regular expression."""
    return "".join(f"bgp community-list expanded C{i} seq 5 permit 650{10 + i}:[1-9][0-9]*\n" for i in range(20)) + through(entries(f"community C{i}" for i in range(20)))


@workload("mixed")
def mixed():
    """What a provider has for a neighbour: unwanted prefixes and AS numbers, communities that say what to do, customers."""
    return (prefix_list("BOGONS", ["deny " + p + " le 32" for p in ("0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15", "224.0.0.0/3")], "permit 0.0.0.0/0 le 24")
            + prefix_list("CUSTOMERS", [f"permit {p} le 24" for p in nets(5000, 5)], None)
            + "bgp as-path access-list UNWANTED seq 5 permit _(6451[2-9]|645[2-9][0-9]|64[6-9][0-9][0-9])_\nbgp as-path access-list UNWANTED seq 10 permit _(174|701|1299|2914|3257|3320|3356|3491|5511|6453|6461|6762|6830|7018|12956)_\nbgp as-path access-list UNWANTED seq 15 permit ^[0-9]+(_[0-9]+){50,}$\n"
            + "".join(f"bgp community-list standard DO{i} seq 5 permit 65000:{i}\n" for i in range(12))
            + through("route-map IN deny 10\n match as-path UNWANTED\nexit\n"
                      + "".join(f"route-map IN permit {20 + i}\n match community DO{i}\n set local-preference {80 + i}\n on-match next\nexit\n" for i in range(12))
                      + "route-map IN permit 50\n match ip address prefix-list CUSTOMERS\n set local-preference 200\n set community 65000:200 additive\nexit\n"
                      + "route-map IN permit 60\n match ip address prefix-list BOGONS\n set local-preference 90\n set community 65000:90 additive\nexit\n"))


def out(lists, what):
    """For the fifth neighbour, which gets the best routes."""
    return lambda: lists() + neighbours(5).replace("  neighbor 10.0.0.15 activate\n", f"  neighbor 10.0.0.15 activate\n  neighbor 10.0.0.15 {what} out\n" if what else "  neighbor 10.0.0.15 activate\n")


workload("out-none")(out(str, ""))
workload("out-prefix-list-1000")(out(lambda: prefix_list("P", [f"deny {p}" for p in nets(1000, 1)]), "prefix-list P"))
workload("out-route-map-100")(out(lambda: of_entries(100), "route-map IN"))


def run(name, who):
    sending = name.startswith("out-")
    d, g = bgp_net(who, 5)
    d.start(WORKLOADS[name]())
    f = Feed(g, "100000x4")
    f("connect")
    d.settle()
    if sending:
        f("announce")
        d.settle(also=lambda: f("stat"), limit=0.1)
        f("quiet")
    # The routes that get through are nearly all, but how many is not known before.
    d.measure(name, lambda: f("collector" if sending else "announce"), feed=f, timed=False)
    f.stop()


def table(file):
    rows = {}
    for r in map(json.loads, open(file)):
        rows.setdefault(r["item"], {}).setdefault(r["who"], []).append(r)
    mid = lambda r: sorted(x["cpu"] for x in r)[len(r) // 2]
    print("| Workload | FRR 10.7.1 | frr-rust | frr-rust / FRR |\n|---|---|---|---|")
    for name, r in rows.items():
        frr, rust = mid(r["frr"]), mid(r["rust"])
        print(f"| `{name}` | {frr:.2f} | {rust:.2f} | {rust / frr:.0%} |")


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument("--runs", type=int, default=1)
    a.add_argument("--out")
    a.add_argument("--table", metavar="FILE")
    a.add_argument("what", nargs="*")
    a = a.parse_args()
    if a.table:
        return table(a.table)
    who = [w for w in a.what if w in ("frr", "rust")] or ["frr", "rust"]
    names = [w for w in a.what if w not in ("frr", "rust")] or list(WORKLOADS)
    os.makedirs(compare.RUN, exist_ok=True)
    versions = {"frr": sh("dpkg-query -W -f '${Version}' frr", check=False), "rust": sh(f"git -C {compare.HERE}/.. log -1 --format=%h -- crates ':!*/bgp-bench.rs'", check=False).strip()}
    base, failed = {}, 0
    for _ in range(a.runs):
        for name in names:
            for w in who:
                compare.OUT.clear()
                try:
                    run(name, w)
                except Exception as e:
                    failed += 1
                    print(f"  {name}, {w}: failed: {e!r}", flush=True)
                finally:
                    compare.clean()
                for r in compare.OUT:
                    kind, paths = ("out", PATHS / 4) if name.startswith("out-") else ("in", PATHS)
                    if name.endswith("none"):
                        base[w, kind] = r["cpu"]
                    if (w, kind) in base:
                        r["us"] = round((r["cpu"] - base[w, kind]) / paths * 1e6, 3)
                        print(f"  {'':<14} {w:<5} {r['us']} us", flush=True)
                if a.out:
                    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                    with open(a.out, "a") as f:
                        f.writelines(json.dumps({**r, "version": versions[w], "at": now}) + "\n" for r in compare.OUT)
    sys.exit(bool(failed))


if __name__ == "__main__":
    main()
