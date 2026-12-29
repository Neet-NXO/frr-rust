#!/usr/bin/env python3
"""Which tests there are to run, for tools/test.sh and the CI.

    tools/tests.py part NAME     the crates of a part; one after the other, all parts have all
    tools/tests.py sums          of each crate the sum of all that its tests depend on
    tools/tests.py crates SUMS PASSED [CRATE...]
                                 those of them that have not passed
    tools/tests.py programs SUMS BUILD PASSED [CRATE...]
                                 what cargo has built that has not passed, one per line
    tools/tests.py settle SUMS BUILD PASSED [CRATE...]
                                 note which crates have passed as a whole
    tools/tests.py plan          for the CI: what has to run. It gets the names of the caches,
                                 in which `passed-` and a sum says that this has been done

A test that has passed says the same again as long as its sum is the same: that is of the
sources of its crate, of those that it needs, and of how it is built and run. The compiler and
the kernel are not in it, which is why the CI runs everything after a merge. PASSED has lines
with a sum, a crate and one of its programs, or none if that is all of them.
"""
import hashlib
import json
import os
import re
import subprocess
import sys
import tomllib

os.chdir(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# What runs at the same time on several machines. `rest` is all that is not listed here.
PARTS = {
    "frr": ["frr", "northbound", "module-api"],
    "igp": ["ospf", "isis", "igp", "ldp", "ldp-api", "srte", "ted-api"],
    "multicast": ["frr-pim", "mlag", "mlag-api", "nhrp", "vrrp"],
    "rest": [],
}
# These are for everything.
COMMON = ["Cargo.toml", "Cargo.lock", "rust-toolchain.toml", "tools/test.sh", "tools/tests.py", ".github/workflows/ci.yml"]
# These are not in the packages, nor used to make them.
NOT_PACKED = ("bench/", "docs/", "tests/", "install.sh", ".github/workflows/audit.yml", ".github/workflows/release.yml", "tools/audit.py", "tools/interop", "tools/test", "tools/ci.sh", "tools/uml", "tools/vm")


def files():
    """As they are now, whether or not git has them yet, with their contents. No texts."""
    out = subprocess.run(["git", "ls-files", "-coz", "--exclude-standard"], check=True, stdout=subprocess.PIPE).stdout
    all = {}
    for f in sorted(set(out.decode().split("\0"))):
        if f and not f.endswith(".md") and os.path.isfile(f):
            with open(f, "rb") as r:
                all[f] = hashlib.sha256(r.read()).hexdigest() + (" x" if os.access(f, os.X_OK) else "")
    return all


def sum_of(files):
    return hashlib.sha256("".join(f"{f}\0{s}\n" for f, s in sorted(files.items())).encode()).hexdigest()[:32]


def needs(crate, tests):
    """The crates of ours that it is built with, or also those that its tests need."""
    with open(f"crates/{crate}/Cargo.toml", "rb") as f:
        toml = tomllib.load(f)
    kinds = ["dependencies", "build-dependencies"] + ["dev-dependencies"] * tests
    places = [toml, *toml.get("target", {}).values()]
    deps = [d for p in places for k in kinds for d in p.get(k, {}).values()]
    return [os.path.basename(d["path"]) for d in deps if isinstance(d, dict) and "path" in d]


def crates():
    return sorted(d for d in os.listdir("crates") if os.path.isfile(f"crates/{d}/Cargo.toml"))


def part(name):
    listed = [c for p in PARTS.values() for c in p]
    unknown = set(listed) - set(crates())
    assert not unknown and len(set(listed)) == len(listed), f"PARTS: {unknown or 'twice the same'}"
    return PARTS[name] if name != "rest" else [c for c in crates() if c not in listed]


def sums(all):
    out = {}
    # How the tests are told what there is, or what to do.
    env = {k: v for k, v in os.environ.items() if re.match("[A-Z]+_TEST_", k)}
    frr = os.environ.get("FRR_PREFIX", "/opt/frr")
    if os.path.exists(f"{frr}/sbin/zebra"):
        env["compared with"] = frr
    for c in crates():
        seen, todo = {c}, needs(c, True)
        while todo:
            n = todo.pop()
            if n not in seen:
                seen.add(n)
                todo += needs(n, False)
        # Of the others not the tests, unless files of them are used here as well.
        with_tests = {c}
        for f in all:
            if f.startswith(f"crates/{c}/") and f.endswith(".rs"):
                with open(f) as r:
                    with_tests |= set(re.findall(r'"\.\./\.\./([a-z-]+)/tests/', r.read()))
        of = lambda d: d[1] in seen and d[2] != "tests" or d[1] in with_tests
        out[c] = sum_of(env | {f: s for f, s in all.items() if f in COMMON or f.startswith("crates/") and of(f.split("/"))})
    return out


def lines(path):
    with open(path) as f:
        return f.read().splitlines()


def programs(sums, build, wanted):
    """Crate, name, directory, file, kind (test, or lib and bin for those in the crate itself),
    what is said to be missing, and what PASSED says of it. The longest come first."""
    out = []
    # In the kernel of tools/uml.sh, only those that are not just about the crate itself.
    uml = "UML" in os.environ
    for l in lines(build):
        m = json.loads(l) if l.startswith("{") else {}
        if not m.get("executable") or not m.get("profile", {}).get("test"):
            continue
        dir, name, kind = os.path.dirname(m["manifest_path"]), m["target"]["name"], m["target"]["kind"][0]
        crate = os.path.basename(dir)
        if crate not in wanted or uml and kind != "test":
            continue
        rank = 0 if name == "processes" else 1 if name in ("system", "mlag") else 2 if kind == "test" else 3
        if uml:
            rank = 0 if crate == "zebra" else 1 if name in ("basic", "system") else 2
        for lacks in ["-"] + ["nexthop-objects"] * (crate == "zebra" and name == "system" and not uml):
            id = f"{sums[crate]} {crate} {name} {kind}" + (f" without {lacks}" if lacks != "-" else "")
            out.append((rank, [crate, name, dir, m["executable"], kind, lacks, id]))
    return [p for _, p in sorted(out, key=lambda x: x[0])]


def plan():
    done = {l.strip() for l in sys.stdin}
    all = files()
    of = sums(all)
    packed = {f: s for f, s in all.items() if not f.startswith(NOT_PACKED) and not (f.startswith("crates/") and f.split("/")[2] == "tests")}
    jobs = {f"tests-{p}": hashlib.sha256("".join(of[c] for c in part(p)).encode()).hexdigest()[:32] for p in PARTS}
    jobs["clippy"] = sum_of({f: s for f, s in all.items() if f in COMMON or f.startswith("crates/")})
    jobs["proofs"] = of["mlag"]
    jobs["package"] = jobs["packages"] = sum_of(packed)
    keys = {j: f"passed-{j}-{s}" for j, s in jobs.items()}
    run = [j for j, k in keys.items() if k not in done]
    print("keys=" + json.dumps(keys))
    print("run=" + json.dumps(run))
    print("parts=" + json.dumps([p for p in PARTS if f"tests-{p}" in run]))
    print("To run: " + (", ".join(run) or "nothing, all of it has passed with the same sources"), file=sys.stderr)


match sys.argv[1:]:
    case ["part", name]:
        print("\n".join(part(name)))
    case ["sums"]:
        for c, s in sums(files()).items():
            print(c, s, sep="\t")
    case ["crates", of, passed, *wanted]:
        of, passed = dict(l.split("\t") for l in lines(of)), set(lines(passed))
        print("\n".join(c for c in wanted or of if f"{of[c]} {c}" not in passed))
    case ["programs", of, build, passed, *wanted]:
        of, passed = dict(l.split("\t") for l in lines(of)), set(lines(passed))
        for p in programs(of, build, wanted or of):
            if p[-1] not in passed:
                print(*p, sep="\t")
    case ["settle", of, build, file, *wanted]:
        of, passed = dict(l.split("\t") for l in lines(of)), lines(file)
        left = {p[0] for p in programs(of, build, wanted or of) if p[-1] not in passed}
        passed += [f"{of[c]} {c}" for c in wanted or of if c not in left]
        # Each once, the newest last, and it must not grow for ever.
        passed = list(dict.fromkeys(reversed(passed)))[:5000][::-1]
        with open(file, "w") as f:
            f.writelines(l + "\n" for l in passed)
    case ["plan"]:
        plan()
    case _:
        sys.exit(__doc__)
