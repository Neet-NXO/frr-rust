#!/usr/bin/env python3
"""Whether something is known to be wrong with the crates of others that Cargo.lock names.

Asks osv.dev, which has the RustSec advisories among others. It is told the names and
versions of the crates and nothing else. Exit status 1 if there is something.
"""
import json
import os
import sys
import tomllib
import urllib.request

URL = "https://api.osv.dev/v1"
# Identifiers of what does not concern us, each with the reason.
IGNORED = {}


def ask(path, body=None):
    r = urllib.request.Request(f"{URL}/{path}", body and json.dumps(body).encode(), {"Content-Type": "application/json"})
    with urllib.request.urlopen(r, timeout=60) as r:
        return json.load(r)


def main():
    lock = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "Cargo.lock")
    with open(lock, "rb") as f:
        crates = [(p["name"], p["version"]) for p in tomllib.load(f)["package"] if "source" in p]
    # Longer answers than one page are for packages with hundreds of advisories.
    answers = ask("querybatch", {"queries": [{"package": {"ecosystem": "crates.io", "name": n}, "version": v} for n, v in crates]})["results"]
    assert len(answers) == len(crates)
    found = 0
    for (name, version), a in zip(crates, answers):
        for id in (v["id"] for v in a.get("vulns", [])):
            if id in IGNORED:
                continue
            found += 1
            print(f"{name} {version}: {id} {ask(f'vulns/{id}').get('summary', '')}\n  https://osv.dev/vulnerability/{id}")
    print(f"{len(crates)} crates, {found} advisories")
    return found > 0


if __name__ == "__main__":
    sys.exit(main())
