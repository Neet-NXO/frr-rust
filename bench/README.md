# Comparison with FRR

`compare.py` runs frr-rust and the package of FRR 10.7.1 on the same machine, one after
the other, with the same configuration, neighbours and routes. `plot.py` draws the charts
in [`docs/images`](../docs/images) from the results.

![CPU time, completion time and memory of frr-rust relative to FRR 10.7.1](../docs/images/performance.en.svg)

The CPU time alone, as the ratio of frr-rust to FRR:

![CPU time of frr-rust divided by that of FRR 10.7.1](../docs/images/cpu-time.en.svg)

## What is measured

All processes of the router together: with FRR `watchfrr`, `mgmtd`, `zebra`, `staticd` and
the daemons of the protocols in use, started by the script of the package; with frr-rust
the main process and its children. Routes are written to the kernel.

- CPU time: until nothing is left to be done.
- Completion time: until the last effect is visible to others, which is a route in the
  kernel or an UPDATE at a neighbour. It is known to 0.1 s where 1,000,000 routes in the
  kernel have to be counted.
- Memory: the proportional set size of all processes (shared pages are divided by the
  number of their users) after the workload. The peak is that of private memory during the
  workload.

The workloads were chosen before they were measured, and all of them are listed:

- what a router with a full Internet table goes through: receiving it, advertising it to
  a new neighbour, changes, the loss of a neighbour or of a next hop, and withdrawal
- what else is common with BGP: filters from the registries, and many neighbours
- one large network for OSPF and IS-IS each, and one workload each for RIP and BFD
- starting, taking over routes of other programs, showing the table, and doing nothing

Left out is what the kernel of this machine cannot do: IPv6, MPLS, VRFs and multicast
routing, and so OSPFv3, LDP, EVPN and PIM. [`protocols.md`](protocols.md) and
[`zebra.md`](zebra.md) have older measurements of single programs.

| Workload | |
|---|---|
| BGP: receive 1.4M paths | Five neighbours, one with 1,000,000 routes and four with 100,000 each, start at the same time |
| BGP: advertise 1M routes | A sixth neighbour connects and receives the full table |
| BGP: 100k routes change | The largest neighbour announces 100,000 routes with other attributes |
| Show BGP table, 1M routes | `show bgp ipv4 unicast`, with the CPU time of `vtysh` |
| BGP: 1M-route neighbour lost | The session with the largest neighbour ends; 400,000 routes remain |
| BGP: withdraw 400k routes | The other four withdraw their routes |
| BGP: 400k paths, filtered | Four neighbours with 100,000 routes each, through a route map with an AS path list, a community list and a prefix list of 10,000 rules |
| BGP: 100 neighbours | Each has 1,000 routes, which go to all the others |
| 1M routes change next hop | A link fails, and the next hop of all BGP routes is reached through another one |
| Learn 200k kernel routes | `ip -batch` writes them to the kernel |
| Start with 40k lines | 20,000 static routes and 20,000 rules in 200 prefix lists |
| OSPF, IS-IS: 2500 routers | A neighbour with a grid of 2500 routers and 20,000 external prefixes connects. The neighbour is FRR's for both, and most of the completion time is its own |
| OSPF, IS-IS: 20 link changes | A link in the grid changes every 2 s |
| RIP: 10k routes, 75 s | A neighbour announces them and repeats them every 30 s |
| BFD: 300 sessions, 30 s | At 300 ms each |
| Idle for 60 s | BGP, OSPF and BFD with one neighbour each |

The routes are generated: prefix lengths are distributed as in the Internet, and about five
routes share a set of attributes. In a real table that may be different.

FRR also sends routes back to the neighbour that they came from, frr-rust does not. In the
first workload FRR therefore sends 5 million announcements, frr-rust 4 million.

## Results

Measured on 29 December 2026 with FRR 10.7.1 (package `10.7.1-0~ubuntu24.04.1` from
deb.frrouting.org) and frr-rust at commit `c50f84c`, on a virtual machine with 4 cores of
an Intel Xeon at 2.1 GHz and 15 GB of memory, Ubuntu 24.04.5 and Linux 6.18.44. Every
workload was run once with each program. The numbers are in
[`results/compare.jsonl`](results/compare.jsonl), where `version` is the last commit that
changed the programs.

One run can differ from the next. In a measurement on 25 December, with three or five
runs, four fifths of the series stayed within 10% of their median; CPU times of a few
tenths of a second were up to 80% off.

The neighbour in the workload for BFD is frr-rust for both. Since it sends the packets of
many sessions together, the router at the other end needs less CPU time as well: with the
former neighbour FRR took 2.21 s. With FRR as the neighbour, one run gave 1.55 s for FRR and
0.86 s for frr-rust.

| CPU time (s) | FRR 10.7.1 | frr-rust | frr-rust / FRR |
|---|---|---|---|
| BGP: receive 1.4M paths | 30.95 | 2.63 | 9% |
| BGP: advertise 1M routes | 2.88 | 0.21 | 7% |
| BGP: 100k routes change | 2.12 | 0.21 | 10% |
| BGP: 400k paths, filtered | 4.33 | 0.60 | 14% |
| BGP: 100 neighbours | 5.26 | 0.38 | 7% |
| Show BGP table, 1M routes | 1.25 | 0.49 | 39% |
| BGP: 1M-route neighbour lost | 20.06 | 1.92 | 10% |
| BGP: withdraw 400k routes | 10.75 | 1.01 | 9% |
| 1M routes change next hop | 24.93 | 1.08 | 4% |
| Learn 200k kernel routes | 2.18 | 0.25 | 12% |
| Start with 40k lines | 22.84 | 2.73 | 12% |
| OSPF: 2500 routers | 0.61 | 0.10 | 16% |
| OSPF: 20 link changes | 1.47 | 0.56 | 38% |
| IS-IS: 2500 routers | 0.90 | 0.08 | 9% |
| IS-IS: 20 link changes | 4.48 | 1.66 | 37% |
| RIP: 10k routes, 75 s | 0.15 | 0.07 | 46% |
| BFD: 300 sessions, 30 s | 0.60 | 0.35 | 59% |
| Idle for 60 s | 0.06 | 0.06 | 97% |

| Completion time (s) | FRR 10.7.1 | frr-rust | frr-rust / FRR |
|---|---|---|---|
| BGP: receive 1.4M paths | 14.64 | 2.17 | 15% |
| BGP: advertise 1M routes | 4.17 | 0.43 | 10% |
| BGP: 100k routes change | 0.75 | 0.17 | 23% |
| BGP: 400k paths, filtered | 2.81 | 0.47 | 17% |
| BGP: 100 neighbours | 4.88 | 0.55 | 11% |
| Show BGP table, 1M routes | 1.19 | 0.36 | 30% |
| BGP: 1M-route neighbour lost | 12.95 | 1.34 | 10% |
| BGP: withdraw 400k routes | 6.80 | 0.98 | 14% |
| 1M routes change next hop | 16.59 | 1.18 | 7% |
| Learn 200k kernel routes | 1.83 | 1.04 | 57% |
| Start with 40k lines | 11.12 | 2.31 | 21% |
| OSPF: 2500 routers | 7.38 | 5.20 | 70% |
| IS-IS: 2500 routers | 27.25 | 22.12 | 81% |

| Memory (MB) | FRR 10.7.1 | frr-rust | frr-rust / FRR |
|---|---|---|---|
| BGP: receive 1.4M paths | 1803 | 186 | 10% |
| BGP: advertise 1M routes | 1952 | 188 | 10% |
| BGP: 100k routes change | 1954 | 185 | 9% |
| BGP: 400k paths, filtered | 436 | 98 | 22% |
| BGP: 100 neighbours | 236 | 63 | 27% |
| Show BGP table, 1M routes | 1954 | 185 | 9% |
| BGP: 1M-route neighbour lost | 1877 | 151 | 8% |
| BGP: withdraw 400k routes | 1574 | 126 | 8% |
| 1M routes change next hop | 1634 | 148 | 9% |
| Learn 200k kernel routes | 151 | 37 | 25% |
| Start with 40k lines | 678 | 64 | 9% |
| OSPF: 2500 routers | 80 | 38 | 48% |
| OSPF: 20 link changes | 96 | 40 | 42% |
| IS-IS: 2500 routers | 585 | 50 | 9% |
| IS-IS: 20 link changes | 585 | 54 | 9% |
| RIP: 10k routes, 75 s | 40 | 24 | 60% |
| BFD: 300 sessions, 30 s | 28 | 20 | 72% |
| Idle for 60 s | 46 | 36 | 80% |

| Peak of private memory (MB) | FRR 10.7.1 | frr-rust | frr-rust / FRR |
|---|---|---|---|
| BGP: receive 1.4M paths | 1780 | 224 | 13% |
| BGP: advertise 1M routes | 1929 | 223 | 12% |
| BGP: 100k routes change | 1931 | 174 | 9% |
| BGP: 400k paths, filtered | 429 | 83 | 19% |
| BGP: 100 neighbours | 235 | 48 | 20% |
| Show BGP table, 1M routes | 1940 | 181 | 9% |
| BGP: 1M-route neighbour lost | 1931 | 224 | 12% |
| BGP: withdraw 400k routes | 1870 | 161 | 9% |
| 1M routes change next hop | 1628 | 138 | 8% |
| Learn 200k kernel routes | 144 | 21 | 14% |
| Start with 40k lines | 729 | 66 | 9% |
| OSPF: 2500 routers | 77 | 23 | 30% |
| OSPF: 20 link changes | 93 | 28 | 30% |
| IS-IS: 2500 routers | 585 | 37 | 6% |
| IS-IS: 20 link changes | 592 | 54 | 9% |
| RIP: 10k routes, 75 s | 36 | 18 | 51% |
| BFD: 300 sessions, 30 s | 24 | 14 | 59% |
| Idle for 60 s | 38 | 27 | 69% |

To repeat it, on Ubuntu 24.04 as root:

    # with the repository https://deb.frrouting.org/frr, component frr-stable
    apt install frr iproute2 python3
    cargo build --release --workspace --bins
    bench/compare.py --out new.jsonl    # --runs N for more than one run
    bench/plot.py new.jsonl

# Filters

`filters.py` measures what the filters of BGP cost. Four neighbours announce the same
100,000 prefixes each, and nearly every route goes through all entries of the filter; with
`out` the 100,000 best routes are sent to a fifth neighbour through its outbound filter. The
row `none` is what everything else costs, with the writing of the best routes to the kernel.
CPU time of all processes in seconds, on the machine above, one run with each program
([`results/filters.jsonl`](results/filters.jsonl)):

| Workload | FRR 10.7.1 | frr-rust | frr-rust / FRR |
|---|---|---|---|
| `none` | 3.31 | 0.33 | 10% |
| `prefix-list-10` | 3.30 | 0.38 | 12% |
| `prefix-list-100` | 3.35 | 0.38 | 11% |
| `prefix-list-1000` | 3.34 | 0.41 | 12% |
| `prefix-list-10000` | 3.41 | 0.39 | 12% |
| `route-map-10` | 3.66 | 0.43 | 12% |
| `route-map-100` | 3.88 | 0.50 | 13% |
| `route-map-1000` | 3.97 | 0.48 | 12% |
| `as-path-100` | 27.92 | 0.37 | 1% |
| `as-path-origins-100` | 79.49 | 0.40 | 1% |
| `community-list-1000` | 6.11 | 0.36 | 6% |
| `community-entries-100` | 4.48 | 0.37 | 8% |
| `community-regex-20` | 4.37 | 0.48 | 11% |
| `mixed` | 5.14 | 0.66 | 13% |
| `out-none` | 0.27 | 0.03 | 10% |
| `out-prefix-list-1000` | 0.26 | 0.05 | 18% |
| `out-route-map-100` | 0.36 | 0.06 | 16% |

- `prefix-list-N`: N rules that deny prefixes, and one that permits everything
- `route-map-N`: N entries, each with a prefix list of 10 rules, as for N customers
- `as-path-100`: 100 rules with a regular expression for an AS number that is not wanted
- `as-path-origins-100`: 100 rules with 5 origins each, as `bgpq4` writes them
- `community-list-1000`: one list with 1000 rules
- `community-entries-100`: 100 entries of a route map, each with a list of one rule
- `community-regex-20`: 20 entries of a route map, each with a regular expression
- `mixed`: unwanted prefixes and AS numbers, communities that set the preference, and 5000
  prefixes of customers

Release 10.7.1-3 of frr-rust, which compared a route with all entries of a route map, needed
25.2 s for `route-map-1000` and 3.1 s for `route-map-100`.

To repeat it, after the build above:

    bench/filters.py --out filters.jsonl
    bench/filters.py --table filters.jsonl

# BGP alone

`run.sh frr|rust` starts one daemon in a network namespace, connects five
neighbours to it (one with 1,000,000 routes, four with 100,000 each), then a
sixth that receives the full table, and finally closes the largest neighbour.
Both daemons read the same `frr-baseline.conf` and get the same generated
routes. Neither installs kernel routes.

Results on the machine above, three runs of each on 25 December 2026 (`results/`), with
frr-rust at commit `2636a5f` and both daemons at their default of 16 equal-cost paths. The
last column compares the averages:

| | FRR 10.7.1 | frr-bgp | Ratio |
|---|---|---|---|
| Full table received and processed (s) | 12.42 / 12.86 / 12.19 | 1.51 / 1.42 / 1.55 | 8.4x |
| CPU for that (s) | 15.50 / 15.95 / 15.25 | 1.35 / 1.29 / 1.37 | 11.6x |
| Memory after convergence (MB) | 1212 / 1211 / 1211 | 276 / 263 / 272 | 4.5x |
| Peak memory (MB) | 1212 / 1211 / 1211 | 299 / 322 / 281 | 4.0x |
| Memory per path (bytes) | 908 / 907 / 907 | 207 / 197 / 204 | 4.5x |
| New neighbour has the full table (s) | 4.82 / 4.86 / 4.73 | 0.57 / 0.49 / 0.55 | 9.0x |
| Memory after advertising (MB) | 1372 / 1372 / 1372 | 287 / 291 / 272 | 4.8x |
| Loss of the 1M neighbour processed (s) | 5.10 / 4.43 / 4.64 | 0.60 / 0.79 / 0.62 | 7.0x |
| Memory after the loss (MB) | 1352 / 1353 / 1352 | 292 / 209 / 206 | 5.7x |

Runs of frr-bgp vary by about 20%, depending on when memory is given back.

The memory here is the resident set at the moment when the last route has been processed.
The comparison above measures it later, when the router has come to rest; the value for
frr-rust is lower there.

The routes are generated, not taken from a real table; attribute sharing in a
real table may differ.
