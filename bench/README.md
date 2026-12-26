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

Measured on 26 December 2026 with FRR 10.7.1 (package `10.7.1-0~ubuntu24.04.1` from
deb.frrouting.org) and frr-rust at commit `a1a07c9`, on a virtual machine with 4 cores of
an Intel Xeon at 2.1 GHz and 15 GB of memory, Ubuntu 24.04.5 and Linux 6.18.44. Every
workload was run once with each program. The numbers are in
[`results/compare.jsonl`](results/compare.jsonl), where `version` is the last commit that
changed the programs.

One run can differ from the next. In the measurement before this one, with three or five
runs, four fifths of the series stayed within 10% of their median; CPU times of a few
tenths of a second were up to 80% off.

The neighbour in the workload for BFD is frr-rust for both. Since it sends the packets of
many sessions together, the router at the other end needs less CPU time as well: with the
former neighbour FRR took 2.21 s. With FRR as the neighbour, one run gave 1.55 s for FRR and
0.86 s for frr-rust.

| CPU time (s) | FRR 10.7.1 | frr-rust | frr-rust / FRR |
|---|---|---|---|
| BGP: receive 1.4M paths | 33.88 | 3.24 | 10% |
| BGP: advertise 1M routes | 3.56 | 0.25 | 7% |
| BGP: 100k routes change | 2.54 | 0.21 | 8% |
| BGP: 400k paths, filtered | 5.45 | 0.82 | 15% |
| BGP: 100 neighbours | 6.66 | 0.43 | 7% |
| Show BGP table, 1M routes | 1.44 | 0.49 | 34% |
| BGP: 1M-route neighbour lost | 22.61 | 1.80 | 8% |
| BGP: withdraw 400k routes | 12.16 | 1.18 | 10% |
| 1M routes change next hop | 27.09 | 1.33 | 5% |
| Learn 200k kernel routes | 2.50 | 0.34 | 13% |
| Start with 40k lines | 26.80 | 3.63 | 14% |
| OSPF: 2500 routers | 0.68 | 0.12 | 18% |
| OSPF: 20 link changes | 2.08 | 0.74 | 36% |
| IS-IS: 2500 routers | 1.09 | 0.10 | 9% |
| IS-IS: 20 link changes | 11.27 | 1.85 | 16% |
| RIP: 10k routes, 75 s | 0.20 | 0.10 | 47% |
| BFD: 300 sessions, 30 s | 1.30 | 0.63 | 49% |
| Idle for 60 s | 0.08 | 0.08 | 97% |

| Completion time (s) | FRR 10.7.1 | frr-rust | frr-rust / FRR |
|---|---|---|---|
| BGP: receive 1.4M paths | 15.36 | 2.50 | 16% |
| BGP: advertise 1M routes | 4.80 | 0.52 | 11% |
| BGP: 100k routes change | 0.91 | 0.17 | 19% |
| BGP: 400k paths, filtered | 3.51 | 0.67 | 19% |
| BGP: 100 neighbours | 5.58 | 0.58 | 10% |
| Show BGP table, 1M routes | 1.34 | 0.35 | 26% |
| BGP: 1M-route neighbour lost | 14.45 | 1.36 | 9% |
| BGP: withdraw 400k routes | 7.66 | 1.31 | 17% |
| 1M routes change next hop | 17.84 | 1.50 | 8% |
| Learn 200k kernel routes | 2.08 | 1.25 | 60% |
| Start with 40k lines | 13.55 | 3.09 | 23% |
| OSPF: 2500 routers | 7.41 | 5.25 | 71% |
| IS-IS: 2500 routers | 27.35 | 23.14 | 85% |

| Memory (MB) | FRR 10.7.1 | frr-rust | frr-rust / FRR |
|---|---|---|---|
| BGP: receive 1.4M paths | 1750 | 184 | 11% |
| BGP: advertise 1M routes | 1904 | 185 | 10% |
| BGP: 100k routes change | 1905 | 183 | 10% |
| BGP: 400k paths, filtered | 422 | 97 | 23% |
| BGP: 100 neighbours | 260 | 66 | 25% |
| Show BGP table, 1M routes | 1906 | 183 | 10% |
| BGP: 1M-route neighbour lost | 1878 | 150 | 8% |
| BGP: withdraw 400k routes | 1412 | 132 | 9% |
| 1M routes change next hop | 1635 | 144 | 9% |
| Learn 200k kernel routes | 150 | 38 | 25% |
| Start with 40k lines | 649 | 66 | 10% |
| OSPF: 2500 routers | 80 | 42 | 52% |
| OSPF: 20 link changes | 96 | 43 | 44% |
| IS-IS: 2500 routers | 595 | 54 | 9% |
| IS-IS: 20 link changes | 595 | 57 | 10% |
| RIP: 10k routes, 75 s | 41 | 27 | 66% |
| BFD: 300 sessions, 30 s | 29 | 23 | 78% |
| Idle for 60 s | 46 | 39 | 83% |

| Peak of private memory (MB) | FRR 10.7.1 | frr-rust | frr-rust / FRR |
|---|---|---|---|
| BGP: receive 1.4M paths | 1744 | 231 | 13% |
| BGP: advertise 1M routes | 1897 | 208 | 11% |
| BGP: 100k routes change | 1899 | 167 | 9% |
| BGP: 400k paths, filtered | 416 | 77 | 19% |
| BGP: 100 neighbours | 264 | 51 | 19% |
| Show BGP table, 1M routes | 1908 | 176 | 9% |
| BGP: 1M-route neighbour lost | 1899 | 228 | 12% |
| BGP: withdraw 400k routes | 1871 | 160 | 9% |
| 1M routes change next hop | 1628 | 135 | 8% |
| Learn 200k kernel routes | 143 | 20 | 14% |
| Start with 40k lines | 701 | 62 | 9% |
| OSPF: 2500 routers | 77 | 23 | 29% |
| OSPF: 20 link changes | 93 | 28 | 30% |
| IS-IS: 2500 routers | 593 | 37 | 6% |
| IS-IS: 20 link changes | 602 | 54 | 9% |
| RIP: 10k routes, 75 s | 36 | 18 | 50% |
| BFD: 300 sessions, 30 s | 25 | 14 | 58% |
| Idle for 60 s | 39 | 27 | 68% |

To repeat it, on Ubuntu 24.04 as root:

    # with the repository https://deb.frrouting.org/frr, component frr-stable
    apt install frr iproute2 python3
    cargo build --release --workspace --bins
    bench/compare.py --out new.jsonl    # --runs N for more than one run
    bench/plot.py new.jsonl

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
