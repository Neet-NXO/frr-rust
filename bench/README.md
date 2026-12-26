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

Measured on 25 December 2026 with FRR 10.7.1 (package `10.7.1-0~ubuntu24.04.1` from
deb.frrouting.org) and frr-rust at commit `2636a5f`, on a virtual machine with 4 cores of
an Intel Xeon at 2.1 GHz and 15 GB of memory, Ubuntu 24.04.5 and Linux 6.18.44. The
workloads of BGP and the kernel were run five times with each program, OSPF, IS-IS, RIP,
BFD and idle three times. The tables have the median and, in parentheses, the lowest and
the highest value; the charts are drawn from the medians. All runs are in
[`results/compare.jsonl`](results/compare.jsonl).

frr-rust needs more CPU time than FRR for BFD and more time for showing a large table and
for learning routes from the kernel. When idle, both need the same CPU time.

The filtered workload first took frr-rust 14.3 s, because it compared a route with the
rules of a prefix list one by one. That is fixed in `2636a5f`, and the results are those
after the correction.

| CPU time (s) | FRR 10.7.1 | frr-rust | frr-rust / FRR |
|---|---|---|---|
| BGP: receive 1.4M paths | 35.85 (35.01–38.20) | 3.43 (3.39–3.63) | 10% |
| BGP: advertise 1M routes | 3.83 (3.67–4.09) | 0.27 (0.26–0.32) | 7% |
| BGP: 100k routes change | 2.58 (2.44–2.61) | 0.21 (0.20–0.23) | 8% |
| BGP: 400k paths, filtered | 5.69 (5.56–6.00) | 0.87 (0.84–0.88) | 15% |
| BGP: 100 neighbours | 6.95 (6.87–7.11) | 0.48 (0.45–0.51) | 7% |
| Show BGP table, 1M routes | 1.55 (1.53–1.60) | 1.82 (1.81–2.01) | 118% |
| BGP: 1M-route neighbour lost | 23.34 (23.04–23.45) | 1.76 (1.68–2.07) | 8% |
| BGP: withdraw 400k routes | 12.88 (12.52–13.09) | 1.18 (1.08–1.22) | 9% |
| 1M routes change next hop | 28.35 (27.64–30.41) | 1.36 (1.34–1.39) | 5% |
| Learn 200k kernel routes | 2.57 (2.47–2.68) | 1.05 (1.03–1.09) | 41% |
| Start with 40k lines | 28.00 (27.68–31.49) | 4.03 (3.83–5.03) | 14% |
| OSPF: 2500 routers | 0.75 (0.72–0.79) | 0.18 (0.12–0.19) | 24% |
| OSPF: 20 link changes | 2.44 (2.29–2.84) | 0.80 (0.72–0.83) | 33% |
| IS-IS: 2500 routers | 1.22 (1.12–1.45) | 0.13 (0.10–0.24) | 11% |
| IS-IS: 20 link changes | 9.25 (7.09–11.21) | 1.28 (1.28–1.41) | 14% |
| RIP: 10k routes, 75 s | 0.22 (0.21–0.23) | 0.11 (0.09–0.12) | 50% |
| BFD: 300 sessions, 30 s | 2.21 (2.12–2.25) | 2.82 (2.75–2.98) | 127% |
| Idle for 60 s | 0.09 (0.09–0.10) | 0.10 (0.10–0.10) | 102% |

| Completion time (s) | FRR 10.7.1 | frr-rust | frr-rust / FRR |
|---|---|---|---|
| BGP: receive 1.4M paths | 16.03 (15.72–16.98) | 2.71 (2.62–3.06) | 17% |
| BGP: advertise 1M routes | 4.95 (4.40–5.06) | 0.55 (0.53–0.80) | 11% |
| BGP: 100k routes change | 1.01 (0.96–1.05) | 0.17 (0.16–0.20) | 17% |
| BGP: 400k paths, filtered | 3.71 (3.54–3.91) | 0.68 (0.67–0.69) | 18% |
| BGP: 100 neighbours | 5.74 (5.67–5.84) | 0.61 (0.58–0.65) | 11% |
| Show BGP table, 1M routes | 1.44 (1.41–1.51) | 1.78 (1.77–1.96) | 124% |
| BGP: 1M-route neighbour lost | 14.62 (14.46–14.77) | 1.33 (1.19–1.64) | 9% |
| BGP: withdraw 400k routes | 8.00 (7.74–8.12) | 1.21 (1.15–1.29) | 15% |
| 1M routes change next hop | 18.42 (18.12–19.63) | 1.49 (1.48–1.55) | 8% |
| Learn 200k kernel routes | 2.11 (2.06–2.22) | 2.75 (2.61–2.84) | 130% |
| Start with 40k lines | 14.70 (14.47–16.61) | 3.47 (3.28–4.43) | 24% |
| OSPF: 2500 routers | 7.43 (7.42–7.49) | 5.39 (5.24–5.45) | 73% |
| IS-IS: 2500 routers | 27.46 (27.43–27.62) | 23.15 (22.29–23.17) | 84% |

| Memory (MB) | FRR 10.7.1 | frr-rust | frr-rust / FRR |
|---|---|---|---|
| BGP: receive 1.4M paths | 1750 (1750–1752) | 178 (176–181) | 10% |
| BGP: advertise 1M routes | 1904 (1904–1904) | 179 (174–181) | 9% |
| BGP: 100k routes change | 1906 (1905–1906) | 178 (176–180) | 9% |
| BGP: 400k paths, filtered | 422 (422–423) | 92 (92–94) | 22% |
| BGP: 100 neighbours | 260 (253–267) | 60 (60–62) | 23% |
| Show BGP table, 1M routes | 1906 (1906–1906) | 177 (174–179) | 9% |
| BGP: 1M-route neighbour lost | 1878 (1878–1878) | 146 (145–150) | 8% |
| BGP: withdraw 400k routes | 1571 (1419–1702) | 123 (121–124) | 8% |
| 1M routes change next hop | 1634 (1633–1640) | 137 (137–138) | 8% |
| Learn 200k kernel routes | 148 (147–149) | 34 (33–34) | 23% |
| Start with 40k lines | 649 (649–649) | 61 (61–61) | 9% |
| OSPF: 2500 routers | 80 (80–80) | 36 (36–37) | 46% |
| OSPF: 20 link changes | 96 (96–96) | 38 (37–38) | 39% |
| IS-IS: 2500 routers | 594 (593–594) | 50 (49–50) | 8% |
| IS-IS: 20 link changes | 594 (593–594) | 52 (52–53) | 9% |
| RIP: 10k routes, 75 s | 41 (41–41) | 24 (23–24) | 58% |
| BFD: 300 sessions, 30 s | 30 (30–30) | 19 (19–20) | 65% |
| Idle for 60 s | 46 (46–47) | 35 (34–35) | 75% |

| Peak of private memory (MB) | FRR 10.7.1 | frr-rust | frr-rust / FRR |
|---|---|---|---|
| BGP: receive 1.4M paths | 1743 (1743–1746) | 223 (222–228) | 13% |
| BGP: advertise 1M routes | 1897 (1897–1897) | 203 (200–217) | 11% |
| BGP: 100k routes change | 1899 (1899–1899) | 167 (161–169) | 9% |
| BGP: 400k paths, filtered | 416 (416–416) | 79 (77–84) | 19% |
| BGP: 100 neighbours | 259 (258–264) | 49 (47–50) | 19% |
| Show BGP table, 1M routes | 1908 (1907–1908) | 186 (182–188) | 10% |
| BGP: 1M-route neighbour lost | 1899 (1899–1899) | 223 (219–230) | 12% |
| BGP: withdraw 400k routes | 1871 (1871–1871) | 156 (154–159) | 8% |
| 1M routes change next hop | 1626 (1626–1632) | 134 (133–134) | 8% |
| Learn 200k kernel routes | 142 (141–143) | 19 (19–19) | 13% |
| Start with 40k lines | 701 (701–701) | 74 (62–75) | 11% |
| OSPF: 2500 routers | 77 (77–77) | 22 (22–22) | 28% |
| OSPF: 20 link changes | 93 (93–93) | 27 (26–28) | 29% |
| IS-IS: 2500 routers | 594 (592–594) | 36 (36–36) | 6% |
| IS-IS: 20 link changes | 600 (600–601) | 54 (53–54) | 9% |
| RIP: 10k routes, 75 s | 36 (36–36) | 17 (17–17) | 47% |
| BFD: 300 sessions, 30 s | 25 (25–25) | 13 (13–13) | 52% |
| Idle for 60 s | 39 (39–39) | 25 (25–25) | 64% |

To repeat it, on Ubuntu 24.04 as root:

    # with the repository https://deb.frrouting.org/frr, component frr-stable
    apt install frr iproute2 python3
    cargo build --release --workspace --bins
    bench/compare.py --runs 5 --out new.jsonl peers policy failover startup learn bgp
    bench/compare.py --runs 3 --out new.jsonl ospf isis rip bfd idle
    bench/plot.py new.jsonl

# BGP alone

`run.sh frr|rust` starts one daemon in a network namespace, connects five
neighbours to it (one with 1,000,000 routes, four with 100,000 each), then a
sixth that receives the full table, and finally closes the largest neighbour.
Both daemons read the same `frr-baseline.conf` and get the same generated
routes. Neither installs kernel routes.

Results on the machine above, three runs of each (`results/`), with both daemons at
their default of 16 equal-cost paths. The last column compares the averages:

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
