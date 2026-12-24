# The protocols besides BGP

`tools/bench_protocols.py`, both on the same machine (4 cores), two runs each, 2026-12-24.
FRR 10.7.1 is built with `-O2`. Memory is the proportional set size of all processes of
the router, CPU time that of all of them. The neighbor is always ours.

| | FRR 10.7.1 | frr-rust |
|---|---|---|
| All protocols but BGP and PIM running, idle: memory (MB) | 91.2 / 91.2 | 39.4 / 39.2 |
| 10000 RIP routes: CPU (s) | 0.09 / 0.09 | 0.03 / 0.03 |
| 10000 RIP routes: more memory (MB) | 13.1 / 12.9 | 2.7 / 2.6 |
| 10000 EIGRP routes: CPU (s) | 0.16 / 0.17 | 0.04 / 0.03 |
| 10000 EIGRP routes: more memory (MB) | 13.3 / 13.3 | 7.5 / 7.4 |
| 300 BFD sessions, 300 ms: CPU (% of a core) | 3.5 / 4.6 | 4.7 / 5.3 |

- FRR starts only the daemons that it is told to. frr-rust starts a process for each protocol,
  2 to 3 MB each, unless `-x NAME` leaves it out. A router with RIP alone needs 28 MB with FRR
  and 50 MB with all processes of frr-rust.
- The time until all RIP routes are there, 0.24 to 0.32 s, is that of the neighbor, which spreads
  its updates. EIGRP routes were there within the resolution of the measurement, some 0.1 s.
- FRR's RIP loses routes if more come at once than fit in its socket buffer, also from itself:
  of 10000, FRR to FRR had 6275 at most in half a minute.
- Not measured: LDP and Babel with many routes, for which the kernel here lacks MPLS and IPv6.
