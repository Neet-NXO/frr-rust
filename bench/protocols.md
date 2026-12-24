# The protocols besides BGP

`tools/bench_protocols.py`, both on the same machine (4 cores), two runs each, 2026-12-24.
FRR 10.7.1 is built with `-O2`. Memory is the proportional set size of all processes of
the router, CPU time that of all of them. The neighbor is always ours.

| | FRR 10.7.1 | frr-rust |
|---|---|---|
| Nothing configured, FRR with 18 daemons: memory (MB) | 91.0 / 90.9 | 18.3 / 18.2 |
| 10000 RIP routes: CPU (s) | 0.17 / 0.18 | 0.04 / 0.04 |
| 10000 RIP routes: memory before and after (MB) | 28.2, 41.8 | 21.5, 25.7 |
| 10000 EIGRP routes: CPU (s) | 0.20 / 0.20 | 0.08 / 0.08 |
| 10000 EIGRP routes: memory before and after (MB) | 27.2, 40.7 | 21.8, 30.4 |
| 300 BFD sessions, 300 ms: CPU (% of a core) | 7.0 / 6.4 | 8.1 / 7.7 |
| 300 BFD sessions: memory (MB) | 31.1 / 30.9 | 23.1 / 23.1 |

- frr-rust runs a process for each protocol that is configured, FRR the daemons that it is told
  to. When frr-rust still ran all of them, 16 idle processes took 39 MB, compared with the 91 MB of FRR.
- The time until all RIP routes are there, 0.26 to 0.34 s, is that of the neighbor, which spreads
  its updates. EIGRP routes were there within 0.2 s, close to the resolution of the measurement.
- FRR's RIP loses routes if more come at once than fit in its socket buffer, also from itself:
  of 10000, FRR to FRR had 6275 at most in half a minute.
- Not measured: LDP and Babel with many routes, for which the kernel here lacks MPLS and IPv6.
