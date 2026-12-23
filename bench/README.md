# BGP benchmark

`run.sh frr|rust` starts one daemon in a network namespace, connects five
neighbours to it (one with 1,000,000 routes, four with 100,000 each), then a
sixth that receives the full table, and finally closes the largest neighbour.
Both daemons read the same `frr-baseline.conf` and get the same generated
routes. Neither installs kernel routes.

Results of two runs each on the same machine (`results/`):

| | FRR 10.7.1 | frr-bgp | Ratio |
|---|---|---|---|
| Full table received and processed (s) | 14.38 / 13.94 | 1.26 / 1.89 | 9.0x |
| CPU for that (s) | 17.64 / 17.12 | 1.10 / 1.71 | 12.4x |
| Memory after convergence (MB) | 1211 / 1211 | 308 / 280 | 4.1x |
| Peak memory (MB) | 1211 / 1211 | 308 / 280 | 4.1x |
| Memory per path (bytes) | 907 / 907 | 231 / 210 | 4.1x |
| New neighbour has the full table (s) | 5.59 / 5.17 | 0.53 / 0.56 | 9.9x |
| Memory after advertising (MB) | 1372 / 1372 | 271 / 262 | 5.1x |
| Loss of the 1M neighbour processed (s) | 4.76 / 5.34 | 0.65 / 0.77 | 7.1x |
| Memory after the loss (MB) | 1352 / 1352 | 181 / 207 | 7.0x |

The routes are generated, not taken from a real table; attribute sharing in a
real table may differ.
