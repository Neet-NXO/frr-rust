# BGP benchmark

`run.sh frr|rust` starts one daemon in a network namespace, connects five
neighbours to it (one with 1,000,000 routes, four with 100,000 each), then a
sixth that receives the full table, and finally closes the largest neighbour.
Both daemons read the same `frr-baseline.conf` and get the same generated
routes. Neither installs kernel routes.

Results on the same machine, two runs of FRR and three of frr-bgp
(`results/`), measured with all features in place and both daemons at their
default of 16 equal-cost paths. The last column compares the averages:

| | FRR 10.7.1 | frr-bgp | Ratio |
|---|---|---|---|
| Full table received and processed (s) | 12.50 / 12.85 | 1.39 / 1.46 / 1.47 | 8.8x |
| CPU for that (s) | 15.67 / 16.15 | 1.26 / 1.29 / 1.34 | 12.3x |
| Memory after convergence (MB) | 1212 / 1212 | 244 / 254 / 241 | 4.9x |
| Peak memory (MB) | 1212 / 1212 | 311 / 325 / 323 | 3.8x |
| Memory per path (bytes) | 907 / 907 | 183 / 190 / 181 | 4.9x |
| New neighbour has the full table (s) | 4.83 / 5.04 | 0.51 / 0.51 / 0.56 | 9.3x |
| Memory after advertising (MB) | 1372 / 1372 | 273 / 285 / 277 | 4.9x |
| Loss of the 1M neighbour processed (s) | 4.55 / 4.70 | 0.59 / 0.55 / 0.71 | 7.5x |
| Memory after the loss (MB) | 1352 / 1352 | 283 / 292 / 208 | 5.2x |

Runs of frr-bgp vary by about 20%: between 1.2 and 1.7 s for the full table,
and 240 to 320 MB, depending on when memory is given back.

The routes are generated, not taken from a real table; attribute sharing in a
real table may differ.
