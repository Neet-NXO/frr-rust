# Routes in the kernel

1,500,000 IPv4 routes from another process, mostly /24, with five next hops, are written
to the kernel, moved to other next hops and withdrawn. Same machine (4 cores, Linux 6.18),
2026-12-24, one run of FRR 10.7.1 and two of frr-rust. IPv6: 200,000 /48 routes in a virtual
machine without hardware support, so that its times can only be compared with each other.

| | FRR 10.7.1 | frr-rust |
|---|---|---|
| IPv4: written (s) | 20.75 | 1.64 / 1.63 |
| IPv4: other next hops for all (s) | 19.99 | 0.84 / 0.85 |
| IPv4: withdrawn (s) | 19.39 | 1.15 / 1.16 |
| IPv4: memory of the process for the routes (MiB) | 792 | 19.5 |
| IPv4: the same, at its peak (MiB) | 792 | 85 / 73 |
| IPv6: written (s) | 14.02 | 2.90 / 2.71 |
| IPv6: other next hops for all (s) | 15.64 | 3.22 / 3.02 |
| IPv6: withdrawn (s) | 14.41 | 2.26 / 2.31 |
| IPv6: memory of the process for the routes (MiB) | 121.6 | 3.4 / 3.6 |

The kernel needs the same memory for both. The prefixes are generated with the distribution
of the Internet, not taken from a real table. Times of FRR differ by up to 15% between runs.

    cargo build --release -p zebra
    target/release/ribbench ipc report 1500000        # frr-rust
    target/release/ribbench prefixes 1500000 >FILE
    SHARPD=... SHARP_PREFIXES=FILE tools/frr-zebra-bench.sh /opt/frr 1500000

`SHARPD` is FRR's `sharpd` with `tools/sharpd-prefixes.patch`.
