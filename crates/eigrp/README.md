# eigrp

EIGRP for IPv4 (RFC 7868). Corresponds to FRR's `eigrpd`, with the same commands and displays.

## What there is

- Neighbors by multicast, and by unicast with `neighbor A.B.C.D`; reliable transport with one
  multicast packet for all neighbors that keep up, retransmission by measured round trip time,
  and the conditional receive mode as a receiver.
- DUAL in full: feasible successors, all active states, stuck in active with SIA queries
  and replies. No route ever runs in a circle, not even while the network converges.
- Equal and unequal cost paths (`maximum-paths`, `variance`), with weights by distance.
- Redistribution as external routes (distance 170), summary addresses, prefix and access lists
  in both directions, all K values, MD5 and HMAC-SHA-256 with key chains, VRFs.
- Changes of filters, summaries and metrics take effect without losing neighbors.

## SNMP

CISCO-EIGRP-MIB of all instances (a VRF is a VPN, 0 the default one), and its notifications:
authentication failure (at most one per second), stuck in active, neighbor down. Written from
the definition of the MIB; FRR returns constants for most of it, so that there is nothing to
compare with. The topology table has room for one path per prefix: the best. Always 0 are the
input queue, pacing, conditional receive and suppressed acknowledgements, which do not exist
here. With HMAC-SHA-256 `cEigrpAuthMode` is missing, because the MIB has no number for it.

## Structure

`dual.rs` is the algorithm for one destination, `engine.rs` the protocol without input and
output. `sim.rs` tests both in simulated time: networks with random failures, changes of cost
and lost packets, where after each single packet all routes are followed to see that none
runs in a circle, and at the end everybody must have found the shortest way. `manager.rs` runs
the engine, one for each `router eigrp`.

## Differences from FRR

FRR 10.7.1's `eigrpd` is unfinished in many places. What we do and it does not:

- **It ignores all news of longer or lost ways** (`eigrp_topology_update_distance` returns
  before it stores a greater distance). Behind an FRR router, a lost network therefore stays
  in the tables of all others until the neighbor goes down. We cannot help this from outside.
- It does not answer queries for networks that it does not know. Such a computation ends when
  the neighbor is reset, after `timers active-time`.
- MD5 authentication does not work, not even between two FRRs: the receiver includes the IP
  header in what it checks. We follow Cisco's format, and accept the hellos of FRR.
- `redistribute` and `ip summary-address` are accepted there, and external routes received, but
  all that has no effect.
- `show ip eigrp neighbors` has real values for uptime, SRTT and RTO; `topology A.B.C.D/M` also
  shows the parts of the metric.

## Limits

- IPv4 only, with classic metrics (no wide metrics, no named mode, no stub routers).
- One AS per VRF: with two, both write to the same routes in the RIB.
- If there are internal and external routes to the same prefix, the distance decides; other
  implementations always prefer the internal one.
- HMAC-SHA-256 has only been tested between ourselves, for want of another implementation.
- `passive-interface default` does not exist, as in FRR.
- What was learned is lost with a restart of the process; neighbors notice and send it again.

## Tests

`cargo test -p eigrp`; the system tests need root. The one for VRFs needs a kernel that has
them: `tools/vmtest-crates.sh eigrp`.
