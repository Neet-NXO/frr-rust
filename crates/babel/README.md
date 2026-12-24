# babel

Babel (RFC 8966) for IPv4 and IPv6, a replacement for FRR's `babeld` with the same
configuration and `show` commands. It runs in the default VRF, like FRR's.

## What it does

- Neighbors by multicast and unicast hellos; link costs by the last three hellos on wired
  links and by the expected number of transmissions (ETX) on wireless ones
- Loop freedom by feasibility distances, with sequence number requests when all routes have
  become infeasible, and an unreachable route while a lost one is held
- Smoothing of metrics, so that a slightly better route is not taken at once
- Round trip times as part of the cost (RFC 9616): `babel enable-timestamps`
- Radio channels: `babel diversity`, `babel channel`
- `redistribute`, access lists and prefix lists per direction and interface

| File | Content |
|---|---|
| `packet.rs` | Messages, their compression and all checks |
| `config.rs` | Configuration, both ways |
| `engine.rs` | The protocol, without sockets and clocks |
| `show.rs` | `show babel ...` |
| `manager.rs` | Sockets, configuration and connection to the RIB |
| `sim.rs` | Tests with many routers in simulated time |

## Differences from FRR

See [docs/frr-differences.md](../../docs/frr-differences.md).

## Not implemented

FRR does not have these either: authentication (RFC 8967) and DTLS (RFC 8968),
source-specific routes (RFC 9079), and IPv4 routes with IPv6 next hops (RFC 9229). Messages that use them are
ignored as RFC 8966 demands.

## Tests

`cargo test -p babel` runs the engine in simulated time. After every packet the simulation
checks that no route of any router leads back, also while links, costs and routes change at
random and packets get lost. The system tests need IPv6 in the kernel, and FRR 10.7.1 in
`/opt/frr` for the tests with it; `tools/vmtest-crates.sh babel` runs them in a virtual
machine.
