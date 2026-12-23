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

- The router ID is new at each start, as RFC 8966 recommends. FRR derives it from a MAC
  address and keeps its sequence number in a file. If that is lost, for example in a crash,
  others can find its routes infeasible for some time. We need no file.
- Filters may be changed while Babel runs. Routes that are allowed again are asked for at
  once.
- `show babel parameters` has our settings instead of paths and the vty port.

## Seen in FRR 10.7.1

- It ignores a retraction of an IPv4 route unless the packet also has an IPv4 next hop, which
  RFC 8966 does not demand. For an IPv6 one without a router ID it stores a source that nobody sent. So
  we always send both.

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
