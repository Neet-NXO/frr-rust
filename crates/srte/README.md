# srte

Segment routing policies and the path computation client, in place of FRR's
`pathd` with its module `pathd_pcep`. Configuration (`segment-routing` /
`traffic-eng`), `show sr-te ...` and messages are those of FRR 10.7.1.

| File | |
|---|---|
| `config.rs` | The configuration, there and back |
| `policy.rs` | Which candidate path of a policy is used, what the RIB and the servers are told. Pure |
| `packet.rs` | PCEP messages |
| `pcep.rs` | Sessions with servers. No IO, no clock: `sim.rs` tests it with simulated servers in simulated time |
| `ted.rs` | Labels for segments given by `nai`, `show pathd ted database` |
| `manager.rs` | Connections, the RIB, commands |
| `show.rs` | `show sr-te` |

## What it does

- Policies (RFC 9256) by color and endpoint, IPv4 and IPv6, with explicit and
  dynamic candidate paths. The usable one with the highest preference is given to the RIB,
  which sends routes with that color over it. The RIB forwards by the first
  label, as if a packet with it had arrived, and says whether that works.
- Binding SIDs. The label is reserved, so that nobody else uses it.
- PCEP (RFC 5440), stateful (RFC 8231), with paths created by the server
  (RFC 8281) and segments (RFC 8408 and 8664, or as in draft 07):
  requests with all constraints, repeated and canceled; synchronization,
  reports, delegation, updates; negotiation of the timers; TCP MD5.
- Segments given by address (`nai prefix`, `nai adjacency`), looked up in the database of the
  protocol that `mpls-te import` names (crate `ted-api`), and again whenever it changes.
  Areas and levels of an instance are seen as one network.
- Several servers. The one with the lowest precedence is responsible. If it
  fails, the next one takes over after `delegation-timeout`; if none is left,
  paths from servers are given up after `session-timeout-interval`.

## Differences from FRR

See [docs/frr-differences.md](../../docs/frr-differences.md).

On a LAN, IS-IS tells the addresses of `nai adjacency` only with `link-params` on the interface.

`crates/frr/tests/policies.sh` tests this with a running IS-IS or OSPF.

## Not there yet

- A server's segments without a label are refused (10/15). FRR also tells the server that it cannot resolve them.
- Paths have at most 8 labels (`rib_api::Labels::MAX`), and an msd above that is accepted but not usable.
- SRv6 segments, which FRR does not have either.
