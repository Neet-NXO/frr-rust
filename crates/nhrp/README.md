# nhrp

Next Hop Resolution Protocol (RFC 2332) for DMVPN: spokes register at hubs over multipoint
GRE tunnels and find direct ways to each other. Corresponds to FRR's `nhrpd`, with the same
commands, displays and JSON.

## What there is

- Hub and spoke for IPv4 and IPv6 inside tunnels over IPv4: registration, resolution,
  forwarding of requests along the routed path, traffic indication, errors, purge requests.
- Shortcut routes, for as long as there is traffic; redirects for packets that netfilter
  logs (`nhrp nflog-group`); passing on multicast packets (`nhrp multicast-nflog-group`).
- NAT in front of spokes, authentication, static maps, MTU, servers by DNS name.
- IPsec with strongSwan over VICI, with a fallback profile; `show dmvpn`.
- The event socket, by which another program accepts or refuses bindings.

## Structure

`engine.rs` is the protocol without input and output, tested in simulated time by `sim.rs`.
`manager.rs` runs it: `net.rs` (tunnel packets, neighbor table, netfilter log), `vici.rs`,
DNS and the event socket. Routes go to the RIB with distance 10, neighbors directly into the
kernel.

## Differences from FRR

- A shortcut counts as used if the kernel has recently sent something to its neighbor. FRR
  looks at the neighbor's state, and so loses shortcuts in use when the hold time is short.
- If ARP packets of a peer overwrite where the kernel thinks that it is, we put that right
  at once.
- `clear ipv6 nhrp ...` leaves IPv4 alone, and the other way round.
- MTUs of bindings are route metrics in the kernel.
- An FRR spoke also installs a route without gateway to the very address that it asked for;
  we only install the prefix.

## Limits

- As in FRR: only the default VRF, and only IPv4 outside of the tunnels.
- Purge requests are answered, but not sent when a route behind us goes away; the other
  side notices at its next renewal.
- What was learned is lost with a restart of the process. Spokes register again within a
  third of the hold time.
- Without strongSwan at hand, IPsec has been tested against a program that speaks VICI in
  its place, not against strongSwan itself.

## Tests

`cargo test -p nhrp --lib` for the protocol. The system tests need GRE and netfilter; without
them in the kernel, use `tools/vmtest-crates.sh nhrp`. They run a hub and two spokes, among
ourselves and with FRR 10.7.1 as the hub and as spokes.
