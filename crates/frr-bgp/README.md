# frr-bgp

BGP as a library. It runs on threads of its own inside the main program, reads
FRR's configuration syntax and hands best routes to the RIB through `rib-api`.
FRR 10.7.1 is the reference for behaviour.

* `daemon::Bgp` starts and stops it.
* `src/session.rs`: TCP, OPEN, timers. Sessions parse UPDATEs in parallel.
* `src/engine/`: one thread owns all tables; update groups are written in parallel.
* `src/table.rs`, `src/store.rs`: compact tables and shared attribute sets.

## State of the features

Working:

* IPv4 and IPv6 unicast and multicast, labeled unicast, VPNv4/v6, EVPN,
  Flowspec and link-state routes are received, selected and advertised.
* Capabilities: 4-octet AS, route refresh and enhanced refresh, add-path,
  graceful restart, long-lived graceful restart, extended messages, extended
  next hop, ORF, roles, hostname.
* iBGP, eBGP, confederations, route reflection, route server, dynamic
  neighbours, peer groups, local-as, as-override, remove-private-as, allowas-in.
* Decision process with all `bgp bestpath` options, multipath, AIGP, damping.
* Route maps, prefix, AS path and community lists, conditional advertisement,
  aggregation, `network`, `redistribute`, default-originate, maximum-prefix.
* MD5, TTL security, BFD, RPKI, VRFs and route leaking between them.
* RFC 7606 error handling, send hold timer.

Not done yet:

* EVPN: routes are passed on, but this router does not originate or use them.
* MPLS VPN and SRv6: labels and segments are carried, not allocated or installed.
* Flowspec: rules are passed on, not installed.
* BMP, MRT dumps, unnumbered neighbours, SNMP, `table-map`, VNC.
* TCP-AO is not supported by FRR either.

## Tests

* `cargo test -p frr-bgp`: codec, tables, engine and sessions over TCP.
* `tests/interop/run.sh`: the same configuration and routes are given to FRR
  10.7.1 and to this implementation, and what neighbours receive is compared.
  `known/` lists the differences that remain, with the reason.
* `bench/`: speed and memory compared with FRR.
