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
  next hop, ORF, roles, hostname, dynamic, software version, paths limit,
  link-local next hop.
* EVPN over VXLAN: routes for our networks, hosts and Ethernet segments
  (types 1 to 4, with election of the designated forwarder), prefixes of VRFs
  (type 5), and the hosts, endpoints and prefixes that others announce.
* iBGP, eBGP, confederations, route reflection, route server, dynamic
  neighbours, peer groups, neighbours by interface (unnumbered), one
  administrative domain, local-as, as-override, remove-private-as, allowas-in.
* Decision process with all `bgp bestpath` options, multipath, AIGP, damping.
* Route maps, prefix, AS path and community lists, conditional advertisement,
  aggregation, weighted ECMP and link bandwidth, next hop characteristics,
  max-med, `network`, `redistribute`, default-originate, maximum-prefix.
* MD5, TTL security, BFD, RPKI, VRFs and route leaking between them.
* RFC 7606 error handling, send hold timer.
* MPLS: labels for labeled unicast (by prefix or from the global block), VPN
  labels by VRF or next hop, label switching between VPN domains; VPN routes in
  the RIB with their labels.
* SRv6: segments for VRFs, by address family or for both, and for the default
  VRF (`sid export`), from a locator of the RIB or explicit; routes with
  segments are installed with them.
* BGP-LS: while a neighbour has the link-state family, the databases of IS-IS,
  OpenFabric, OSPFv2 and OSPFv3 (`ted-api`) become routes: nodes, links,
  prefixes and SRv6 segments with their attributes. As in FRR, OSPFv2 and
  IS-IS tell them only with `mpls-te on` and `mpls-te export`. With `distribute
  bgp-fabric-link-state` also this router, its BGP sessions, its prefixes and the static
  SRv6 segments of the RIB
  (RFC 9086). All databases have the identifier 0; only those of the default VRF count.
* Flowspec rules become filters of nftables. Rules from outside must be about addresses that
  the neighbour has the best route to (RFC 8955, section 6, and RFC 9117), unless `no neighbor X
  flowspec-validation` is set.
* RPKI caches over TCP and SSH, by VRF and with preferences.
* BMP: routes before and after policy, Loc-RIB, mirroring, statistics. MRT
  files with messages, state changes and tables.
* The `show`, `clear` and `debug` commands of FRR for all of this, with the
  same text and JSON.
* SNMP through the main program's AgentX: BGP4-MIB, BGP4V2-MIB and
  MPLS-L3VPN-STD-MIB with their notifications (`bgp snmp traps`). Read only.

Not done:

* BGP-LS: what neighbours announce is not used for path computation.
* VNC (RFAPI) is left out on purpose.

Filters, route maps and checks apply in the order of FRR 10.7.1
(`bgp_update`, `subgroup_announce_check`). Inbound: loops, local addresses,
distribute-list, prefix-list, filter-list, weight, route-map, next hop, site of
origin. Outbound: communities, ORF, distribute-list, prefix-list, filter-list, AS
loop, reflection, conditional advertisement, unsuppress-map or route-map, site of
origin, remove-private-AS, as-override, graceful shutdown. A reflector uses a
route map only to filter, unless `bgp route-reflector allow-outbound-policy` is
set. While its condition holds, what an advertise map permits is sent as that map
leaves it, without the outbound route map.

## Differences from FRR

See [docs/frr-differences.md](../../docs/frr-differences.md).

## Tests

* `cargo test -p frr-bgp`: codec, tables, engine and sessions over TCP.
* `tests/interop/run.sh`: the same configuration and routes are given to FRR
  10.7.1 and to this implementation, and what neighbours receive is compared.
  Needs no IPv6 in the kernel; link-local neighbours are only tested in
  `cargo test` so far.
  `known/` lists the differences that remain, with the reason.
* `crates/frr-bgp/tests/host.sh`: two complete routers, including a RIB process
  that is killed. `crates/frr-bgp/tests/vpn.sh`: MPLS and SRv6 VPNs and EVPN with VRFs
  between them; needs a kernel that has these (`tools/vmroot.sh`).
* `bench/`: speed and memory compared with FRR.
