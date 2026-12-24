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
  (RFC 9086).
* RPKI caches over TCP and SSH, by VRF and with preferences.
* BMP: routes before and after policy, Loc-RIB, mirroring, statistics. MRT
  files with messages, state changes and tables.
* The `show`, `clear` and `debug` commands of FRR for all of this, with the
  same text and JSON.
* SNMP through the main program's AgentX: BGP4-MIB, BGP4V2-MIB and
  MPLS-L3VPN-STD-MIB with their notifications (`bgp snmp traps`). Read only.

Not done yet:

* BGP-LS: what neighbours announce is not used for path computation.
* VNC.

Filters, route maps and checks apply in the order of FRR 10.7.1
(`bgp_update`, `subgroup_announce_check`). Inbound: loops, local addresses,
distribute-list, prefix-list, filter-list, weight, route-map, next hop, site of
origin. Outbound: communities, ORF, distribute-list, prefix-list, filter-list, AS
loop, reflection, conditional advertisement, unsuppress-map or route-map, site of
origin, remove-private-AS, as-override, graceful shutdown. A reflector uses a
route map only to filter, unless `bgp route-reflector allow-outbound-policy` is
set. While its condition holds, what an advertise map permits is sent as that map
leaves it, without the outbound route map.

Different from FRR:

* BGP-LS: networks with several routers (pseudonodes) and OSPFv3 are announced
  too; links have the segments and all other attributes that the protocols know.
  All databases have the identifier 0: if two of the same kind name the same
  thing, the decision process picks one. Only those of the default VRF count.
* When the process with the RIB (zebra) restarts, sessions, tables and labels
  stay and the new process gets all routes again. Next hops, interfaces and
  redistributed routes that it does not have yet count as before for up to 60
  seconds, as other protocols need time to find them again.
* Flowspec: rules become filters of nftables, in the order of RFC 8955. More of
  them can be installed than in FRR: any set of values, only ports, limits of
  the rate, marking, redirection to IPv6 routers. A rule without an action lets
  packets through. As in FRR, the rules of a neighbour are
  not compared with its unicast routes (RFC 8955, section 6); accept them only
  from neighbours that may filter traffic.
* EVPN: duplicate addresses are found here, not in zebra. `show evpn <mac|
  arp-cache> vni <all|N> duplicate` lists them; a host that is frozen is
  withdrawn. As in FRR, a prefix route with a VNI that is not used here
  (downstream VNI) needs a single VXLAN device (`external`).
* Conditional advertisement reacts at once; its timer is accepted and unused.
* With `capability dynamic`, address families can also be added and removed
  without a new session. Add-path still needs one.
* After a change of `bgp labeled-unicast explicit-null`, routes of our own are
  announced again with the new label.
* BMP: routes of an iBGP neighbour are reported as received, without our
  cluster id; LOCAL_PREF is reported for all selected routes; add-path ids are
  included; a route whose next hop is not reachable is still reported as
  after policy. As in FRR, routes before policy need
  `soft-reconfiguration inbound`. A collector that is too slow skips
  intermediate states. Changing listeners or destinations of a target
  reconnects all its collectors.
* `show bgp ... version N`, `debug bgp lptest` and the event counters of update
  groups have no counterpart: routes carry no version here, and update groups
  are built in another way.
* SNMP: absent MED and LOCAL_PREF are -1 and an atomic aggregate is 2 in the
  BGP4-MIB, as RFC 4273 says; FRR has 0 and 1. The BGP4V2-MIB also has the AS
  path as text. The table of routes is in the order that it had when a walk
  through it began.
* `neighbor X capability extended-nexthop` is also announced on sessions over
  IPv4.
* `show`: neighbours are sorted by address, a route has no version, and the
  counters of sent messages differ as updates are packed in another way.
* TCP-AO is not supported by FRR either.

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
