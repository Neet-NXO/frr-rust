//! Zebra as a part of the single `frr` process.

use crate::server::{Handle, Options, Reply, ThreadStart, Zebra};
use crate::cli;
use crate::config::Sections;
use crate::server;
use bfd_api::Bfd;
use filter::Filters;
use module_api::*;
use std::io::Write;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

pub struct ZebraModule {
    /// Keep the routes of a previous process for this long; zero: until the rules are complete.
    pub graceful: Duration,
    /// Leave the routes in the kernel at exit.
    pub retain: bool,
}

/// After a crash, how long protocols have to announce their routes again.
const RESTART_TIME: Duration = Duration::from_secs(300);

struct Running {
    h: Handle,
    ctx: Context,
    zebra: Mutex<Option<(Zebra, Vec<Subscription>)>>,
    filters: Mutex<Filters>,
}

const COMMANDS: &[Command] = {
    use Section::*;
    &[
        Command::exec("show interface [<brief|description|IFNAME>] [vrf <NAME|all>] [json]", "Interfaces and their addresses"),
        Command::exec("show interface vrf <NAME|all> [<brief|description>] [json]", "Interfaces of a VRF"),
        Command::exec("show interface nexthop-group [json]", "Next hops by interface"),
        Command::exec("show vrf [json]", "VRFs"),
        Command::exec("show vrf [<NAME|all>] vni [json]", "VRFs and their L3 VNIs"),
        Command::exec("show <ip|ipv6> <nht|import-check> [vrf <NAME|all>] [<A.B.C.D|X:X::X:X>] [mrib] [json]", "Next hops that protocols follow"),
        Command::exec("show <ip|ipv6> nht route-map [vrf <NAME|all>] [json]", "Route maps for next hops"),
        Command::exec("show <ip|ipv6> protocol [vrf <NAME|all>] [json]", "Route maps between protocols and the kernel"),
        Command::exec("show [<ip|ipv6>] router-id [vrf <NAME|all>] [json]", "Router ID"),
        Command::exec("show <ip|ipv6> forwarding [json]", "Whether packets are forwarded"),
        Command::exec("show [<ip|ipv6>] neighbor [json]", "Neighbors of the kernel"),
        Command::exec("show static routes [vrf <NAME|all>] [json]", "Static routes and whether they are in use"),
        Command::exec("show bfd static route [json]", "Static routes that BFD watches"),
        Command::exec("show zebra client [summary] [json]", "Protocols that are connected"),
        Command::exec("show zebra <dplane|metaq> [json]", "Work for the kernel"),
        Command::exec("show zebra router table summary [json]", "Sizes of the routing tables"),
        Command::exec("show debugging", "What is followed in the log"),
        Command::exec("clear fpm counters", "Count from zero"),
        Command::exec("show ip <route|fib> [{vrf <NAME|all>|table <all|(1-4294967295)>|mrib}] [{tag (1-4294967295)|A.B.C.D/M longer-prefixes|supernets-only}] [<kernel|connected|local|static|bgp|ospf|isis|openfabric|rip|eigrp|babel|nhrp|table>] [nexthop-group [summary [ecmp-count <eq|lt|gt> (1-256)]]] [failed] [json [brief]]", "IPv4 routing table, or what the kernel has of it"),
        Command::exec("show ip <route|fib> [{vrf <NAME|all>|table <all|(1-4294967295)>|mrib}] <A.B.C.D|A.B.C.D/M> [nexthop-group] [json [brief]]", "One IPv4 route"),
        Command::exec("show ip <route|fib> summary [{vrf <NAME|all>|table <all|(1-4294967295)>|mrib}] [prefix] [json]", "Number of routes by protocol; with `prefix`, of prefixes"),
        Command::exec("show ip <route|fib> [{vrf <NAME|all>|table <all|(1-4294967295)>|mrib}] summary [prefix] [json]", "Number of routes by protocol; with `prefix`, of prefixes"),
        Command::exec("show ipv6 <route|fib> [{vrf <NAME|all>|table <all|(1-4294967295)>|mrib}] [{tag (1-4294967295)|X:X::X:X/M longer-prefixes}] [<kernel|connected|local|static|bgp|ospf6|isis|openfabric|ripng|babel|nhrp|table>] [nexthop-group [summary [ecmp-count <eq|lt|gt> (1-256)]]] [failed] [json [brief]]", "IPv6 routing table, or what the kernel has of it"),
        Command::exec("show ipv6 <route|fib> [{vrf <NAME|all>|table <all|(1-4294967295)>|mrib}] <X:X::X:X|X:X::X:X/M> [nexthop-group] [json [brief]]", "One IPv6 route"),
        Command::exec("show ipv6 <route|fib> summary [{vrf <NAME|all>|table <all|(1-4294967295)>|mrib}] [prefix] [json]", "Number of routes by protocol; with `prefix`, of prefixes"),
        Command::exec("show ipv6 <route|fib> [{vrf <NAME|all>|table <all|(1-4294967295)>|mrib}] summary [prefix] [json]", "Number of routes by protocol; with `prefix`, of prefixes"),
        Command::exec("show nexthop-group rib [singleton] [<ip|ipv6>] [<kernel|zebra|static|bgp|ospf|ospf6|isis|openfabric|rip|ripng|eigrp|babel|nhrp>] [vrf <NAME|all>] [json [brief]]", "Next hops and groups of them that the kernel has, or only those that routes of a protocol use"),
        Command::exec("show nexthop-group rib (1-4294967295) [json [brief]]", "One next hop or group"),
        Command::exec("show zebra [json]", "Size of the RIB"),
        Command::exec("show mpls table [(16-1048575)] [json]", "MPLS forwarding table"),
        Command::exec("show mpls status [json]", "Whether the kernel has MPLS"),
        Command::exec("show mpls fec [<A.B.C.D/M|X:X::X:X/M>] [json]", "Labels for prefixes"),
        Command::exec("show label-table [json]", "Labels in use"),
        Command::exec("show evpn [json]", "Number of VNIs, multihoming"),
        Command::exec("show evpn vni [<detail|(1-16777215)>] [json]", "VNIs"),
        Command::exec("show evpn <rmac|next-hops> vni <all|(1-16777215)> [json]", "Routers behind VXLANs"),
        Command::exec("show evpn rmac vni (1-16777215) mac X:X:X:X:X:X [json]", "One router behind a VXLAN"),
        Command::exec("show evpn next-hops vni (1-16777215) ip <A.B.C.D|X:X::X:X> [json]", "One router behind a VXLAN"),
        Command::exec("show evpn next-hops svd [ip <A.B.C.D|X:X::X:X>] [json]", "Routers behind VXLAN devices that serve many VNIs"),
        Command::exec("show evpn <mac|arp-cache> vni <all|(1-16777215)> vtep <A.B.C.D|X:X::X:X> [json]", "What is behind one endpoint"),
        Command::exec("show evpn <mac|arp-cache> vni <all|(1-16777215)> detail [json]", "Hosts in detail"),
        Command::exec("show evpn <es-peer|l2-nh> [json]", "Routers with the same segments"),
        Command::exec("show evpn es-evi [vni (1-16777215)] [detail] [json]", "Networks of segments"),
        Command::exec("show evpn access-vlan [<detail|IFNAME (1-4094)>] [json]", "VLANs and their networks"),
        Command::exec("show evpn mac vni <all|(1-16777215)> [json]", "MAC addresses in VNIs"),
        Command::exec("show evpn arp-cache vni <all|(1-16777215)> [json]", "Neighbors in VNIs"),
        Command::exec("show evpn mac vni (1-16777215) mac X:X:X:X:X:X [json]", "One MAC address"),
        Command::exec("show evpn arp-cache vni (1-16777215) ip <A.B.C.D|X:X::X:X> [json]", "One neighbor"),
        Command::exec("show evpn es [<detail|ESI>] [json]", "Ethernet segments"),
        Command::exec("show segment-routing srv6 locator [json]", "SRv6 locators"),
        Command::exec("show segment-routing srv6 locator NAME [detail] [json]", "One SRv6 locator"),
        Command::exec("show segment-routing srv6 [locator NAME] sid [X:X::X:X] [json]", "SRv6 segments"),
        Command::exec("show segment-routing srv6 manager [json]", "Parameters of SRv6"),
        Command::exec("show pbr", "Policy routing"),
        Command::exec("show pbr map [NAME] [detail] [json]", "Policy routing maps"),
        Command::exec("show pbr rule", "Rules of policy routing in the kernel"),
        Command::exec("show pbr <ipset|iptable> [WORD]", "Filters of policy routing"),
        Command::exec("show pbr <interface|nexthop-groups> [NAME] [json]", "Interfaces and next hop groups of policy routing"),
        Command::exec("show ipv6 nd ra-interfaces [vrf <NAME|all>] [json]", "Router advertisements"),
        Command::exec("show fpm <status|counters> [json]", "Export of the forwarding table"),
        Command::exec("resync", "Compare everything with the kernel and repair differences"),
        Command::config(Top, "ip forwarding", "Forward IPv4 packets"),
        Command::config(Top, "ipv6 forwarding", "Forward IPv6 packets"),
        Command::config(Top, "<ip|ipv6> nht resolve-via-default [vrf NAME]", "Let next hops resolve through the default route"),
        Command::config(Top, "<ip|ipv6> nht <PROTOCOL|any> route-map NAME [vrf NAME]", "Decide which next hops a protocol may use"),
        Command::config(Top, "<ip|ipv6> protocol <PROTOCOL|any> route-map NAME [vrf NAME]", "Decide which routes of a protocol go to the kernel"),
        Command::config(Top, "router-id A.B.C.D [vrf NAME]", "Router ID"),
        Command::config(Top, "ip router-id A.B.C.D [vrf NAME]", "Router ID"),
        Command::config(Top, "ipv6 router-id X:X::X:X [vrf NAME]", "Router ID"),
        Command::config(Vrf, "<ip|ipv6> nht resolve-via-default", "Let next hops resolve through the default route"),
        Command::config(Vrf, "<ip|ipv6> nht <PROTOCOL|any> route-map NAME", "Decide which next hops a protocol may use"),
        Command::config(Vrf, "<ip|ipv6> protocol <PROTOCOL|any> route-map NAME", "Decide which routes of a protocol go to the kernel"),
        Command::config(Vrf, "router-id A.B.C.D", "Router ID"),
        Command::config(Vrf, "ip router-id A.B.C.D", "Router ID"),
        Command::config(Vrf, "ipv6 router-id X:X::X:X", "Router ID"),
        Command::config(Top, "<ip|ipv6> import-table (1-252) [mrib] [distance (1-255)] [route-map NAME]", "Use the routes that other programs have put in a table; `mrib`: only to find where multicast packets come from"),
        Command::config(Top, "zebra route-map delay-timer (0-600)", "Seconds from a change of a route map to its effect on the kernel"),
        Command::config(Top, "zebra nexthop-group keep (1-3600)", "Seconds that next hop groups stay in the kernel without a route"),
        Command::config(Top, "zebra nexthop kernel enable", "Use next hop objects of the kernel, if it has them; without, each route in the kernel carries its next hops"),
        Command::config(Top, "zebra nexthop proto only", "Use next hop objects of the kernel only for groups that a protocol manages; none does, so each route carries its next hops"),
        Command::config(Top, "zebra nexthop resolve-via-backup", "Next hops can use the backup of the route to them; always so"),
        Command::config(Top, "mpls fec nexthop-resolution", "Labels lead to next hops that are not neighbors as well; always so"),
        Command::config(Vrf, "mpls fec nexthop-resolution", "Labels lead to next hops that are not neighbors as well; always so"),
        Command::config(Top, "ip table range (1-4294967295) (1-4294967295)", "Routing tables for the redirections of Flowspec"),
        Command::config(Top, "mpls label bind <A.B.C.D/M|X:X::X:X/M> <(16-1048575)|implicit-null|explicit-null>", "Our label for a labeled unicast route"),
        Command::config(Top, "fpm use-next-hop-groups", "Export next hop groups and refer to them; without, each route has its next hops"),
        Command::config(Top, "fpm use-route-replace", "Export a change of a route as one message; without, as removal and addition"),
        Command::config(NexthopGroup, "backup-group NAME", "Group that serves while no next hop of this one can be used"),
        Command::config(NexthopGroup, "resilient buckets (1-256) idle-timer (1-4294967295) unbalanced-timer (1-4294967295)", "Keep flows on their next hops when others come or go"),
        Command::config(PbrMap, "match ecn (0-3)", "ECN bits"),
        Command::config(PbrMap, "set <src-ip|dst-ip> <A.B.C.D|X:X::X:X>", "Change an address of the packet"),
        Command::config(PbrMap, "set <src-port|dst-port> (1-65535)", "Change a TCP or UDP port"),
        Command::config(PbrMap, "set dscp DSCP", "Change the traffic class"),
        Command::config(PbrMap, "set ecn (0-3)", "Change the ECN bits"),
        Command::config(Top, "allow-external-route-update", "Let other programs replace our routes in the kernel"),
        Command::config(Top, "zebra protodown reason-bit (0-31)", "Our bit among the reasons to keep an interface down"),
        Command::config(Top, "debug zebra <events|kernel [msgdump [<recv|send>]]|rib [detailed]|nht [detailed]|pbr>", "Follow in the log"),
        Command::config(Top, "debug <pbr [{map|zebra|nht|events}]|static [{events|route|bfd|srv6}]>", "Follow in the log"),
        Command::config(Top, "ip route <A.B.C.D/M|A.B.C.D A.B.C.D> <A.B.C.D [IFNAME]|IFNAME|blackhole|reject> [tag (1-4294967295)] [(1-255)] [metric (0-4294967295)] [weight (1-65535)] [<vrf NAME|table (1-4294967295)>] [nexthop-vrf NAME] [label LABELS] [segments SIDS [encap-behavior <H_Encaps|H_Encaps_Red>]] [color (1-4294967295)] [onlink] [bfd [multi-hop] [source ADDRESS] [profile NAME]]", "Static IPv4 route"),
        Command::config(Top, "ipv6 route X:X::X:X/M [from X:X::X:X/M] <X:X::X:X [IFNAME]|IFNAME|blackhole|reject> [tag (1-4294967295)] [(1-255)] [metric (0-4294967295)] [weight (1-65535)] [<vrf NAME|table (1-4294967295)>] [nexthop-vrf NAME] [label LABELS] [segments SIDS [encap-behavior <H_Encaps|H_Encaps_Red>]] [color (1-4294967295)] [onlink] [bfd [multi-hop] [source ADDRESS] [profile NAME]]", "Static IPv6 route"),
        Command::config(Vrf, "table <auto|(1-4294967295)>", "Create the VRF, with this routing table"),
        Command::config(Vrf, "ip route <A.B.C.D/M|A.B.C.D A.B.C.D> <A.B.C.D [IFNAME]|IFNAME|blackhole|reject> [tag (1-4294967295)] [(1-255)] [metric (0-4294967295)] [weight (1-65535)] [nexthop-vrf NAME] [label LABELS] [segments SIDS [encap-behavior <H_Encaps|H_Encaps_Red>]] [color (1-4294967295)] [onlink] [bfd [multi-hop] [source ADDRESS] [profile NAME]]", "Static IPv4 route"),
        Command::config(Vrf, "ipv6 route X:X::X:X/M [from X:X::X:X/M] <X:X::X:X [IFNAME]|IFNAME|blackhole|reject> [tag (1-4294967295)] [(1-255)] [metric (0-4294967295)] [weight (1-65535)] [nexthop-vrf NAME] [label LABELS] [segments SIDS [encap-behavior <H_Encaps|H_Encaps_Red>]] [color (1-4294967295)] [onlink] [bfd [multi-hop] [source ADDRESS] [profile NAME]]", "Static IPv6 route"),
        Command::config(Top, "fpm address <A.B.C.D|X:X::X:X> [port (1-65535)]", "Export the forwarding table to this receiver"),
        Command::config(Top, "mpls lsp (16-1048575) <A.B.C.D|X:X::X:X> <(16-1048575)|explicit-null|implicit-null>", "Static label switched path"),
        Command::config(Top, "mpls label dynamic-block (16-1048575) (16-1048575)", "Labels for protocols"),
        Command::config(Top, "pbr table range (10000-4294966272) (10000-4294966272)", "Routing tables for policy routing"),
        Command::config(Top, "pbr-map NAME seq (1-700)", "Policy routing map"),
        Command::config(Top, "nexthop-group NAME", "Next hops for policy routing"),
        Command::config(Top, "segment-routing", "Segment routing"),
        Command::config(NexthopGroup, "nexthop <A.B.C.D [IFNAME]|X:X::X:X [IFNAME]|IFNAME> [nexthop-vrf NAME] [label LABELS] [weight (1-255)] [onlink]", "Next hop"),
        Command::config(PbrMap, "match <src-ip|dst-ip> <A.B.C.D/M|X:X::X:X/M>", "Address of the packet"),
        Command::config(PbrMap, "match ip-protocol NAME", "Protocol, by name or number"),
        Command::config(PbrMap, "match <src-port|dst-port> (1-65535)", "TCP or UDP port"),
        Command::config(PbrMap, "match dscp DSCP", "Traffic class, such as ef, cs3, af21 or a number"),
        Command::config(PbrMap, "match mark (1-4294967295)", "Mark by the packet filter"),
        Command::config(PbrMap, "set nexthop <A.B.C.D [IFNAME]|X:X::X:X [IFNAME]|IFNAME|blackhole> [nexthop-vrf NAME]", "Send there"),
        Command::config(PbrMap, "set nexthop-group NAME", "Send to these next hops"),
        Command::config(PbrMap, "set vrf <unchanged|NAME>", "Use the routes of this VRF"),
        Command::config(SegmentRouting, "srv6", "Segment routing over IPv6"),
        Command::config(Srv6, "locators", "Locators"),
        Command::config(Srv6, "encapsulation", "Encapsulation"),
        Command::config(Srv6, "static-sids", "Static segments"),
        Command::config(Srv6Encap, "source-address X:X::X:X", "Source of encapsulated packets"),
        Command::config(Srv6Locators, "locator NAME", "Locator"),
        Command::config(Srv6Locator, "prefix X:X::X:X/M [block-len (1-64)] [node-len (1-64)] [func-bits (1-64)]", "Prefix for the segments of this router"),
        Command::config(Srv6Locator, "behavior usid", "Compressed segments"),
        Command::config(Srv6Locator, "flavor psp", "Penultimate segment pop"),
        Command::config(Srv6Locator, "format <usid-f3216|usid-f4816|uncompressed-f4024>", "Structure of the segments"),
        Command::config(Srv6Sids, "sid X:X::X:X/M locator NAME behavior <uN|uA interface IFNAME [nexthop X:X::X:X]|<uDT4|uDT6|uDT46> vrf NAME>", "Static segment"),
        Command::config(Vrf, "vni (1-16777215) [prefix-routes-only]", "VNI for routing between VXLANs; `prefix-routes-only`: not to hosts"),
        Command::config(Top, "vni (1-16777215) [prefix-routes-only]", "VNI for routing between VXLANs in the default VRF"),
        Command::config(Top, "evpn mh mac-holdtime (0-86400)", "How long a MAC address stays that no other router of its segment announces any more"),
        Command::config(Top, "evpn mh neigh-holdtime (0-86400)", "The same for the IP address of a host"),
        Command::config(Top, "evpn mh startup-delay (0-3600)", "How long segments stay down after the start, and after all uplinks were down"),
        Command::config(Top, "evpn mh redirect-off", "Do not let the kernel send frames for a failed port to the other routers of the segment"),
        Command::config(Top, "evpn accept-bgp-seq", "Accept hosts from BGP with a lower mobility sequence number than before"),
        Command::config(Interface, "mpls <enable|disable>", "Accept labelled packets"),
        Command::config(Interface, "pbr-policy NAME", "Apply a policy routing map to packets that arrive here"),
        Command::config(Interface, "evpn mh es-id ESI", "Ethernet segment, by number or ten bytes"),
        Command::config(Interface, "evpn mh es-sys-mac X:X:X:X:X:X", "System MAC address of the Ethernet segment"),
        Command::config(Interface, "evpn mh es-df-pref (1-65535)", "Preference as designated forwarder"),
        Command::config(Interface, "evpn mh uplink", "Without such interfaces, segments are taken down"),
        Command::config(Interface, "evpn mh bypass", "Treat the segment as an ordinary port for now"),
        Command::config(Interface, "ipv6 nd suppress-ra", "Do not send router advertisements"),
        Command::config(Interface, "ipv6 nd ra-interval <(1-1800)|msec (70-1800000)>", "Time between advertisements"),
        Command::config(Interface, "ipv6 nd ra-lifetime (0-9000)", "How long this is a default router"),
        Command::config(Interface, "ipv6 nd ra-fast-retrans", "Send the first advertisements quickly"),
        Command::config(Interface, "ipv6 nd ra-hop-limit (0-255)", "Hop limit for hosts"),
        Command::config(Interface, "ipv6 nd ra-retrans-interval (0-4294967295)", "Retransmission interval for hosts, in milliseconds"),
        Command::config(Interface, "ipv6 nd reachable-time (1-3600000)", "Reachable time for hosts, in milliseconds"),
        Command::config(Interface, "ipv6 nd mtu (1-65535)", "MTU for hosts"),
        Command::config(Interface, "ipv6 nd <managed-config-flag|other-config-flag|home-agent-config-flag|adv-interval-option>", "Flags"),
        Command::config(Interface, "ipv6 nd home-agent-preference (0-65535)", "Home agent preference"),
        Command::config(Interface, "ipv6 nd home-agent-lifetime (1-65520)", "Home agent lifetime"),
        Command::config(Interface, "ipv6 nd router-preference <high|medium|low>", "Default router preference"),
        Command::config(Interface, "ipv6 nd prefix X:X::X:X/M [<(0-4294967295)|infinite> <(0-4294967295)|infinite>] [off-link] [no-autoconfig] [router-address]", "Prefix, with valid and preferred lifetime"),
        Command::config(Interface, "ipv6 nd rdnss X:X::X:X [<(0-4294967295)|infinite>]", "DNS server"),
        Command::config(Interface, "ipv6 nd dnssl DOMAIN [<(0-4294967295)|infinite>]", "DNS search domain"),
        Command::config(Interface, "ipv6 nd nat64 X:X::X:X/M [lifetime <(0-65535)|auto>]", "NAT64 prefix"),
        Command::config(Interface, "ip address A.B.C.D/M [label NAME]", "IPv4 address"),
        Command::config(Interface, "ip address A.B.C.D peer A.B.C.D/M [label NAME]", "IPv4 address, and that of the other end"),
        Command::config(Interface, "bandwidth (1-1000000)", "Speed in Mbit/s, for the metrics of protocols"),
        Command::config(Interface, "multicast [<enable|disable>]", "Multicast"),
        Command::config(Interface, "ipv6 address X:X::X:X/M", "IPv6 address"),
        Command::config(Interface, "shutdown", "Take the interface down"),
        Command::config(Interface, "mtu (68-65535)", "Maximum packet size"),
        Command::config(Interface, "mac-address X:X:X:X:X:X", "Hardware address"),
        Command::config(Interface, "description LINE...", "Description"),
        Command::config(Interface, "master IFNAME", "Join a VRF, bridge or bond"),
        Command::config(Interface, "type <dummy|bridge|bond MODE|vlan (1-4094) parent IFNAME|macvlan parent IFNAME|veth peer IFNAME|vxlan (1-16777215) [local ADDRESS] [port (1-65535)]>", "Create the interface"),
    ]
};

impl Module for ZebraModule {
    fn name(&self) -> &'static str {
        "zebra"
    }
    fn commands(&self) -> &'static [Command] {
        COMMANDS
    }
    fn uses_rib(&self) -> bool {
        false
    }
    fn follows_system(&self) -> bool {
        true
    }
    fn handover_format(&self) -> u32 {
        1
    }
    fn start(&self, ctx: Context) -> Result<Arc<dyn Instance>, String> {
        let c = ctx.clone();
        let zebra = Zebra::start(Options {
            config: None,
            graceful: if ctx.restarted() { RESTART_TIME } else { self.graceful },
            retain: self.retain,
            wait: true,
            successor: ctx.takes_over(),
            on_thread_start: ThreadStart(Arc::new(move || c.enter())),
        })
        .map_err(|e| e.to_string())?;
        let h = zebra.handle();
        let to = h.clone();
        let bfd = ctx.services().watch::<dyn Bfd>(move |b| to.set_bfd(b));
        let r = Running { h, zebra: Mutex::new(Some((zebra, vec![bfd]))), filters: Mutex::default(), ctx };
        if !r.ctx.takes_over() {
            r.provide();
        }
        Ok(Arc::new(r))
    }
}

/// A complete command for the server, or `None` if the place is not ours.
fn full(l: &ConfigLine) -> Option<String> {
    use Section::*;
    let ours = match l.path.first() {
        None => !matches!(l.words().1[0], "show" | "write" | "resync"),
        Some((s, _)) => matches!(s, Interface | Vrf | NexthopGroup | PbrMap | SegmentRouting),
    };
    let mut s = Sections::default();
    for (_, head) in l.path.iter().filter(|_| ours) {
        s.command(head);
    }
    ours.then(|| s.command(&l.line)).flatten()
}

fn error(e: server::CmdError) -> CmdError {
    match e {
        server::CmdError::Unknown => CmdError::Unknown,
        server::CmdError::Failed(e) => CmdError::Failed(e),
        server::CmdError::Absent(e) => module_api::absent(e),
    }
}

impl Running {
    fn provide(&self) {
        let s = self.ctx.services().provide::<dyn RibService>(Arc::new(self.h.clone()));
        if let Some(z) = &mut *self.zebra() {
            // Nobody else is to connect while the rest ends.
            z.1.insert(0, s);
        }
    }
    fn zebra(&self) -> std::sync::MutexGuard<'_, Option<(Zebra, Vec<Subscription>)>> {
        self.zebra.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Instance for Running {
    fn loaded(&self, all: bool) {
        self.h.loaded(all);
    }
    fn configure(&self, lines: &[ConfigLine]) -> Vec<Result<(), CmdError>> {
        // Lists and route maps go along, as other lines may refer to them.
        let mut filters = self.filters.lock().unwrap_or_else(PoisonError::into_inner);
        let old = filters.clone();
        let lists: Vec<Option<Result<(), CmdError>>> = lines.iter().map(|l| match filters.configure(l) {
            Err(CmdError::Unknown) => None,
            r => Some(r),
        }).collect();
        let moved = (*filters != old).then(|| filters.clone());
        drop(filters);
        let full: Vec<Option<String>> = lines.iter().zip(&lists).map(|(l, f)| full(l).filter(|_| f.is_none())).collect();
        let mut results = self.h.configure_with(moved, full.iter().flatten().cloned().collect()).into_iter();
        full.iter().zip(lists)
            .map(|(f, list)| if let Some(r) = list { r } else { match f.as_ref().and_then(|_| results.next()) {
                None => Err(CmdError::Unknown),
                // With text if the kernel refused, which was logged. It is tried
                // again when something changes.
                Some(Ok(_)) => Ok(()),
                Some(Err(e)) => Err(error(e)),
            } })
            .collect()
    }

    fn running_config(&self) -> String {
        self.h.run("show running-config").unwrap_or_default()
    }

    fn command(&self, line: &str, out: &mut dyn Write) -> Result<(), CmdError> {
        let w: Vec<&str> = line.split_whitespace().collect();
        let line = match w[..] {
            ["show", "interface" | "vrf" | "zebra" | "evpn" | "pbr" | "fpm" | "neighbor" | "router-id", ..] => line,
            ["show", "segment-routing", "srv6", ..] | ["show", "ipv6", "nd", "ra-interfaces", ..] => line,
            ["show", "mpls", "table" | "fec" | "status", ..] | ["show", "label-table", ..] | ["show", "static", "routes", ..] => line,
            ["show", "bfd", "static", "route", ..] | ["show", "debugging"] | ["clear", "fpm", "counters"] | ["resync"] => line,
            ["show", "ip" | "ipv6", "route" | "fib" | "nht" | "import-check" | "protocol" | "router-id" | "forwarding" | "neighbor", ..] => line,
            ["show", "nexthop-group", "rib", ..] => line,
            _ => return Err(CmdError::Unknown),
        };
        match self.h.command(line) {
            Reply::Text(Ok(t)) => out.write_all(t.as_bytes())?,
            Reply::Text(Err(e)) => return Err(error(e)),
            Reply::Routes(v) => {
                let mut b = std::io::BufWriter::with_capacity(1 << 16, out);
                cli::write_routes(&mut b, v)?;
                b.flush()?;
            }
        }
        Ok(())
    }

    fn export(&self, to: &mut handover::Out) -> Result<(), String> {
        self.h.export(to)
    }
    fn resume(&self) {
        self.h.resume();
    }
    fn release(&self) {
        self.h.release();
    }
    fn adopt(&self, from: &mut handover::In) -> Result<(), String> {
        self.h.adopt(from)
    }
    fn go(&self) {
        self.h.go();
        self.provide();
    }

    fn stop(&self, why: Stop) {
        let z = self.zebra().take();
        if let Some((zebra, services)) = z {
            drop(services);
            if why == Stop::Restart { zebra.restart() } else { drop(zebra) }
        }
    }
}
