//! The commands, for help and completion.

use module_api::Command;
use module_api::Section::{Interface, Ospf, Ospf6};

const fn i(syntax: &'static str, help: &'static str) -> Command {
    Command::config(Interface, syntax, help)
}
const fn o(syntax: &'static str, help: &'static str) -> Command {
    Command::config(Ospf, syntax, help)
}
const fn s(syntax: &'static str, help: &'static str) -> Command {
    Command::config(Ospf6, syntax, help)
}
const fn x(syntax: &'static str, help: &'static str) -> Command {
    Command::exec(syntax, help)
}

pub const V2: &[Command] = &[
    x("show ip ospf [vrf <NAME|all>] [json]", "State of the process and its areas"),
    x("show ip ospf [vrf <NAME|all>] interface [IFNAME] [json]", "Interfaces OSPF runs on"),
    x("show ip ospf [vrf <NAME|all>] interface traffic [IFNAME] [json]", "Packets by type"),
    x("show ip ospf [vrf <NAME|all>] neighbor [<all|detail [all]|IFNAME [detail]|A.B.C.D [detail]>] [json]", "Neighbors"),
    x("show ip ospf [vrf <NAME|all>] route [detail] [json]", "Routes that OSPF computed"),
    x("show ip ospf [vrf <NAME|all>] border-routers [json]", "Ways to area and AS border routers"),
    x("show ip ospf [vrf <NAME|all>] reachable-routers", "Routers that can be reached"),
    x("show ip ospf [vrf <NAME|all>] database [<max-age|self-originate>] [json]", "Link state database"),
    x(
        "show ip ospf [vrf <NAME|all>] database <detail|router|network|summary|asbr-summary|external|nssa-external|opaque-link|opaque-area|opaque-as> \
         [A.B.C.D] [<adv-router A.B.C.D|self-originate>] [json]",
        "LSAs in full",
    ),
    x("show ip ospf [vrf <NAME|all>] summary-address [detail] [json]", "Aggregates of external routes"),
    x("show ip ospf [vrf <NAME|all>] graceful-restart helper [detail] [json]", "Help for restarting neighbors"),
    x("show ip ospf [vrf <NAME|all>] statistics", "Counters"),
    x("show ip ospf vrfs [json]", "VRFs OSPF runs in"),
    x("show ip ospf router-info [pce]", "Router information parameters"),
    x("show ip ospf mpls-te interface [IFNAME]", "Traffic engineering parameters of interfaces"),
    x("show ip ospf mpls-te router", "Traffic engineering router address"),
    x("show ip ospf mpls-te database [<vertex [<self-originate|adv-router A.B.C.D>]|edge [A.B.C.D]|subnet [A.B.C.D/M]>] [verbose|json]", "Traffic engineering database"),
    x("show ip ospf mpls ldp-sync [interface <IFNAME|all>] [json]", "Synchronization with LDP"),
    x("show ip ospf database segment-routing [adv-router A.B.C.D|self-originate] [json]", "Segment routing nodes and labels"),
    x("clear ip ospf [(1-65535)] process", "Start over"),
    x("clear ip ospf [(1-65535)] neighbor [A.B.C.D]", "Reset adjacencies"),
    x("clear ip ospf interface [IFNAME]", "Reset the adjacencies of an interface"),
    x("graceful-restart prepare ip ospf", "Tell the neighbors that this router will restart"),
    i("ip ospf [(1-65535)] area <A.B.C.D|(0-4294967295)> [A.B.C.D]", "Run OSPF in an area"),
    i("ip ospf authentication [<null|message-digest|key-chain NAME>] [A.B.C.D]", "Kind of authentication"),
    i("ip ospf authentication-key KEY [A.B.C.D]", "Password in clear text"),
    i("ip ospf message-digest-key (1-255) md5 KEY [A.B.C.D]", "Key for digests"),
    i("ip ospf cost (1-65535) [A.B.C.D]", "Cost of sending over the interface"),
    i("ip ospf priority (0-255) [A.B.C.D]", "Priority for the election of the designated router"),
    i("ip ospf hello-interval (1-65535) [A.B.C.D]", "Seconds between hello packets"),
    i("ip ospf dead-interval <(1-65535)|minimal hello-multiplier (2-20)> [A.B.C.D]", "How long to wait for a silent neighbor"),
    i("ip ospf retransmit-interval (1-65535) [A.B.C.D]", "Seconds before sending again what was not acknowledged"),
    i("ip ospf retransmit-window (20-1000) [A.B.C.D]", "Milliseconds of retransmissions to gather"),
    i("ip ospf transmit-delay (1-65535) [A.B.C.D]", "Seconds added to the age of LSAs"),
    i("ip ospf network <broadcast|non-broadcast|point-to-multipoint [delay-reflood|non-broadcast]|point-to-point [dmvpn]>", "Type of network"),
    i("ip ospf mtu-ignore [A.B.C.D]", "Accept neighbors with another MTU"),
    i("ip ospf passive [A.B.C.D]", "Announce the network but do not speak OSPF there"),
    i("ip ospf prefix-suppression [A.B.C.D]", "Do not announce the network itself"),
    i("ip ospf capability opaque [A.B.C.D]", "Exchange opaque LSAs"),
    i("ip ospf neighbor-filter NAME [A.B.C.D]", "Prefix list of permitted neighbors"),
    i("ip ospf dead-timer-reset any-control", "Any packet shows that the neighbor is alive"),
    i("ip ospf graceful-restart hello-delay (1-1800)", "Seconds to wait before the first hello after a restart"),
    i("ip ospf bfd [quick]", "Watch neighbors with BFD; `quick`: go on when a neighbor is lost, and greet it at once when it answers again"),
    i("ip ospf bfd (2-255) (50-60000) (50-60000) [quick]", "The same with detection multiplier, receive and transmit interval"),
    i("ip ospf bfd profile NAME", "BFD parameters"),
    i("ip ospf mpls ldp-sync", "Avoid the interface until LDP is ready"),
    i("ip ospf mpls ldp-sync holddown (0-10000)", "Longest time to wait for LDP"),
    o("ospf router-id A.B.C.D", "Our identity"),
    o("shutdown", "Stop this instance and keep its configuration"),
    o("ospf abr-type <cisco|ibm|shortcut|standard>", "When to act as area border router"),
    o("ospf rfc1583compatibility", "Choose external routes as in RFC 1583"),
    o("network A.B.C.D/M area <A.B.C.D|(0-4294967295)>", "Run OSPF on interfaces with addresses in this prefix"),
    o("passive-interface <IFNAME [A.B.C.D]|default>", "Do not speak OSPF on the interface"),
    o("neighbor A.B.C.D [{priority (0-255)|poll-interval (1-65535)}]", "Neighbor on a network without multicast"),
    o("area <A.B.C.D|(0-4294967295)> stub [no-summary]", "Area without external routes"),
    o(
        "area <A.B.C.D|(0-4294967295)> nssa [{<translate-candidate|translate-never|translate-always>|default-information-originate \
         [{metric (0-16777214)|metric-type (1-2)}]|no-summary|suppress-fa}]",
        "Stub area that can have external routes of its own",
    ),
    o("area <A.B.C.D|(0-4294967295)> nssa range A.B.C.D/M [<not-advertise|cost (0-16777215)>]", "Aggregate what is translated"),
    o("area <A.B.C.D|(0-4294967295)> default-cost (0-16777215)", "Cost of the default route into a stub area"),
    o(
        "area <A.B.C.D|(0-4294967295)> range A.B.C.D/M [<advertise [cost (0-16777215)]|not-advertise|cost (0-16777215)|substitute A.B.C.D/M>]",
        "Aggregate the networks of the area",
    ),
    o("area <A.B.C.D|(0-4294967295)> filter-list prefix NAME <in|out>", "Filter routes between areas"),
    o("area <A.B.C.D|(0-4294967295)> import-list NAME", "Filter routes into the area"),
    o("area <A.B.C.D|(0-4294967295)> export-list NAME", "Filter routes out of the area"),
    o("area <A.B.C.D|(0-4294967295)> shortcut <default|enable|disable>", "Shortcuts through the area"),
    o("area <A.B.C.D|(0-4294967295)> authentication [message-digest]", "Kind of authentication within the area"),
    o("area <A.B.C.D|(0-4294967295)> flood-reduction", "LSAs that need no refresh"),
    o(
        "area <A.B.C.D|(0-4294967295)> virtual-link A.B.C.D [{hello-interval (1-65535)|retransmit-interval (1-65535)|retransmit-window (20-10000)|transmit-delay (1-65535)|dead-interval (1-65535)}]",
        "Extend the backbone through the area",
    ),
    o(
        "area <A.B.C.D|(0-4294967295)> virtual-link A.B.C.D authentication [<key-chain NAME|message-digest|null>]",
        "Kind of authentication of a virtual link",
    ),
    o("area <A.B.C.D|(0-4294967295)> virtual-link A.B.C.D <message-digest-key (1-255) md5 KEY|authentication-key KEY>", "Key of a virtual link"),
    o(
        "redistribute <kernel|connected|static|rip|isis|bgp|eigrp|babel|nhrp|openfabric|<ospf|table> (1-65535)> [{metric (0-16777214)|metric-type (1-2)|route-map NAME}]",
        "Announce routes from elsewhere",
    ),
    o("default-information originate [{always|metric (0-16777214)|metric-type (1-2)|route-map NAME}]", "Announce a default route"),
    o("default-metric (0-16777214)", "Metric of redistributed routes"),
    o("distribute-list NAME out <kernel|connected|static|rip|isis|bgp|eigrp|babel|nhrp|openfabric>", "Filter redistributed routes"),
    o("summary-address A.B.C.D/M [<tag (1-4294967295)|no-advertise>]", "Aggregate external routes"),
    o("aggregation timer (5-1800)", "Seconds to wait before aggregating"),
    o("distance (1-255)", "Administrative distance"),
    o("distance ospf {intra-area (1-255)|inter-area (1-255)|external (1-255)}", "Administrative distance by kind of route"),
    o("auto-cost reference-bandwidth (1-4294967)", "Bandwidth in Mbit/s that costs 1"),
    o("timers throttle spf (0-600000) (0-600000) (0-600000)", "Delay, first and longest hold time of the calculation, in milliseconds"),
    o("timers throttle lsa all (0-5000)", "Milliseconds between two versions of an LSA"),
    o("timers lsa min-arrival (0-5000)", "Milliseconds between two versions that are accepted"),
    o("maximum-paths (1-256)", "Next hops for each route"),
    o("max-metric router-lsa <administrative|on-startup (5-86400)|on-shutdown (5-100)>", "Do not attract traffic that passes through"),
    o("log-adjacency-changes [detail]", "Log changes of neighbors"),
    o("capability opaque", "Exchange opaque LSAs"),
    o("ospf opaque-lsa", "The same as `capability opaque`"),
    o("refresh timer (10-1800)", "A timer of FRR; no effect here"),
    o("<write-multiplier|ospf write-multiplier> (1-100)", "A detail of how FRR sends; no effect here"),
    o("socket buffer <send|recv|all> (1-4000000000)", "A detail of the sockets of FRR; no effect here"),
    o("socket-per-interface", "A detail of the sockets of FRR; no effect here"),
    o("proactive-arp", "A detail of FRR; no effect here"),
    o("compatible rfc1583", "Choose external routes as in RFC 1583"),
    o("flood-reduction", "LSAs that need no refresh"),
    o("forwarding-address-self", "Ourselves as forwarding address"),
    o("graceful-restart [grace-period (1-1800)]", "Keep forwarding while OSPF restarts"),
    o("graceful-restart helper enable [A.B.C.D]", "Help neighbors that restart"),
    o("graceful-restart helper strict-lsa-checking", "Stop helping when the topology changes"),
    o("graceful-restart helper supported-grace-time (10-1800)", "Longest time to help"),
    o("graceful-restart helper planned-only", "Help only with planned restarts"),
    o("mpls-te on", "Traffic engineering"),
    o("mpls-te router-address A.B.C.D", "Stable address of this router"),
    o("mpls-te inter-as <as|area <A.B.C.D|(0-4294967295)>>", "Links to other systems"),
    o("mpls-te export", "Offer the traffic engineering database to others"),
    o("mpls ldp-sync", "Avoid interfaces until LDP is ready"),
    o("mpls ldp-sync holddown (1-10000)", "Longest time to wait for LDP"),
    o("router-info <as|area>", "Announce what this router can do"),
    o("pce address A.B.C.D", "Address of the path computation element"),
    o("pce domain as (0-65535)", "System the path computation element serves"),
    o("pce neighbor as (0-65535)", "Neighboring system of the path computation element"),
    o("pce flag BITPATTERN", "Capabilities of the path computation element"),
    o("pce scope BITPATTERN", "Scope of the path computation element"),
    o("segment-routing on", "Segment routing"),
    o("segment-routing global-block (16-1048574) (17-1048575) [local-block (16-1048574) (17-1048575)]", "Labels for segments"),
    o("segment-routing node-msd (1-16)", "Labels this node can push"),
    o("segment-routing prefix A.B.C.D/M index (0-65535) [<no-php-flag|explicit-null>]", "Segment of one of our prefixes"),
    o("fast-reroute ti-lfa [node-protection]", "Backup paths for every failure"),
];

pub const V3: &[Command] = &[
    x("show ipv6 ospf6 [vrf <NAME|all>] [json]", "State of the process and its areas"),
    x("show ipv6 ospf6 [vrf <NAME|all>] interface [IFNAME] [json]", "Interfaces"),
    x("show ipv6 ospf6 [vrf <NAME|all>] interface [IFNAME] prefix [X:X::X:X|X:X::X:X/M [match]] [detail] [json]", "Prefixes of interfaces"),
    x("show ipv6 ospf6 [vrf <NAME|all>] interface traffic [IFNAME] [json]", "Packets by type"),
    x("show ipv6 ospf6 [vrf <NAME|all>] neighbor [<detail|drchoice|A.B.C.D>] [json]", "Neighbors"),
    x(
        "show ipv6 ospf6 [vrf <NAME|all>] route [<intra-area|inter-area|external-1|external-2|X:X::X:X|X:X::X:X/M [<longer|match>]|summary>] [detail] [json]",
        "Routes that OSPF computed",
    ),
    x("show ipv6 ospf6 [vrf <NAME|all>] border-routers [<A.B.C.D|detail>]", "Ways to area and AS border routers"),
    x(
        "show ipv6 ospf6 [vrf <NAME|all>] database [<router|network|inter-prefix|inter-router|as-external|type-7|link|intra-prefix|group-membership|*>] \
         [{self-originated|adv-router [*] A.B.C.D|linkstate-id A.B.C.D|*|A.B.C.D}] [<detail|dump|internal>] [json]",
        "Link state database",
    ),
    x("show ipv6 ospf6 [vrf <NAME|all>] redistribute [json]", "External routes we announce"),
    x("show ipv6 ospf6 [vrf <NAME|all>] spf tree [json]", "Shortest path trees"),
    x("show ipv6 ospf6 [vrf <NAME|all>] area <A.B.C.D|(0-4294967295)> spf tree", "Shortest path tree of an area"),
    x("show ipv6 ospf6 [vrf <NAME|all>] linkstate <detail|router A.B.C.D|network A.B.C.D A.B.C.D>", "Results of the calculation"),
    x("show ipv6 ospf6 [vrf <NAME|all>] summary-address [detail] [json]", "Aggregates of external routes"),
    x("show ipv6 ospf6 [vrf <NAME|all>] graceful-restart helper [detail] [json]", "Help for restarting neighbors"),
    x("show ipv6 ospf6 [vrf <NAME|all>] statistics", "Counters"),
    x("show ipv6 ospf6 zebra [json]", "What we get from the RIB"),
    x("show ipv6 ospf6 vrfs [json]", "VRFs OSPF runs in"),
    x("clear ipv6 ospf6 process", "Start over"),
    x("clear ipv6 ospf6 interface [IFNAME]", "Reset the adjacencies of an interface"),
    x("graceful-restart prepare ipv6 ospf", "Tell the neighbors that this router will restart"),
    i("ipv6 ospf6 area <A.B.C.D|(0-4294967295)>", "Run OSPFv3 in an area"),
    i("ipv6 ospf6 cost (1-65535)", "Cost of sending over the interface"),
    i("ipv6 ospf6 priority (0-255)", "Priority for the election of the designated router"),
    i("ipv6 ospf6 hello-interval (1-65535)", "Seconds between hello packets"),
    i("ipv6 ospf6 dead-interval (1-65535)", "How long to wait for a silent neighbor"),
    i("ipv6 ospf6 retransmit-interval (1-65535)", "Seconds before sending again what was not acknowledged"),
    i("ipv6 ospf6 transmit-delay (1-3600)", "Seconds added to the age of LSAs"),
    i("ipv6 ospf6 network <broadcast|point-to-point|point-to-multipoint>", "Type of network"),
    i("ipv6 ospf6 instance-id (0-255)", "Separate instances on one link"),
    i("ipv6 ospf6 ifmtu (1-65535)", "MTU to announce"),
    i("ipv6 ospf6 mtu-ignore", "Accept neighbors with another MTU"),
    i("ipv6 ospf6 passive", "Announce the prefixes but do not speak OSPF there"),
    i("ipv6 ospf6 advertise prefix-list NAME", "Which prefixes to announce"),
    i("ipv6 ospf6 authentication keychain NAME", "Authentication trailer with a key chain"),
    i(
        "ipv6 ospf6 authentication key-id (1-65535) hash-algo <md5|hmac-sha-1|hmac-sha-256|hmac-sha-384|hmac-sha-512> key KEY",
        "Authentication trailer with one key",
    ),
    i("ipv6 ospf6 bfd [profile NAME]", "Watch neighbors with BFD"),
    i("ipv6 ospf6 graceful-restart hello-delay (1-1800)", "Seconds to wait before the first hello after a restart"),
    i("ipv6 ospf6 neighbor X:X::X:X", "Neighbor on a point-to-multipoint network"),
    i("ipv6 ospf6 neighbor X:X::X:X <cost (1-65535)|poll-interval (1-65535)>", "Its cost and how often to look for it"),
    i("ipv6 ospf6 p2p-p2mp disable-multicast-hello", "Send hellos only to configured neighbors"),
    i("ipv6 ospf6 p2p-p2mp config-neighbors-only", "Accept only configured neighbors"),
    i("ipv6 ospf6 p2p-p2mp connected-prefixes <include|exclude>", "Announce the prefix of the link"),
    s("ospf6 router-id A.B.C.D", "Our identity"),
    s("area <A.B.C.D|(0-4294967295)> stub [no-summary]", "Area without external routes"),
    s(
        "area <A.B.C.D|(0-4294967295)> nssa [{default-information-originate [{metric (0-16777214)|metric-type (1-2)}]|no-summary}]",
        "Stub area that can have external routes of its own",
    ),
    s("area <A.B.C.D|(0-4294967295)> nssa range X:X::X:X/M [<not-advertise|cost (0-16777215)>]", "Aggregate what is translated"),
    s("area <A.B.C.D|(0-4294967295)> range X:X::X:X/M [<advertise|not-advertise|cost (0-16777215)>]", "Aggregate the networks of the area"),
    s("area <A.B.C.D|(0-4294967295)> filter-list prefix NAME <in|out>", "Filter routes between areas"),
    s("area <A.B.C.D|(0-4294967295)> import-list NAME", "Filter routes into the area"),
    s("area <A.B.C.D|(0-4294967295)> export-list NAME", "Filter routes out of the area"),
    s(
        "redistribute <kernel|connected|static|ripng|isis|bgp|babel|nhrp|openfabric> [{metric (0-16777214)|metric-type (1-2)|route-map NAME}]",
        "Announce routes from elsewhere",
    ),
    s("default-information originate [{always|metric (0-16777214)|metric-type (1-2)|route-map NAME}]", "Announce a default route"),
    s("distribute-list NAME out <kernel|connected|static|ripng|isis|bgp|babel|nhrp|openfabric>", "Filter redistributed routes"),
    s("summary-address X:X::X:X/M [tag (1-4294967295)] [{metric (0-16777215)|metric-type (1-2)}]", "Aggregate external routes"),
    s("summary-address X:X::X:X/M no-advertise", "Hide external routes"),
    s("aggregation timer (5-1800)", "Seconds to wait before aggregating"),
    s("distance (1-255)", "Administrative distance"),
    s("distance ospf6 {intra-area (1-255)|inter-area (1-255)|external (1-255)}", "Administrative distance by kind of route"),
    s("auto-cost reference-bandwidth (1-4294967)", "Bandwidth in Mbit/s that costs 1"),
    s("timers throttle spf (0-600000) (0-600000) (0-600000)", "Delay, first and longest hold time of the calculation, in milliseconds"),
    s("timers lsa min-arrival (0-600000)", "Milliseconds between two versions that are accepted"),
    s("maximum-paths (1-256)", "Next hops for each route"),
    s("write-multiplier (1-100)", "A detail of how FRR sends; no effect here"),
    s("stub-router administrative", "Do not attract traffic that passes through"),
    s("log-adjacency-changes [detail]", "Log changes of neighbors"),
    s("graceful-restart [grace-period (1-1800)]", "Keep forwarding while OSPF restarts"),
    s("graceful-restart helper enable [A.B.C.D]", "Help neighbors that restart"),
    s("graceful-restart helper lsa-check-disable", "Go on helping when the topology changes"),
    s("graceful-restart helper supported-grace-time (10-1800)", "Longest time to help"),
    s("graceful-restart helper planned-only", "Help only with planned restarts"),
];

#[cfg(test)]
mod tests {
    use super::*;
    use igp::cfg::Tree;
    use module_api::Section::Top;

    /// Every command in the lists is one that the configuration understands,
    /// with each alternative, and is gone after `no`.
    #[test]
    fn all_are_understood() {
        let mut bad = vec![];
        for (v3, list) in [(false, V2), (true, V3)] {
            let router = if v3 { "router ospf6" } else { "router ospf" };
            for c in list {
                let path: &[&str] = match c.section {
                    Ospf | Ospf6 => &[router],
                    Interface => &["interface eth0"],
                    Top => &[],
                    _ => continue,
                };
                for line in igp::cfg::samples(c.syntax) {
                    let mut t = Tree::default();
                    crate::conf::SCHEMA.edit(&mut t, &[], router);
                    crate::conf::SCHEMA.edit(&mut t, path, &line);
                    crate::conf::compile(v3, &t, &Default::default(), &mut bad);
                    let text = t.render();
                    assert_eq!(crate::conf::SCHEMA.parse(&text), t, "{text}");
                    crate::conf::SCHEMA.edit(&mut t, path, &format!("no {line}"));
                    let mut n = &t.0;
                    for p in path {
                        n = &n.iter().find(|n| n.line == *p).unwrap().kids;
                    }
                    if n.iter().any(|n| !n.line.starts_with("no ")) {
                        bad.push(format!("left after no {line}: {}", t.render()));
                    }
                }
            }
        }
        assert!(bad.is_empty(), "{}", bad.join("\n"));
    }
}
