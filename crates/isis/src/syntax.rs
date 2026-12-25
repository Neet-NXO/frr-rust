//! The commands, for help and completion.

use module_api::Command;
use module_api::Section::{self, Interface, IsisFlexAlgo, IsisSrv6, IsisSrv6Msd, LinkParams, Top};

const fn i(syntax: &'static str, help: &'static str) -> Command {
    Command::config(Interface, syntax, help)
}
const fn r(syntax: &'static str, help: &'static str) -> Command {
    Command::config(Section::Isis, syntax, help)
}
const fn f(syntax: &'static str, help: &'static str) -> Command {
    Command::config(Section::OpenFabric, syntax, help)
}
const fn a(syntax: &'static str, help: &'static str) -> Command {
    Command::config(IsisFlexAlgo, syntax, help)
}
const fn l(syntax: &'static str, help: &'static str) -> Command {
    Command::config(LinkParams, syntax, help)
}
const fn x(syntax: &'static str, help: &'static str) -> Command {
    Command::exec(syntax, help)
}

pub const ISIS: &[Command] = &[
    x("show isis [vrf <NAME|all>] summary [json]", "State of the process and its areas"),
    x("show isis [vrf <NAME|all>] interface [<detail|IFNAME>] [json]", "Circuits"),
    x("show isis [vrf <NAME|all>] neighbor [<detail|SYSTEM>] [json]", "Adjacencies"),
    x("show isis [vrf <NAME|all>] database [detail] [LSPID] [json]", "Link state database"),
    x("show isis [vrf <NAME|all>] hostname", "Names of the systems"),
    x("show isis [vrf <NAME|all>] topology [<level-1|level-2>] [algorithm [(128-255)]] [json]", "Paths to the systems"),
    x("show isis [vrf <NAME|all>] route [<level-1|level-2>] [prefix-sid] [backup] [algorithm [(128-255)]] [json]", "Routes that IS-IS computed"),
    x("show isis [vrf <NAME|all>] spf-delay-ietf", "When routes are computed"),
    x("show isis [vrf <NAME|all>] fast-reroute summary [<level-1|level-2>]", "How many routes have a backup"),
    x("show isis [vrf <NAME|all>] segment-routing node [algorithm [(128-255)]]", "Segment routing nodes"),
    x("show isis segment-routing srv6 node", "SRv6 nodes"),
    x("show isis [vrf <NAME|all>] flex-algo [(128-255)]", "Flexible algorithms"),
    x("show isis [vrf <NAME|all>] mpls-te router", "Traffic engineering router address"),
    x("show isis mpls-te interface [IFNAME]", "Traffic engineering parameters of interfaces"),
    x("show isis [vrf <NAME|all>] mpls-te database [<vertex [ID]|edge [ADDRESS]|subnet [PREFIX]>] [<detail|json>]", "Traffic engineering database"),
    x("show isis mpls ldp-sync [interface <IFNAME|all>]", "Synchronization with LDP"),
    x("clear isis [vrf <NAME|all>] neighbor [SYSTEM]", "Reset adjacencies"),
    i("ip router isis TAG", "Run IS-IS for IPv4"),
    i("ipv6 router isis TAG", "Run IS-IS for IPv6"),
    i("isis circuit-type <level-1|level-1-2|level-2-only>", "Levels of the circuit"),
    i("isis network point-to-point", "Only one neighbor"),
    i("isis passive", "Announce the interface but do not look for neighbors"),
    i("isis metric [<level-1|level-2>] (0-16777215)", "Cost of sending over the interface"),
    i("isis hello-interval [<level-1|level-2>] (1-600)", "Seconds between hellos"),
    i("isis hello-multiplier [<level-1|level-2>] (2-100)", "Missed hellos until a neighbor is lost"),
    i("isis csnp-interval (1-600) [<level-1|level-2>]", "Seconds between complete lists of LSPs"),
    i("isis psnp-interval (1-120) [<level-1|level-2>]", "Seconds until LSPs are acknowledged"),
    i("isis priority (0-127) [<level-1|level-2>]", "Priority for the election of the designated router"),
    i("isis password <clear|md5> WORD", "Authentication of hellos"),
    i("isis hello padding [during-adjacency-formation]", "Fill hellos up to the MTU"),
    i("isis three-way-handshake", "Three-way handshake on point-to-point circuits"),
    i("isis bfd", "Watch the neighbors with BFD"),
    i("isis bfd profile NAME", "Parameters for BFD"),
    i("isis topology <standard|ipv4-unicast|ipv4-mgmt|ipv6-unicast|ipv4-multicast|ipv6-multicast|ipv6-mgmt|ipv6-dstsrc>", "Topology"),
    i("isis mpls ldp-sync", "Avoid the interface until LDP is ready"),
    i("isis mpls ldp-sync holddown (0-10000)", "Seconds to wait for LDP"),
    i("isis fast-reroute lfa [<level-1|level-2>]", "Loop-free alternates"),
    i("isis fast-reroute lfa [<level-1|level-2>] exclude interface IFNAME", "Interface not to use as an alternate"),
    i("isis fast-reroute remote-lfa tunnel mpls-ldp [<level-1|level-2>]", "Remote alternates"),
    i("isis fast-reroute remote-lfa maximum-metric (1-16777215) [<level-1|level-2>]", "Farthest remote alternate"),
    i("isis fast-reroute ti-lfa [<level-1|level-2>] [node-protection [link-fallback]]", "Alternates with segment routing"),
    r("net NET", "Network entity title: area and system id"),
    r("is-type <level-1|level-1-2|level-2-only>", "Levels of this router"),
    r("hostname dynamic", "Announce the router's name"),
    r("set-overload-bit", "Tell others not to send traffic through this router"),
    r("set-overload-bit on-startup (0-86400)", "Seconds after the start"),
    r("advertise-high-metrics", "Announce the highest metric on all circuits"),
    r("advertise-passive-only", "Announce only prefixes of passive circuits"),
    r("attached-bit send", "Announce the way to other areas"),
    r("attached-bit receive ignore", "No default route to other areas"),
    r("metric-style <narrow|transition|wide>", "Old or new kinds of TLVs"),
    r("area-password <clear|md5> WORD [authenticate snp <send-only|validate>]", "Authentication at level 1"),
    r("domain-password <clear|md5> WORD [authenticate snp <send-only|validate>]", "Authentication at level 2"),
    r("lsp-gen-interval [<level-1|level-2>] (1-120)", "Seconds between versions of our LSPs"),
    r("lsp-refresh-interval [<level-1|level-2>] (1-65235)", "Seconds until our LSPs are renewed"),
    r("max-lsp-lifetime [<level-1|level-2>] (350-65535)", "Lifetime of our LSPs"),
    r("lsp-timers [<level-1|level-2>] gen-interval (1-120) refresh-interval (1-65235) max-lifetime (350-65535)", "Timers of our LSPs"),
    r("lsp-mtu (128-4352)", "Longest LSP"),
    r("spf-interval [<level-1|level-2>] (1-120)", "Longest wait between computations"),
    r(
        "spf-delay-ietf init-delay (0-60000) short-delay (0-60000) long-delay (0-60000) holddown (0-60000) time-to-learn (0-60000)",
        "Computation delays of RFC 8405, in milliseconds",
    ),
    r("spf prefix-priority <critical|high|medium> NAME", "Access list with important prefixes"),
    r("purge-originator", "Say who purged an LSP"),
    r("log-adjacency-changes", "Log changes of adjacencies"),
    r("log-pdu-drops", "Log dropped PDUs"),
    r("admin-group-send-zero", "Announce administrative groups without a bit set"),
    r("asla-legacy-flag", "Old encoding of link attributes for flexible algorithms"),
    r("distribute link-state", "Give the database to other protocols"),
    r("topology <ipv4-mgmt|ipv6-unicast|ipv4-multicast|ipv6-multicast|ipv6-mgmt|ipv6-dstsrc> [overload]", "Take part in another topology"),
    r("redistribute <ipv4|ipv6> PROTOCOL <level-1|level-2> [{metric (0-16777215)|route-map NAME}]", "Announce routes from elsewhere"),
    r("redistribute <ipv4|ipv6> table (1-65535) <level-1|level-2> [{metric (0-16777215)|route-map NAME}]", "Announce routes of a kernel table"),
    r("default-information originate <ipv4|ipv6> <level-1|level-2> [always] [{metric (0-16777215)|route-map NAME}]", "Announce a default route"),
    r("mpls-te on", "Traffic engineering"),
    r("mpls-te router-address A.B.C.D", "Address of this router"),
    r("mpls-te router-address ipv6 X:X::X:X", "IPv6 address of this router"),
    r("mpls-te inter-as [<level-1|level-1-2|level-2-only>]", "Announce links to routers in another AS (`neighbor` in `link-params`) in the area, the whole domain, or level 2"),
    r("mpls-te export", "Offer the database to other protocols"),
    r("mpls ldp-sync", "Avoid interfaces until LDP is ready"),
    r("mpls ldp-sync holddown (0-10000)", "Seconds to wait for LDP"),
    r("segment-routing on", "Segment routing with MPLS"),
    r("segment-routing global-block (16-1048574) (17-1048575) [local-block (16-1048574) (17-1048575)]", "Labels for segments"),
    r("segment-routing node-msd (1-16)", "Most labels that can be pushed"),
    r("segment-routing prefix <A.B.C.D/M|X:X::X:X/M> [algorithm (128-255)] <absolute (16-1048575)|index (0-65535)> [<no-php-flag|explicit-null>] [n-flag-clear]", "Segment of a prefix"),
    r("fast-reroute priority-limit <critical|high|medium> [<level-1|level-2>]", "Protect only important prefixes"),
    r("fast-reroute lfa tiebreaker <downstream|lowest-backup-metric|node-protecting> index (1-255) [<level-1|level-2>]", "Which alternate to prefer"),
    r("fast-reroute load-sharing disable [<level-1|level-2>]", "One backup only"),
    r("fast-reroute remote-lfa prefix-list NAME [<level-1|level-2>]", "Permitted remote alternates"),
    Command::config(Top, "affinity-map NAME bit-position (0-1023)", "Name for a bit of administrative groups"),
    a("advertise-definition", "Announce the definition"),
    a("priority (0-255)", "Priority of the definition"),
    a("metric-type <igp|te|delay>", "What to minimize"),
    a("prefix-metric", "Use the metrics of the algorithm for prefixes"),
    a("dataplane <sr-mpls|srv6|ip>", "How packets are forwarded"),
    a("affinity <include-any|include-all|exclude-any> NAME...", "Links to use or avoid"),
    Command::config(IsisSrv6, "locator NAME", "Locator for SRv6 segments"),
    Command::config(IsisSrv6, "interface IFNAME", "Interface for SRv6 segments"),
    Command::config(IsisSrv6Msd, "max-segs-left (0-255)", "Most segments left"),
    Command::config(IsisSrv6Msd, "max-end-pop (0-255)", "Most segments that can be removed"),
    Command::config(IsisSrv6Msd, "max-h-encaps (0-255)", "Most segments that can be added"),
    Command::config(IsisSrv6Msd, "max-end-d (0-255)", "Most segments for decapsulation"),
    l("enable", "Turn on traffic engineering for the interface"),
    l("metric (0-4294967295)", "Traffic engineering metric"),
    l("max-bw BANDWIDTH", "Bandwidth in bytes per second"),
    l("max-rsv-bw BANDWIDTH", "Bandwidth that can be reserved"),
    l("unrsv-bw (0-7) BANDWIDTH", "Unreserved bandwidth by priority"),
    l("admin-grp BITPATTERN", "Administrative group"),
    l("affinity NAME...", "Affinities of the link"),
    l("affinity-mode <standard|extended|both>", "How affinities are announced"),
    l("neighbor A.B.C.D as (1-4294967295)", "Router in another AS"),
    l("delay (0-16777215) [min (0-16777215) max (0-16777215)]", "Delay in microseconds"),
    l("delay-variation (0-16777215)", "Jitter in microseconds"),
    l("packet-loss PERCENTAGE", "Lost packets"),
    l("res-bw BANDWIDTH", "Residual bandwidth"),
    l("ava-bw BANDWIDTH", "Available bandwidth"),
    l("use-bw BANDWIDTH", "Bandwidth in use"),
];

pub const FABRIC: &[Command] = &[
    x("show openfabric [vrf <NAME|all>] summary [json]", "State of the process"),
    x("show openfabric [vrf <NAME|all>] interface [<detail|IFNAME>] [json]", "Circuits"),
    x("show openfabric [vrf <NAME|all>] neighbor [<detail|SYSTEM>] [json]", "Adjacencies"),
    x("show openfabric [vrf <NAME|all>] database [detail] [LSPID] [json]", "Link state database"),
    x("show openfabric [vrf <NAME|all>] hostname", "Names of the systems"),
    x("show openfabric [vrf <NAME|all>] topology [json]", "Paths to the systems"),
    x("show openfabric [vrf <NAME|all>] route [json]", "Routes that OpenFabric computed"),
    x("show openfabric [vrf <NAME|all>] spf-delay-ietf", "When routes are computed"),
    x("show openfabric flooding [LSPID]", "Where LSPs were sent"),
    x("clear openfabric [vrf <NAME|all>] neighbor [SYSTEM]", "Reset adjacencies"),
    i("ip router openfabric TAG", "Run OpenFabric for IPv4"),
    i("ipv6 router openfabric TAG", "Run OpenFabric for IPv6"),
    i("openfabric passive", "Announce the interface but do not look for neighbors"),
    i("openfabric metric (0-16777215)", "Cost of sending over the interface"),
    i("openfabric hello-interval (1-600)", "Seconds between hellos"),
    i("openfabric hello-multiplier (2-100)", "Missed hellos until a neighbor is lost"),
    i("openfabric csnp-interval (1-600)", "Seconds between complete lists of LSPs"),
    i("openfabric psnp-interval (1-120)", "Seconds until LSPs are acknowledged"),
    i("openfabric password <clear|md5> WORD", "Authentication of hellos"),
    i("openfabric topology <standard|ipv4-mgmt|ipv6-unicast|ipv4-multicast|ipv6-multicast|ipv6-mgmt|ipv6-dstsrc>", "Topology"),
    i("openfabric bfd", "Watch the neighbors with BFD"),
    f("net NET", "Network entity title: area and system id"),
    f("hostname dynamic", "Announce the router's name"),
    f("topology <ipv4-mgmt|ipv6-unicast|ipv4-multicast|ipv6-multicast|ipv6-mgmt|ipv6-dstsrc> [overload]", "Take part in another topology"),
    f("fabric-tier (0-14)", "Tier in the fabric, 0 for the leaves"),
    f("triggered-csnp-delay (100-10000) [always]", "Milliseconds until databases are compared after a change"),
    f("set-overload-bit", "Tell others not to send traffic through this router"),
    f("set-overload-bit on-startup (0-86400)", "Seconds after the start"),
    f("advertise-high-metrics", "Announce the highest metric on all circuits"),
    f("domain-password <clear|md5> WORD [authenticate snp <send-only|validate>]", "Authentication of LSPs"),
    f("lsp-gen-interval (1-120)", "Seconds between versions of our LSPs"),
    f("lsp-refresh-interval (1-65235)", "Seconds until our LSPs are renewed"),
    f("max-lsp-lifetime (350-65535)", "Lifetime of our LSPs"),
    f("lsp-mtu (128-4352)", "Longest LSP"),
    f("spf-interval (1-120)", "Longest wait between computations"),
    f(
        "spf-delay-ietf init-delay (0-60000) short-delay (0-60000) long-delay (0-60000) holddown (0-60000) time-to-learn (0-60000)",
        "Computation delays of RFC 8405, in milliseconds",
    ),
    f("purge-originator", "Say who purged an LSP"),
    f("log-adjacency-changes", "Log changes of adjacencies"),
    f("log-pdu-drops", "Log dropped PDUs"),
    f("redistribute <ipv4|ipv6> PROTOCOL [{metric (0-16777215)|route-map NAME}]", "Announce routes from elsewhere"),
    f("default-information originate <ipv4|ipv6> [always] [{metric (0-16777215)|route-map NAME}]", "Announce a default route"),
];

#[cfg(test)]
mod tests {
    use super::*;
    use igp::cfg::Tree;

    /// Every command in the lists is one that the configuration understands,
    /// with each alternative, and is gone after `no`.
    #[test]
    fn all_are_understood() {
        let mut bad = vec![];
        for (fabric, list) in [(false, ISIS), (true, FABRIC)] {
            let router = if fabric { "router openfabric 1" } else { "router isis 1" };
            for c in list {
                let path: &[&str] = match c.section {
                    Section::Isis | Section::OpenFabric => &[router],
                    Interface => &["interface eth0"],
                    LinkParams => &["interface eth0", "link-params"],
                    IsisFlexAlgo => &[router, "flex-algo 128"],
                    IsisSrv6 => &[router, "segment-routing srv6"],
                    IsisSrv6Msd => &[router, "segment-routing srv6", "node-msd"],
                    _ => continue,
                };
                if c.syntax.starts_with("show") || c.syntax.starts_with("clear") {
                    continue;
                }
                for line in igp::cfg::samples(c.syntax) {
                    let line = line.replace("NET", "49.0001.0000.0000.0001.00").replace("PROTOCOL", "static").replace("...", "");
                    let mut t = Tree::default();
                    crate::conf::SCHEMA.edit(&mut t, &[], router);
                    crate::conf::SCHEMA.edit(&mut t, path, &line);
                    crate::conf::compile(fabric, &t, &Default::default(), &mut bad);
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
