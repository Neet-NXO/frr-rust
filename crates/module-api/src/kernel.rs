//! What the running kernel cannot do.
//!
//! The main process finds out once at start, by trying, and tells its children. Commands
//! that need something that is missing are hidden (`frr::capabilities` has the list), so
//! most modules need not care. Those that would use a feature without a command for it
//! ask [`lacks`].

use std::collections::BTreeSet;
use std::sync::OnceLock;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Feature {
    /// VRF devices, with the rule that makes lookups use their tables.
    Vrf,
    /// IPv4 packets to multicast groups that leave from a VRF, where there are any.
    VrfGroups,
    /// Multicast routing in VRFs, where there are any.
    VrfMulticast,
    VrfMulticast6,
    /// Forwarding by label, and routes that add labels.
    Mpls,
    /// Routes that add segment lists, and local segments.
    Srv6,
    /// Local segments that shift micro-segments out.
    Usid,
    /// Local segments that decapsulate IPv4 packets.
    SegmentsV4,
    /// Bridges and neighbor tables that take over what the control plane has learned.
    Evpn,
    /// Bonds that several routers of an EVPN share.
    EvpnMh,
    /// Bonds and a bridge that two routers share, without the help of EVPN.
    Mlag,
    /// IPv4 routes through IPv6 neighbors.
    ViaV6,
    /// Policy routing rules that match protocols and ports.
    RulePorts,
    /// IPv6 routes for packets from certain sources.
    Sources,
    /// Next hop groups that keep flows where they are.
    Resilient,
    /// Packet filters that change packets.
    Filters,
}

impl Feature {
    pub const ALL: [Feature; 16] =
        [Feature::Vrf, Feature::VrfGroups, Feature::VrfMulticast, Feature::VrfMulticast6, Feature::Mpls, Feature::Srv6, Feature::Usid, Feature::SegmentsV4, Feature::Evpn, Feature::EvpnMh, Feature::Mlag, Feature::ViaV6, Feature::RulePorts, Feature::Sources, Feature::Resilient, Feature::Filters];

    pub fn name(self) -> &'static str {
        match self {
            Feature::Vrf => "vrf",
            Feature::VrfGroups => "vrf-groups",
            Feature::VrfMulticast => "vrf-multicast",
            Feature::VrfMulticast6 => "vrf-multicast6",
            Feature::Mpls => "mpls",
            Feature::Srv6 => "srv6",
            Feature::Usid => "usid",
            Feature::SegmentsV4 => "segments-v4",
            Feature::Evpn => "evpn",
            Feature::EvpnMh => "evpn-mh",
            Feature::Mlag => "mlag",
            Feature::ViaV6 => "via6",
            Feature::RulePorts => "rule-ports",
            Feature::Sources => "sources",
            Feature::Resilient => "resilient",
            Feature::Filters => "filters",
        }
    }

    /// For people, with the version of Linux that has it.
    pub fn title(self) -> &'static str {
        match self {
            Feature::Vrf => "VRFs (Linux 4.8)",
            Feature::VrfGroups => "OSPF, RIP, EIGRP and VRRP for IPv4 in VRFs (Linux 4.10)",
            Feature::VrfMulticast => "multicast routing in VRFs (Linux 4.12)",
            Feature::VrfMulticast6 => "IPv6 multicast routing in VRFs (Linux 4.20)",
            Feature::Mpls => "MPLS (Linux 4.3, modules mpls_router and mpls_iptunnel)",
            Feature::Srv6 => "SRv6 (Linux 4.14)",
            Feature::Usid => "SRv6 micro-segments (Linux 6.1)",
            Feature::SegmentsV4 => "SRv6 segments for IPv4 in VRFs (Linux 5.14)",
            Feature::EvpnMh => "EVPN multihoming (Linux 5.9)",
            Feature::Evpn => "EVPN with VXLAN (Linux 4.18)",
            Feature::Mlag => "MLAG (Linux 4.18, with nftables for bridges)",
            Feature::ViaV6 => "IPv4 routes through IPv6 neighbors (Linux 5.2)",
            Feature::RulePorts => "policy routing by protocol and port (Linux 4.17)",
            Feature::Sources => "IPv6 routes by source (CONFIG_IPV6_SUBTREES)",
            Feature::Resilient => "resilient next hop groups (Linux 5.13)",
            Feature::Filters => "changing packets with nftables (Linux 4.5)",
        }
    }
}

fn version() -> (u32, u32) {
    static V: OnceLock<(u32, u32)> = OnceLock::new();
    *V.get_or_init(|| {
        let v = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
        let mut n = v.split(['.', '-']).map(|n| n.parse().unwrap_or(0));
        (n.next().unwrap_or(0), n.next().unwrap_or(0))
    })
}

fn has_vrfs() -> bool {
    std::path::Path::new("/proc/sys/net/ipv4/tcp_l3mdev_accept").exists()
}

// What sockets in VRFs get has changed several times. The ways for older kernels work with
// all of them, only with a little more effort, so here a version number does no harm.

/// Up to Linux 4.13, an IPv4 packet that arrives in a VRF belongs to the VRF's device only.
/// A socket that is bound to the interface gets nothing, and groups have to be joined on the
/// device as well. Then it has to take what comes, and look where that came from.
pub fn vrfs_hide_interfaces() -> bool {
    version() < (4, 14) && has_vrfs()
}

/// Up to Linux 4.20, an IPv6 packet for a link-local address or a group belongs to the
/// interface only. A socket that is bound to the VRF does not get it, one that is not bound
/// does. The kernel of CentOS 8 is in between: there the group has to be joined on the VRF's
/// device as well. Also, only one can listen on a port, bound or not.
pub fn vrfs_are_new() -> bool {
    version() < (5, 0) && has_vrfs()
}

/// Passes the names of missing features to child processes, separated by commas.
pub const LACKS: &str = "FRR_LACKS";
/// For tests: features to be taken for missing; `nothing`: none is, whatever the kernel says.
pub const TEST_LACKS: &str = "FRR_TEST_LACKS";

static MISSING: OnceLock<BTreeSet<Feature>> = OnceLock::new();

fn parse(s: &str) -> BTreeSet<Feature> {
    Feature::ALL.into_iter().filter(|f| s.split(',').any(|n| n == f.name())).collect()
}

fn from_environment() -> BTreeSet<Feature> {
    [LACKS, TEST_LACKS].iter().filter_map(|v| std::env::var(v).ok()).flat_map(|v| parse(&v)).collect()
}

/// To be called before anybody asks, by the process that has found out.
pub fn declare(missing: impl IntoIterator<Item = Feature>) {
    let _ = MISSING.set(missing.into_iter().chain(from_environment()).collect());
}

/// Everything that is missing. Nothing if nobody has looked.
pub fn missing() -> &'static BTreeSet<Feature> {
    MISSING.get_or_init(from_environment)
}

pub fn lacks(f: Feature) -> bool {
    missing().contains(&f)
}

/// The value of [`LACKS`] for a child.
pub fn for_child() -> String {
    missing().iter().map(|f| f.name()).collect::<Vec<_>>().join(",")
}
