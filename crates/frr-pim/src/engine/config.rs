//! What can be configured, with FRR's defaults.

use rib_api::Prefix;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Spt {
    /// Leave the RP tree with the first packet.
    Immediate,
    Never,
    /// Never for the groups in this prefix list.
    NeverFor(String),
}

/// Groups of a rendezvous point.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum RpRange {
    Prefix(Prefix),
    List(String),
}

/// Which of our addresses a candidate uses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AddrSelect {
    Address(IpAddr),
    /// The highest on this interface.
    Interface(String),
    /// The highest on loopback interfaces.
    Loopback,
    Any,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CandidateBsr {
    pub prio: u8,
    pub source: AddrSelect,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CandidateRp {
    pub prio: u8,
    pub interval: u32,
    pub source: AddrSelect,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AutoRpConfig {
    /// Listen to a mapping agent.
    pub discovery: bool,
    /// RPs we announce.
    pub announce: BTreeMap<IpAddr, BTreeSet<RpRange>>,
    pub announce_scope: u8,
    pub announce_interval: u16,
    pub announce_holdtime: Option<u16>,
    /// Be a mapping agent.
    pub mapping: Option<AddrSelect>,
    pub discovery_scope: u8,
    pub discovery_interval: u16,
    pub discovery_holdtime: u16,
}

impl Default for AutoRpConfig {
    fn default() -> AutoRpConfig {
        AutoRpConfig {
            discovery: true,
            announce: BTreeMap::new(),
            announce_scope: 31,
            announce_interval: 60,
            announce_holdtime: None,
            mapping: None,
            discovery_scope: 31,
            discovery_interval: 60,
            discovery_holdtime: 180,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MsdpPeer {
    /// Our address. A mesh group has its own for all members.
    pub source: Option<IpAddr>,
    pub asn: Option<u32>,
    pub password: Option<String>,
    pub filter_in: Option<String>,
    pub filter_out: Option<String>,
    pub limit: Option<u32>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MeshGroup {
    pub source: Option<IpAddr>,
    pub members: BTreeSet<IpAddr>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MsdpConfig {
    pub peers: BTreeMap<IpAddr, MsdpPeer>,
    pub mesh: BTreeMap<String, MeshGroup>,
    pub originator: Option<IpAddr>,
    pub hold: u16,
    pub keepalive: u16,
    pub retry: u16,
    pub shutdown: bool,
    pub log_neighbors: bool,
    pub log_sources: bool,
}

impl Default for MsdpConfig {
    fn default() -> MsdpConfig {
        MsdpConfig {
            peers: BTreeMap::new(),
            mesh: BTreeMap::new(),
            originator: None,
            hold: 75,
            keepalive: 60,
            retry: 30,
            shutdown: false,
            log_neighbors: false,
            log_sources: false,
        }
    }
}

/// RPs in IPv6 group addresses (RFC 3956).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EmbeddedConfig {
    pub on: bool,
    pub list: Option<String>,
    /// Any host can name a new one, so there is always a limit.
    pub limit: Option<u32>,
}

/// In which table to look for the way to a source or RP.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum RpfMode {
    UnicastOnly,
    MulticastOnly,
    #[default]
    MulticastFirst,
    LowerDistance,
    LongerPrefix,
}

/// Next hop of an `ip mroute`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum MribHop {
    Gateway(IpAddr),
    Interface(String),
}

/// What belongs to a next hop of a static route for multicast.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MribVia {
    pub distance: u8,
    pub metric: u32,
    /// Use it only while BFD reaches the gateway.
    pub bfd: Option<super::PathBfd>,
}

impl Default for MribVia {
    fn default() -> MribVia {
        MribVia { distance: 1, metric: 0, bfd: None }
    }
}

/// `router pim` and `router pim6`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// All in seconds.
    pub join_prune: u16,
    pub keep_alive: u16,
    pub rp_keep_alive: Option<u16>,
    pub register_suppress: u16,
    pub register_probe: u16,
    pub packets: u8,
    pub spt: Spt,
    pub ecmp: bool,
    pub ecmp_rebalance: bool,
    pub ssm_list: Option<String>,
    pub register_accept: Option<String>,
    pub join_filter: Option<String>,
    /// Tell neighbors about our IPv6 addresses in Hellos over IPv4.
    pub v6_secondary: bool,
    pub dm_list: Option<String>,
    pub rps: BTreeSet<(IpAddr, RpRange)>,
    /// Warn at this number of groups on an interface.
    pub watermark: Option<u16>,
    pub cand_bsr: Option<CandidateBsr>,
    pub cand_rp: Option<CandidateRp>,
    pub cand_rp_groups: BTreeSet<Prefix>,
    pub autorp: AutoRpConfig,
    pub embedded: EmbeddedConfig,
    pub msdp: MsdpConfig,
    /// By group and source prefix list; empty for none.
    pub rpf_modes: BTreeMap<(String, String), RpfMode>,
    /// Static routes that are used only here, with distance and metric.
    pub mrib: BTreeMap<Prefix, BTreeMap<MribHop, MribVia>>,
    /// The other router of a VXLAN endpoint with a shared address.
    pub mlag: Option<super::MlagConfig>,
    /// Addresses on which to answer ssmping.
    pub ssmpingd: BTreeSet<IpAddr>,
}

impl Default for Config {
    fn default() -> Config {
        Config {
            join_prune: 60,
            keep_alive: 210,
            rp_keep_alive: None,
            register_suppress: 60,
            register_probe: 5,
            packets: 3,
            spt: Spt::Immediate,
            ecmp: false,
            ecmp_rebalance: false,
            ssm_list: None,
            register_accept: None,
            join_filter: None,
            v6_secondary: true,
            dm_list: None,
            rps: BTreeSet::new(),
            watermark: None,
            cand_bsr: None,
            cand_rp: None,
            cand_rp_groups: BTreeSet::new(),
            autorp: AutoRpConfig::default(),
            embedded: EmbeddedConfig::default(),
            msdp: MsdpConfig::default(),
            rpf_modes: BTreeMap::new(),
            mrib: BTreeMap::new(),
            mlag: None,
            ssmpingd: BTreeSet::new(),
        }
    }
}

impl Config {
    /// How long the RP keeps a source of which it only sees Null-Registers.
    pub fn rp_keep_alive(&self) -> u16 {
        self.rp_keep_alive.unwrap_or_else(|| (3 * self.register_suppress as u32 + self.register_probe as u32).min(65535) as u16)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Mode {
    #[default]
    Sparse,
    Ssm,
    Dense,
    SparseDense,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BfdConfig {
    pub profile: Option<String>,
    /// Multiplier, receive and transmit interval in milliseconds.
    pub timers: Option<(u8, u32, u32)>,
}

/// IGMP or MLD on an interface.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GmConfig {
    pub version: Option<u8>,
    /// Seconds.
    pub query_interval: u16,
    /// Tenths of a second.
    pub max_response: u16,
    pub last_member_interval: u16,
    pub last_member_count: Option<u8>,
    pub robustness: u8,
    pub max_groups: u32,
    pub max_sources: u32,
    pub immediate_leave: bool,
    pub require_router_alert: bool,
    pub access_list: Option<String>,
    pub route_map: Option<String>,
    pub proxy: bool,
    pub proxy_route_map: Option<String>,
    /// Groups this host joins, and such that are forwarded without members.
    pub joins: BTreeSet<(IpAddr, Option<IpAddr>)>,
    pub statics: BTreeSet<(IpAddr, Option<IpAddr>)>,
}

impl Default for GmConfig {
    fn default() -> GmConfig {
        GmConfig {
            version: None,
            query_interval: 125,
            max_response: 100,
            last_member_interval: 10,
            last_member_count: None,
            robustness: 2,
            max_groups: u32::MAX,
            max_sources: u32::MAX,
            immediate_leave: false,
            require_router_alert: false,
            access_list: None,
            route_map: None,
            proxy: false,
            proxy_route_map: None,
            joins: BTreeSet::new(),
            statics: BTreeSet::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IfConfig {
    pub pim: bool,
    /// IGMP or MLD.
    pub gm: bool,
    pub mode: Mode,
    pub passive: bool,
    pub dr_priority: u32,
    /// Seconds; `hold` is 3.5 times that unless configured.
    pub hello: u16,
    pub hold: Option<u16>,
    pub use_source: Option<IpAddr>,
    pub join_prune: Option<u16>,
    /// Milliseconds.
    pub assert_interval: u32,
    /// How long before the end the winner asserts again.
    pub assert_override: Option<u32>,
    pub propagation_delay: u16,
    pub override_interval: u16,
    pub bfd: Option<BfdConfig>,
    pub bsm: bool,
    pub unicast_bsm: bool,
    pub allowed_neighbors: Option<String>,
    /// Accept Joins with another RP than ours, all or those in a prefix list.
    pub allow_rp: Option<Option<String>>,
    pub boundary_oil: Option<String>,
    pub boundary: Option<String>,
    pub active_active: bool,
    /// Static forwarding of what comes in here: output interface, group, source.
    pub mroutes: BTreeSet<(String, IpAddr, Option<IpAddr>)>,
    pub igmp: GmConfig,
}

impl IfConfig {
    pub fn new(_v6: bool) -> IfConfig {
        IfConfig {
            pim: false,
            gm: false,
            mode: Mode::Sparse,
            passive: false,
            dr_priority: 1,
            hello: 30,
            hold: None,
            use_source: None,
            join_prune: None,
            assert_interval: 180_000,
            assert_override: None,
            propagation_delay: 500,
            override_interval: 2500,
            bfd: None,
            bsm: true,
            unicast_bsm: true,
            allowed_neighbors: None,
            allow_rp: None,
            boundary_oil: None,
            boundary: None,
            active_active: false,
            mroutes: BTreeSet::new(),
            igmp: GmConfig::default(),
        }
    }
    pub fn holdtime(&self) -> u16 {
        self.hold.unwrap_or_else(|| (self.hello as u32 * 7 / 2).min(65535) as u16)
    }
    /// 3 seconds with the usual interval.
    pub fn assert_override(&self) -> u32 {
        self.assert_override.unwrap_or(self.assert_interval / 75 + 600)
    }
}
