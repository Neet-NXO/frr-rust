//! Configuration in FRR's syntax.
//!
//! The configuration is kept as the text the user wrote (a tree of lines) and
//! compiled to typed structures. Commands edit the tree, and the engine applies the
//! difference between two compiled configurations.

use crate::policy::*;
use crate::text;
use crate::wire::attr::{parse_community, parse_ecomm, parse_lcomm};
use crate::wire::nlri::{Family, Prefix, RouteDist, FAMILIES, NFAM};
use crate::wire::open::Role;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use std::net::{IpAddr, Ipv4Addr};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RemoteAs {
    As(u32),
    Internal,
    External,
    /// Whatever the OPEN message says.
    Auto,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalAs {
    pub asn: u32,
    pub no_prepend: bool,
    pub replace_as: bool,
    /// Accept neighbours that expect either AS number.
    pub dual_as: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MaxPrefix {
    pub max: u32,
    pub threshold: u8,
    pub warning_only: bool,
    /// Minutes until the session is retried.
    pub restart: Option<u32>,
    pub force: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub enum AddPathTx {
    #[default]
    None,
    All,
    BestPerAs,
    BestSelected(u8),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdvertiseMap {
    pub map: String,
    pub cond: String,
    /// true = exist-map, false = non-exist-map
    pub exist: bool,
}

/// Per neighbour and address family settings.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct PeerAf {
    pub nh_self: bool,
    pub nh_self_force: bool,
    pub nh_unchanged: bool,
    pub as_unchanged: bool,
    pub med_unchanged: bool,
    pub rr_client: bool,
    pub rs_client: bool,
    pub soft_reconfig: bool,
    pub no_send_comm: bool,
    pub no_send_ecomm: bool,
    pub no_send_lcomm: bool,
    pub allowas_in: Option<u8>,
    pub allowas_origin: bool,
    pub as_override: bool,
    pub remove_private: bool,
    pub remove_private_all: bool,
    pub remove_private_replace: bool,
    /// `Some(route map or "")`
    pub default_originate: Option<String>,
    pub max_prefix: Option<MaxPrefix>,
    pub max_prefix_out: Option<u32>,
    pub weight: Option<u32>,
    pub addpath_tx: AddPathTx,
    pub no_addpath_rx: bool,
    pub rmap_in: Option<String>,
    pub rmap_out: Option<String>,
    pub plist_in: Option<String>,
    pub plist_out: Option<String>,
    pub flist_in: Option<String>,
    pub flist_out: Option<String>,
    pub dlist_in: Option<String>,
    pub dlist_out: Option<String>,
    pub unsuppress: Option<String>,
    pub advertise: Option<AdvertiseMap>,
    pub orf_send: bool,
    pub orf_recv: bool,
    pub damp: Option<Damp>,
    /// Limit `allowas_in` to the routes this map permits.
    pub allowas_map: Option<String>,
    /// Site of origin: added to received routes, never sent back there.
    pub soo: Option<[u8; 8]>,
    pub accept_own: bool,
    /// `no flowspec-validation`: accept rules about any address.
    pub any_flow: bool,
    pub nh_local_unchanged: bool,
    /// Announce the RPKI state (RFC 8097).
    pub send_ecomm_rpki: bool,
    /// Most paths per prefix the neighbour should send.
    pub addpath_limit: u16,
    /// `encapsulation-srv6`: unicast only with a segment, VPN routes with one.
    pub encap_srv6: bool,
    /// `encapsulation-srv6-relax`: unicast with a segment if there is one.
    pub encap_srv6_relax: bool,
    /// `encapsulation-mpls`: VPN routes with a label.
    pub encap_mpls: bool,
}

impl PeerAf {
    /// Are VPN routes with or without a segment exchanged?
    pub fn encap_allows(&self, srv6: bool) -> bool {
        self.encap_srv6 == self.encap_mpls || self.encap_srv6 == srv6
    }
    /// Is there an import or export policy for the purposes of RFC 8212?
    pub fn has_in_policy(&self) -> bool {
        self.rmap_in.is_some() || self.plist_in.is_some() || self.flist_in.is_some() || self.dlist_in.is_some()
    }
    pub fn has_out_policy(&self) -> bool {
        self.rmap_out.is_some() || self.plist_out.is_some() || self.flist_out.is_some() || self.dlist_out.is_some() || self.unsuppress.is_some()
    }
    fn in_view(&self) -> PeerAf {
        // Everything that decides how received routes are accepted.
        PeerAf {
            allowas_in: self.allowas_in,
            encap_srv6: self.encap_srv6,
            encap_mpls: self.encap_mpls,
            allowas_origin: self.allowas_origin,
            allowas_map: self.allowas_map.clone(),
            soo: self.soo,
            accept_own: self.accept_own,
            weight: self.weight,
            rmap_in: self.rmap_in.clone(),
            plist_in: self.plist_in.clone(),
            flist_in: self.flist_in.clone(),
            dlist_in: self.dlist_in.clone(),
            soft_reconfig: self.soft_reconfig,
            ..Default::default()
        }
    }
    pub fn inbound_differs(&self, o: &PeerAf) -> bool {
        self.in_view() != o.in_view()
    }
}

#[derive(Clone, Debug, PartialEq, Default)]
pub struct BfdConf {
    pub profile: Option<String>,
    /// Detection multiplier, receive and transmit interval (ms).
    pub timers: Option<(u8, u32, u32)>,
    pub check_control_plane: bool,
    /// Keep the session down until BFD is up.
    pub strict: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct PeerConf {
    pub addr: IpAddr,
    pub group: Option<String>,
    pub remote_as: RemoteAs,
    pub description: String,
    pub password: Option<String>,
    pub shutdown: Option<String>,
    pub passive: bool,
    pub ebgp_multihop: Option<u8>,
    pub ttl_security: Option<u8>,
    pub disable_connected_check: bool,
    pub update_source: Option<String>,
    pub interface: Option<String>,
    /// `neighbor IFACE interface`: the address is found out at run time, and
    /// `addr` only identifies the neighbour until then.
    pub unnumbered: bool,
    /// Do not use an address derived from an IPv4 /30 or /31.
    pub v6only: bool,
    pub port: u16,
    pub local_as: Option<LocalAs>,
    pub keepalive: u16,
    pub hold: u16,
    pub connect_retry: u16,
    pub adv_interval: u32,
    pub role: Option<Role>,
    pub role_strict: bool,
    pub enforce_first_as: bool,
    pub ext_nexthop: bool,
    pub solo: bool,
    pub tcp_mss: Option<u16>,
    pub graceful_restart: Option<GrMode>,
    pub as_loop_detection: bool,
    pub discard_attrs: Vec<u8>,
    pub withdraw_attrs: Vec<u8>,
    pub strict_capability: bool,
    pub no_ext_msg: bool,
    pub bfd: Option<BfdConf>,
    pub dynamic: bool,
    /// Exchange the accumulated IGP metric although the neighbour is external.
    pub aigp: bool,
    pub no_fqdn: bool,
    /// Announce our version; `true` in the older encoding with a length octet.
    pub cap_version: Option<bool>,
    pub cap_link_local: bool,
    pub cap_dynamic: bool,
    pub dont_negotiate: bool,
    pub override_cap: bool,
    pub ext_opt_params: bool,
    /// Source address may be foreign (IP_TRANSPARENT).
    pub ip_transparent: bool,
    /// One administrative domain: exchange what usually stays inside an AS.
    pub oad: bool,
    pub rpki_strict: bool,
    pub graceful_shutdown: bool,
    pub send_nhc: bool,
    /// Numbers of the link to it, for BGP-LS.
    pub link_ids: (Option<u32>, Option<u32>),
    pub ext_link_bw: bool,
    pub no_ieee_bw: bool,
    /// Shut down when the round trip takes longer (ms, count).
    pub shutdown_rtt: Option<(u32, u8)>,
    pub delay_open: u16,
    pub af: [Option<PeerAf>; NFAM],
}

impl PeerConf {
    fn new(addr: IpAddr) -> PeerConf {
        PeerConf {
            addr,
            group: None,
            remote_as: RemoteAs::As(0),
            description: String::new(),
            password: None,
            shutdown: None,
            passive: false,
            ebgp_multihop: None,
            ttl_security: None,
            disable_connected_check: false,
            update_source: None,
            interface: None,
            unnumbered: false,
            v6only: false,
            port: 179,
            local_as: None,
            keepalive: 60,
            hold: 180,
            connect_retry: 30,
            adv_interval: 0,
            role: None,
            role_strict: false,
            enforce_first_as: true,
            ext_nexthop: false,
            solo: false,
            tcp_mss: None,
            graceful_restart: None,
            as_loop_detection: false,
            discard_attrs: vec![],
            withdraw_attrs: vec![],
            strict_capability: false,
            no_ext_msg: false,
            bfd: None,
            dynamic: false,
            aigp: false,
            no_fqdn: false,
            cap_version: None,
            cap_link_local: false,
            cap_dynamic: false,
            dont_negotiate: false,
            override_cap: false,
            ext_opt_params: false,
            ip_transparent: false,
            oad: false,
            rpki_strict: false,
            graceful_shutdown: false,
            send_nhc: false,
            link_ids: (None, None),
            ext_link_bw: false,
            no_ieee_bw: false,
            shutdown_rtt: None,
            delay_open: 0,
            af: Default::default(),
        }
    }
    pub fn families(&self) -> Vec<Family> {
        FAMILIES.iter().copied().filter(|f| self.af[*f as usize].is_some()).collect()
    }
    /// Can the difference be told with a CAPABILITY message?
    pub fn only_capabilities_differ(&self, n: &PeerConf) -> bool {
        let mut a = n.clone();
        a.af = Default::default();
        for f in FAMILIES {
            let (x, y) = (&self.af[f as usize], &n.af[f as usize]);
            a.af[f as usize] = match (x, y) {
                // Path ids are part of the messages.
                (Some(x), Some(y)) if (x.addpath_tx, x.no_addpath_rx, x.rr_client) != (y.addpath_tx, y.no_addpath_rx, y.rr_client) => return false,
                (None, Some(y)) if y.addpath_tx != Default::default() => return false,
                (x, _) => x.clone(),
            };
        }
        (a.graceful_restart, a.role) = (self.graceful_restart, self.role);
        (a.ext_nexthop, a.no_fqdn, a.cap_version, a.cap_link_local) = (self.ext_nexthop, self.no_fqdn, self.cap_version, self.cap_link_local);
        !self.session_differs(&a)
    }
    /// Would applying `n` need a new session?
    pub fn session_differs(&self, n: &PeerConf) -> bool {
        let strip = |c: &PeerConf| {
            let mut c = c.clone();
            for a in c.af.iter_mut().flatten() {
                *a = PeerAf { addpath_tx: a.addpath_tx, no_addpath_rx: a.no_addpath_rx, orf_recv: a.orf_recv, orf_send: a.orf_send, rr_client: a.rr_client, addpath_limit: a.addpath_limit, ..Default::default() };
            }
            c.description.clear();
            c.group = None;
            c.adv_interval = 0;
            c.enforce_first_as = false;
            c.as_loop_detection = false;
            c.solo = false;
            c.connect_retry = 0;
            c.delay_open = 0;
            c.shutdown_rtt = None;
            c.graceful_shutdown = false;
            c.aigp = false;
            c.send_nhc = false;
            c.link_ids = (None, None);
            c.ext_link_bw = false;
            c.no_ieee_bw = false;
            c
        };
        strip(self) != strip(n)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrMode {
    Restart,
    Helper,
    Disable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Damp {
    pub half_life: u32,
    pub reuse: u32,
    pub suppress: u32,
    pub max: u32,
}

impl Damp {
    /// The highest penalty: a path is not held longer than `max`.
    pub fn ceiling(&self) -> f32 {
        self.reuse as f32 * 2f32.powf(self.max as f32 / self.half_life as f32)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Aggregate {
    pub prefix: Prefix,
    pub as_set: bool,
    pub summary_only: bool,
    pub route_map: Option<String>,
    pub origin: Option<u8>,
    pub matching_med: bool,
    pub suppress_map: Option<String>,
}

/// `dump bgp KIND PATH [INTERVAL]`
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dump {
    pub path: String,
    /// Records with microseconds.
    pub et: bool,
    /// Seconds between files, 0 = only one.
    pub interval: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum VpnLabel {
    #[default]
    None,
    Auto,
    Fixed(u32),
}

/// `network` of a VPN family.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VpnNetwork {
    pub prefix: Prefix,
    pub rd: RouteDist,
    pub label: u32,
    pub route_map: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct VpnConf {
    pub rd: Option<RouteDist>,
    pub rt_import: Vec<[u8; 8]>,
    pub rt_export: Vec<[u8; 8]>,
    pub import: bool,
    pub export: bool,
    pub label: VpnLabel,
    /// A label for each next hop where possible.
    pub per_nexthop: bool,
    pub nexthop: Option<IpAddr>,
    pub rmap_import: Option<String>,
    pub rmap_export: Option<String>,
    pub import_vrfs: Vec<String>,
    /// `sid vpn export`
    pub sid: Option<SidConf>,
}

/// How to get a segment (SID).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SidConf {
    Auto,
    /// The function.
    Index(u32),
    Explicit(std::net::Ipv6Addr),
}

fn sid_conf(t: &[&str]) -> Result<SidConf, String> {
    match t {
        ["auto"] => Ok(SidConf::Auto),
        ["explicit", a] => a.parse().map(SidConf::Explicit).map_err(|_| "bad segment".into()),
        [n] => num(n).ok().filter(|n| *n != 0).map(SidConf::Index).ok_or("bad index".into()),
        _ => Err("incomplete".into()),
    }
}

/// `sid export`: SRv6 for unicast routes of the default instance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SidExport {
    pub sid: SidConf,
    /// One segment for both address families.
    pub dt46: bool,
    /// Only for routes that it permits.
    pub route_map: Option<String>,
}

/// `segment-routing srv6`
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Srv6Conf {
    pub locator: Option<String>,
    /// H.Encaps.Red: no routing header if there is just one segment.
    pub reduced: bool,
    /// Do not use MPLS for VPNs if there is a locator.
    pub only: bool,
    /// `sid vpn per-vrf export`
    pub sid: Option<SidConf>,
}

impl Default for Srv6Conf {
    fn default() -> Self {
        Srv6Conf { locator: None, reduced: false, only: true, sid: None }
    }
}

/// Route targets of a VNI or, for EVPN, of a VRF. Without any the one made of
/// AS number and VNI is used.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct EvpnTargets {
    /// Import, export.
    pub list: [Vec<[u8; 8]>; 2],
    /// Also the automatic one.
    pub auto: [bool; 2],
    /// `*:VNI`: import from any AS.
    pub any_as: Vec<u32>,
}

/// `vni N` in the EVPN address family.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct VniConf {
    pub rd: Option<RouteDist>,
    pub targets: EvpnTargets,
    pub no_flooding: bool,
    pub default_gw: bool,
    pub svi_ip: bool,
}

/// `network` of the EVPN address family: a prefix route.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvpnNetwork {
    pub prefix: Prefix,
    pub rd: RouteDist,
    pub tag: u32,
    pub label: u32,
    pub esi: [u8; 10],
    pub gateway: IpAddr,
    pub router_mac: [u8; 6],
    pub route_map: Option<String>,
}

/// `advertise ipv4|ipv6 unicast`
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvpnAdvertise {
    /// Keep the next hop as the gateway of the route.
    pub gateway: bool,
    pub route_map: Option<String>,
}

/// `dup-addr-detection`
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DupDetect {
    pub on: bool,
    pub moves: u32,
    /// Seconds.
    pub time: u32,
    /// Seconds, or 0 for ever.
    pub freeze: Option<u32>,
}

/// `address-family l2vpn evpn`
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvpnConf {
    pub all_vni: bool,
    pub vnis: BTreeMap<u32, VniConf>,
    /// Automatic route targets as in RFC 8365.
    pub autort_8365: bool,
    pub default_gw: bool,
    pub svi_ip: bool,
    /// Site of origin of our MAC-VRFs.
    pub soo: Option<[u8; 8]>,
    pub resolve_overlay: bool,
    /// Networks in one Ethernet A-D per segment route.
    pub ead_fragment: usize,
    pub ead_targets: Vec<[u8; 8]>,
    pub ead_evi_rx: bool,
    pub ead_evi_tx: bool,
    pub es_l3nhg: bool,
    pub dup: DupDetect,
    pub no_flooding: bool,
    /// IPv4, IPv6.
    pub advertise: [Option<EvpnAdvertise>; 2],
    pub default_originate: [bool; 2],
    pub pip: bool,
    pub pip_ip: Option<Ipv4Addr>,
    pub pip_mac: Option<[u8; 6]>,
    pub rd: Option<RouteDist>,
    pub targets: EvpnTargets,
    pub networks: Vec<EvpnNetwork>,
}

impl Default for EvpnConf {
    fn default() -> Self {
        EvpnConf {
            all_vni: false,
            vnis: BTreeMap::new(),
            autort_8365: false,
            default_gw: false,
            svi_ip: false,
            soo: None,
            resolve_overlay: false,
            ead_fragment: 128,
            ead_targets: vec![],
            ead_evi_rx: true,
            ead_evi_tx: true,
            es_l3nhg: true,
            dup: DupDetect { on: true, moves: 5, time: 180, freeze: None },
            no_flooding: false,
            advertise: [None, None],
            default_originate: [false; 2],
            pip: true,
            pip_ip: None,
            pip_mac: None,
            rd: None,
            targets: Default::default(),
            networks: vec![],
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Network {
    pub prefix: Prefix,
    pub route_map: Option<String>,
    /// Only prefer another protocol's route; not announced.
    pub backdoor: bool,
    pub label_index: Option<u32>,
}

/// `bgp bestpath bandwidth`
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Bandwidth {
    /// Use it if all paths have one.
    #[default]
    All,
    Ignore,
    SkipMissing,
    DefaultWeight,
}

/// Dynamic neighbours unless `bgp listen limit` says otherwise.
pub const LISTEN_LIMIT: usize = 100;

/// Equal paths that are used unless `maximum-paths` says otherwise.
const MAX_PATHS: u16 = 16;

impl AfConf {
    /// Limits of multipath: eBGP and iBGP.
    pub fn paths(&self) -> (u16, u16) {
        (self.max_paths.unwrap_or(MAX_PATHS), self.max_paths_ibgp.unwrap_or(MAX_PATHS))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct AfConf {
    /// Tell in BGP-LS what BGP itself knows, with this instance number.
    pub fabric: Option<u64>,
    /// Static `network` statements.
    pub networks: Vec<Network>,
    pub redistribute: Vec<(String, Option<u32>, Option<String>)>,
    pub aggregates: Vec<Aggregate>,
    pub max_paths: Option<u16>,
    pub max_paths_ibgp: Option<u16>,
    pub distance: Option<(u8, u8, u8)>,
    pub damp: Option<Damp>,
    pub table_map: Option<String>,
    /// iBGP multipath needs cluster lists of equal length.
    pub equal_cluster: bool,
    /// Distance of routes from neighbours in a prefix: (distance, neighbours, access list).
    pub distances: Vec<(u8, Prefix, Option<String>)>,
    pub prefer_global: bool,
    pub vpn: VpnConf,
    pub vpn_networks: Vec<VpnNetwork>,
    /// `no bgp retain route-target all`: forget VPN routes that no VRF imports.
    pub drop_unwanted: bool,
    pub sid_export: Option<SidExport>,
    /// Route targets of Flowspec rules that send packets into this VRF.
    pub redirect_import: Vec<Vec<u8>>,
    /// Flowspec rules apply to packets from these interfaces only.
    pub local_install: Vec<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Instance {
    pub vrf: Option<String>,
    pub asn: u32,
    pub router_id: Option<Ipv4Addr>,
    pub cluster_id: Option<[u8; 4]>,
    pub confed_id: Option<u32>,
    pub confed_peers: Vec<u32>,
    pub always_compare_med: bool,
    pub deterministic_med: bool,
    pub med_confed: bool,
    pub med_missing_worst: bool,
    pub aspath_ignore: bool,
    pub aspath_confed: bool,
    pub multipath_relax: bool,
    pub multipath_as_set: bool,
    pub peer_type_relax: bool,
    pub compare_router_id: bool,
    pub aigp: bool,
    pub default_local_pref: u32,
    pub default_ipv4_unicast: bool,
    pub ebgp_requires_policy: bool,
    pub import_check: bool,
    pub suppress_duplicates: bool,
    pub reject_as_sets: bool,
    pub martian: bool,
    pub client_to_client: bool,
    pub rr_outbound_policy: bool,
    pub fast_external_failover: bool,
    pub suppress_fib_pending: bool,
    pub graceful_shutdown: bool,
    pub gr_restart: bool,
    pub gr_preserve_fw: bool,
    pub gr_restart_time: u16,
    pub gr_stale_time: u32,
    pub gr_disable: bool,
    pub llgr_stale_time: u32,
    pub coalesce_ms: u32,
    pub update_delay: u32,
    pub listen_limit: usize,
    /// `timers bgp`: keepalive and hold time.
    pub timers: Option<(u16, u16)>,
    pub listen_ranges: Vec<(Prefix, String)>,
    pub peers: BTreeMap<IpAddr, PeerConf>,
    /// Templates for dynamic neighbours.
    pub groups: BTreeMap<String, PeerConf>,
    pub af: [AfConf; NFAM],
    pub evpn: EvpnConf,
    /// Not configured, but needed for a VRF with a VNI.
    pub implied: bool,
    pub shutdown: bool,
    pub min_hold: u16,
    pub tos: u8,
    /// Idle time, interval (s) and number of probes.
    pub tcp_keepalive: Option<(u16, u16, u8)>,
    pub max_med: Option<u32>,
    /// (seconds, value) after the first session came up.
    pub max_med_startup: Option<(u32, u32)>,
    pub gr_select_defer: u32,
    pub gr_rib_stale: u32,
    pub gr_notification: bool,
    pub gr_no_eor: bool,
    pub hard_admin_reset: bool,
    pub default_shutdown: bool,
    pub default_families: Vec<Family>,
    pub fast_convergence: bool,
    pub no_connected_check: bool,
    pub explicit_null: Option<String>,
    pub srv6: Srv6Conf,
    pub fib_delay: u32,
    pub adv_delay: u32,
    /// Wait this long for neighbours to connect.
    pub establish_wait: u32,
    pub cond_timer: u32,
    pub default_timer: u32,
    pub bandwidth: Bandwidth,
    /// Use the weights of the routes that lead to the next hops, unless there are own ones.
    pub underlay_weights: bool,
    pub reference_bw: u64,
    pub use_imported: bool,
    pub ipv6_auto_ra: bool,
    pub no_rib: bool,
    /// `router bgp AS view NAME`: a table of its own without a VRF. Its sessions run in the default
    /// VRF, all its next hops count as reachable and its routes are not installed.
    pub view: bool,
    pub show_hostname: bool,
    pub show_nh_hostname: bool,
    pub bmp: Vec<crate::bmp::Targets>,
    /// Most octets of mirrored messages that wait for a collector.
    pub bmp_mirror_limit: Option<usize>,
}

/// How AS numbers are printed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum AsNotation {
    #[default]
    Plain,
    /// Only numbers above 65535 with a dot.
    Dot,
    DotPlus,
}

impl AsNotation {
    pub fn show(self, a: u32) -> String {
        let mut o = String::new();
        self.put(&mut o, a);
        o
    }
    pub fn put(self, o: &mut String, a: u32) {
        if self == AsNotation::DotPlus || self == AsNotation::Dot && a > 0xffff {
            text::number(o, a >> 16);
            o.push('.');
            text::number(o, a & 0xffff);
        } else {
            text::number(o, a);
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct Config {
    pub hostname: Option<String>,
    pub domainname: Option<String>,
    pub instances: Vec<Instance>,
    pub policies: std::sync::Arc<Policies>,
    /// Text form of the policies, to detect changes.
    pub policy_text: String,
    pub rpki: Vec<crate::rpki::Rpki>,
    /// `dump bgp`: everything, updates, routes.
    pub dumps: [Option<Dump>; 3],
    pub notation: AsNotation,
    /// Labels for prefixes with an index: first and last.
    pub srgb: Option<(u32, u32)>,
    /// Interfaces with `mpls bgp forwarding`: labels may be sent to eBGP
    /// neighbours there.
    pub mpls_forwarding: BTreeSet<String>,
    /// What to log in detail (`debug bgp ...`).
    pub debug: BTreeSet<String>,
    /// `mpls bgp l3vpn-multi-domain-switching`
    pub mpls_switching: BTreeSet<String>,
    pub traps: Traps,
}

/// Which SNMP notifications are sent (`bgp snmp traps ...`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Traps {
    /// rfc4273
    pub bgp4: bool,
    /// bgp4-mibv2
    pub bgp4v2: bool,
    /// rfc4382
    pub l3vpn: bool,
}

impl Default for Traps {
    fn default() -> Traps {
        Traps { bgp4: true, bgp4v2: false, l3vpn: true }
    }
}

impl Instance {
    /// The VRF that the sessions run in.
    pub fn device(&self) -> Option<&String> {
        self.vrf.as_ref().filter(|_| !self.view)
    }
}

/// VRF or view of a `router bgp` line.
fn scope(t: &[&str]) -> Option<String> {
    t.iter().position(|x| matches!(*x, "vrf" | "view")).and_then(|p| t.get(p + 1)).map(|v| v.to_string())
}

/// One configuration line with its sub-lines.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Node {
    pub line: String,
    pub sub: Vec<Node>,
}

#[derive(Clone, Debug, Default)]
pub struct Tree {
    pub nodes: Vec<Node>,
    /// Hash of the start of a filter rule -> where it was put. Rules can have
    /// moved since, but one whose hash is missing is not there.
    rules: std::collections::HashMap<u64, u32>,
    /// Neighbours and groups of which has been removed what says who they are; see `settle`.
    lost: BTreeSet<String>,
}

fn hash(s: &str) -> u64 {
    use std::hash::{BuildHasher, BuildHasherDefault, DefaultHasher};
    BuildHasherDefault::<DefaultHasher>::default().hash_one(s)
}

type Toks<'a> = Vec<&'a str>;

fn toks(l: &str) -> Toks<'_> {
    l.split_whitespace().collect()
}

/// Statements that open a block.
fn opens_block(l: &str, depth: usize) -> bool {
    let t = toks(l);
    if depth == 0 {
        matches!(t[..], ["router", "bgp", ..] | ["route-map", ..] | ["rpki", ..] | ["vrf", _] | ["interface", ..])
    } else if depth == 2 {
        matches!(t[..], ["vni", _])
    } else {
        matches!(t[..], ["address-family", ..] | ["bmp", "targets", ..] | ["segment-routing", "srv6"] | ["rpki"])
    }
}

/// `no` forms that change a default and so must be stored rather than delete.
fn keeps_no(t: &[&str]) -> bool {
    matches!(
        t,
        ["bgp", "ebgp-requires-policy", ..]
            | ["bgp", "default", "ipv4-unicast"]
            | ["bgp", "network", "import-check"]
            | ["bgp", "suppress-duplicates"]
            | ["bgp", "reject-as-sets"]
            | ["bgp", "client-to-client", ..]
            | ["bgp", "fast-external-failover"]
            | ["bgp", "enforce-first-as"]
            | ["bgp", "hard-administrative-reset"]
            | ["bgp", "graceful-restart", "notification"]
            | ["bgp", "ipv6-auto-ra"]
            | ["bgp", "snmp", "traps", "rfc4273" | "rfc4382"]
            | ["bgp", "retain", "route-target", "all"]
            | ["bmp", "stats", "send-experimental"]
            | ["srv6-only"]
            | ["dup-addr-detection" | "advertise-pip" | "use-es-l3nhg"]
            | ["neighbor", _, "capability", "fqdn"]
            | ["neighbor", _, "capability", "link-local" | "dynamic" | "software-version", ..]
            | ["neighbor", _, "activate" | "shutdown"]
            | ["neighbor", _, "send-community", "extended", "rpki"]
            | ["neighbor", _, "flowspec-validation"]
            | ["neighbor", _, "enforce-first-as"]
            | ["neighbor", _, "capability", "extended-message"]
    )
}

/// Statements that count for every instance when they are outside of one.
fn for_all_instances(t: &[&str]) -> bool {
    matches!(
        t,
        ["bgp", "advertisement-delay" | "graceful-restart" | "graceful-restart-disable" | "graceful-shutdown" | "input-queue-limit" | "output-queue-limit", ..]
            | ["bgp", "no-rib" | "session-dscp" | "update-delay" | "suppress-fib-pending" | "ipv6-auto-ra", ..]
            | ["bgp", "route-map", "delay-timer", ..]
            | ["bgp", "send-extra-data", "zebra"]
    )
}

/// Why there is no session with a neighbour whose AS is not known.
pub const NO_AS: &str = "no remote-as";

/// The profile with other defaults than `traditional`.
const DATACENTER: &str = "frr defaults datacenter";

/// What `DATACENTER` turns on. Only then is a `no` for it to be stored.
fn on_in_datacenter(t: &[&str]) -> bool {
    matches!(
        t,
        ["bgp", "deterministic-med" | "log-neighbor-changes"]
            | ["bgp", "default", "show-hostname" | "show-nexthop-hostname" | "dynamic-capability" | "software-version-capability"]
    )
}

/// What decides about default settings.
#[derive(Clone, Copy)]
struct Defaults {
    datacenter: bool,
    /// The FRR that wrote the file, from `frr version`. FRR has changed defaults over time;
    /// a file from before keeps the old ones.
    version: (u32, u32),
}

impl Defaults {
    fn of(nodes: &[Node]) -> Defaults {
        let version = nodes.iter().find_map(|n| n.line.strip_prefix("frr version ")).and_then(|v| {
            let mut n = v.split(|c: char| !c.is_ascii_digit()).map_while(|x| x.parse().ok());
            Some((n.next()?, n.next().unwrap_or(0)))
        });
        Defaults { datacenter: nodes.iter().any(|n| n.line == DATACENTER), version: version.unwrap_or((u32::MAX, 0)) }
    }
}

/// Number of leading tokens that identify a single-valued statement. A new
/// statement replaces the one with the same key.
fn key_len(t: &[&str]) -> usize {
    let n = match t {
        ["neighbor", _, "route-map" | "prefix-list" | "filter-list" | "distribute-list", ..] => t.len(),
        ["neighbor", _, "timers", "connect" | "delayopen", ..] | ["neighbor", _, "shutdown", "rtt", ..] => 4,
        ["neighbor", _, "path-attribute", _, ..] | ["neighbor", _, "bfd", "profile" | "check-control-plane-failure" | "strict", ..] => 4,
        ["neighbor", _, "capability" | "send-community" | "next-hop-self", ..] => t.len(),
        ["neighbor", _, "peer-group"] => 3,
        ["rpki", "cache", ..] => t.iter().rposition(|x| *x == "source" || *x == "preference").map_or(t.len(), |i| i.min(5).max(4)),
        ["rpki", ..] => 2,
        ["dump", "bgp", _, ..] => 3,
        ["bmp", "connect", _, "port", _, ..] => 5,
        ["bmp", "stats", "send-experimental"] | ["bmp", "mirror", "buffer-limit", ..] => 3,
        ["bmp", "stats", ..] => 2,
        ["ip" | "ipv6", "access-list", _] => 2,
        ["neighbor", ..] => 3,
        ["distribute", ..] => 2,
        ["bgp", "router-id" | "cluster-id" | "update-delay" | "dampening" | "shutdown", ..] | ["timers", "bgp", ..] => 2,
        ["coalesce-time", ..] => 1,
        ["bgp", "long-lived-graceful-restart", "stale-time", ..] => 3,
        ["bgp", "graceful-restart", "restart-time" | "stalepath-time" | "select-defer-time" | "rib-stale-time", ..] => 3,
        ["bgp", "minimum-holdtime" | "session-dscp" | "tcp-keepalive" | "suppress-fib-pending" | "advertisement-delay" | "labeled-unicast", ..] => 2,
        ["bgp", "max-med" | "conditional-advertisement" | "default-originate" | "listen", "administrative" | "on-startup" | "timer" | "limit", ..] => 3,
        ["bgp", "bestpath", "bandwidth" | "med", ..] => 3,
        ["bgp", "bestpath", "as-path", "multipath-relax", ..] => 4,
        ["bgp", "community", "alias", ..] => 4,
        ["bgp", "input-queue-limit" | "output-queue-limit", _] => 2,
        ["bgp", "route-map", "delay-timer", _] => 3,
        ["bgp", "default", "local-preference" | "subgroup-pkt-queue-max", ..] => 3,
        ["bgp", "confederation", "identifier" | "peers", ..] => 3,
        // Of an instance or a table; without a number it is another one.
        ["redistribute", "ospf" | "table" | "table-direct", n, ..] if n.parse::<u32>().is_ok() => 3,
        ["network", _, "rd", _, "ethtag", ..] => 6,
        ["network", _, "rd", ..] => 4,
        ["network", ..] | ["redistribute", ..] => 2,
        ["mpls", "label", "global-block", ..] => 3,
        ["aggregate-address", ..] => 2,
        ["maximum-paths", "ibgp", ..] => 2,
        ["maximum-paths", ..] => 1,
        ["distance", "bgp", ..] => 2,
        ["distance", _, p, ..] if p.contains('/') => 3,
        ["update-delay" | "advertisement-delay", ..] => 1,
        ["import", "vrf", "route-map", ..] => 3,
        ["ip" | "ipv6", "prefix-list" | "access-list", _, "seq", _, ..] => 5,
        ["ip" | "ipv6", "prefix-list", _, "description", ..] | ["ip" | "ipv6", "access-list", _, "remark", ..] => 4,
        ["access-list", _, "seq", _, ..] => 4,
        ["mac", "access-list", _, "seq", _, ..] | ["bgp", _, _, "seq", _, ..] => 5,
        ["bgp", _, _, _, "seq", _, ..] => 6,
        ["access-list", _, "remark", ..] => 3,
        ["mac", "access-list", _, "remark", ..] => 4,
        ["hostname" | "domainname", ..] => 1,
        ["frr", "defaults" | "version", ..] => 2,
        ["match", "ip" | "ipv6", _, "prefix-list" | "prefix-len" | "address" | "type", ..] => 4,
        ["match", "ip" | "ipv6" | "evpn" | "vpn" | "mac", ..] => 3.min(t.len()),
        ["match", ..] => 2.min(t.len()),
        ["set", "ipv6", "next-hop", "global" | "local" | "prefer-global" | "peer-address", ..] | ["set", "evpn", "gateway-ip", _, ..] => 4,
        ["set", "as-path" | "extcommunity" | "ipv6" | "ip" | "evpn" | "ipv4" | "vpnv4" | "vpnv6" | "sr-te" | "l3vpn", ..] => 3.min(t.len()),
        ["set", ..] => 2,
        ["on-match" | "call" | "description" | "table-map" | "read-quanta" | "write-quanta", ..] => 1,
        ["label", "vpn", "export", "allocation-mode", ..] => 4,
        ["rd" | "label" | "nexthop", "vpn", ..] => 3,
        ["sid", "vpn", "per-vrf", ..] => 4,
        ["sid", "vpn", ..] => 3,
        ["sid", "export", ..] => 2,
        ["locator" | "encap-behavior", ..] => 1,
        ["rt" | "route-target" | "rt6" | "route-target6", "redirect", "import", ..] => 3,
        ["rt" | "route-map", "vpn", ..] => 3,
        ["rd", _] | ["flooding" | "advertise-pip", ..] => 1,
        ["dup-addr-detection", ..] | ["mac-vrf", "soo", ..] | ["ead-es-frag", ..] => 2.min(t.len()),
        ["advertise", "ipv4" | "ipv6", "unicast", ..] => 3,
        _ => t.len(),
    };
    n.min(t.len())
}

/// The same for a statement whose key is not in its first words.
fn other_key(t: &[&str]) -> Option<String> {
    Some(match *t {
        // They name a direction last.
        ["neighbor", n, w @ ("route-map" | "prefix-list" | "filter-list" | "distribute-list"), .., d] => format!("{n} {w} {d}"),
        ["neighbor", n, "graceful-restart" | "graceful-restart-helper" | "graceful-restart-disable"] => format!("{n} graceful-restart"),
        ["neighbor", n, w, ..] if w.starts_with("addpath-tx-") => format!("{n} addpath-tx"),
        ["distance", _, p, ..] if p.contains('/') => format!("distance {p}"),
        ["bgp", "graceful-restart" | "graceful-restart-disable"] => "bgp graceful-restart".into(),
        _ => return None,
    })
}

/// Whether `no` with the words `t`, of a statement of an instance, removes `y`. There can be
/// only one of these, so as in FRR it need not have the same value.
fn same_but_value(t: &[&str], y: &[&str]) -> bool {
    match t {
        // They say who a neighbour is, or FRR compares them too.
        ["neighbor", _, "remote-as" | "peer-group" | "interface", ..] | ["rd", _] | ["bgp", "router-id", ..] | ["label", "vpn", "export", _] => false,
        ["neighbor", _, "route-map" | "prefix-list" | "filter-list" | "distribute-list", _, _] => other_key(t) == other_key(y),
        _ => {
            let k = key_len(t);
            key_len(y) == k && y[..k] == t[..k]
        }
    }
}

/// Statements for one direction or both: the words before it, the names of the two, and
/// where the direction is.
fn directions(t: &[&str]) -> Option<(usize, [&'static str; 2])> {
    let (n, d) = match t {
        ["rt", "vpn", ..] => (2, ["import", "export"]),
        ["neighbor", _, "capability", "orf", "prefix-list", ..] => (5, ["send", "receive"]),
        _ => return None,
    };
    t.get(n).filter(|x| **x == "both" || d.contains(*x)).map(|_| (n, d))
}

/// What becomes of such statements. The two are kept as one if they are the same.
fn set_direction(list: &mut Vec<Node>, t: &[&str], neg: bool) -> Result<(), String> {
    let (n, names) = directions(t).ok_or(NOTHING)?;
    let about = |x: &Node| toks(&x.line).starts_with(&t[..n]);
    let meant = |d: &str, name: &str| d == "both" || d == name;
    let mut value: [Option<String>; 2] = [None, None];
    for x in list.iter().filter(|x| about(x)) {
        let y = toks(&x.line);
        (0..2).filter(|i| meant(y[n], names[*i])).for_each(|i| value[i] = Some(y[n + 1..].join(" ")));
    }
    if neg && (0..2).all(|i| !meant(t[n], names[i]) || value[i].is_none()) {
        return Err(NOTHING.into());
    }
    let new = (!neg).then(|| t[n + 1..].join(" "));
    (0..2).filter(|i| meant(t[n], names[*i])).for_each(|i| value[i] = new.clone());
    let at = list.iter().position(about).unwrap_or(list.len());
    list.retain(|x| !about(x));
    let line = |d: &str, v: &str| Node { line: format!("{} {d} {v}", t[..n].join(" ")).trim_end().into(), sub: vec![] };
    let now: Vec<Node> = match &value {
        [Some(a), Some(b)] if a == b => vec![line("both", a)],
        v => (0..2).filter_map(|i| Some(line(names[i], v[i].as_ref()?))).collect(),
    };
    list.splice(at..at, now);
    Ok(())
}

/// Which communities `send-community` with the words `o` is about: standard, extended and
/// large ones. Without a word it is the first alone, as in FRR.
fn communities(o: &[&str]) -> Option<[bool; 3]> {
    Some(match o {
        [] | ["standard"] => [true, false, false],
        ["extended"] => [false, true, false],
        ["large"] => [false, false, true],
        ["both"] => [true, true, false],
        ["all"] => [true; 3],
        _ => return None,
    })
}

/// What becomes of these statements about a neighbour. For each kind of community only the
/// last one counts, and they are written as FRR does it.
fn set_communities(list: &mut Vec<Node>, neighbor: &str, kinds: [bool; 3], neg: bool) {
    let about = |x: &Node| {
        let y = toks(&x.line);
        let (no, y) = if y[0] == "no" { (true, &y[1..]) } else { (false, &y[..]) };
        match y {
            ["neighbor", n, "send-community", o @ ..] if *n == neighbor => Some((no, communities(o)?)),
            _ => None,
        }
    };
    let mut off: [Option<bool>; 3] = [None; 3];
    for (no, k) in list.iter().filter_map(about).chain([(neg, kinds)]) {
        (0..3).filter(|i| k[*i]).for_each(|i| off[i] = Some(no));
    }
    let at = list.iter().position(|x| about(x).is_some()).unwrap_or(list.len());
    list.retain(|x| about(x).is_none());
    let line = |no: bool, kind: &str| Node { line: format!("{}neighbor {neighbor} send-community{kind}", if no { "no " } else { "" }), sub: vec![] };
    let now: Vec<Node> = match off {
        [Some(a), Some(b), Some(c)] if a == b && b == c => vec![line(a, " all")],
        _ => off.iter().zip(["", " extended", " large"]).filter_map(|(no, k)| Some(line((*no)?, k))).collect(),
    };
    list.splice(at..at, now);
}

/// A statement of several parts, of which `no` can take away some: how many words are its key,
/// and how many each of its parts has.
fn in_parts(t: &[&str]) -> Option<(usize, usize)> {
    match t {
        ["bgp", "confederation", "peers", ..] | ["bgp", "bestpath", "med", ..] => Some((3, 1)),
        ["neighbor", _, "path-attribute", _, ..] => Some((4, 1)),
        ["neighbor", _, "attribute-unchanged", ..] => Some((3, 1)),
        ["redistribute", _, ..] => Some((key_len(t), 2)),
        _ => None,
    }
}

/// The parts of both, for one that adds to the one before. One of two words has the same
/// meaning with any second one.
fn joined(old: &str, new: &[&str]) -> Option<String> {
    if new[0] == "neighbor" {
        return None;
    }
    let (k, n) = in_parts(new)?;
    let mut t = toks(old);
    for part in new[k..].chunks(n) {
        match t[k..].chunks(n).position(|p| p[0] == part[0]) {
            Some(i) => drop(t.splice(k + i * n..(k + i * n + n).min(t.len()), part.iter().copied())),
            None => t.extend(part),
        }
    }
    canonical(&t, 1).or_else(|| Some(t.join(" ")))
}

/// Whether a longer statement `y`, although it begins with the words of `t`, is about
/// something else, which `no` with these words leaves alone.
fn is_apart(t: &[&str], y: &[&str]) -> bool {
    match (t, y.get(t.len())) {
        (["maximum-paths"], Some(w)) => *w == "ibgp",
        (["bgp", "graceful-restart"], Some(_)) => true,
        (["neighbor", _, "timers"], Some(w)) => matches!(*w, "connect" | "delayopen"),
        (["neighbor", _, "shutdown"], Some(w)) => *w == "rtt",
        (["neighbor", _, "next-hop-self"], Some(_)) => true,
        (["label", "vpn", "export"], Some(w)) => *w == "allocation-mode",
        (["bmp", "stats"], Some(w)) => *w == "send-experimental",
        _ => false,
    }
}

/// Other ways to write a statement become the one that is kept, as in FRR. One that is
/// not valid stays as it is.
fn canonical(t: &[&str], depth: usize) -> Option<String> {
    if depth == 0 {
        return None;
    }
    let net = |p: Prefix, rest: &[&str]| [&[t[0], &p.to_string()], rest].concat().join(" ");
    match *t {
        ["neighbor", n, "enforce-multihop"] => Some(format!("neighbor {n} disable-connected-check")),
        ["network" | "aggregate-address", p, ref o @ ..] if p.contains('/') => Some(net(p.parse().ok()?, o)),
        ["network", p, "mask", m, ref o @ ..] | ["aggregate-address", p, m, ref o @ ..] => Some(net(with_mask(p, Some(m)).ok()?, o)),
        ["network", p, ref o @ ..] => Some(net(with_mask(p, None).ok()?, o)),
        ["redistribute", .., "route-map", _, "metric", _] => {
            let (k, n) = (t.len() - 4, t.len());
            Some([&t[..k], &t[n - 2..], &t[k..n - 2]].concat().join(" "))
        }
        ["bgp", "bestpath", "med", "missing-as-worst", "confed"] => Some("bgp bestpath med confed missing-as-worst".into()),
        ["continue"] => Some("on-match next".into()),
        ["continue", n] => Some(format!("on-match goto {n}")),
        ["neighbor", n, "attribute-unchanged"] => Some(format!("neighbor {n} attribute-unchanged as-path next-hop med")),
        _ => None,
    }
}

/// Error of a route-map clause that BGP does not have. Others may.
pub const UNKNOWN_CLAUSE: &str = "unknown route-map statement";
/// Error of a `no` statement that matches nothing.
pub const NOTHING: &str = "nothing to remove";

/// Neighbours whose AS is not known any more go with all their statements, and so do the
/// members and listen ranges of a peer group that is gone. As in FRR. `changed` have lost
/// something; other members may have been without an AS from the start.
fn prune(router: &mut Vec<Node>, changed: &BTreeSet<String>, gone_too: &mut Vec<String>) {
    loop {
        let words: Vec<Vec<&str>> = router.iter().map(|n| toks(&n.line)).collect();
        let has = |name: &str, what: &str| words.iter().any(|w| w.len() > 3 && w[..3] == ["neighbor", name, what]);
        let exists = |g: &str| words.iter().any(|w| w[..] == ["neighbor", g, "peer-group"]);
        let known = |name: &str| {
            let group = words.iter().find_map(|w| match w[..] {
                ["neighbor", n, "peer-group", g] | ["neighbor", n, "interface", .., "peer-group", g] if n == name => Some(g),
                _ => None,
            });
            match group {
                Some(g) => exists(g) && (has(name, "remote-as") || has(name, "interface") || has(g, "remote-as") || !changed.contains(g) && !changed.contains(name)),
                None if name.parse::<IpAddr>().is_ok() => has(name, "remote-as"),
                None => exists(name) || has(name, "interface") || words.iter().any(|w| w[..] == ["neighbor", name, "interface"]),
            }
        };
        // Also those that only have statements in address families.
        let all = router.iter().flat_map(|n| std::iter::once(n).chain(&n.sub)).filter_map(|n| n.line.strip_prefix("no ").unwrap_or(&n.line).strip_prefix("neighbor ")?.split(' ').next());
        let lost: BTreeSet<String> = all.filter(|n| !known(n)).map(String::from).collect();
        let ranges: Vec<String> = router.iter().filter(|n| matches!(toks(&n.line)[..], ["bgp", "listen", "range", _, "peer-group", g] if !exists(g))).map(|n| n.line.clone()).collect();
        if lost.is_empty() && ranges.is_empty() {
            return;
        }
        let gone = |n: &Node| {
            let l = n.line.strip_prefix("no ").unwrap_or(&n.line);
            ranges.contains(&n.line) || l.strip_prefix("neighbor ").and_then(|r| r.split(' ').next()).is_some_and(|x| lost.iter().any(|y| y == x))
        };
        router.retain(|n| !gone(n));
        router.iter_mut().for_each(|n| n.sub.retain(|y| !gone(y)));
        gone_too.extend(lost);
    }
}

impl Tree {
    pub fn parse(text: &str) -> Result<Tree, String> {
        let mut t = Tree::default();
        t.apply(text)?;
        Ok(t)
    }

    /// Apply configuration commands (indentation is not significant).
    pub fn apply(&mut self, text: &str) -> Result<(), String> {
        let mut path: Vec<usize> = Vec::new();
        for (n, raw) in text.lines().enumerate() {
            let l = raw.trim();
            if l.is_empty() || l.starts_with('!') || l.starts_with('#') {
                continue;
            }
            match l {
                "exit-address-family" => {
                    path.truncate(1);
                    continue;
                }
                "exit" | "exit-vni" => {
                    path.pop();
                    continue;
                }
                "end" | "exit-vrf" | "exit-route-map" => {
                    path.clear();
                    continue;
                }
                _ => {}
            }
            // Leave sub-contexts that cannot contain this statement.
            let t = toks(l.strip_prefix("no ").unwrap_or(l));
            while !path.is_empty() && !self.fits(&path, &t) {
                path.pop();
            }
            self.statement(&mut path, l).map_err(|e| format!("line {}: {e} for '{l}'", n + 1))?;
        }
        self.settle();
        Ok(())
    }

    /// To be called after a series of statements: what depended on something that is gone
    /// goes too. Not sooner, because the next statement can put another in its place.
    /// Returns the names of neighbours whose statements were removed.
    pub fn settle(&mut self) -> Vec<String> {
        let mut gone = vec![];
        let lost = std::mem::take(&mut self.lost);
        if !lost.is_empty() {
            self.nodes.iter_mut().filter(|n| n.line.starts_with("router bgp")).for_each(|n| prune(&mut n.sub, &lost, &mut gone));
        }
        gone
    }

    /// Apply one statement inside the given sections. The sections are opened
    /// if they do not exist yet.
    pub fn set(&mut self, sections: &[&str], line: &str) -> Result<(), String> {
        let mut path = vec![];
        for s in sections {
            self.statement(&mut path, s)?;
        }
        self.statement(&mut path, line)
    }

    /// `path` is the section to apply `l` in; an opened block is added to it.
    fn statement(&mut self, path: &mut Vec<usize>, l: &str) -> Result<(), String> {
        let (neg, body) = match l.strip_prefix("no ") {
            Some(b) => (true, b.trim()),
            None => (false, l),
        };
        let depth = path.len();
        let other = canonical(&toks(body), depth);
        let t = toks(other.as_deref().unwrap_or(body));
        if let (2.., ["route-target", d @ ("both" | "import" | "export"), v @ ..]) = (depth, &t[..]) {
            // One statement for each direction and target.
            let both = ["import", "export"];
            let dirs = if *d == "both" { &both[..] } else { &t[1..2] };
            if v.len() != 1 || dirs.len() != 1 {
                if v.is_empty() && !neg {
                    return Err("route target is missing".into());
                }
                let (mut done, mut last) = (v.is_empty(), Err(NOTHING.to_string()));
                for d in dirs {
                    for x in v {
                        last = self.statement(path, &format!("{}route-target {d} {x}", if neg { "no " } else { "" }));
                        done |= last.is_ok();
                        if !neg {
                            last.clone()?;
                        }
                    }
                }
                if !v.is_empty() {
                    return if done { Ok(()) } else { last };
                }
            }
        }
        if neg && depth == 0 && t.starts_with(&["router", "bgp"]) {
            // Without a VRF only the default instance is meant.
            let asn = t.get(2).filter(|a| !matches!(**a, "vrf" | "view" | "as-notation"));
            let before = self.nodes.len();
            self.nodes.retain(|n| {
                let x = toks(&n.line);
                !(x.starts_with(&["router", "bgp"]) && scope(&x) == scope(&t) && asn.is_none_or(|a| x.get(2) == Some(a)))
            });
            return if self.nodes.len() == before { Err(NOTHING.into()) } else { Ok(()) };
        }
        let router = path.first().copied().filter(|r| self.nodes[*r].line.starts_with("router bgp"));
        if let (true, Some(r), ["neighbor", name, ..]) = (neg, router, &t[..]) {
            // A setting of a neighbour that is not there. It must not be kept.
            let about = format!("neighbor {name} ");
            if !self.nodes[r].sub.iter().any(|x| x.line.starts_with(&about)) {
                return Err(NOTHING.into());
            }
        }
        if router.is_some() && directions(&t).is_some() {
            return set_direction(self.at(path), &t, neg);
        }
        if let (Some(_), ["neighbor", name, "send-community", o @ ..]) = (router, &t[..]) {
            if let Some(kinds) = communities(o) {
                let mut family = path.clone();
                if depth == 1 {
                    // Outside of an address family it is about this one.
                    self.statement(&mut family, "address-family ipv4 unicast")?;
                }
                set_communities(self.at(&family), name, kinds, neg);
                return Ok(());
            }
        }
        if let (true, Some(r), ["neighbor", name, "shutdown"] | ["neighbor", name, "capability", "dynamic" | "link-local" | "software-version", ..]) = (neg, router, &t[..]) {
            // To be kept only where something else than this statement could turn it on.
            let elsewhere = |x: &Node| match toks(&x.line)[..] {
                ["neighbor", n, "peer-group", _] | ["neighbor", n, "interface", .., "peer-group", _] => n == *name,
                ["bgp", "default", "shutdown" | "dynamic-capability" | "link-local-capability" | "software-version-capability", ..] => true,
                _ => false,
            };
            if !self.nodes.iter().any(|n| n.line == DATACENTER) && !self.nodes[r].sub.iter().any(elsewhere) {
                self.at(path).retain(|x| {
                    let y = toks(&x.line);
                    let y = if y[0] == "no" { &y[1..] } else { &y[..] };
                    !y.starts_with(&t) || is_apart(&t, y)
                });
                return Ok(());
            }
        }
        let clauses = depth == 1 && self.nodes[path[0]].line.starts_with("route-map ");
        let profile = on_in_datacenter(&t) && self.nodes.iter().any(|n| n.line == DATACENTER);
        {
            let list = self.at(path);
            let norm = t.join(" ");
            if neg {
                if keeps_no(&t) || profile {
                    let more = format!("{norm} ");
                    list.retain(|x| x.line != norm && x.line != format!("no {norm}") && (!x.line.starts_with(&more) || is_apart(&t, &toks(&x.line))));
                    list.push(Node { line: format!("no {norm}"), sub: vec![] });
                } else {
                    // Some of the parts of a statement.
                    if let Some((k, 1)) = in_parts(&t).filter(|p| t.len() > p.0) {
                        let i = list.iter().position(|x| toks(&x.line).starts_with(&t[..k])).ok_or(NOTHING)?;
                        let old = toks(&list[i].line);
                        let rest: Vec<&str> = old.iter().enumerate().filter(|(n, w)| *n < k || !t[k..].contains(w)).map(|x| *x.1).collect();
                        if rest.len() == old.len() {
                            return Err(NOTHING.into());
                        }
                        if rest.len() > k {
                            list[i].line = rest.join(" ");
                        } else {
                            list.remove(i);
                        }
                        return Ok(());
                    }
                    let more = format!("{norm} ");
                    let hit = |x: &Node| {
                        let one = (clauses || router.is_some()) && same_but_value(&t, &toks(&x.line));
                        one || !(clauses && t[0] == "match") && t[0] != "redistribute" && (x.line == norm || x.line.starts_with(&more) && !is_apart(&t, &toks(&x.line)))
                    };
                    let at = list.iter().position(hit).ok_or(NOTHING)?;
                    list.retain(|x| !hit(x));
                    if let ["neighbor", n, "bfd", "profile" | "check-control-plane-failure" | "strict", ..] = t[..] {
                        // It goes on without that.
                        let plain = format!("neighbor {n} bfd");
                        if !list.iter().any(|x| toks(&x.line).starts_with(&["neighbor", n, "bfd"])) {
                            list.insert(at, Node { line: plain, sub: vec![] });
                        }
                    }
                    if matches!(t[..], ["neighbor", _]) {
                        // Nothing about it stays, in the address families either.
                        let gone = |x: &Node| hit(x) || x.line.starts_with(&format!("no {norm} "));
                        list.retain(|x| !gone(x));
                        list.iter_mut().for_each(|x| x.sub.retain(|y| !gone(y)));
                    }
                    if let (Some(_), ["neighbor", n] | ["neighbor", n, "remote-as" | "peer-group" | "interface", ..]) = (router, &t[..]) {
                        self.lost.insert(n.to_string());
                    }
                }
                return Ok(());
            }
            if opens_block(&norm, depth) {
                // One instance per VRF, whatever its notation.
                let instance = |x: &Node| {
                    let y = toks(&x.line);
                    t[0] == "router" && y.starts_with(&t[..3.min(t.len())]) && scope(&y) == scope(&t)
                };
                let kind = |t: &[&str]| t.contains(&"view");
                if list.iter().any(|x| instance(x) && kind(&toks(&x.line)) != kind(&t)) {
                    return Err("there cannot be a VRF and a view of the same name".into());
                }
                if let (Some(x), true) = (list.iter_mut().find(|x| instance(x)), t.contains(&"as-notation")) {
                    x.line = norm.clone();
                }
                let i = match list.iter().position(|x| x.line == norm || instance(x)) {
                    Some(i) => i,
                    None => {
                        list.push(Node { line: norm, sub: vec![] });
                        list.len() - 1
                    }
                };
                path.push(i);
                return Ok(());
            }
            let k = key_len(&t);
            let other = other_key(&t);
            let same = |x: &Node| {
                let y = toks(&x.line);
                match &other {
                    Some(_) => other_key(&y) == other,
                    None => {
                        let y = if y[0] == "no" { &y[1..] } else { &y[..] };
                        key_len(y) == k && y[..k] == t[..k]
                    }
                }
            };
            // Repeatable neighbour statement: name first, then membership.
            let member = matches!(t[..], ["neighbor", _, "peer-group", _]);
            // There can be very many rules.
            let rule = (depth == 0 && matches!(t[..], ["ip" | "ipv6" | "access-list", ..])).then(|| hash(&t[..k].join(" ")));
            let node = Node { line: norm, sub: vec![] };
            let at = match rule.map(|r| self.rules.get(&r)) {
                None => self.at(path).iter().position(same),
                Some(None) => None,
                Some(Some(&i)) if self.nodes.get(i as usize).is_some_and(same) => Some(i as usize),
                Some(_) => self.nodes.iter().position(same),
            };
            if let Some(r) = rule {
                self.rules.insert(r, at.unwrap_or(self.nodes.len()) as u32);
            }
            let list = self.at(path);
            match at {
                Some(i) if !member => list[i] = joined(&list[i].line, &t).map_or(node, |line| Node { line, sub: vec![] }),
                _ => list.push(node),
            }
        }
        Ok(())
    }

    /// Is there any BGP instance?
    pub fn active(&self) -> bool {
        self.nodes.iter().any(|n| n.line.starts_with("router bgp"))
    }

    fn at(&mut self, path: &[usize]) -> &mut Vec<Node> {
        let mut l = &mut self.nodes;
        for &i in path {
            l = &mut l[i].sub;
        }
        l
    }

    fn fits(&self, path: &[usize], t: &[&str]) -> bool {
        let top = &self.nodes[path[0]].line;
        if path.len() == 1 && top.starts_with("vrf ") && matches!(t, ["rpki"]) {
            return true;
        }
        if path.len() == 2 && self.nodes[path[0]].sub[path[1]].line.starts_with("bmp targets ") {
            return matches!(t, ["bmp", "listener" | "connect" | "stats" | "monitor" | "import-vrf-view", ..] | ["bmp", "mirror"] | ["ip" | "ipv6", "access-list", _]);
        }
        if path.len() == 2 && self.nodes[path[0]].sub[path[1]].line == "segment-routing srv6" {
            return matches!(t, ["locator" | "encap-behavior", _] | ["srv6-only"]);
        }
        let global = matches!(
            t,
            ["router", ..]
                | ["ip" | "ipv6", "prefix-list" | "route" | "access-list", ..]
                | ["mac", "access-list", ..]
                | ["dump", "bgp", ..]
                | ["bgp", "snmp" | "as-path" | "community" | "community-list" | "large-community-list" | "extcommunity-list", ..]
                | ["access-list", ..]
                | ["hostname" | "domainname" | "frr", ..]
                | ["interface", ..]
                | ["mpls", "label", ..]
                | ["log", ..]
                | ["debug", ..]
                | ["rpki"]
        ) || matches!(t, ["route-map", _, "permit" | "deny", _]);
        if global {
            return false;
        }
        if path.len() == 3 {
            return matches!(t, ["rd" | "flooding" | "route-target" | "advertise-default-gw" | "advertise-svi-ip" | "advertise-subnet", ..]);
        }
        if top.starts_with("router bgp") && path.len() == 2 {
            // An address family contains only its own statements.
            return !matches!(t, ["address-family", ..] | ["bgp", "router-id" | "cluster-id", ..] | ["bmp", ..]);
        }
        true
    }

    pub fn to_text(&self) -> String {
        fn go(o: &mut String, v: &[Node], d: usize) {
            for n in v {
                let _ = writeln!(o, "{:d$}{}", "", n.line);
                go(o, &n.sub, d + 1);
                // Also if there is nothing in it: what follows would seem to be.
                if opens_block(&n.line, d) {
                    let end = match toks(&n.line)[0] {
                        "address-family" => "exit-address-family",
                        "vni" => "exit-vni",
                        "vrf" => "exit-vrf",
                        _ => "exit",
                    };
                    let _ = writeln!(o, "{:d$}{end}{}", "", if d == 0 { "\n!" } else { "" });
                }
            }
        }
        let mut o = String::new();
        go(&mut o, &self.nodes, 0);
        o
    }

    /// Compile to typed form. Unknown statements are returned as warnings.
    pub fn compile(&self) -> Result<(Config, Vec<String>), String> {
        let mut c = Config::default();
        let mut p = Policies::default();
        let mut warn = vec![];
        let mut text = String::new();
        let defaults = Defaults::of(&self.nodes);
        let common: Vec<&Node> = self.nodes.iter().filter(|n| for_all_instances(&toks(n.line.strip_prefix("no ").unwrap_or(&n.line)))).collect();
        // They are also judged when there is no instance yet.
        if !common.is_empty() {
            let n = Node { line: "router bgp 1".into(), sub: common.iter().copied().cloned().collect() };
            compile_instance(&n, 1, None, defaults, &mut warn)?;
        }
        for n in &self.nodes {
            let t = toks(&n.line);
            let e = |m: &str| format!("'{}': {m}", n.line);
            match t[..] {
                _ if for_all_instances(t.strip_prefix(&["no"]).unwrap_or(&t)) => {}
                ["hostname", h] => c.hostname = Some(h.into()),
                ["domainname", h] => c.domainname = Some(h.into()),
                ["router", "bgp", asn, ..] => {
                    let vrf = scope(&t);
                    c.notation = match t.iter().position(|x| *x == "as-notation").and_then(|p| t.get(p + 1)) {
                        Some(&"dot") => AsNotation::Dot,
                        Some(&"dot+") => AsNotation::DotPlus,
                        _ => c.notation,
                    };
                    let asn = parse_as(asn).ok_or_else(|| e("bad AS number"))?;
                    // An instance can have the same for itself.
                    let sub = common.iter().copied().chain(&n.sub).cloned().collect();
                    let n = Node { line: n.line.clone(), sub };
                    let mut i = compile_instance(&n, asn, vrf, defaults, &mut warn)?;
                    if t.get(3) == Some(&"view") {
                        as_view(&mut i).map_err(|m| e(&m))?;
                    }
                    c.instances.push(i);
                }
                ["debug", "bgp", ref w @ ..] => {
                    let w = w.join(" ");
                    if !crate::debug::valid(&w) {
                        return Err(e("unknown debugging command"));
                    }
                    c.debug.insert(w);
                }
                ["debug", "rpki"] => drop(c.debug.insert("rpki".into())),
                ["bgp", "snmp", "traps", w] | ["no", "bgp", "snmp", "traps", w] => {
                    let on = t[0] != "no";
                    match w {
                        "rfc4273" => c.traps.bgp4 = on,
                        "rfc4382" => c.traps.l3vpn = on,
                        "bgp4-mibv2" => c.traps.bgp4v2 = on,
                        _ => return Err(e("unknown kind of trap")),
                    }
                }
                ["rpki"] => c.rpki.push(compile_rpki(None, n)?),
                ["dump", "bgp", kind, path, ref i @ ..] if i.len() < 2 => {
                    let slot = match kind {
                        "all" | "all-et" => 0,
                        "updates" | "updates-et" => 1,
                        "routes-mrt" => 2,
                        _ => return Err(e("unknown kind of dump")),
                    };
                    let interval = i.first().map_or(Some(0), |i| interval(i)).ok_or_else(|| e("bad interval"))?;
                    c.dumps[slot] = Some(Dump { path: path.into(), et: kind.ends_with("-et"), interval });
                }
                ["mpls", "label", "global-block", a, b] => {
                    let (a, b) = (num(a).map_err(|m| e(&m))?, num(b).map_err(|m| e(&m))?);
                    if a < 16 || b > 0xf_ffff || a > b {
                        return Err(e("bad range"));
                    }
                    c.srgb = Some((a, b));
                }
                ["interface", name, ..] => {
                    for s in &n.sub {
                        match s.line.as_str() {
                            "mpls bgp forwarding" => c.mpls_forwarding.insert(name.to_string()),
                            "mpls bgp l3vpn-multi-domain-switching" => c.mpls_switching.insert(name.to_string()),
                            _ => false,
                        };
                    }
                }
                ["vrf", v] => {
                    for r in n.sub.iter().filter(|x| x.line == "rpki") {
                        c.rpki.push(compile_rpki(Some(v.to_string()), r)?);
                    }
                }
                _ => {
                    if compile_policy(n, &t, &mut p).map_err(|m| e(&m))? {
                        text.push_str(&n.line);
                        for s in &n.sub {
                            text.push('\n');
                            text.push_str(&s.line);
                        }
                        text.push('\n');
                    } else if !matches!(t[0], "frr" | "log" | "service" | "line" | "mac" | "password" | "enable" | "debug" | "no" | "vrf" | "interface" | "ip" | "ipv6") {
                        warn.push(n.line.clone());
                    }
                }
            }
        }
        p.prepare();
        c.policies = std::sync::Arc::new(p);
        c.policy_text = text;
        Ok((c, warn))
    }
}

/// AS number in asplain or asdot notation.
pub fn parse_as(s: &str) -> Option<u32> {
    let v = match s.split_once('.') {
        Some((h, l)) => (h.parse::<u16>().ok()? as u32) << 16 | l.parse::<u16>().ok()? as u32,
        None => s.parse().ok()?,
    };
    (v != 0).then_some(v)
}

fn num<T: std::str::FromStr>(s: &str) -> Result<T, String> {
    s.parse().map_err(|_| format!("bad number '{s}'"))
}

/// The sequence number of a rule, if it has one, and the rest.
fn sequence<'a, 'b>(t: &'b [&'a str]) -> Result<(Option<u32>, &'b [&'a str]), String> {
    Ok(match t {
        ["seq", n, rest @ ..] => (Some(num(n)?), rest),
        _ => (None, t),
    })
}

/// Without a number, a rule goes to the end.
fn add_rule<T>(l: &mut Rules<T>, seq: Option<u32>, permit: bool, rule: T) {
    let next = || l.last_key_value().map_or(5, |k| k.0.saturating_add(5));
    let seq = seq.unwrap_or_else(next);
    l.insert(seq, (permit, rule));
}

fn compile_policy(n: &Node, t: &[&str], p: &mut Policies) -> Result<bool, String> {
    match t {
        [f @ ("ip" | "ipv6"), "prefix-list", name, rest @ ..] => {
            let l = p.prefix_lists[(*f == "ipv6") as usize].entry(name.to_string()).or_default();
            let (seq, rest) = match rest {
                ["seq", s, r @ ..] => (num(s)?, r),
                ["description", ..] => return Ok(true),
                r => (l.rules().keys().last().map_or(5, |k| k + 5), r),
            };
            let [act, pfx, opts @ ..] = rest else { return Err("incomplete prefix-list".into()) };
            let any = *pfx == "any";
            let prefix: Prefix = if any { "0.0.0.0/0" } else { pfx }.parse()?;
            let max = if prefix.addr.is_ipv4() { 32 } else { 128 };
            let (mut ge, mut le) = (None, None);
            for o in opts.chunks(2) {
                match o {
                    ["ge", v] => ge = Some(num::<u8>(v)?),
                    ["le", v] => le = Some(num::<u8>(v)?),
                    _ => return Err("bad prefix-list option".into()),
                }
            }
            let (g, l2) = match (ge, le) {
                (None, None) => (prefix.len, prefix.len),
                (Some(g), None) => (g, max),
                (None, Some(l)) => (prefix.len, l),
                (Some(g), Some(l)) => (g, l),
            };
            l.rules_mut().insert(seq, PrefixRule { permit: *act == "permit", prefix, ge: g, le: l2, any, wild: None });
        }
        ["access-list", name, rest @ ..] | ["ip" | "ipv6", "access-list", name, rest @ ..] => {
            let v6 = t[0] == "ipv6";
            let l = p.prefix_lists[v6 as usize].entry(format!("acl:{name}")).or_default();
            let (seq, rest) = match rest {
                ["seq", s, r @ ..] => (num(s)?, r),
                r => (l.rules().keys().last().map_or(5, |k| k + 5), r),
            };
            let (act, rest) = match rest {
                ["remark", ..] => return Ok(true),
                [act @ ("permit" | "deny"), rest @ ..] if !rest.is_empty() => (act, rest),
                _ => return Err("incomplete access-list".into()),
            };
            let any = rest == ["any"];
            let mut rule = PrefixRule { permit: *act == "permit", prefix: "0.0.0.0/0".parse()?, ge: 0, le: 128, any, wild: None };
            match rest {
                ["any"] => {}
                [p, opts @ ..] if p.contains('/') => {
                    rule.prefix = p.parse()?;
                    rule.ge = rule.prefix.len;
                    if opts == ["exact-match"] {
                        rule.le = rule.prefix.len;
                    } else if let Some(o) = opts.first() {
                        return Err(format!("unexpected '{o}'"));
                    }
                }
                [proto @ ("ip" | "ipv6"), r @ ..] => {
                    let v6 = *proto == "ipv6" || v6;
                    let (a, r) = Wild::parse(v6, r)?;
                    let (m, r) = Wild::parse(v6, r)?;
                    if let Some(o) = r.first() {
                        return Err(format!("unexpected '{o}'"));
                    }
                    rule.wild = Some(Box::new((a, Some(m))));
                }
                r => {
                    let host = [&["host"], r].concat();
                    let (a, r) = Wild::parse(v6, if r.len() == 1 { &host } else { r })?;
                    if let Some(o) = r.first() {
                        return Err(format!("unexpected '{o}'"));
                    }
                    rule.wild = Some(Box::new((a, None)));
                }
            }
            l.rules_mut().insert(seq, rule);
        }
        ["bgp", "as-path", "access-list", name, rest @ ..] => {
            let (seq, rest) = sequence(rest)?;
            let [act, re @ ..] = rest else { return Err("incomplete as-path list".into()) };
            let r = cisco_regex(&re.join(" "))?;
            add_rule(&mut p.as_path_lists.entry(name.to_string()).or_default().rules_mut(), seq, *act == "permit", r);
        }
        ["bgp", kind @ ("community-list" | "large-community-list" | "extcommunity-list"), rest @ ..] => {
            let (exp, name, rest) = match rest {
                ["standard", n, r @ ..] => (false, n, r),
                ["expanded", n, r @ ..] => (true, n, r),
                [n, r @ ..] => (n.parse::<u32>().is_ok_and(|x| (100..=500).contains(&x)), n, r),
                _ => return Err("incomplete list".into()),
            };
            let (seq, rest) = sequence(rest)?;
            let [act, vals @ ..] = rest else { return Err("incomplete list".into()) };
            let map = match *kind {
                "community-list" => &mut p.comm_lists,
                "large-community-list" => &mut p.lcomm_lists,
                _ => &mut p.ecomm_lists,
            };
            let permit = *act == "permit";
            let l = map.entry(name.to_string()).or_insert_with(|| {
                if exp { CommList::Expanded(Default::default()) } else { CommList::Standard(Default::default()) }
            });
            match l {
                CommList::Expanded(r) => add_rule(r.rules_mut(), seq, permit, cisco_regex(&vals.join(" "))?),
                CommList::Standard(r) => {
                    let mut out = vec![];
                    match *kind {
                        "community-list" => {
                            for v in vals {
                                out.push(parse_community(v).ok_or("bad community")?.to_be_bytes().to_vec());
                            }
                        }
                        "large-community-list" => {
                            for v in vals {
                                out.push(parse_lcomm(v).ok_or("bad large community")?.to_vec());
                            }
                        }
                        _ => {
                            let mut sub = 2;
                            for v in vals {
                                match *v {
                                    "rt" => sub = 2,
                                    "soo" => sub = 3,
                                    "nt" => sub = 9,
                                    "color" => sub = 0x0b,
                                    // FRR writes this one as it shows it.
                                    v if v.starts_with("Color:") => out.push(color(&v[6..])?.to_vec()),
                                    v if sub == 9 => out.push(node_target(v)?.to_vec()),
                                    v if sub == 0x0b => out.push(color(v)?.to_vec()),
                                    v => out.push(parse_ecomm(sub, v).ok_or("bad extended community")?.to_vec()),
                                }
                            }
                        }
                    }
                    add_rule(r.rules_mut(), seq, permit, out);
                }
            }
        }
        ["mac", "access-list", _, "remark", ..] => {}
        ["mac", "access-list", name, rest @ ..] => {
            let (seq, rest) = sequence(rest)?;
            let bad = || "bad MAC address".to_string();
            let (act, mac) = match rest {
                [act, "any"] => (act, ([0; 6], [0; 6])),
                [act, m, ..] => {
                    let (m, len) = m.split_once('/').unwrap_or((m, "48"));
                    let v: Vec<u8> = m.split(':').map(|x| u8::from_str_radix(x, 16)).collect::<Result<_, _>>().map_err(|_| bad())?;
                    let len = num::<u32>(len)?.min(48);
                    let mask = (!0u64 << (48 - len)).to_be_bytes();
                    (act, (v.try_into().map_err(|_| bad())?, mask[2..].try_into().unwrap()))
                }
                _ => return Err("incomplete access-list".into()),
            };
            add_rule(p.mac_lists.entry(name.to_string()).or_default(), seq, *act == "permit", mac);
        }
        ["bgp", "community", "alias", c, name] => {
            // Written as BGP prints it.
            let c = match (parse_community(c), parse_lcomm(c)) {
                (Some(c), _) => crate::wire::attr::community_str(c),
                (None, Some(_)) => c.to_string(),
                _ => return Err("bad community".into()),
            };
            p.aliases.entry(name.to_string()).or_default().push(c);
        }
        ["route-map", name, act, seq] => {
            let mut e = RmEntry { permit: *act == "permit", ..Default::default() };
            for s in &n.sub {
                let ctx = |m: String| format!("{}: {m}", s.line);
                compile_rm_line(&toks(&s.line), &mut e).map_err(ctx)?;
            }
            p.route_maps.entry(name.to_string()).or_default().insert(num(seq)?, e);
        }
        _ => return Ok(false),
    }
    Ok(true)
}

fn origin(s: &str) -> Result<u8, String> {
    match s {
        "igp" => Ok(0),
        "egp" => Ok(1),
        "incomplete" => Ok(2),
        _ => Err("bad origin".into()),
    }
}

fn compile_rpki(vrf: Option<String>, n: &Node) -> Result<crate::rpki::Rpki, String> {
    use crate::rpki::{Cache, Rpki, Ssh};
    let mut r = Rpki::new(vrf);
    let range = |v: &str, min: u32, max: u32| -> Result<u32, String> {
        num(v).ok().filter(|x| (min..=max).contains(x)).ok_or(format!("'{v}' is not between {min} and {max}"))
    };
    for l in &n.sub {
        let e = |m: String| format!("'{}': {m}", l.line);
        let mut t = toks(&l.line);
        match t[..] {
            ["rpki", "polling_period", v] => r.polling = range(v, 1, 86400).map_err(e)?,
            ["rpki", "expire_interval", v] => r.expire = range(v, 600, 172800).map_err(e)?,
            ["rpki", "retry_interval", v] => r.retry = range(v, 1, 7200).map_err(e)?,
            ["rpki", "cache", ..] => {
                let mut option = |name: &str| {
                    let i = t.iter().rposition(|x| *x == name).filter(|i| *i > 4 && i + 1 < t.len())?;
                    let v = t[i + 1].to_string();
                    t.drain(i..i + 2);
                    Some(v)
                };
                let preference = option("preference").map_or(Ok(1), |v| range(&v, 1, 255)).map_err(e)? as u8;
                let source = option("source").map(|v| v.parse()).transpose().map_err(|_| e("bad source address".into()))?;
                let (host, port, ssh) = match t[2..] {
                    ["ssh", h, p, user, key, ref k @ ..] if k.len() < 2 => {
                        (h, p, Some(Ssh { user: user.into(), key: key.into(), known_hosts: k.first().map(|k| k.to_string()) }))
                    }
                    ["tcp", h, p] | [h, p] => (h, p, None),
                    _ => return Err(e("incomplete".into())),
                };
                let port = match port {
                    "rpki-rtr" => 323,
                    "rpki-rtr-tls" => 324,
                    p => num(p).map_err(e)?,
                };
                r.caches.push(Cache { host: host.into(), port, ssh, source, preference });
            }
            _ => return Err(e("unknown statement".into())),
        }
    }
    Ok(r)
}

fn rpki_state(v: &str) -> Result<u8, String> {
    match v {
        "valid" => Ok(1),
        "notfound" => Ok(2),
        "invalid" => Ok(3),
        _ => Err("bad RPKI state".into()),
    }
}

/// `address` or `address:0`
fn node_target(x: &str) -> Result<[u8; 8], String> {
    let a = x.split(':').next().unwrap_or(x).parse::<Ipv4Addr>().map_err(|_| "bad node target")?.octets();
    Ok([1, 9, a[0], a[1], a[2], a[3], 0, 0])
}

/// `CO:value` with the CO bits written out, e.g. `01:100`.
fn color(x: &str) -> Result<[u8; 8], String> {
    let (co, n) = x.split_once(':').unwrap_or(("00", x));
    let co = u8::from_str_radix(co, 2).ok().filter(|c| *c < 4).ok_or("bad color")?;
    let n = num::<u32>(n)?.to_be_bytes();
    Ok([3, 0x0b, co << 6, 0, n[0], n[1], n[2], n[3]])
}

fn compile_rm_line(t: &[&str], e: &mut RmEntry) -> Result<(), String> {
    let m = &mut e.matches;
    let s = &mut e.sets;
    let ip = |x: &str| x.parse::<IpAddr>().map_err(|_| format!("bad address '{x}'"));
    let which = |v: &[&str]| -> Result<Which, String> {
        Ok(match v {
            ["any" | "all"] => Which::All,
            ["as-path-access-list", n] => Which::List(n.to_string()),
            v => Which::These(v.iter().map(|x| parse_as(x).ok_or("bad AS")).collect::<Result<_, _>>()?),
        })
    };
    match t {
        ["description", ..] => {}
        ["call", n] => e.call = Some(n.to_string()),
        ["on-match", "next"] => e.flow = Flow::Next,
        ["on-match", "goto", n] => e.flow = Flow::Goto(num(n)?),
        ["match", f @ ("ip" | "ipv6"), "address", rest @ ..] => match rest {
            ["prefix-list", n] => m.push(Match::PrefixList(*f == "ipv6", n.to_string())),
            ["prefix-len", n] => m.push(Match::PrefixLen(*f == "ipv6", num(n)?)),
            [n] => m.push(Match::PrefixList(*f == "ipv6", format!("acl:{n}"))),
            _ => return Err("unsupported match".into()),
        },
        ["match", f @ ("ip" | "ipv6"), "next-hop", rest @ ..] => match rest {
            ["prefix-list", n] => m.push(Match::NextHopList(*f == "ipv6", n.to_string())),
            ["address", a] => m.push(Match::NextHop(ip(a)?)),
            ["type", "blackhole"] => m.push(Match::Blackhole(*f == "ipv6")),
            ["prefix-len", n] => m.push(Match::NextHopLen(*f == "ipv6", num(n)?)),
            [n] => m.push(match ip(n) {
                Ok(a) => Match::NextHop(a),
                Err(_) => Match::NextHopList(*f == "ipv6", format!("acl:{n}")),
            }),
            _ => return Err("unsupported match".into()),
        },
        ["match", "as-path", n] => m.push(Match::AsPath(n.to_string())),
        ["match", "community", n, o @ ..] => {
            m.push(Match::Community(n.to_string(), o.contains(&"exact-match"), o.contains(&"any")))
        }
        ["match", "large-community", n, o @ ..] => {
            m.push(Match::LargeCommunity(n.to_string(), o.contains(&"exact-match"), o.contains(&"any")))
        }
        ["match", "extcommunity", n, o @ ..] => {
            m.push(Match::ExtCommunity(n.to_string(), o.contains(&"exact-match"), o.contains(&"any")))
        }
        ["match", f @ ("ip" | "ipv6"), "route-source", rest @ ..] => match rest {
            ["prefix-list", n] => m.push(Match::RouteSource(*f == "ipv6", n.to_string())),
            [n] => m.push(Match::RouteSource(*f == "ipv6", format!("acl:{n}"))),
            _ => return Err("unsupported match".into()),
        },
        ["match", "as-path-count", n] => m.push(Match::AsPathCount(num(n)?)),
        ["match", "community-limit", n] => m.push(Match::CommunityLimit(num(n)?)),
        ["match", "extcommunity-limit", n] => m.push(Match::ExtCommunityLimit(num(n)?)),
        ["match", "rpki-extcommunity", v] => m.push(Match::RpkiCommunity(rpki_state(v)?)),
        ["match", "vpn", "dataplane", v] => m.push(Match::Dataplane(match *v {
            "mpls" => Dataplane::Mpls,
            "srv6" => Dataplane::Srv6,
            "vxlan" => Dataplane::Vxlan,
            _ => return Err("bad data plane".into()),
        })),
        ["match", "alias", n] => m.push(Match::Alias(n.to_string())),
        ["match", "evpn", "default-route"] => m.push(Match::EvpnDefault),
        ["match", "evpn", "rd", v] => m.push(Match::EvpnRd(v.parse()?)),
        ["match", "evpn", "vni", v] => m.push(Match::EvpnVni(num(v)?)),
        ["match", "mac", "address", n] => m.push(Match::Mac(n.to_string())),
        ["match", "interface", n] => m.push(Match::Interface(n.to_string())),
        ["match", "source-vrf", n] => m.push(Match::SourceVrf(n.to_string())),
        ["match", "src-peer", a] => m.push(ip(a).map_or_else(|_| Match::SrcPeerName(a.to_string()), Match::SrcPeer)),
        ["match", "metric", v] => m.push(Match::Metric(num(v)?)),
        ["match", "local-preference", v] => m.push(Match::LocalPref(num(v)?)),
        ["match", "origin", v] => m.push(Match::Origin(origin(v)?)),
        ["match", "peer", "local"] => m.push(Match::PeerLocal),
        ["match", "peer", a] => m.push(ip(a).map_or_else(|_| Match::PeerName(a.to_string()), Match::Peer)),
        ["match", "tag", "untagged"] => m.push(Match::Tag(0)),
        ["match", "tag", v] => m.push(Match::Tag(num(v)?)),
        ["match", "rpki", v] => m.push(Match::Rpki(rpki_state(v)?)),
        ["match", "source-protocol", v] => m.push(Match::SourceProto(v.to_string())),
        ["match", "evpn", "route-type", v] => m.push(Match::EvpnType(match *v {
            "ead" => 1,
            "macip" => 2,
            "multicast" => 3,
            "es" => 4,
            "prefix" => 5,
            n => num(n)?,
        })),
        ["match", "probability", v] => m.push(Match::Probability(num(v)?)),
        ["set", "as-path", "prepend", "last-as", n] => s.push(Set::PrependLast(num(n)?)),
        ["set", "as-path", "prepend", v @ ..] if !v.is_empty() => {
            s.push(Set::Prepend(v.iter().map(|x| parse_as(x).ok_or("bad AS")).collect::<Result<_, _>>()?))
        }
        ["set", "as-path", "exclude", v @ ..] if !v.is_empty() => s.push(Set::Exclude(which(v)?)),
        ["set", "as-path", "replace", v @ .., by] if v.len() == 1 && v != ["as-path-access-list"] || v.len() == 2 => {
            s.push(Set::Replace(which(v)?, Some(parse_as(by).ok_or("bad AS")?)))
        }
        ["set", "as-path", "replace", v @ ..] if !v.is_empty() => s.push(Set::Replace(which(v)?, None)),
        ["set", "community", "none"] => s.push(Set::CommunityNone),
        ["set", "community", v @ ..] if !v.is_empty() => {
            let add = v.last() == Some(&"additive");
            let v = if add { &v[..v.len() - 1] } else { v };
            let c = v.iter().map(|x| parse_community(x).ok_or("bad community")).collect::<Result<_, _>>()?;
            s.push(Set::Community(c, add));
        }
        ["set", "comm-list", n, "delete"] => s.push(Set::CommListDelete(n.to_string())),
        ["set", "large-community", "none"] => s.push(Set::LargeCommunityNone),
        ["set", "large-community", v @ ..] if !v.is_empty() => {
            let add = v.last() == Some(&"additive");
            let v = if add { &v[..v.len() - 1] } else { v };
            let c = v.iter().map(|x| parse_lcomm(x).ok_or("bad large community")).collect::<Result<_, _>>()?;
            s.push(Set::LargeCommunity(c, add));
        }
        ["set", "large-comm-list", n, "delete"] => s.push(Set::LargeCommListDelete(n.to_string())),
        ["set", "extcommunity", "none"] => {
            s.push(Set::ExtCommunityNone);
        }
        ["set", "extcommunity", k @ ("rt" | "soo"), v @ ..] => {
            let sub = if *k == "rt" { 2 } else { 3 };
            let c = v.iter().map(|x| parse_ecomm(sub, x).ok_or("bad extended community")).collect::<Result<_, _>>()?;
            s.push(Set::ExtCommunity(sub, c));
        }
        ["set", "extcommunity", "nt", v @ ..] => {
            let c = v.iter().map(|x| node_target(x)).collect::<Result<_, String>>()?;
            s.push(Set::ExtCommunity(9, c));
        }
        ["set", "extcommunity", "color", v @ ..] => {
            let c = v.iter().map(|x| color(x)).collect::<Result<_, String>>()?;
            s.push(Set::ExtCommunity(0x0b, c));
        }
        ["set", "extcommunity", "bandwidth", v, o @ ..] => {
            let b = match *v {
                "cumulative" => LinkBw::Cumulative,
                "num-multipaths" => LinkBw::NumMultipaths,
                v => LinkBw::Value(num::<u32>(v)? as u64),
            };
            s.push(Set::Bandwidth(b, o.contains(&"non-transitive")));
        }
        ["set", "extended-comm-list", n, "delete"] => s.push(Set::ExtCommListDelete(n.to_string())),
        ["set", "local-preference", v] => s.push(Set::LocalPref(Metric::parse(v).ok_or("bad number")?)),
        ["set", "metric", v] => s.push(Set::Metric(Metric::parse(v).ok_or("bad number")?)),
        ["set", "origin", v] => s.push(Set::Origin(origin(v)?)),
        ["set", "weight", v] => s.push(Set::Weight(num(v)?)),
        ["set", "tag", "untagged"] => s.push(Set::Tag(0)),
        ["set", "tag", v] => s.push(Set::Tag(num(v)?)),
        ["set", "distance", v] => s.push(Set::Distance(num(v)?)),
        ["set", "ip" | "ipv6", "next-hop", "peer-address"] => s.push(Set::NextHopPeer),
        ["set", "ip" | "ipv6", "next-hop", "unchanged"] => s.push(Set::NextHopUnchanged),
        ["set", "ip", "next-hop", a] | ["set", "ipv6", "next-hop", "global", a] => s.push(Set::NextHop(ip(a)?)),
        ["set", "ipv6", "next-hop", "local", a] => match ip(a)? {
            IpAddr::V6(a) => s.push(Set::NextHopLl(a.octets())),
            _ => return Err("not an IPv6 address".into()),
        },
        ["set", "originator-id", a] => match ip(a)? {
            IpAddr::V4(a) => s.push(Set::Originator(a.octets())),
            _ => return Err("not an IPv4 address".into()),
        },
        ["set", "atomic-aggregate"] => s.push(Set::Atomic),
        ["set", "aggregator", "as", n, a] => match ip(a)? {
            IpAddr::V4(a) => s.push(Set::Aggregator(parse_as(n).ok_or("bad AS")?, a.octets())),
            _ => return Err("not an IPv4 address".into()),
        },
        ["set", "ipv6", "next-hop", "prefer-global"] => s.push(Set::PreferGlobal),
        ["set", "label-index", v] => s.push(Set::LabelIndex(num(v)?)),
        ["set", "table", v] => s.push(Set::Table(num(v)?)),
        ["set", "sr-te", "color", v] => s.push(Set::Color(num(v)?)),
        ["set", "ipv4" | "ipv6", "vpn", "next-hop", a] | ["set", "vpnv4" | "vpnv6", "next-hop", a] => s.push(Set::VpnNextHop(ip(a)?)),
        ["set", "evpn", "gateway-ip", "ipv4" | "ipv6", a] => s.push(Set::EvpnGateway(ip(a)?)),
        ["set", "l3vpn", "next-hop", "encapsulation", "gre" | "gretap"] => s.push(Set::AcceptGre),
        ["set", "aigp-metric", "igp-metric"] => s.push(Set::AigpIgp),
        ["set", "aigp-metric", v] => s.push(Set::Aigp(num(v)?)),
        _ => return Err(UNKNOWN_CLAUSE.into()),
    }
    Ok(())
}

fn parse_family(t: &[&str]) -> Option<Family> {
    Some(match t {
        ["ipv4"] | ["ipv4", "unicast"] => Family::V4Unicast,
        ["ipv6"] | ["ipv6", "unicast"] => Family::V6Unicast,
        ["vpnv4"] | ["vpnv4", "unicast"] => Family::V4Vpn,
        ["vpnv6"] | ["vpnv6", "unicast"] => Family::V6Vpn,
        ["l2vpn", "evpn"] | ["evpn"] => Family::Evpn,
        ["link-state", ..] => Family::LinkState,
        _ => {
            let n = t.join(" ");
            return FAMILIES.iter().copied().find(|f| f.name() == n);
        }
    })
}

/// Family from command words, e.g. `ipv4 unicast`.
pub fn family(t: &[&str]) -> Option<Family> {
    parse_family(t)
}

fn default_instance(asn: u32, vrf: Option<String>) -> Instance {
    Instance {
        vrf,
        asn,
        router_id: None,
        cluster_id: None,
        confed_id: None,
        confed_peers: vec![],
        always_compare_med: false,
        deterministic_med: false,
        med_confed: false,
        med_missing_worst: false,
        aspath_ignore: false,
        aspath_confed: false,
        multipath_relax: false,
        multipath_as_set: false,
        peer_type_relax: false,
        compare_router_id: false,
        aigp: false,
        default_local_pref: 100,
        default_ipv4_unicast: true,
        ebgp_requires_policy: true,
        import_check: true,
        suppress_duplicates: true,
        reject_as_sets: true,
        martian: false,
        client_to_client: true,
        rr_outbound_policy: false,
        fast_external_failover: true,
        suppress_fib_pending: false,
        graceful_shutdown: false,
        gr_restart: false,
        gr_preserve_fw: false,
        gr_restart_time: 120,
        gr_stale_time: 360,
        gr_disable: false,
        llgr_stale_time: 0,
        coalesce_ms: 50,
        update_delay: 0,
        listen_limit: LISTEN_LIMIT,
        timers: None,
        listen_ranges: vec![],
        peers: BTreeMap::new(),
        groups: BTreeMap::new(),
        af: Default::default(),
        evpn: Default::default(),
        implied: false,
        shutdown: false,
        min_hold: 0,
        tos: 0xc0,
        tcp_keepalive: None,
        max_med: None,
        max_med_startup: None,
        gr_select_defer: 120,
        gr_rib_stale: 500,
        gr_notification: true,
        gr_no_eor: false,
        hard_admin_reset: true,
        default_shutdown: false,
        default_families: vec![],
        fast_convergence: false,
        underlay_weights: false,
        no_connected_check: false,
        explicit_null: None,
        srv6: Srv6Conf::default(),
        fib_delay: 1000,
        adv_delay: 0,
        establish_wait: 0,
        cond_timer: 60,
        default_timer: 5,
        bandwidth: Bandwidth::All,
        reference_bw: 1,
        use_imported: false,
        ipv6_auto_ra: true,
        no_rib: false,
        view: false,
        show_hostname: false,
        show_nh_hostname: false,
        bmp: vec![],
        bmp_mirror_limit: None,
    }
}

fn compile_bmp(name: &str, n: &Node) -> Result<crate::bmp::Targets, String> {
    use crate::bmp::*;
    let mut b = Targets::new(name);
    for l in &n.sub {
        let e = |m: String| format!("'{}': {m}", l.line);
        let t = toks(&l.line);
        match t[..] {
            ["bmp", "listener", a, "port", p] => {
                let a: IpAddr = a.parse().map_err(|_| e("bad address".into()))?;
                b.listen.push((a, num(p).map_err(e)?).into());
            }
            ["bmp", "connect", host, "port", p, ref o @ ..] => {
                let mut c = Connect { host: host.into(), port: num(p).map_err(e)?, min_retry: 30_000, max_retry: 720_000, source: None };
                for x in o.chunks(2) {
                    match x {
                        ["min-retry", v] => c.min_retry = num(v).map_err(e)?,
                        ["max-retry", v] => c.max_retry = num(v).map_err(e)?,
                        ["source-interface", v] => c.source = Some(v.to_string()),
                        _ => return Err(e("unknown option".into())),
                    }
                }
                b.connect.push(c);
            }
            ["bmp", "stats"] => b.stats = Some(60_000),
            ["bmp", "stats", "interval", v] => b.stats = Some(num::<u32>(v).map_err(e)?.max(100)),
            ["bmp", "stats", "send-experimental"] => b.experimental = true,
            ["no", "bmp", "stats", "send-experimental"] => b.experimental = false,
            ["bmp", "mirror"] => b.mirror = true,
            ["bmp", "import-vrf-view", v] => b.import.push(Some(v.to_string()).filter(|v| v != "default")),
            ["bmp", "monitor", ref f @ .., what] => {
                let f = parse_family(f).ok_or_else(|| e("unknown address family".into()))?;
                b.monitor[f as usize] |= match what {
                    "pre-policy" => PRE,
                    "post-policy" => POST,
                    "loc-rib" => LOC_RIB,
                    _ => return Err(e("unknown option".into())),
                };
            }
            ["ip", "access-list", a] => b.acl[0] = Some(format!("acl:{a}")),
            ["ipv6", "access-list", a] => b.acl[1] = Some(format!("acl:{a}")),
            _ => return Err(e("unknown statement".into())),
        }
    }
    Ok(b)
}

/// Seconds, or a time like `1h30m`.
fn interval(s: &str) -> Option<u32> {
    let (mut total, mut n) = (0u32, 0u32);
    for c in s.chars() {
        match c {
            '0'..='9' => n = n.checked_mul(10)?.checked_add(c as u32 - 48)?,
            'h' | 'H' => total = total.checked_add(std::mem::take(&mut n).checked_mul(3600)?)?,
            'm' | 'M' => total = total.checked_add(std::mem::take(&mut n).checked_mul(60)?)?,
            _ => return None,
        }
    }
    total.checked_add(n).filter(|t| *t > 0)
}

fn damp(v: &[&str]) -> Result<Damp, String> {
    let n: Vec<u32> = v.iter().map(|x| num(x)).collect::<Result<_, _>>()?;
    let h = n.first().copied().unwrap_or(15);
    Ok(Damp {
        half_life: h * 60,
        reuse: n.get(1).copied().unwrap_or(750),
        suppress: n.get(2).copied().unwrap_or(2000),
        max: n.get(3).copied().unwrap_or(h * 4) * 60,
    })
}

/// What `router bgp AS view NAME` makes different.
fn as_view(i: &mut Instance) -> Result<(), String> {
    if i.srv6.sid.is_some() || i.af.iter().any(|a| a.vpn != VpnConf::default() || !a.redirect_import.is_empty()) {
        return Err("a view takes no part in VPNs; use 'vrf' instead of 'view'".into());
    }
    (i.view, i.no_rib, i.import_check, i.suppress_fib_pending) = (true, true, false, false);
    Ok(())
}

type NbrLines = BTreeMap<String, Vec<(Option<Family>, bool, Vec<String>)>>;

fn compile_instance(
    n: &Node,
    asn: u32,
    vrf: Option<String>,
    Defaults { datacenter, version }: Defaults,
    warn: &mut Vec<String>,
) -> Result<Instance, String> {
    let mut i = default_instance(asn, vrf);
    if datacenter {
        (i.deterministic_med, i.show_hostname, i.show_nh_hostname) = (true, true, true);
    }
    i.ebgp_requires_policy = !datacenter && version >= (7, 4);
    i.import_check = datacenter || version >= (7, 4);
    i.suppress_duplicates = version >= (7, 6);
    (i.gr_notification, i.hard_admin_reset) = (version >= (8, 3), version >= (8, 3));
    // Neighbour statements are collected first, because a peer group can be
    // configured after its members.
    let mut nbr: NbrLines = BTreeMap::new();
    let mut first_as = version >= (9, 1);
    let (mut cap_version, mut cap_link_local, mut cap_dynamic) = (datacenter.then_some(true), false, datacenter);
    let mut add_nbr = |fam: Option<Family>, no: bool, t: &[&str]| {
        let list = nbr.entry(t[1].to_string()).or_default();
        let mut add = |t: &[&str]| list.push((fam, no, t.iter().map(|s| s.to_string()).collect()));
        match t {
            [_, name, "interface", o @ ..] if name.parse::<IpAddr>().is_err() => {
                // Several statements in one.
                let v6only = o.first() == Some(&"v6only");
                add(if v6only { &["unnumbered", "v6only"] } else { &["unnumbered"] });
                o[v6only as usize..].chunks(2).for_each(add);
            }
            _ => add(&t[2..]),
        }
    };
    for l in &n.sub {
        let all = toks(&l.line);
        let (no, t) = if all[0] == "no" { (true, &all[1..]) } else { (false, &all[..]) };
        let e = |m: String| format!("'{}': {m}", l.line);
        match t {
            ["neighbor", _, ..] if t.len() > 2 => add_nbr(None, no, t),
            ["address-family", f @ ..] => {
                let fam = parse_family(f).ok_or_else(|| e("unknown address family".into()))?;
                for s in &l.sub {
                    let all = toks(&s.line);
                    let (no, t) = if all[0] == "no" { (true, &all[1..]) } else { (false, &all[..]) };
                    if let ["neighbor", _, _, ..] = t {
                        add_nbr(Some(fam), no, t);
                    } else if fam == Family::Evpn && compile_evpn(t, no, s, &mut i.evpn).map_err(|m| format!("'{}': {m}", s.line))? {
                    } else if let ["bgp", "retain", "route-target", "all"] = t {
                        i.af[fam as usize].drop_unwanted = no;
                    } else if !compile_af(t, fam, &mut i.af[fam as usize]).map_err(|m| format!("'{}': {m}", s.line))? {
                        warn.push(s.line.clone());
                    }
                }
            }
            ["segment-routing", "srv6"] => {
                for s in &l.sub {
                    match toks(&s.line)[..] {
                        ["locator", n] => i.srv6.locator = Some(n.to_string()),
                        ["encap-behavior", b] => i.srv6.reduced = b == "H_Encaps_Red",
                        ["srv6-only"] => i.srv6.only = true,
                        ["no", "srv6-only"] => i.srv6.only = false,
                        _ => warn.push(s.line.clone()),
                    }
                }
            }
            ["sid", "vpn", "per-vrf", "export", v @ ..] => i.srv6.sid = Some(sid_conf(v).map_err(&e)?),
            ["bmp", "targets", name] => i.bmp.push(compile_bmp(name, l)?),
            ["bmp", "mirror", "buffer-limit", v] => i.bmp_mirror_limit = Some(num(v).map_err(&e)?),
            ["bgp", rest @ ..] => {
                let on = !no;
                match rest {
                    ["router-id", a] => i.router_id = Some(a.parse().map_err(|_| e("bad router id".into()))?),
                    ["cluster-id", a] => {
                        i.cluster_id = Some(match a.parse::<Ipv4Addr>() {
                            Ok(a) => a.octets(),
                            Err(_) => num::<u32>(a).map_err(&e)?.to_be_bytes(),
                        })
                    }
                    ["confederation", "identifier", a] => i.confed_id = parse_as(a),
                    ["confederation", "peers", v @ ..] => i.confed_peers.extend(v.iter().filter_map(|x| parse_as(x))),
                    ["always-compare-med"] => i.always_compare_med = true,
                    ["deterministic-med"] => i.deterministic_med = on,
                    ["bestpath", "as-path", "ignore"] => i.aspath_ignore = true,
                    ["bestpath", "as-path", "confed"] => i.aspath_confed = true,
                    ["bestpath", "as-path", "multipath-relax", o @ ..] => {
                        i.multipath_relax = true;
                        i.multipath_as_set = o.contains(&"as-set");
                    }
                    ["bestpath", "peer-type", "multipath-relax"] => i.peer_type_relax = true,
                    ["bestpath", "compare-routerid"] => i.compare_router_id = true,
                    ["bestpath", "aigp"] => i.aigp = true,
                    ["bestpath", "med", v @ ..] => {
                        i.med_confed |= v.contains(&"confed");
                        i.med_missing_worst |= v.contains(&"missing-as-worst");
                    }
                    ["default", "local-preference", v] => i.default_local_pref = num(v).map_err(&e)?,
                    ["default", "ipv4-unicast"] => i.default_ipv4_unicast = on,
                    ["default", "shutdown"] => i.default_shutdown = true,
                    ["default", "show-hostname"] => i.show_hostname = on,
                    ["default", "show-nexthop-hostname"] => i.show_nh_hostname = on,
                    ["default", "software-version-capability", o @ ..] => cap_version = on.then_some(o.is_empty()),
                    ["default", "link-local-capability"] => cap_link_local = true,
                    ["default", "dynamic-capability"] => cap_dynamic = on,
                    // Update groups have no queue of their own.
                    ["default", "subgroup-pkt-queue-max", v] => {
                        num::<u8>(v).map_err(&e)?;
                    }
                    ["default", f] => i.default_families.push(
                        FAMILIES.iter().copied().find(|x| x.name().replace(' ', "-") == *f).ok_or_else(|| e("unknown address family".into()))?,
                    ),
                    ["minimum-holdtime", v] => i.min_hold = num(v).map_err(&e)?,
                    ["session-dscp", v] => i.tos = num::<u8>(v).map_err(&e)? << 2,
                    ["tcp-keepalive", a, b, c] => {
                        i.tcp_keepalive = Some((num(a).map_err(&e)?, num(b).map_err(&e)?, num(c).map_err(&e)?))
                    }
                    ["max-med", "administrative", v @ ..] => {
                        i.max_med = Some(v.first().map_or(Ok(MAX_MED), |v| num(v)).map_err(&e)?)
                    }
                    ["max-med", "on-startup", t, v @ ..] => {
                        i.max_med_startup = Some((num(t).map_err(&e)?, v.first().map_or(Ok(MAX_MED), |v| num(v)).map_err(&e)?))
                    }
                    ["graceful-restart", "select-defer-time", v] => i.gr_select_defer = num(v).map_err(&e)?,
                    ["graceful-restart", "rib-stale-time", v] => i.gr_rib_stale = num(v).map_err(&e)?,
                    ["graceful-restart", "notification"] => i.gr_notification = on,
                    ["graceful-restart", "disable-eor"] => i.gr_no_eor = true,
                    ["hard-administrative-reset"] => i.hard_admin_reset = on,
                    ["fast-convergence"] => i.fast_convergence = true,
                    ["disable-ebgp-connected-route-check"] => i.no_connected_check = true,
                    ["labeled-unicast", v] => i.explicit_null = Some(v.to_string()),
                    ["advertisement-delay", v] => i.adv_delay = num(v).map_err(&e)?,
                    ["conditional-advertisement", "timer", v] => i.cond_timer = num(v).map_err(&e)?,
                    ["default-originate", "timer", v] => i.default_timer = num(v).map_err(&e)?,
                    ["bestpath", "bandwidth", v] => {
                        i.bandwidth = match *v {
                            "ignore" => Bandwidth::Ignore,
                            "skip-missing" => Bandwidth::SkipMissing,
                            "default-weight-for-missing" => Bandwidth::DefaultWeight,
                            _ => return Err(e("unknown option".into())),
                        }
                    }
                    ["bestpath", "use-imported-attributes"] => i.use_imported = true,
                    ["ipv6-auto-ra"] => i.ipv6_auto_ra = on,
                    ["no-rib"] => i.no_rib = true,
                    // Tuning of FRR's queues, which do not exist here.
                    ["input-queue-limit" | "output-queue-limit", v] | ["route-map", "delay-timer", v] => {
                        num::<u32>(v).map_err(&e)?;
                    }
                    ["send-extra-data", "zebra"] => {}
                    ["ebgp-requires-policy"] => i.ebgp_requires_policy = on,
                    ["enforce-first-as"] => first_as = on,
                    ["network", "import-check"] => i.import_check = on,
                    ["suppress-duplicates"] => i.suppress_duplicates = on,
                    ["reject-as-sets"] => i.reject_as_sets = on,
                    ["allow-martian-nexthop"] => i.martian = true,
                    ["client-to-client", "reflection"] => i.client_to_client = on,
                    ["route-reflector", "allow-outbound-policy"] => i.rr_outbound_policy = true,
                    ["fast-external-failover"] => i.fast_external_failover = on,
                    ["suppress-fib-pending", v @ ..] => {
                        i.suppress_fib_pending = true;
                        if let [v] = v {
                            i.fib_delay = num(v).map_err(&e)?;
                        }
                    }
                    ["graceful-shutdown"] => i.graceful_shutdown = true,
                    ["graceful-restart"] => i.gr_restart = true,
                    ["graceful-restart", "preserve-fw-state"] => i.gr_preserve_fw = true,
                    ["graceful-restart", "restart-time", v] => i.gr_restart_time = num(v).map_err(&e)?,
                    ["graceful-restart", "stalepath-time", v] => i.gr_stale_time = num(v).map_err(&e)?,
                    ["graceful-restart-disable"] => i.gr_disable = true,
                    ["long-lived-graceful-restart", "stale-time", v] => i.llgr_stale_time = num(v).map_err(&e)?,
                    ["update-delay", v, w @ ..] => {
                        i.update_delay = num(v).map_err(&e)?;
                        i.establish_wait = w.first().map_or(Ok(0), |w| num(w)).map_err(&e)?;
                    }
                    ["listen", "limit", v] => i.listen_limit = num(v).map_err(&e)?,
                    ["listen", "range", p, "peer-group", g] => i.listen_ranges.push((p.parse().map_err(&e)?, g.to_string())),
                    ["shutdown", ..] => i.shutdown = true,
                    ["log-neighbor-changes"] => {}
                    // `bgp dampening` belongs to the default family.
                    _ => {
                        if !compile_af(t, Family::V4Unicast, &mut i.af[0]).map_err(&e)? {
                            warn.push(l.line.clone());
                        }
                    }
                }
            }
            ["use-underlays-nexthop-weight"] => i.underlay_weights = true,
            ["coalesce-time", v] => i.coalesce_ms = num(v).map_err(&e)?,
            ["advertisement-delay", v] => i.adv_delay = num(v).map_err(&e)?,
            ["update-delay", v, w @ ..] => {
                i.update_delay = num(v).map_err(&e)?;
                i.establish_wait = w.first().map_or(Ok(0), |w| num(w)).map_err(&e)?;
            }
            ["read-quanta" | "write-quanta", v] => {
                num::<u8>(v).map_err(&e)?;
            }
            ["timers", "bgp", ..] => {}
            // Statements of the default family may appear at the top level.
            _ => {
                if !compile_af(t, Family::V4Unicast, &mut i.af[0]).map_err(&e)? {
                    warn.push(l.line.clone());
                }
            }
        }
    }
    let timers = n.sub.iter().find_map(|l| match toks(&l.line)[..] {
        ["timers", "bgp", k, h] => Some((k.parse().ok()?, h.parse().ok()?)),
        _ => None,
    });
    let is_group = |name: &str| nbr[name].iter().any(|(_, _, t)| t.len() == 1 && t[0] == "peer-group");
    let is_unnumbered = |name: &str| nbr[name].iter().any(|(_, _, t)| t[0] == "unnumbered");
    let build = |name: &str, addr: IpAddr, warn: &mut Vec<String>| -> Result<PeerConf, String> {
        let mut p = PeerConf::new(addr);
        p.enforce_first_as = first_as;
        if datacenter {
            (p.keepalive, p.hold, p.connect_retry) = (3, 9, 10);
        }
        if let Some((k, h)) = timers {
            p.keepalive = k;
            p.hold = h;
        }
        p.cap_version = cap_version;
        p.cap_link_local = cap_link_local;
        p.cap_dynamic = cap_dynamic;
        if i.default_shutdown {
            p.shutdown = Some(String::new());
        }
        for f in i.default_families.iter().copied().chain(i.default_ipv4_unicast.then_some(Family::V4Unicast)) {
            p.af[f as usize] = Some(PeerAf::default());
        }
        let own = &nbr[name];
        let group = own.iter().find_map(|(_, _, t)| (t.len() == 2 && t[0] == "peer-group").then(|| t[1].clone()));
        let mut lines = vec![];
        if let Some(g) = &group {
            let l = nbr.get(g).ok_or_else(|| format!("neighbor {name}: unknown peer-group {g}"))?;
            // The description of a group is not that of its members.
            lines.extend(l.iter().filter(|x| x.2[0] != "description"));
        }
        lines.extend(own);
        p.group = group;
        // `activate` first, so that the family exists for the other statements.
        for (f, no, _t) in lines.iter().filter(|x| x.2[0] == "activate") {
            p.af[f.unwrap_or(Family::V4Unicast) as usize] = (!no).then(PeerAf::default);
        }
        for (f, no, t) in lines {
            let v: Vec<&str> = t.iter().map(|s| s.as_str()).collect();
            let known = compile_nbr(&mut p, *f, *no, &v).map_err(|m| format!("'neighbor {name} {}': {m}", v.join(" ")))?;
            if !known {
                let s = format!("neighbor {name} {}", v.join(" "));
                if !warn.contains(&s) {
                    warn.push(s);
                }
            }
        }
        Ok(p)
    };
    // FRR writes that a neighbour is a member before its AS, and it can also have none at all.
    let idle = |mut p: PeerConf| {
        if p.remote_as == RemoteAs::As(0) {
            p.shutdown.get_or_insert_with(|| NO_AS.into());
        }
        p
    };
    let mut peers = BTreeMap::new();
    let mut groups = BTreeMap::new();
    for name in nbr.keys() {
        if let Ok(a) = name.parse::<IpAddr>() {
            let p = idle(build(name, a, warn)?);
            if p.remote_as == RemoteAs::As(0) && p.group.is_none() {
                return Err(format!("neighbor {name}: remote-as is missing"));
            }
            peers.insert(a, p);
        } else if is_group(name) {
            groups.insert(name.clone(), build(name, IpAddr::V4(Ipv4Addr::UNSPECIFIED), warn)?);
        } else if is_unnumbered(name) {
            let a = unnumbered_id(name);
            let mut p = idle(build(name, a, warn)?);
            p.interface = Some(name.clone());
            peers.insert(a, p);
        } else {
            return Err(format!("neighbor {name}: there is no such peer group or interface neighbour"));
        }
    }
    for (name, p) in peers.values().map(|p: &PeerConf| (p.addr.to_string(), p)).chain(groups.iter().map(|(n, p)| (n.clone(), p))) {
        for (v, u, l) in [("ipv4", Family::V4Unicast, Family::V4Labeled), ("ipv6", Family::V6Unicast, Family::V6Labeled)] {
            if p.af[u as usize].is_some() && p.af[l as usize].is_some() {
                return Err(format!("neighbor {name}: cannot activate both '{v} unicast' and '{v} labeled-unicast'"));
            }
        }
    }
    let vpn_sid = [Family::V4Unicast, Family::V6Unicast].iter().any(|f| i.af[*f as usize].vpn.sid.is_some());
    let own_sid = [Family::V4Unicast, Family::V6Unicast].iter().any(|f| i.af[*f as usize].sid_export.is_some());
    if vpn_sid && i.srv6.sid.is_some() {
        return Err("'sid vpn per-vrf export' and 'sid vpn export' are mutually exclusive".into());
    }
    if own_sid && i.vrf.is_some() {
        return Err("'sid export' is only supported in the default VRF".into());
    }
    if own_sid && (vpn_sid || i.srv6.sid.is_some()) {
        return Err("'sid export' and 'sid vpn' are mutually exclusive".into());
    }
    // Labeled routes are in the unicast table, so this can be set in either.
    for l in [Family::V4Labeled, Family::V6Labeled] {
        let c = std::mem::take(&mut i.af[l as usize]);
        let u = &mut i.af[l.table() as usize];
        for n in c.networks {
            if !u.networks.iter().any(|x| x.prefix == n.prefix) {
                u.networks.push(n);
            }
        }
        for a in c.aggregates {
            if !u.aggregates.iter().any(|x| x.prefix == a.prefix) {
                u.aggregates.push(a);
            }
        }
        u.max_paths = u.max_paths.or(c.max_paths);
        u.max_paths_ibgp = u.max_paths_ibgp.or(c.max_paths_ibgp);
        u.equal_cluster |= c.equal_cluster;
        u.damp = u.damp.take().or(c.damp);
    }
    i.peers = peers;
    i.groups = groups;
    i.timers = timers;
    Ok(i)
}

/// Identifies a neighbour without a known address, in the discard prefix.
pub fn unnumbered_id(interface: &str) -> IpAddr {
    // FNV-1a: the same in every process.
    let h = interface.bytes().fold(0xcbf29ce484222325u64, |h, b| (h ^ b as u64).wrapping_mul(0x100000001b3));
    std::net::Ipv6Addr::from((0x0100u128 << 112) | h as u128).into()
}

/// An instance with default settings.
pub fn implied_instance(asn: u32, vrf: String) -> Instance {
    Instance { implied: true, ..default_instance(asn, Some(vrf)) }
}

pub(crate) fn parse_mac(s: &str) -> Result<[u8; 6], String> {
    parse_octets(s).ok_or_else(|| format!("bad MAC address '{s}'"))
}

/// Octets in hex, separated by colons.
pub fn parse_octets<const N: usize>(s: &str) -> Option<[u8; N]> {
    let v: Option<Vec<u8>> = s.split(':').map(|x| u8::from_str_radix(x, 16).ok()).collect();
    v?.try_into().ok()
}

fn evpn_target(t: &mut EvpnTargets, dir: &str, v: &str) -> Result<(), String> {
    let d = (dir == "export") as usize;
    match v.strip_prefix("*:") {
        _ if v == "auto" => t.auto[d] = true,
        Some(n) if d == 0 => t.any_as.push(num(n)?),
        _ => t.list[d].push(parse_ecomm(2, v).ok_or_else(|| format!("bad route target '{v}'"))?),
    }
    Ok(())
}

/// Statements that only the EVPN address family has.
fn compile_evpn(t: &[&str], no: bool, n: &Node, e: &mut EvpnConf) -> Result<bool, String> {
    let v = |f: &str| (f == "ipv6") as usize;
    match t {
        ["advertise-all-vni"] => e.all_vni = true,
        ["vni", id] => {
            let id: u32 = num(id)?;
            if id == 0 || id > 0xff_ffff {
                return Err("bad VNI".into());
            }
            let mut c = VniConf::default();
            for s in &n.sub {
                match toks(&s.line)[..] {
                    ["rd", r] => c.rd = Some(r.parse()?),
                    ["route-target", d, r] => evpn_target(&mut c.targets, d, r)?,
                    ["flooding", x] => c.no_flooding = x == "disable",
                    ["advertise-default-gw"] => c.default_gw = true,
                    ["advertise-svi-ip"] => c.svi_ip = true,
                    // Makes no difference in FRR either.
                    ["advertise-subnet"] => {}
                    _ => return Err(format!("unknown statement '{}'", s.line)),
                }
            }
            e.vnis.insert(id, c);
        }
        ["autort", "rfc8365-compatible"] => e.autort_8365 = true,
        ["advertise-default-gw"] => e.default_gw = true,
        ["advertise-svi-ip"] => e.svi_ip = true,
        ["mac-vrf", "soo", s] => e.soo = Some(parse_ecomm(3, s).ok_or("bad site of origin")?),
        ["enable-resolve-overlay-index"] => e.resolve_overlay = true,
        ["ead-es-frag", "evi-limit", n] => e.ead_fragment = num::<usize>(n)?.clamp(1, 1000),
        ["ead-es-route-target", "export", r] => e.ead_targets.push(parse_ecomm(2, r).ok_or("bad route target")?),
        ["use-es-l3nhg"] => e.es_l3nhg = !no,
        ["disable-ead-evi-rx"] => e.ead_evi_rx = false,
        ["disable-ead-evi-tx"] => e.ead_evi_tx = false,
        ["dup-addr-detection"] => e.dup.on = !no,
        ["dup-addr-detection", "max-moves", m, "time", s] => (e.dup.moves, e.dup.time) = (num(m)?, num(s)?),
        ["dup-addr-detection", "freeze", "permanent"] => e.dup.freeze = Some(0),
        ["dup-addr-detection", "freeze", s] => e.dup.freeze = Some(num(s)?),
        ["flooding", x] => e.no_flooding = *x == "disable",
        ["advertise", f @ ("ipv4" | "ipv6"), "unicast", o @ ..] => {
            e.advertise[v(f)] = Some(EvpnAdvertise { gateway: o.first() == Some(&"gateway-ip"), route_map: rmap_opt(o) })
        }
        ["default-originate", f @ ("ipv4" | "ipv6")] => e.default_originate[v(f)] = true,
        ["advertise-pip"] => e.pip = !no,
        ["advertise-pip", "ip", a, o @ ..] => {
            e.pip_ip = Some(a.parse().map_err(|_| "bad address")?);
            if let ["mac", m] = o {
                e.pip_mac = Some(parse_mac(m)?);
            }
        }
        ["rd", r] => e.rd = Some(r.parse()?),
        ["route-target", d, r] => evpn_target(&mut e.targets, d, r)?,
        ["network", p, "rd", rd, "ethtag", tag, "label", l, "esi", esi, "gwip", g, "routermac", m, o @ ..] => {
            let x = EvpnNetwork {
                prefix: p.parse()?,
                rd: rd.parse()?,
                tag: num(tag)?,
                label: num::<u32>(l).ok().filter(|l| *l <= 0xff_ffff).ok_or("bad label")?,
                esi: if *esi == "0" { [0; 10] } else { parse_octets(esi).ok_or("bad ESI")? },
                gateway: g.parse().map_err(|_| "bad gateway")?,
                router_mac: parse_mac(m)?,
                route_map: rmap_opt(o),
            };
            if x.prefix.addr.is_ipv6() != x.gateway.is_ipv6() {
                return Err("prefix and gateway are of different families".into());
            }
            e.networks.push(x);
        }
        _ => return Ok(false),
    }
    Ok(true)
}

fn rmap_opt(t: &[&str]) -> Option<String> {
    t.iter().position(|x| *x == "route-map").and_then(|p| t.get(p + 1)).map(|s| s.to_string())
}

/// Prefix from an address with a mask, or with the classful length.
fn with_mask(a: &str, mask: Option<&str>) -> Result<Prefix, String> {
    let ip: Ipv4Addr = a.parse().map_err(|_| format!("bad address '{a}'"))?;
    let len = match mask {
        Some(m) => {
            let m = u32::from(m.parse::<Ipv4Addr>().map_err(|_| format!("bad mask '{m}'"))?);
            if m.leading_ones() + m.trailing_zeros().min(32) != 32 {
                return Err("the mask is not contiguous".into());
            }
            m.leading_ones() as u8
        }
        None => match ip.octets()[0] {
            0 => 0,
            1..=127 => 8,
            128..=191 => 16,
            _ => 24,
        },
    };
    Prefix::new(IpAddr::V4(ip), len).ok_or_else(|| "bad prefix".into())
}

const MAX_MED: u32 = u32::MAX - 1;

fn link_id(v: &str) -> Result<u32, String> {
    num(v).ok().filter(|n| *n > 0).ok_or_else(|| "the number must be 1 to 4294967295".into())
}

fn compile_af(t: &[&str], fam: Family, a: &mut AfConf) -> Result<bool, String> {
    let rts = |v: &[&str]| -> Result<Vec<[u8; 8]>, String> {
        v.iter().map(|x| parse_ecomm(2, x).ok_or_else(|| format!("bad route target '{x}'"))).collect()
    };
    match t {
        ["distribute", "bgp-fabric-link-state", o @ ..] if fam == Family::LinkState => {
            a.fabric = Some(match o {
                [] => 0,
                ["instance-id", n] => n.parse().map_err(|_| format!("bad instance id '{n}'"))?,
                _ => return Ok(false),
            });
        }
        ["network", p, o @ ..] if !o.contains(&"rd") => {
            let after = |k: &str| o.iter().position(|x| *x == k).and_then(|p| o.get(p + 1));
            let prefix = match (p.contains('/'), after("mask")) {
                (true, _) => p.parse()?,
                (false, m) => with_mask(p, m.copied())?,
            };
            a.networks.push(Network {
                prefix,
                route_map: rmap_opt(o),
                backdoor: o.contains(&"backdoor"),
                label_index: after("label-index").map(|x| num(x)).transpose()?,
            });
        }
        ["network", p, "rd", rd, "label" | "tag", l, o @ ..] => {
            a.vpn_networks.push(VpnNetwork { prefix: p.parse()?, rd: rd.parse()?, label: num(l)?, route_map: rmap_opt(o) });
        }
        ["redistribute", proto, o @ ..] => {
            // An OSPF instance or a kernel table.
            let (proto, o) = match o.first() {
                Some(n) if matches!(*proto, "ospf" | "table" | "table-direct") && n.parse::<u16>().is_ok() => (format!("{proto} {n}"), &o[1..]),
                _ => (proto.to_string(), o),
            };
            let m = o.iter().position(|x| *x == "metric").and_then(|p| o.get(p + 1));
            a.redistribute.push((proto, m.map(|m| num(m)).transpose()?, rmap_opt(o)));
        }
        ["aggregate-address", p, o @ ..] => {
            let after = |k: &str| o.iter().position(|x| *x == k).and_then(|p| o.get(p + 1));
            a.aggregates.push(Aggregate {
                prefix: p.parse()?,
                as_set: o.contains(&"as-set"),
                summary_only: o.contains(&"summary-only"),
                route_map: rmap_opt(o),
                origin: after("origin").map(|x| origin(x)).transpose()?,
                matching_med: o.contains(&"matching-MED-only"),
                suppress_map: after("suppress-map").map(|s| s.to_string()),
            });
        }
        ["maximum-paths", "ibgp", n, o @ ..] => {
            a.max_paths_ibgp = Some(num(n)?);
            a.equal_cluster = o.contains(&"equal-cluster-length");
        }
        ["maximum-paths", n] => a.max_paths = Some(num(n)?),
        ["distance", "bgp", x, y, z] => a.distance = Some((num(x)?, num(y)?, num(z)?)),
        ["distance", d, p, l @ ..] if p.contains('/') => a.distances.push((num(d)?, p.parse()?, l.first().map(|x| x.to_string()))),
        ["nexthop", "prefer-global"] => a.prefer_global = true,
        ["bgp", "dampening", v @ ..] => a.damp = Some(damp(v)?),
        ["table-map", m] => a.table_map = Some(m.to_string()),
        ["rd", "vpn", "export", v] => a.vpn.rd = Some(v.parse()?),
        ["rt" | "route-target", "vpn", d, v @ ..] => {
            let r = rts(v)?;
            if *d != "export" {
                a.vpn.rt_import = r.clone();
            }
            if *d != "import" {
                a.vpn.rt_export = r;
            }
        }
        ["rt" | "route-target" | "rt6" | "route-target6", "redirect", "import", v @ ..] => a.redirect_import = v.iter().map(|x| redirect_target(x).ok_or_else(|| format!("bad route target '{x}'"))).collect::<Result<_, _>>()?,
        ["local-install", n] => a.local_install.push(n.to_string()),
        ["label", "vpn", "export", "allocation-mode", v] => a.vpn.per_nexthop = *v == "per-nexthop",
        ["label", "vpn", "export", "auto"] => a.vpn.label = VpnLabel::Auto,
        ["label", "vpn", "export", v] => a.vpn.label = VpnLabel::Fixed(num::<u32>(v).ok().filter(|l| *l <= 0xf_ffff).ok_or("bad label")?),
        ["sid", "vpn", "export", v @ ..] => a.vpn.sid = Some(sid_conf(v)?),
        ["sid", "export", v @ ..] => {
            let n = if v.first() == Some(&"explicit") { 2 } else { 1 };
            a.sid_export = Some(SidExport { sid: sid_conf(&v[..n.min(v.len())])?, dt46: v.contains(&"dt46"), route_map: rmap_opt(v) });
        }
        ["nexthop", "vpn", "export", v] => a.vpn.nexthop = v.parse().ok(),
        ["route-map", "vpn", "import", m] => a.vpn.rmap_import = Some(m.to_string()),
        ["route-map", "vpn", "export", m] => a.vpn.rmap_export = Some(m.to_string()),
        ["import", "vpn"] => a.vpn.import = true,
        ["export", "vpn"] => a.vpn.export = true,
        ["import", "vrf", "route-map", m] => a.vpn.rmap_import = Some(m.to_string()),
        ["import", "vrf", v] => a.vpn.import_vrfs.push(v.to_string()),
        _ => return Ok(false),
    }
    if a.networks.iter().any(|n| n.prefix.addr.is_ipv6() != (fam.afi_safi().0 == 2)) {
        return Err("prefix does not belong to this address family".into());
    }
    Ok(true)
}

/// `AS:N`, `IPV4:N`, or `IPV6:N` as an IPv6 address specific community.
fn redirect_target(s: &str) -> Option<Vec<u8>> {
    if let Some(v) = parse_ecomm(2, s) {
        return Some(v.to_vec());
    }
    let (a, n) = s.rsplit_once(':')?;
    let mut o = vec![0, 2];
    o.extend(a.parse::<std::net::Ipv6Addr>().ok()?.octets());
    o.extend(n.parse::<u16>().ok()?.to_be_bytes());
    Some(o)
}

fn compile_nbr(p: &mut PeerConf, fam: Option<Family>, no: bool, t: &[&str]) -> Result<bool, String> {
    let on = !no;
    match t {
        ["peer-group", ..] | ["activate"] => return Ok(true),
        ["remote-as", v] => {
            p.remote_as = match *v {
                "internal" => RemoteAs::Internal,
                "external" => RemoteAs::External,
                "auto" => RemoteAs::Auto,
                v => RemoteAs::As(parse_as(v).ok_or("bad AS number")?),
            }
        }
        ["description", v @ ..] => p.description = v.join(" "),
        ["password", v] => p.password = Some(v.to_string()),
        ["shutdown", "rtt", v, o @ ..] => {
            p.shutdown_rtt = Some((num(v)?, if let ["count", n] = o { num(n)? } else { 1 }))
        }
        ["shutdown", ..] if no => p.shutdown = None,
        ["shutdown", v @ ..] => {
            p.shutdown = Some(if let ["message", m @ ..] = v { m.join(" ") } else { String::new() })
        }
        ["passive"] => p.passive = true,
        ["ebgp-multihop", v @ ..] => p.ebgp_multihop = Some(v.first().map_or(Ok(255), |x| num(x))?),
        ["ttl-security", "hops", v] => p.ttl_security = Some(num(v)?),
        ["disable-connected-check"] => p.disable_connected_check = true,
        ["update-source", v] => p.update_source = Some(v.to_string()),
        ["unnumbered", o @ ..] => (p.unnumbered, p.v6only) = (true, !o.is_empty()),
        ["interface", v] => p.interface = Some(v.to_string()),
        ["port", v] => p.port = num(v)?,
        ["local-as", v, o @ ..] => {
            p.local_as = Some(LocalAs {
                asn: parse_as(v).ok_or("bad AS number")?,
                no_prepend: o.contains(&"no-prepend"),
                replace_as: o.contains(&"replace-as"),
                dual_as: o.contains(&"dual-as"),
            })
        }
        ["timers", "connect", v] => p.connect_retry = num(v)?,
        ["timers", "delayopen", v] => p.delay_open = num(v)?,
        ["timers", k, h] => {
            p.keepalive = num(k)?;
            p.hold = num(h)?;
            if p.hold == 1 || p.hold == 2 {
                return Err("hold time must be 0 or at least 3".into());
            }
        }
        ["advertisement-interval", v] => p.adv_interval = num(v)?,
        ["local-role", r, o @ ..] => {
            p.role = Some(Role::parse(r).ok_or("bad role")?);
            p.role_strict = o.contains(&"strict-mode");
        }
        ["enforce-first-as"] => p.enforce_first_as = on,
        ["capability", "extended-nexthop"] => p.ext_nexthop = true,
        ["capability", "extended-message"] => p.no_ext_msg = no,
        ["capability", "fqdn"] => p.no_fqdn = no,
        ["capability", "software-version", o @ ..] => p.cap_version = on.then_some(o.is_empty()),
        ["capability", "link-local"] => p.cap_link_local = on,
        ["capability", "dynamic"] => p.cap_dynamic = on,
        ["dont-capability-negotiate"] => p.dont_negotiate = true,
        ["override-capability"] => p.override_cap = true,
        ["extended-optional-parameters"] => p.ext_opt_params = true,
        ["enforce-multihop"] => p.disable_connected_check = true,
        ["ip-transparent"] => p.ip_transparent = true,
        ["oad"] => p.oad = true,
        ["rpki", "strict"] => p.rpki_strict = true,
        ["graceful-shutdown"] => p.graceful_shutdown = true,
        ["local-link-id", v] => p.link_ids.0 = Some(link_id(v)?),
        ["remote-link-id", v] => p.link_ids.1 = Some(link_id(v)?),
        ["send-nexthop-characteristics"] => p.send_nhc = true,
        ["extended-link-bandwidth"] => p.ext_link_bw = true,
        ["disable-link-bw-encoding-ieee"] => p.no_ieee_bw = true,
        ["aigp"] => p.aigp = true,
        ["capability", "orf", "prefix-list", d] => {
            let a = p.af[fam.unwrap_or(Family::V4Unicast) as usize].as_mut();
            if let Some(a) = a {
                a.orf_send = *d != "receive";
                a.orf_recv = *d != "send";
            }
        }
        ["capability", ..] => return Ok(false),
        ["strict-capability-match"] => p.strict_capability = true,
        ["solo"] => p.solo = true,
        ["tcp-mss", v] => p.tcp_mss = Some(num(v)?),
        ["graceful-restart"] => p.graceful_restart = Some(GrMode::Restart),
        ["graceful-restart-helper"] => p.graceful_restart = Some(GrMode::Helper),
        ["graceful-restart-disable"] => p.graceful_restart = Some(GrMode::Disable),
        ["sender-as-path-loop-detection"] => p.as_loop_detection = true,
        ["path-attribute", "discard", v @ ..] => p.discard_attrs = v.iter().map(|x| num(x)).collect::<Result<_, _>>()?,
        ["path-attribute", "treat-as-withdraw", v @ ..] => {
            p.withdraw_attrs = v.iter().map(|x| num(x)).collect::<Result<_, _>>()?
        }
        ["bfd", o @ ..] => {
            let b = p.bfd.get_or_insert_with(BfdConf::default);
            match o {
                [] => {}
                ["profile", n] => b.profile = Some(n.to_string()),
                ["check-control-plane-failure"] => b.check_control_plane = true,
                ["strict"] => b.strict = true,
                ["strict", "hold-time", _] => b.strict = true,
                [m, rx, tx] => b.timers = Some((num(m)?, num(rx)?, num(tx)?)),
                _ => return Ok(false),
            }
        }
        _ => {
            // Per address family settings; outside a family they mean IPv4 unicast.
            let f = fam.unwrap_or(Family::V4Unicast);
            let mut scratch = PeerAf::default();
            let a = p.af[f as usize].as_mut().unwrap_or(&mut scratch);
            match t {
                ["next-hop-self", o @ ..] => {
                    a.nh_self = true;
                    a.nh_self_force = o.contains(&"force") || o.contains(&"all");
                }
                ["attribute-unchanged", o @ ..] => {
                    a.as_unchanged = o.is_empty() || o.contains(&"as-path");
                    a.nh_unchanged = o.is_empty() || o.contains(&"next-hop");
                    a.med_unchanged = o.is_empty() || o.contains(&"med");
                }
                ["route-reflector-client"] => a.rr_client = true,
                ["route-server-client"] => a.rs_client = true,
                ["soft-reconfiguration", "inbound"] => a.soft_reconfig = true,
                ["send-community", "extended", "rpki"] => a.send_ecomm_rpki = on,
                ["send-community", o @ ..] => {
                    let Some(kinds) = communities(o) else { return Ok(false) };
                    let off = [&mut a.no_send_comm, &mut a.no_send_ecomm, &mut a.no_send_lcomm];
                    off.into_iter().zip(kinds).filter(|x| x.1).for_each(|x| *x.0 = no);
                }
                ["allowas-in", "route-map", m, o @ ..] => {
                    a.allowas_map = Some(m.to_string());
                    match o.first() {
                        Some(&"origin") => a.allowas_origin = true,
                        Some(n) => a.allowas_in = Some(num(n)?),
                        None => a.allowas_in = Some(3),
                    }
                }
                ["soo", v] => a.soo = Some(parse_ecomm(3, v).ok_or("bad site of origin")?),
                ["accept-own"] => a.accept_own = true,
                ["flowspec-validation"] => a.any_flow = no,
                ["encapsulation-srv6"] => a.encap_srv6 = true,
                ["encapsulation-srv6-relax"] => a.encap_srv6_relax = true,
                ["encapsulation-mpls"] => a.encap_mpls = true,
                ["nexthop-local", "unchanged"] => a.nh_local_unchanged = true,
                ["addpath-rx-paths-limit", n] => a.addpath_limit = num(n)?,
                ["allowas-in", "origin"] => a.allowas_origin = true,
                ["allowas-in", o @ ..] => a.allowas_in = Some(o.first().map_or(Ok(3), |x| num(x))?),
                ["as-override"] => a.as_override = true,
                ["remove-private-AS" | "remove-private-as", o @ ..] => {
                    a.remove_private = true;
                    a.remove_private_all = o.contains(&"all");
                    a.remove_private_replace = o.contains(&"replace-AS");
                }
                ["default-originate", o @ ..] => a.default_originate = Some(rmap_opt(o).unwrap_or_default()),
                ["maximum-prefix", n, o @ ..] => {
                    let r = o.iter().position(|x| *x == "restart").and_then(|p| o.get(p + 1));
                    a.max_prefix = Some(MaxPrefix {
                        max: num(n)?,
                        threshold: o.first().and_then(|x| x.parse().ok()).unwrap_or(75),
                        warning_only: o.contains(&"warning-only"),
                        restart: r.map(|x| num(x)).transpose()?,
                        force: o.contains(&"force"),
                    });
                }
                ["maximum-prefix-out", n] => a.max_prefix_out = Some(num(n)?),
                ["weight", n] => a.weight = Some(num(n)?),
                ["addpath-tx-all-paths"] => a.addpath_tx = AddPathTx::All,
                ["addpath-tx-bestpath-per-AS"] => a.addpath_tx = AddPathTx::BestPerAs,
                ["addpath-tx-best-selected", n] => a.addpath_tx = AddPathTx::BestSelected(num(n)?),
                ["disable-addpath-rx"] => a.no_addpath_rx = true,
                ["route-map", n, "in"] => a.rmap_in = Some(n.to_string()),
                ["route-map", n, "out"] => a.rmap_out = Some(n.to_string()),
                ["prefix-list", n, "in"] => a.plist_in = Some(n.to_string()),
                ["prefix-list", n, "out"] => a.plist_out = Some(n.to_string()),
                ["filter-list", n, "in"] => a.flist_in = Some(n.to_string()),
                ["filter-list", n, "out"] => a.flist_out = Some(n.to_string()),
                ["distribute-list", n, "in"] => a.dlist_in = Some(format!("acl:{n}")),
                ["distribute-list", n, "out"] => a.dlist_out = Some(format!("acl:{n}")),
                ["unsuppress-map", n] => a.unsuppress = Some(n.to_string()),
                ["advertise-map", m, k @ ("exist-map" | "non-exist-map"), c] => {
                    a.advertise = Some(AdvertiseMap { map: m.to_string(), cond: c.to_string(), exist: *k == "exist-map" })
                }
                ["dampening", v @ ..] => a.damp = Some(damp(v)?),
                _ => return Ok(false),
            }
        }
    }
    Ok(true)
}

impl Instance {
    /// AS used towards ordinary external peers (the confederation id if any).
    pub fn public_as(&self) -> u32 {
        self.confed_id.unwrap_or(self.asn)
    }

    /// What a neighbour gets of graceful restart.
    pub fn gr_mode(&self, p: &PeerConf) -> GrMode {
        p.graceful_restart.unwrap_or(match () {
            _ if self.gr_disable => GrMode::Disable,
            _ if self.gr_restart => GrMode::Restart,
            _ => GrMode::Helper,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::aspath;

    const SAMPLE: &str = "
hostname r1
!
router bgp 65000
 bgp router-id 1.1.1.1
 no bgp ebgp-requires-policy
 neighbor UP peer-group
 neighbor UP remote-as external
 neighbor UP timers 3 9
 neighbor 10.0.0.2 peer-group UP
 neighbor 10.0.0.2 description to the upstream
 neighbor 10.0.0.3 remote-as 65000
 neighbor 10.0.0.3 update-source 10.0.0.1
 !
 address-family ipv4 unicast
  network 192.0.2.0/24
  aggregate-address 198.51.0.0/16 summary-only
  neighbor UP route-map IMPORT in
  neighbor 10.0.0.3 route-reflector-client
  neighbor 10.0.0.3 maximum-prefix 100 80 restart 5
 exit-address-family
 address-family ipv6 unicast
  neighbor UP activate
 exit-address-family
exit
!
ip prefix-list PL seq 5 permit 10.0.0.0/8 ge 16 le 24
bgp as-path access-list AP permit _65010$
bgp community-list standard CL permit 65000:1 no-export
!
route-map IMPORT permit 10
 match ip address prefix-list PL
 set local-preference 200
 set community 65000:5 additive
exit
!
route-map IMPORT deny 20
exit
";

    #[test]
    fn sample() {
        let mut t = Tree::parse(SAMPLE).unwrap();
        let (c, w) = t.compile().unwrap();
        assert!(w.is_empty(), "{w:?}");
        let i = &c.instances[0];
        let p2 = &i.peers[&"10.0.0.2".parse().unwrap()];
        let p3 = &i.peers[&"10.0.0.3".parse().unwrap()];
        assert_eq!((p2.remote_as, p2.keepalive, p2.hold), (RemoteAs::External, 3, 9));
        assert_eq!(p2.description, "to the upstream");
        assert_eq!(p2.af[0].as_ref().unwrap().rmap_in.as_deref(), Some("IMPORT"));
        assert!(p2.af[1].is_some() && p3.af[1].is_none());
        assert_eq!(p3.af[0].as_ref().unwrap().max_prefix.as_ref().unwrap().restart, Some(5));
        assert!(!i.ebgp_requires_policy);
        assert_eq!(i.af[0].networks.len(), 1);

        // Text round trip.
        let (c2, _) = Tree::parse(&t.to_text()).unwrap().compile().unwrap();
        assert_eq!(c2.instances, c.instances);
        assert_eq!(c2.policy_text, c.policy_text);

        // Incremental edits: replace, remove, unknown removal is an error.
        t.apply("router bgp 65000\n neighbor 10.0.0.3 update-source lo\n address-family ipv4 unicast\n no network 192.0.2.0/24\n no neighbor 10.0.0.3 maximum-prefix").unwrap();
        let (c, _) = t.compile().unwrap();
        let p3 = &c.instances[0].peers[&"10.0.0.3".parse().unwrap()];
        assert_eq!(p3.update_source.as_deref(), Some("lo"));
        assert!(p3.af[0].as_ref().unwrap().max_prefix.is_none());
        assert!(c.instances[0].af[0].networks.is_empty());
        assert!(t.apply("router bgp 65000\n no neighbor 9.9.9.9").is_err());
        t.apply("router bgp 65000\n no neighbor 10.0.0.2\n address-family ipv4 unicast\n no neighbor UP route-map IMPORT in").unwrap();
        assert_eq!(t.compile().unwrap().0.instances[0].peers.len(), 1);
    }

    #[test]
    fn route_map_semantics() {
        let (c, _) = Tree::parse(SAMPLE).unwrap().compile().unwrap();
        let p = &c.policies;
        let mut a = crate::wire::attr::Attrs { as_path: aspath::from_seq(&[1, 65010]), ..Default::default() };
        a.set_communities(vec![1]);
        let run = |pfx: &str, a: &mut _| {
            let mut x = RmCtx { prefix: Some(pfx.parse().unwrap()), ..Default::default() };
            p.run("IMPORT", a, &mut x)
        };
        assert!(run("10.1.0.0/16", &mut a));
        assert_eq!(a.local_pref, 200);
        assert_eq!(a.communities().collect::<Vec<_>>(), vec![1, 65000 << 16 | 5]);
        assert!(!run("10.0.0.0/8", &mut a));
        assert!(!p.run("UNDEFINED", &mut a, &mut RmCtx::default()));
        assert!(p.as_path_permitted("AP", &a));
        a.as_path = aspath::from_seq(&[165010]);
        assert!(!p.as_path_permitted("AP", &a));
        assert!(p.per_prefix("IMPORT"));
    }

    #[test]
    fn route_map_flow_and_sets() {
        let (c, _) = Tree::parse("
bgp community-list expanded DEL permit ^65000:
route-map A permit 10
 match metric 5
 set as-path prepend 7 8
 on-match goto 30
route-map A deny 20
route-map A permit 30
 call B
 set metric +10
route-map B permit 10
 set comm-list DEL delete
 set as-path exclude 1
 set large-community 1:2:3
 set extcommunity rt 65000:1
 set origin egp
").unwrap().compile().unwrap();
        let mut a = crate::wire::attr::Attrs { med: 5, flags: crate::wire::attr::F_MED, as_path: aspath::from_seq(&[1, 2]), ..Default::default() };
        a.set_communities(vec![65000 << 16 | 9, 66]);
        assert!(!c.policies.per_prefix("A"));
        assert!(c.policies.run("A", &mut a, &mut RmCtx { ebgp: true, ..Default::default() }));
        assert_eq!(aspath::to_string(&a.as_path), "7 8 2");
        assert_eq!((a.med, a.origin), (15, 1));
        assert_eq!(a.communities().collect::<Vec<_>>(), vec![66]);
        assert_eq!(crate::wire::attr::ecomm_string(&a), "RT:65000:1");
        a.med = 6;
        assert!(!c.policies.run("A", &mut a, &mut RmCtx::default()));
    }

    /// A new value takes the place of the old one, and there is one way to write each.
    #[test]
    fn one_statement() {
        let of = |text: &str| Tree::parse(text).unwrap().to_text();
        for (a, b) in [
            ("match ip address prefix-list A", "match ip address prefix-list B"),
            ("match ip address A", "match ip address B"),
            ("match ipv6 next-hop prefix-list A", "match ipv6 next-hop prefix-list B"),
            ("match ip next-hop prefix-len 24", "match ip next-hop prefix-len 25"),
            ("match community A", "match community B exact-match"),
            ("match source-protocol static", "match source-protocol bgp"),
            ("match evpn vni 1", "match evpn vni 2"),
            ("match peer 10.0.0.1", "match peer local"),
            ("match metric 1", "match metric 2"),
            ("on-match next", "on-match goto 20"),
            ("set ipv6 next-hop global 2001:db8::1", "set ipv6 next-hop global 2001:db8::2"),
        ] {
            assert_eq!(of(&format!("route-map M permit 10\n {a}\n {b}\n")), of(&format!("route-map M permit 10\n {b}\n")));
            // As in FRR the value does not matter.
            assert_eq!(of(&format!("route-map M permit 10\n {b}\n no {a}\n")), "route-map M permit 10\nexit\n!\n");
        }
        // These are not the same.
        let text = "route-map M permit 10\n match ip address A\n match ip address prefix-list A\n match ip address prefix-len 24\n match evpn vni 2\n \
            match evpn route-type macip\n match ipv6 address A\n set ipv6 next-hop global 2001:db8::1\n set ipv6 next-hop local fe80::1\nexit\n!\n";
        assert_eq!(of(text), text);
        assert_eq!(of(&format!("{text}route-map M permit 10\n no match ip address\n")), text.replace(" match ip address A\n", ""));
        assert_eq!(of("route-map M permit 10\n on-match next\n continue 20\nroute-map M permit 11\n continue\nroute-map M permit 12\n continue 5\n no continue"),
            "route-map M permit 10\n on-match goto 20\nexit\n!\nroute-map M permit 11\n on-match next\nexit\n!\nroute-map M permit 12\nexit\n!\n");
        let af = |l: &str| of(&format!("router bgp 1\n neighbor 10.0.0.1 remote-as 2\n address-family ipv4 unicast\n{l}"));
        for (l, want) in [
            ("network 10.5.0.0 mask 255.255.0.0", "  network 10.5.0.0/16\n"),
            ("network 10.0.0.0 route-map R", "  network 10.0.0.0/8 route-map R\n"),
            ("network 10.5.1.1/16", "  network 10.5.0.0/16\n"),
            ("network 10.5.0.0/16\nno network 10.5.0.0 mask 255.255.0.0", ""),
            ("network 10.5.0.0 mask 255.255.0.0\nno network 10.5.0.0/16", ""),
            ("network 10.5.0.0/16\nnetwork 10.5.0.0 mask 255.255.0.0 route-map R", "  network 10.5.0.0/16 route-map R\n"),
            ("aggregate-address 10.6.0.0 255.255.0.0 summary-only", "  aggregate-address 10.6.0.0/16 summary-only\n"),
            ("aggregate-address 10.6.0.0 255.255.0.0\nno aggregate-address 10.6.0.0/16", ""),
            ("table-map U\ntable-map V", "  table-map V\n"),
            ("table-map U\ntable-map V\nno table-map V", ""),
        ] {
            assert_eq!(af(l), af(want), "{l}");
        }
        assert!(Tree::parse("router bgp 1\n address-family ipv4 unicast\n  network 10.0.0.0 mask 255.0.255.0").is_ok_and(|t| t.compile().is_err()));
        let bgp = |l: &str| of(&format!("router bgp 1\n neighbor 10.0.0.1 remote-as 2\n{l}"));
        assert_eq!(bgp(" neighbor 10.0.0.1 enforce-multihop\n no neighbor 10.0.0.1 disable-connected-check"), bgp(""));
        assert_eq!(bgp(" read-quanta 1\n read-quanta 2\n bgp input-queue-limit 1\n bgp input-queue-limit 2"), bgp(" read-quanta 2\n bgp input-queue-limit 2"));
    }

    /// What FRR 10.7.1 has after these.
    #[test]
    fn one_after_the_other() {
        let of = |inside: &str, l: &str| {
            let l: String = l.split(';').filter(|l| !l.is_empty()).map(|l| format!("{l}\n")).collect();
            Tree::parse(&format!("router bgp 1\n neighbor 10.0.0.1 remote-as 2\n{inside}\n{l}")).unwrap().to_text()
        };
        for (l, want) in [
            ("timers bgp 10 30;timers bgp 3 9", "timers bgp 3 9"),
            ("coalesce-time 100;coalesce-time 200;coalesce-time 100", "coalesce-time 100"),
            ("bgp shutdown message a;bgp shutdown message b c", "bgp shutdown message b c"),
            ("bgp confederation peers 6 7;bgp confederation peers 7 8", "bgp confederation peers 6 7 8"),
            ("bgp confederation peers 6 7 8;no bgp confederation peers 6", "bgp confederation peers 7 8"),
            ("bgp confederation peers 6 7;no bgp confederation peers 7 6", ""),
            ("bgp bestpath med missing-as-worst;bgp bestpath med confed", "bgp bestpath med confed missing-as-worst"),
            ("bgp bestpath med confed missing-as-worst;no bgp bestpath med confed", "bgp bestpath med missing-as-worst"),
            ("bgp graceful-restart;bgp graceful-restart restart-time 5;no bgp graceful-restart", "bgp graceful-restart restart-time 5"),
            ("N timers 3 9;N timers connect 5;no N timers", "N timers connect 5"),
            ("N path-attribute discard 100;N path-attribute discard 101 102;no N path-attribute discard 101", "N path-attribute discard 102"),
            ("N path-attribute discard 100 101;no N path-attribute discard", ""),
            ("N graceful-restart;N graceful-restart-disable;N graceful-restart-helper", "N graceful-restart-helper"),
            ("N bfd;N bfd profile P;N bfd check-control-plane-failure;N bfd profile Q", "N bfd;N bfd profile Q;N bfd check-control-plane-failure"),
            ("N bfd;N bfd profile P;N bfd 3 300 300;no N bfd profile P", "N bfd 3 300 300"),
            ("N bfd profile P;no N bfd profile", "N bfd"),
            ("N bfd;N bfd profile P;no N bfd", ""),
            // The value of what is to go does not matter.
            ("timers bgp 10 30;no timers bgp 3 9", ""),
            ("bgp default local-preference 5;no bgp default local-preference 6", ""),
            ("bgp max-med on-startup 5;bgp max-med administrative 5;no bgp max-med administrative 6", "bgp max-med on-startup 5"),
            ("N description a b;N password a;no N description c", "N password a"),
            ("N timers 3 9;N timers connect 5;no N timers 4 12", "N timers connect 5"),
            ("N bfd profile P;no N bfd profile Q", "N bfd"),
            ("N shutdown rtt 5 count 6;N shutdown message a b;no N shutdown message c", "N shutdown rtt 5 count 6"),
            ("bgp graceful-restart;bgp graceful-restart-disable", "bgp graceful-restart-disable"),
            // `no` stays only where it says something.
            ("N shutdown;no N shutdown", ""),
            ("no N shutdown;no N capability dynamic", ""),
            ("N shutdown message a;N shutdown rtt 5;no N shutdown", "N shutdown rtt 5"),
            ("N capability software-version;N capability link-local;no N capability software-version", "N capability link-local"),
        ] {
            let n = |l: &str| l.replace("N ", "neighbor 10.0.0.1 ");
            assert_eq!(of("", &n(l)), of("", &n(want)), "{l}");
        }
        for (l, want) in [
            ("redistribute ospf 5;redistribute ospf;redistribute ospf metric 3", "redistribute ospf 5;redistribute ospf metric 3"),
            ("redistribute ospf 5;redistribute ospf;no redistribute ospf", "redistribute ospf 5"),
            ("redistribute static metric 5;redistribute static route-map R;redistribute static metric 6", "redistribute static metric 6 route-map R"),
            ("redistribute static route-map R;redistribute static metric 5", "redistribute static metric 5 route-map R"),
            ("redistribute static metric 5 route-map R;no redistribute static route-map R", ""),
            ("maximum-paths 5;maximum-paths ibgp 6;no maximum-paths", "maximum-paths ibgp 6"),
            ("distance 5 10.0.0.0/8;distance 6 10.0.0.0/8 L;distance 5 11.0.0.0/8", "distance 6 10.0.0.0/8 L;distance 5 11.0.0.0/8"),
            ("neighbor 10.0.0.1 next-hop-self;neighbor 10.0.0.1 next-hop-self force;no neighbor 10.0.0.1 next-hop-self", "neighbor 10.0.0.1 next-hop-self force"),
            ("neighbor 10.0.0.1 addpath-tx-all-paths;neighbor 10.0.0.1 addpath-tx-best-selected 3", "neighbor 10.0.0.1 addpath-tx-best-selected 3"),
            ("N route-map R in;N route-map R out;N prefix-list R in;no N route-map S in", "N route-map R out;N prefix-list R in"),
            ("N maximum-prefix 5 restart 6;N maximum-prefix-out 5;no N maximum-prefix 7", "N maximum-prefix-out 5"),
            ("network 10.0.0.0/8 route-map R;network 11.0.0.0/8;no network 10.0.0.0/8 route-map S", "network 11.0.0.0/8"),
            ("maximum-paths 5;maximum-paths ibgp 6;no maximum-paths 7", "maximum-paths ibgp 6"),
            ("distance 5 10.0.0.0/8;no distance 5 10.0.0.0/8 L", ""),
            ("N attribute-unchanged;no N attribute-unchanged med", "N attribute-unchanged as-path next-hop"),
            ("N attribute-unchanged med;N attribute-unchanged next-hop;no N attribute-unchanged", ""),
            // One state for each kind of community, however it was reached.
            ("N send-community;N send-community both", "N send-community;N send-community extended"),
            ("no N send-community all;N send-community", "N send-community;no N send-community extended;no N send-community large"),
            ("no N send-community;no N send-community extended;no N send-community large", "no N send-community all"),
            ("no N send-community both;N send-community standard;N send-community extended;N send-community large", "N send-community all"),
            ("no N send-community;N send-community extended rpki;no N send-community extended", "no N send-community;N send-community extended rpki;no N send-community extended"),
            // For both directions or one.
            ("N capability orf prefix-list send;N capability orf prefix-list receive", "N capability orf prefix-list both"),
            ("N capability orf prefix-list both;no N capability orf prefix-list send", "N capability orf prefix-list receive"),
            ("rt vpn both 1:1;rt vpn import 1:2", "rt vpn import 1:2;rt vpn export 1:1"),
            ("rt vpn import 1:2;rt vpn both 1:1;no rt vpn both", ""),
            ("rt vpn import 1:2;rt vpn both 1:1;rt vpn import 1:3 1:4", "rt vpn import 1:3 1:4;rt vpn export 1:1"),
            ("rt vpn both 1:1;no rt vpn export 1:5", "rt vpn import 1:1"),
        ] {
            let af = " address-family ipv4 unicast";
            let n = |l: &str| l.replace("N ", "neighbor 10.0.0.1 ");
            assert_eq!(of(af, &n(l)), of(af, &n(want)), "{l}");
        }
        // Outside of the address family this is about IPv4 unicast, and the later one counts.
        assert_eq!(
            of("", "address-family ipv4 unicast;neighbor 10.0.0.1 send-community large;exit-address-family;no neighbor 10.0.0.1 send-community all"),
            of("", "address-family ipv4 unicast;no neighbor 10.0.0.1 send-community all"),
        );
        // What the profile turns on stays off after a `no`.
        assert_eq!(
            Tree::parse("frr defaults datacenter\nrouter bgp 1\n bgp deterministic-med\n no bgp deterministic-med").unwrap().to_text(),
            "frr defaults datacenter\nrouter bgp 1\n no bgp deterministic-med\nexit\n!\n",
        );
        // Here it does, or it is worth keeping.
        let kept = "router bgp 1\n bgp default shutdown\n neighbor 10.0.0.1 remote-as 2\n no neighbor 10.0.0.1 shutdown\nexit\n!\n";
        assert_eq!(Tree::parse(kept).unwrap().to_text(), kept);
        let kept = "router bgp 1\n neighbor G peer-group\n neighbor 10.0.0.1 remote-as 2\n neighbor 10.0.0.1 peer-group G\n no neighbor 10.0.0.1 shutdown\nexit\n!\n";
        assert_eq!(Tree::parse(kept).unwrap().to_text(), kept);
        // Nothing of this is there.
        for l in ["no bgp confederation peers 8", "no timers bgp", "no neighbor 10.0.0.1 bfd profile P", "no neighbor 10.0.0.1 remote-as 3", "address-family ipv4 unicast\n no rt vpn both 1:1"] {
            assert!(Tree::parse(&format!("router bgp 1\n neighbor 10.0.0.1 remote-as 2\n bgp confederation peers 6 7\n {l}")).is_err(), "{l}");
        }
    }

    #[test]
    fn access_lists() {
        let t = Tree::parse(
            "access-list AL remark all kinds\naccess-list AL seq 10 permit 192.0.2.3\naccess-list AL seq 20 permit 192.0.4.0 0.0.0.255\n\
             access-list AL seq 30 permit ip host 10.0.0.0 host 255.0.0.0\naccess-list AL seq 40 deny 10.1.0.0/16\naccess-list AL seq 50 permit 10.0.0.0/8\n\
             ipv6 access-list A6 seq 5 permit 2001:db8::/32 exact-match\naccess-list ANY permit any\n",
        )
        .unwrap();
        let (c, w) = t.compile().unwrap();
        assert!(w.is_empty(), "{w:?}");
        let ok = |n: &str, p: &str| c.policies.prefix_permitted(&format!("acl:{n}"), &p.parse().unwrap());
        for (p, want) in [
            ("192.0.2.3/32", true), ("192.0.2.4/32", false), ("192.0.4.128/25", true), ("192.0.5.0/24", false),
            ("10.0.0.0/8", true), ("10.1.2.0/24", false), ("10.2.0.0/16", true),
        ] {
            assert_eq!(ok("AL", p), want, "{p}");
        }
        assert!(ok("A6", "2001:db8::/32") && !ok("A6", "2001:db8::/48"));
        assert!(ok("ANY", "192.0.2.0/24"));
        for bad in ["permit", "permit 1.2.3.4 5", "permit 10.0.0.0/8 x", "allow any"] {
            assert!(Tree::parse(&format!("access-list X {bad}")).unwrap().compile().is_err(), "{bad}");
        }
    }

    #[test]
    fn many_filter_rules() {
        let mut t = Tree::default();
        let text: String = (0..30_000).map(|i| format!("ip prefix-list L{} seq {i} permit 10.{}.{}.0/24\n", i % 300, i >> 8 & 255, i & 255)).collect();
        let start = std::time::Instant::now();
        t.apply(&text).unwrap();
        t.apply(&text).unwrap();
        assert!(start.elapsed().as_secs() < 20, "{:?}", start.elapsed());
        assert_eq!(t.to_text(), text);
        t.apply("ip prefix-list L7 seq 7 deny any\nno ip prefix-list L3\nip prefix-list L299 seq 299 deny any").unwrap();
        let o = t.to_text();
        assert_eq!(o.lines().count(), 29_900);
        assert_eq!((o.matches(" seq 299 ").count(), o.matches("L299 seq 299 deny any\n").count(), o.matches("L7 seq 7 ").count()), (1, 1, 1));
    }
}
