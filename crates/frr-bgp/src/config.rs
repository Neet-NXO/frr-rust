//! Configuration in FRR's syntax.
//!
//! The configuration is kept as the text the user wrote (a tree of lines) and
//! compiled to typed structures. Commands edit the tree, and the engine applies the
//! difference between two compiled configurations.

use crate::policy::*;
use crate::wire::aspath;
use crate::wire::attr::{parse_community, parse_ecomm, parse_lcomm};
use crate::wire::nlri::{Family, Prefix, RouteDist, FAMILIES, NFAM};
use crate::wire::open::Role;
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RemoteAs {
    As(u32),
    Internal,
    External,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalAs {
    pub asn: u32,
    pub no_prepend: bool,
    pub replace_as: bool,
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
}

impl PeerAf {
    pub fn has_in_policy(&self) -> bool {
        self.rmap_in.is_some() || self.plist_in.is_some() || self.flist_in.is_some() || self.dlist_in.is_some()
    }
    pub fn has_out_policy(&self) -> bool {
        self.rmap_out.is_some() || self.plist_out.is_some() || self.flist_out.is_some() || self.dlist_out.is_some()
    }
    fn in_view(&self) -> PeerAf {
        // Everything that decides how received routes are accepted.
        PeerAf {
            allowas_in: self.allowas_in,
            allowas_origin: self.allowas_origin,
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
            af: Default::default(),
        }
    }
    pub fn families(&self) -> Vec<Family> {
        FAMILIES.iter().copied().filter(|f| self.af[*f as usize].is_some()).collect()
    }
    /// Would applying `n` need a new session?
    pub fn session_differs(&self, n: &PeerConf) -> bool {
        let strip = |c: &PeerConf| {
            let mut c = c.clone();
            for a in c.af.iter_mut().flatten() {
                *a = PeerAf { addpath_tx: a.addpath_tx, no_addpath_rx: a.no_addpath_rx, orf_recv: a.orf_recv, orf_send: a.orf_send, rr_client: a.rr_client, ..Default::default() };
            }
            c.description.clear();
            c.group = None;
            c.adv_interval = 0;
            c.enforce_first_as = false;
            c.as_loop_detection = false;
            c.solo = false;
            c.connect_retry = 0;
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

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct VpnConf {
    pub rd: Option<RouteDist>,
    pub rt_import: Vec<[u8; 8]>,
    pub rt_export: Vec<[u8; 8]>,
    pub import: bool,
    pub export: bool,
    pub label: u32,
    pub nexthop: Option<IpAddr>,
    pub rmap_import: Option<String>,
    pub rmap_export: Option<String>,
    pub import_vrfs: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct AfConf {
    /// Static `network` statements with their route map.
    pub networks: Vec<(Prefix, Option<String>)>,
    pub redistribute: Vec<(String, Option<u32>, Option<String>)>,
    pub aggregates: Vec<Aggregate>,
    pub max_paths: Option<u16>,
    pub max_paths_ibgp: Option<u16>,
    pub distance: Option<(u8, u8, u8)>,
    pub damp: Option<Damp>,
    pub table_map: Option<String>,
    pub vpn: VpnConf,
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
    pub listen_ranges: Vec<(Prefix, String)>,
    pub peers: BTreeMap<IpAddr, PeerConf>,
    /// Templates for dynamic neighbours.
    pub groups: BTreeMap<String, PeerConf>,
    pub af: [AfConf; NFAM],
    pub shutdown: bool,
}

#[derive(Clone, Debug, Default)]
pub struct Config {
    pub hostname: Option<String>,
    pub instances: Vec<Instance>,
    pub policies: std::sync::Arc<Policies>,
    /// Text form of the policies, to detect changes.
    pub policy_text: String,
    pub rpki: Vec<(String, u16)>,
    pub bmp: Vec<(String, u16)>,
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
    } else {
        matches!(t[..], ["address-family", ..] | ["bmp", "targets", ..])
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
            | ["neighbor", _, "activate"]
            | ["neighbor", _, "send-community", ..]
            | ["neighbor", _, "enforce-first-as"]
            | ["neighbor", _, "capability", "extended-message"]
    )
}

/// Number of leading tokens that identify a single-valued statement. A new
/// statement replaces the one with the same key.
fn key_len(t: &[&str]) -> usize {
    match t {
        ["neighbor", _, "route-map" | "prefix-list" | "filter-list" | "distribute-list", ..] => t.len(),
        ["neighbor", _, "timers", "connect", ..] => 4,
        ["neighbor", _, "path-attribute", _, ..] => 4,
        ["neighbor", _, "capability", ..] => t.len(),
        ["neighbor", _, "peer-group"] => 3,
        ["neighbor", ..] => 3,
        ["bgp", "router-id" | "cluster-id" | "coalesce-time" | "update-delay", ..] => 2,
        ["bgp", "graceful-restart", "restart-time" | "stalepath-time", ..] => 3,
        ["bgp", "default", "local-preference", ..] => 3,
        ["bgp", "confederation", "identifier", ..] => 3,
        ["network", ..] | ["redistribute", ..] => 2,
        ["aggregate-address", ..] => 2,
        ["maximum-paths", "ibgp", ..] => 2,
        ["maximum-paths", ..] => 1,
        ["distance", "bgp", ..] => 2,
        ["ip" | "ipv6", "prefix-list", _, "seq", _, ..] => 5,
        ["hostname", ..] => 1,
        ["set", "as-path" | "extcommunity" | "ipv6" | "ip", ..] => 3.min(t.len()),
        ["set", ..] => 2,
        ["on-match", ..] | ["call", ..] => 1,
        ["rd" | "label" | "nexthop", "vpn", ..] => 3,
        ["rt" | "route-map", "vpn", ..] => 3,
        _ => t.len(),
    }
}

/// Error of a route-map clause that BGP does not have. Others may.
pub const UNKNOWN_CLAUSE: &str = "unknown route-map statement";
/// Error of a `no` statement that matches nothing.
pub const NOTHING: &str = "nothing to remove";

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
                "exit" => {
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
        Ok(())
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
        let t = toks(body);
        let depth = path.len();
        if neg && depth == 0 && t.starts_with(&["router", "bgp"]) {
            // Without a VRF only the default instance is meant.
            let scope = |t: &[&str]| t.iter().position(|x| matches!(*x, "vrf" | "view")).map(|p| t[p + 1..].concat());
            let asn = t.get(2).filter(|a| !matches!(**a, "vrf" | "view"));
            let before = self.nodes.len();
            self.nodes.retain(|n| {
                let x = toks(&n.line);
                !(x.starts_with(&["router", "bgp"]) && scope(&x) == scope(&t) && asn.is_none_or(|a| x.get(2) == Some(a)))
            });
            return if self.nodes.len() == before { Err(NOTHING.into()) } else { Ok(()) };
        }
        {
            let list = self.at(path);
            let norm = t.join(" ");
            if neg {
                if keeps_no(&t) {
                    list.retain(|x| x.line != norm && x.line != format!("no {norm}"));
                    list.push(Node { line: format!("no {norm}"), sub: vec![] });
                } else {
                    let hit = |x: &Node| x.line == norm || x.line.starts_with(&format!("{norm} "));
                    if !list.iter().any(hit) {
                        return Err(NOTHING.into());
                    }
                    list.retain(|x| !hit(x));
                }
                return Ok(());
            }
            if opens_block(&norm, depth) {
                let i = match list.iter().position(|x| x.line == norm) {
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
            // Statements that name a direction last are keyed by it as well.
            let dir = |t: &[&str]| -> Option<String> {
                matches!(t, ["neighbor", _, "route-map" | "prefix-list" | "filter-list" | "distribute-list", ..])
                    .then(|| format!("{} {} {}", t[1], t[2], t[t.len() - 1]))
            };
            let same = |x: &Node| {
                let y = toks(&x.line);
                match dir(&t) {
                    Some(d) => dir(&y).as_ref() == Some(&d),
                    None => {
                        let y = if y[0] == "no" { &y[1..] } else { &y[..] };
                        key_len(y) == k && y.len() >= k && y[..k] == t[..k]
                    }
                }
            };
            // Repeatable neighbour statement: name first, then membership.
            let member = matches!(t[..], ["neighbor", _, "peer-group", _]);
            let node = Node { line: norm, sub: vec![] };
            match list.iter().position(same) {
                Some(i) if !member => list[i] = node,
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
        let global = matches!(
            t,
            ["router", ..]
                | ["ip" | "ipv6", "prefix-list" | "route" | "access-list", ..]
                | ["bgp", "as-path" | "community-list" | "large-community-list" | "extcommunity-list", ..]
                | ["access-list", ..]
                | ["hostname", ..]
                | ["log", ..]
                | ["rpki"]
        ) || matches!(t, ["route-map", _, "permit" | "deny", _]);
        if global {
            return false;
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
                o.push_str(&" ".repeat(d));
                o.push_str(&n.line);
                o.push('\n');
                go(o, &n.sub, d + 1);
                if d == 1 && n.line.starts_with("address-family") {
                    o.push_str(" exit-address-family\n");
                }
                if d == 0 && !n.sub.is_empty() {
                    o.push_str("exit\n!\n");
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
        for n in &self.nodes {
            let t = toks(&n.line);
            let e = |m: &str| format!("'{}': {m}", n.line);
            match t[..] {
                ["hostname", h] => c.hostname = Some(h.into()),
                ["router", "bgp", asn, ..] => {
                    let vrf = match t.get(3..5) {
                        Some(["vrf" | "view", v]) => Some(v.to_string()),
                        _ => None,
                    };
                    let asn = parse_as(asn).ok_or_else(|| e("bad AS number"))?;
                    c.instances.push(compile_instance(n, asn, vrf, &mut warn, &mut c.bmp)?);
                }
                ["rpki"] => {
                    for s in &n.sub {
                        match toks(&s.line)[..] {
                            ["rpki", "cache", "tcp", h, port, ..] | ["rpki", "cache", h, port, ..] => {
                                c.rpki.push((h.into(), port.parse().map_err(|_| e("bad port"))?))
                            }
                            _ => warn.push(s.line.clone()),
                        }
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
                    } else if !matches!(t[0], "frr" | "log" | "service" | "line" | "password" | "enable" | "debug" | "no" | "vrf" | "interface" | "ip" | "ipv6") {
                        warn.push(n.line.clone());
                    }
                }
            }
        }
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

fn compile_policy(n: &Node, t: &[&str], p: &mut Policies) -> Result<bool, String> {
    match t {
        [f @ ("ip" | "ipv6"), "prefix-list", name, rest @ ..] => {
            let l = p.prefix_lists.entry((*f == "ipv6", name.to_string())).or_default();
            let (seq, rest) = match rest {
                ["seq", s, r @ ..] => (num(s)?, r),
                ["description", ..] => return Ok(true),
                r => (l.0.keys().last().map_or(5, |k| k + 5), r),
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
            l.0.insert(seq, PrefixRule { permit: *act == "permit", prefix, ge: g, le: l2, any });
        }
        ["access-list", name, rest @ ..] | ["ip" | "ipv6", "access-list", name, rest @ ..] => {
            let v6 = t[0] == "ipv6";
            let l = p.prefix_lists.entry((v6, format!("acl:{name}"))).or_default();
            let (seq, rest) = match rest {
                ["seq", s, r @ ..] => (num(s)?, r),
                r => (l.0.keys().last().map_or(5, |k| k + 5), r),
            };
            let [act, pfx, opts @ ..] = rest else { return Err("incomplete access-list".into()) };
            let any = *pfx == "any";
            let prefix: Prefix = if any { "0.0.0.0/0" } else { pfx }.parse()?;
            let max = if prefix.addr.is_ipv4() { 32 } else { 128 };
            let le = if opts.contains(&"exact-match") { prefix.len } else { max };
            l.0.insert(seq, PrefixRule { permit: *act == "permit", prefix, ge: prefix.len, le, any });
        }
        ["bgp", "as-path", "access-list", name, rest @ ..] => {
            let rest = if let ["seq", _, r @ ..] = rest { r } else { rest };
            let [act, re @ ..] = rest else { return Err("incomplete as-path list".into()) };
            let r = cisco_regex(&re.join(" "))?;
            p.as_path_lists.entry(name.to_string()).or_default().0.push((*act == "permit", r));
        }
        ["bgp", kind @ ("community-list" | "large-community-list" | "extcommunity-list"), rest @ ..] => {
            let (exp, name, rest) = match rest {
                ["standard", n, r @ ..] => (false, n, r),
                ["expanded", n, r @ ..] => (true, n, r),
                [n, r @ ..] => (n.parse::<u32>().is_ok_and(|x| (100..=500).contains(&x)), n, r),
                _ => return Err("incomplete list".into()),
            };
            let rest = if let ["seq", _, r @ ..] = rest { r } else { rest };
            let [act, vals @ ..] = rest else { return Err("incomplete list".into()) };
            let map = match *kind {
                "community-list" => &mut p.comm_lists,
                "large-community-list" => &mut p.lcomm_lists,
                _ => &mut p.ecomm_lists,
            };
            let permit = *act == "permit";
            let l = map.entry(name.to_string()).or_insert_with(|| {
                if exp { CommList::Expanded(Default::default()) } else { CommList::Standard(vec![]) }
            });
            match l {
                CommList::Expanded(r) => r.0.push((permit, cisco_regex(&vals.join(" "))?)),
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
                                    v => out.push(parse_ecomm(sub, v).ok_or("bad extended community")?.to_vec()),
                                }
                            }
                        }
                    }
                    r.push((permit, out));
                }
            }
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

fn compile_rm_line(t: &[&str], e: &mut RmEntry) -> Result<(), String> {
    let m = &mut e.matches;
    let s = &mut e.sets;
    let ip = |x: &str| x.parse::<IpAddr>().map_err(|_| format!("bad address '{x}'"));
    match t {
        ["description", ..] => {}
        ["call", n] => e.call = Some(n.to_string()),
        ["on-match", "next"] => e.flow = Flow::Next,
        ["on-match", "goto", n] | ["continue", n] => e.flow = Flow::Goto(num(n)?),
        ["continue"] => e.flow = Flow::Next,
        ["match", f @ ("ip" | "ipv6"), "address", rest @ ..] => match rest {
            ["prefix-list", n] => m.push(Match::PrefixList(*f == "ipv6", n.to_string())),
            ["prefix-len", n] => m.push(Match::PrefixLen(*f == "ipv6", num(n)?)),
            [n] => m.push(Match::PrefixList(*f == "ipv6", format!("acl:{n}"))),
            _ => return Err("unsupported match".into()),
        },
        ["match", f @ ("ip" | "ipv6"), "next-hop", rest @ ..] => match rest {
            ["prefix-list", n] => m.push(Match::NextHopList(*f == "ipv6", n.to_string())),
            ["address", a] => m.push(Match::NextHop(ip(a)?)),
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
        ["match", "extcommunity", n] => m.push(Match::ExtCommunity(n.to_string())),
        ["match", "metric", v] => m.push(Match::Metric(num(v)?)),
        ["match", "local-preference", v] => m.push(Match::LocalPref(num(v)?)),
        ["match", "origin", v] => m.push(Match::Origin(origin(v)?)),
        ["match", "peer", "local"] => m.push(Match::PeerLocal),
        ["match", "peer", a] => m.push(Match::Peer(ip(a)?)),
        ["match", "tag", v] => m.push(Match::Tag(num(v)?)),
        ["match", "rpki", v] => m.push(Match::Rpki(match *v {
            "valid" => 1,
            "notfound" => 2,
            "invalid" => 3,
            _ => return Err("bad RPKI state".into()),
        })),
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
        ["set", "as-path", "exclude", v @ ..] if !v.is_empty() => {
            s.push(Set::Exclude(v.iter().map(|x| parse_as(x).ok_or("bad AS")).collect::<Result<_, _>>()?))
        }
        ["set", "as-path", "replace", "any"] => s.push(Set::Replace(None)),
        ["set", "as-path", "replace", v] => s.push(Set::Replace(Some(parse_as(v).ok_or("bad AS")?))),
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
        ["set", "extcommunity", "bandwidth", v, o @ ..] => {
            // draft-ietf-idr-link-bandwidth: IEEE float, bytes per second.
            let b = (num::<u32>(v)? as f32 * 1_000_000.0 / 8.0).to_be_bytes();
            let t = if o.contains(&"non-transitive") { 0x40 } else { 0 };
            s.push(Set::ExtCommunity(4, vec![[t, 4, 0, 0, b[0], b[1], b[2], b[3]]]));
        }
        ["set", "local-preference", v] => s.push(Set::LocalPref(Arith::parse(v).ok_or("bad number")?)),
        ["set", "metric", "igp"] => s.push(Set::MetricIgp),
        ["set", "metric", v] => s.push(Set::Metric(Arith::parse(v).ok_or("bad number")?)),
        ["set", "origin", v] => s.push(Set::Origin(origin(v)?)),
        ["set", "weight", v] => s.push(Set::Weight(num(v)?)),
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
        listen_limit: 100,
        listen_ranges: vec![],
        peers: BTreeMap::new(),
        groups: BTreeMap::new(),
        af: Default::default(),
        shutdown: false,
    }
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

type NbrLines = BTreeMap<String, Vec<(Option<Family>, bool, Vec<String>)>>;

fn compile_instance(
    n: &Node,
    asn: u32,
    vrf: Option<String>,
    warn: &mut Vec<String>,
    bmp: &mut Vec<(String, u16)>,
) -> Result<Instance, String> {
    let mut i = default_instance(asn, vrf);
    // Neighbour statements are collected first, because a peer group can be
    // configured after its members.
    let mut nbr: NbrLines = BTreeMap::new();
    let mut first_as = true;
    let mut add_nbr = |fam: Option<Family>, no: bool, t: &[&str]| {
        nbr.entry(t[1].to_string()).or_default().push((fam, no, t[2..].iter().map(|s| s.to_string()).collect()));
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
                    } else if !compile_af(t, fam, &mut i.af[fam as usize]).map_err(|m| format!("'{}': {m}", s.line))? {
                        warn.push(s.line.clone());
                    }
                }
            }
            ["bmp", "targets", ..] => {
                for s in &l.sub {
                    if let ["bmp", "connect", h, "port", p, ..] = toks(&s.line)[..] {
                        bmp.push((h.into(), num(p).map_err(&e)?));
                    }
                }
            }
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
                    ["deterministic-med"] => i.deterministic_med = true,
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
                    ["ebgp-requires-policy"] => i.ebgp_requires_policy = on,
                    ["enforce-first-as"] => first_as = on,
                    ["network", "import-check"] => i.import_check = on,
                    ["suppress-duplicates"] => i.suppress_duplicates = on,
                    ["reject-as-sets"] => i.reject_as_sets = on,
                    ["allow-martian-nexthop"] => i.martian = true,
                    ["client-to-client", "reflection"] => i.client_to_client = on,
                    ["route-reflector", "allow-outbound-policy"] => i.rr_outbound_policy = true,
                    ["fast-external-failover"] => i.fast_external_failover = on,
                    ["suppress-fib-pending"] => i.suppress_fib_pending = true,
                    ["graceful-shutdown"] => i.graceful_shutdown = true,
                    ["graceful-restart"] => i.gr_restart = true,
                    ["graceful-restart", "preserve-fw-state"] => i.gr_preserve_fw = true,
                    ["graceful-restart", "restart-time", v] => i.gr_restart_time = num(v).map_err(&e)?,
                    ["graceful-restart", "stalepath-time", v] => i.gr_stale_time = num(v).map_err(&e)?,
                    ["graceful-restart-disable"] => i.gr_disable = true,
                    ["long-lived-graceful-restart", "stale-time", v] => i.llgr_stale_time = num(v).map_err(&e)?,
                    ["update-delay", v, ..] => i.update_delay = num(v).map_err(&e)?,
                    ["listen", "limit", v] => i.listen_limit = num(v).map_err(&e)?,
                    ["listen", "range", p, "peer-group", g] => i.listen_ranges.push((p.parse().map_err(&e)?, g.to_string())),
                    ["shutdown", ..] => i.shutdown = true,
                    ["log-neighbor-changes"] => {}
                    _ => warn.push(l.line.clone()),
                }
            }
            ["coalesce-time", v] => i.coalesce_ms = num(v).map_err(&e)?,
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
    let build = |name: &str, addr: IpAddr, warn: &mut Vec<String>| -> Result<PeerConf, String> {
        let mut p = PeerConf::new(addr);
        p.enforce_first_as = first_as;
        if let Some((k, h)) = timers {
            p.keepalive = k;
            p.hold = h;
        }
        if i.default_ipv4_unicast {
            p.af[0] = Some(PeerAf::default());
        }
        let own = &nbr[name];
        let group = own.iter().find_map(|(_, _, t)| (t.len() == 2 && t[0] == "peer-group").then(|| t[1].clone()));
        let mut lines = vec![];
        if let Some(g) = &group {
            lines.extend(nbr.get(g).ok_or_else(|| format!("neighbor {name}: unknown peer-group {g}"))?);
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
    let mut peers = BTreeMap::new();
    let mut groups = BTreeMap::new();
    for name in nbr.keys() {
        if let Ok(a) = name.parse::<IpAddr>() {
            let p = build(name, a, warn)?;
            if p.remote_as == RemoteAs::As(0) {
                return Err(format!("neighbor {name}: remote-as is missing"));
            }
            peers.insert(a, p);
        } else if is_group(name) {
            groups.insert(name.clone(), build(name, IpAddr::V4(Ipv4Addr::UNSPECIFIED), warn)?);
        } else {
            warn.push(format!("neighbor {name}: interface neighbours need the interface manager"));
        }
    }
    i.peers = peers;
    i.groups = groups;
    Ok(i)
}

fn rmap_opt(t: &[&str]) -> Option<String> {
    t.iter().position(|x| *x == "route-map").and_then(|p| t.get(p + 1)).map(|s| s.to_string())
}

fn compile_af(t: &[&str], fam: Family, a: &mut AfConf) -> Result<bool, String> {
    let rts = |v: &[&str]| -> Result<Vec<[u8; 8]>, String> {
        v.iter().map(|x| parse_ecomm(2, x).ok_or_else(|| format!("bad route target '{x}'"))).collect()
    };
    match t {
        ["network", p, o @ ..] => a.networks.push((p.parse()?, rmap_opt(o))),
        ["redistribute", proto, o @ ..] => {
            let m = o.iter().position(|x| *x == "metric").and_then(|p| o.get(p + 1));
            a.redistribute.push((proto.to_string(), m.map(|m| num(m)).transpose()?, rmap_opt(o)));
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
        ["maximum-paths", "ibgp", n, ..] => a.max_paths_ibgp = Some(num(n)?),
        ["maximum-paths", n] => a.max_paths = Some(num(n)?),
        ["distance", "bgp", x, y, z] => a.distance = Some((num(x)?, num(y)?, num(z)?)),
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
        ["label", "vpn", "export", v] => a.vpn.label = if *v == "auto" { 0 } else { num(v)? },
        ["nexthop", "vpn", "export", v] => a.vpn.nexthop = v.parse().ok(),
        ["route-map", "vpn", "import", m] => a.vpn.rmap_import = Some(m.to_string()),
        ["route-map", "vpn", "export", m] => a.vpn.rmap_export = Some(m.to_string()),
        ["import", "vpn"] => a.vpn.import = true,
        ["export", "vpn"] => a.vpn.export = true,
        ["import", "vrf", v] => a.vpn.import_vrfs.push(v.to_string()),
        _ => return Ok(false),
    }
    if a.networks.iter().any(|(p, _)| p.addr.is_ipv6() != (fam.afi_safi().0 == 2)) {
        return Err("prefix does not belong to this address family".into());
    }
    Ok(true)
}

fn compile_nbr(p: &mut PeerConf, fam: Option<Family>, no: bool, t: &[&str]) -> Result<bool, String> {
    let on = !no;
    match t {
        ["peer-group", ..] | ["activate"] => return Ok(true),
        ["remote-as", v] => {
            p.remote_as = match *v {
                "internal" => RemoteAs::Internal,
                "external" => RemoteAs::External,
                v => RemoteAs::As(parse_as(v).ok_or("bad AS number")?),
            }
        }
        ["description", v @ ..] => p.description = v.join(" "),
        ["password", v] => p.password = Some(v.to_string()),
        ["shutdown", v @ ..] => {
            p.shutdown = Some(if let ["message", m @ ..] = v { m.join(" ") } else { String::new() })
        }
        ["passive"] => p.passive = true,
        ["ebgp-multihop", v @ ..] => p.ebgp_multihop = Some(v.first().map_or(Ok(255), |x| num(x))?),
        ["ttl-security", "hops", v] => p.ttl_security = Some(num(v)?),
        ["disable-connected-check"] => p.disable_connected_check = true,
        ["update-source", v] => p.update_source = Some(v.to_string()),
        ["interface", v] => p.interface = Some(v.to_string()),
        ["port", v] => p.port = num(v)?,
        ["local-as", v, o @ ..] => {
            p.local_as = Some(LocalAs {
                asn: parse_as(v).ok_or("bad AS number")?,
                no_prepend: o.contains(&"no-prepend"),
                replace_as: o.contains(&"replace-as"),
            })
        }
        ["timers", "connect", v] => p.connect_retry = num(v)?,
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
                    a.nh_self_force = o.contains(&"force");
                }
                ["attribute-unchanged", o @ ..] => {
                    a.as_unchanged = o.is_empty() || o.contains(&"as-path");
                    a.nh_unchanged = o.is_empty() || o.contains(&"next-hop");
                    a.med_unchanged = o.is_empty() || o.contains(&"med");
                }
                ["route-reflector-client"] => a.rr_client = true,
                ["route-server-client"] => a.rs_client = true,
                ["soft-reconfiguration", "inbound"] => a.soft_reconfig = true,
                ["send-community", o @ ..] => {
                    let k = o.first().copied().unwrap_or("all");
                    if matches!(k, "all" | "both" | "standard") {
                        a.no_send_comm = no;
                    }
                    if matches!(k, "all" | "both" | "extended") {
                        a.no_send_ecomm = no;
                    }
                    if matches!(k, "all" | "large") {
                        a.no_send_lcomm = no;
                    }
                }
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
    pub fn peer_as_ok(&self, p: &PeerConf, asn: u32) -> bool {
        let me = p.local_as.as_ref().map_or(self.asn, |l| l.asn);
        match p.remote_as {
            RemoteAs::As(a) => a == asn,
            RemoteAs::Internal => asn == me,
            RemoteAs::External => asn != me,
        }
    }
}

pub fn origin_is_private(a: u32) -> bool {
    aspath::is_private(a)
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert!(c.policies.run("A", &mut a, &mut RmCtx::default()));
        assert_eq!(aspath::to_string(&a.as_path), "7 8 2");
        assert_eq!((a.med, a.origin), (15, 1));
        assert_eq!(a.communities().collect::<Vec<_>>(), vec![66]);
        assert_eq!(crate::wire::attr::ecomm_string(&a), "RT:65000:1");
        a.med = 6;
        assert!(!c.policies.run("A", &mut a, &mut RmCtx::default()));
    }
}
