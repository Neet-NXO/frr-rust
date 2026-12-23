//! What this router says about itself and its links: traffic engineering
//! (RFC 3630, 5392, 7471) and router information (RFC 7770, 5088).

use crate::conf::NetType;
use crate::engine::*;
use crate::lsa::*;
use crate::opaque::*;
use igp::wire::Wr;
use rib_api::Prefix;
use std::collections::BTreeMap;
use std::fmt::Write;
use std::net::IpAddr;

/// Capability bits: traffic engineering.
const CAP_TE: u32 = 0x1000_0000;
/// Paths within and between areas.
const PCE_SCOPE: u32 = 7;
/// Bidirectional and diverse paths, objective functions, additive metrics,
/// several requests at once.
const PCE_FLAGS: u32 = 0x166;

type Wanted = BTreeMap<DbKey, (u8, Vec<u8>)>;

impl Engine {
    /// Everything that goes into opaque LSAs.
    pub fn opaque_lsas(&mut self, want: &mut Wanted) {
        if self.v3 || !self.conf.opaque {
            return;
        }
        self.api_lsas(want);
        self.sync_adj_sids();
        if let Some(b) = self.router_info() {
            if self.conf.ri.on == Some(true) && !self.sr_on() {
                self.put_opaque(want, Scope::As, ROUTER_INFO, 0, b);
            } else {
                for a in self.areas.keys().copied().collect::<Vec<_>>() {
                    self.put_opaque(want, Scope::Area(a), ROUTER_INFO, 0, b.clone());
                }
            }
        }
        self.sr_lsas(want);
        if !self.conf.te.on {
            return;
        }
        for i in self.ifs.keys().copied().collect::<Vec<_>>() {
            let f = &self.ifs[&i];
            let Some(l) = self.te_link(f) else { continue };
            let (mut scope, mut kind, mut b) = (Scope::Area(f.area), TE, vec![]);
            if f.params.link.as_ref().is_some_and(|l| l.neighbor.is_some()) {
                kind = INTER_AS;
                scope = match self.conf.te.inter_as {
                    Some(Some(a)) if self.areas.contains_key(&a) => Scope::Area(a),
                    Some(None) => Scope::As,
                    _ => continue,
                };
            } else {
                let Some(a) = self.conf.te.router_addr else { continue };
                if f.full().next().is_none() {
                    continue;
                }
                put_tlv(&mut b, 1, &a.octets());
            }
            put_tlv(&mut b, 2, &l);
            let id = self.opaque_id(TE, i, 0);
            self.put_opaque(want, scope, kind, id, b);
        }
    }

    pub fn put_opaque(&self, want: &mut Wanted, scope: Scope, kind: u32, id: u32, body: Vec<u8>) {
        let (k, opt) = match scope {
            Scope::Area(a) => (v2::OPAQUE_AREA, self.opaque_options(a)),
            _ => (v2::OPAQUE_AS, v2::O_E as u8),
        };
        want.insert((scope, LsaKey { kind: k, id: kind << 24 | id & 0xff_ffff, adv: self.rid }), (opt | v2::O_O as u8, body));
    }

    /// A number for what an LSA of this kind describes, always the same one.
    pub fn opaque_id(&mut self, kind: u32, i: IfId, n: u32) -> u32 {
        self.ids.get(0x100 | kind as u16, i, Prefix::v4(n, 32))
    }

    /// Sub-TLVs of a link, if it has parameters.
    fn te_link(&self, f: &Iface) -> Option<Vec<u8>> {
        let IpAddr::V4(addr) = f.addr else { return None };
        if f.state <= IfState::Loopback || f.vlink.is_some() {
            return None;
        }
        let a = f.params.link.as_ref()?.resolve(self.links.get(&f.ifindex)?.speed, &self.conf.affinity);
        let mut b = vec![];
        let mut put = |t: u16, v: u32| put_tlv(&mut b, t, &v.to_be_bytes());
        let p2p = match f.kind {
            NetType::P2p => true,
            NetType::Broadcast | NetType::Nbma => false,
            _ => return None,
        };
        let nbr = f.full().next();
        let id = if p2p { nbr.map(|n| n.rid) } else { nbr.map(|_| f.dr) };
        id.iter().for_each(|x| put(2, *x));
        put(3, addr.into());
        if let Some(IpAddr::V4(x)) = nbr.map(|n| n.addr).filter(|_| p2p) {
            put(4, x.into());
        }
        let p = &a.params;
        p.metric.iter().for_each(|m| put(5, *m));
        put(6, a.max_bw);
        put(7, a.max_rsv_bw);
        put_tlv(&mut b, 8, &a.unrsv_bw.iter().flat_map(|w| w.to_be_bytes()).collect::<Vec<_>>());
        let mut put = |t: u16, v: Option<u32>| v.iter().for_each(|v| put_tlv(&mut b, t, &v.to_be_bytes()));
        put(9, a.admin_group);
        put(22, p.neighbor.map(|n| n.0.into()));
        put(21, p.neighbor.map(|n| n.1));
        put(27, p.delay.map(|d| d.0));
        if let Some((low, high)) = p.delay.and_then(|d| d.1) {
            put_tlv(&mut b, 28, &[low.to_be_bytes(), high.to_be_bytes()].concat());
        }
        let mut put = |t: u16, v: Option<u32>| v.iter().for_each(|v| put_tlv(&mut b, t, &v.to_be_bytes()));
        for (t, v) in [(29, p.delay_variation), (30, p.loss), (31, p.res_bw), (32, p.ava_bw), (33, p.use_bw)] {
            put(t, v);
        }
        let mut out = vec![];
        put_tlv(&mut out, 1, &[if p2p { 1 } else { 2 }]);
        out.extend(b);
        Some(out)
    }

    fn router_info(&self) -> Option<Vec<u8>> {
        if self.conf.ri.on.is_none() && !self.sr_on() {
            return None;
        }
        let mut b = vec![];
        put_tlv(&mut b, 1, &CAP_TE.to_be_bytes());
        self.sr_capabilities(&mut b);
        let v = self.pce();
        if !v.is_empty() {
            put_tlv(&mut b, 6, &v);
        }
        Some(b)
    }

    /// Announced only if anything is configured.
    fn pce(&self) -> Vec<u8> {
        let c = &self.conf.ri;
        let mut b = vec![];
        if c.pce_addr.is_none() && c.pce_scope.is_none() && c.pce_flags.is_none() && c.pce_domains.is_empty() && c.pce_neighbors.is_empty() {
            return b;
        }
        let mut v = vec![0, 1, 0, 0];
        v.p32(c.pce_addr.map_or(self.rid, u32::from));
        put_tlv(&mut b, 1, &v);
        put_tlv(&mut b, 2, &c.pce_scope.unwrap_or(PCE_SCOPE).to_be_bytes());
        for (t, l) in [(3, &c.pce_domains), (4, &c.pce_neighbors)] {
            for asn in l {
                let mut v = vec![0, 2, 0, 0];
                v.p32(*asn);
                put_tlv(&mut b, t, &v);
            }
        }
        put_tlv(&mut b, 5, &c.pce_flags.unwrap_or(PCE_FLAGS).to_be_bytes());
        b
    }
}

pub fn show(e: &Engine, a: &[&str], json: bool) -> Option<String> {
    let mut o = String::new();
    match a {
        ["router-info"] if e.conf.ri.on.is_none() && !e.sr_on() => o.push_str("  Router Information is disabled on this router\n"),
        ["router-info"] => {
            let _ = write!(o, "--- Router Information parameters ---\n  Router Capabilities: 0x{CAP_TE:x}\n");
        }
        ["router-info", "pce"] => {
            let v = e.pce();
            if v.is_empty() || e.conf.ri.on.is_none() {
                o.push_str("  PCE info is disabled on this router\n");
            } else {
                let mut b = vec![];
                put_tlv(&mut b, 6, &v);
                let _ = write!(o, "--- PCE parameters ---\n{}", router_info_text(&b));
            }
        }
        ["mpls-te", "router"] => {
            if e.conf.te.on {
                o.push_str("--- MPLS-TE router parameters ---\n");
                let _ = match e.conf.te.router_addr {
                    Some(a) => writeln!(o, "  Router-Address: {a}"),
                    None => writeln!(o, "  Router address is not set"),
                };
                let _ = writeln!(o, "  Link State distribution is {}", if e.conf.te.export { "Active" } else { "Inactive" });
            }
        }
        ["mpls-te", "interface", r @ ..] => {
            let one = r.first();
            if one.is_some_and(|n| !e.links.values().any(|l| l.name == *n)) {
                let _ = writeln!(o, "No such interface name in vrf {}", e.conf.vrf);
            }
            let mut links: Vec<_> = e.links.values().filter(|l| one.is_none_or(|n| l.name == *n)).collect();
            links.sort_by_key(|l| &l.name);
            for l in links {
                let f = e.ifs.values().find(|f| f.ifindex == l.ifindex);
                match f.filter(|_| e.conf.te.on).and_then(|f| e.te_link(f)) {
                    Some(t) => {
                        let _ = write!(o, "-- MPLS-TE link parameters for {} --\n{}---------------\n\n", l.name, link_text(&t));
                    }
                    None => {
                        let _ = writeln!(o, "  {}: MPLS-TE is disabled on this interface", l.name);
                    }
                }
            }
        }
        ["mpls-te", "database", ..] if !e.conf.te.on => o.push_str("MPLS-TE database is not enabled\n"),
        ["mpls-te", "database", r @ ..] => {
            let (r, detail) = match r {
                [r @ .., "verbose"] => (r, true),
                _ => (r, false),
            };
            let me = std::net::Ipv4Addr::from(e.rid).to_string();
            let one;
            let r = match r {
                ["vertex", "self-originate"] => {
                    one = ["vertex", &me];
                    &one[..]
                }
                ["vertex", "adv-router", a] => {
                    one = ["vertex", a];
                    &one[..]
                }
                _ => r,
            };
            let parts: Vec<_> = e.areas.keys().map(|a| ("OSPFv2", e.topology(*a))).collect();
            let q = igp::ted::Request { name: "OSPF", detail, json, kinds: e.ted_kinds() };
            let find = |s: &str| Some(ted_api::NodeId::Ospf { router: s.parse().ok()?, network: None });
            o.push_str(&igp::ted::show(&parts, r, &q, find)?.unwrap_or_else(|e| e));
        }
        _ => return None,
    }
    Some(o)
}

