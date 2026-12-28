//! Segment routing with MPLS (RFC 8665).

use crate::conf::NetType;
use crate::engine::*;
use crate::lsa::*;
use crate::opaque::*;
use crate::spf::{Nh, Node, Route};
use igp::sr::{operation, Blocks};
use igp::wire::{be32, ip4, Wr};
use rib_api::*;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::fmt::Write;
use std::net::IpAddr;

/// Flags of a prefix segment.
const P_NO_PHP: u8 = 0x40;
const P_EXPLICIT_NULL: u8 = 0x10;
const P_VALUE: u8 = 0x08;
const P_LOCAL: u8 = 0x04;

/// Flags of an adjacency segment.
const A_BACKUP: u8 = 0x80;
const A_VALUE: u8 = 0x40;
const A_LOCAL: u8 = 0x20;

/// The prefix belongs to one node.
const PREFIX_NODE: u8 = 0x40;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PrefixSid {
    pub prefix: Prefix,
    pub flags: u8,
    pub sid: u32,
}

/// An adjacency segment of another router, or of us.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdjSid {
    /// Address of the interface and of the neighbour, or what names it.
    pub local: u32,
    pub remote: u32,
    /// Its router id, or 0 for the designated router at `remote`.
    pub rid: u32,
    pub backup: bool,
    pub sid: u32,
}

/// What a router says about segments.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SrNode {
    /// First label and size.
    pub srgb: Option<(u32, u32)>,
    pub srlb: Option<(u32, u32)>,
    pub algos: Vec<u8>,
    pub msd: u8,
    pub prefixes: Vec<PrefixSid>,
    pub links: Vec<AdjSid>,
}

/// The segment of a route, and the labels for its next hops.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Path {
    pub sid: PrefixSid,
    pub label: Option<u32>,
    pub out: Vec<Option<u32>>,
}

#[derive(Serialize, Deserialize, Default)]
pub struct Sr {
    pub blocks: Blocks,
    /// Handling of labels in the RIB.
    #[serde(with = "igp::wire::rib")]
    pub labels: BTreeMap<u32, LabelAction>,
    /// By neighbour: without and with a backup.
    pub adj: BTreeMap<(IfId, NbrId), [Option<u32>; 2]>,
    /// Other routers.
    #[serde(skip)]
    pub db: BTreeMap<u32, SrNode>,
    #[serde(skip)]
    pub paths: BTreeMap<Prefix, Path>,
}

impl Engine {
    pub fn sr_on(&self) -> bool {
        self.conf.sr.on && self.conf.opaque && self.sr.blocks.ready()
    }

    /// Ask for the labels that the configuration names, and give back others.
    pub(crate) fn sr_configure(&mut self) {
        let c = &self.conf.sr;
        let want: &[_] = if c.on && self.conf.opaque && !self.v3 { &[c.srgb, c.srlb] } else { &[] };
        let Some((old, new)) = self.sr.blocks.set(want) else { return };
        self.out.extend(old.iter().map(|r| Out::Release(r.0, r.1)));
        self.out.extend(new.iter().map(|r| Out::Reserve(r.0, r.1)));
    }

    /// The RIB's answer; without a size it refuses.
    pub fn sr_reserved(&mut self, start: u32, size: u32) {
        if let Some(Err((a, b))) = self.sr.blocks.answer(start, size) {
            module_api::error!("OSPF: labels {a} to {b} are in use, no segment routing");
        } else if self.sr_on() {
            self.dirty = true;
            self.schedule_routes("O");
        }
    }

    pub fn opaque_changed(&mut self, k: &DbKey) {
        let kind = k.1.id >> 24;
        if self.sr_on() && (matches!(kind, ROUTER_INFO | EXT_PREFIX) || kind == EXT_LINK && self.conf.ti_lfa.is_some()) {
            self.schedule_routes("O");
        }
    }

    // ---- what we announce ----

    pub fn sr_capabilities(&self, b: &mut Vec<u8>) {
        if !self.sr_on() {
            return;
        }
        let c = &self.conf.sr;
        put_tlv(b, 8, &[0]);
        for (t, (first, last)) in [(9, c.srgb), (14, c.srlb)] {
            let mut v = vec![];
            v.p32((last - first + 1) << 8);
            put_tlv(&mut v, 1, &first.to_be_bytes()[1..]);
            put_tlv(b, t, &v);
        }
        if let Some(n) = c.msd {
            put_tlv(b, 12, &[1, n, 0, 0]);
        }
    }

    /// Give the adjacencies their labels, and take them from those that are gone.
    pub(crate) fn sync_adj_sids(&mut self) {
        let mut want = vec![];
        if self.sr_on() && !self.restarting {
            for (i, f) in self.ifs.iter().filter(|(_, f)| f.vlink.is_none() && f.kind != NetType::Loopback) {
                want.extend(f.nbrs.iter().filter(|(_, n)| n.adjacent()).map(|(k, _)| ((*i, *k), [true, self.routes.backups.adjs.contains_key(&(*i, *k))])));
            }
        }
        let want: BTreeMap<_, _> = want.into_iter().collect();
        let old = std::mem::take(&mut self.sr.adj);
        let kept = |k, i: usize| old.get(k).and_then(|a| a[i]).filter(|_| want.get(k).is_some_and(|w| w[i]));
        let used: Vec<u32> = old.keys().flat_map(|k| [kept(k, 0), kept(k, 1)]).flatten().collect();
        let (first, last) = self.conf.sr.srlb;
        let mut free = (first..=last).filter(|l| !used.contains(l));
        self.sr.adj = want.iter().map(|(k, w)| (*k, [0, 1].map(|i| kept(k, i).or_else(|| if w[i] { free.next() } else { None })))).collect();
        if old != self.sr.adj {
            self.sr_labels();
        }
    }

    /// Extended prefixes and links.
    pub fn sr_lsas(&mut self, want: &mut BTreeMap<DbKey, (u8, Vec<u8>)>) {
        if !self.sr_on() {
            return;
        }
        for (p, area, _) in self.own_segments() {
            let s = self.conf.sr.prefixes[&p];
            let IpAddr::V4(a) = p.addr() else { continue };
            let flags = if s.no_php { P_NO_PHP } else { 0 } | if s.explicit_null { P_EXPLICIT_NULL } else { 0 };
            // Intra-area, IPv4, and one topology.
            let mut v = vec![1, p.len(), 0, PREFIX_NODE];
            v.put(&a.octets());
            let mut x = vec![flags, 0, 0, 0];
            x.p32(s.index);
            put_tlv(&mut v, 2, &x);
            let mut b = vec![];
            put_tlv(&mut b, 1, &v);
            let id = self.ids.get(0x100 | EXT_PREFIX as u16, area, p);
            self.put_opaque(want, Scope::Area(area), EXT_PREFIX, id, b);
        }
        for i in self.ifs.keys().copied().collect::<Vec<_>>() {
            let f = &self.ifs[&i];
            let IpAddr::V4(addr) = f.addr else { continue };
            let area = f.area;
            // One link for the whole network, or one for each neighbour.
            let mut links: BTreeMap<u32, Vec<u8>> = BTreeMap::new();
            for (k, n) in &f.nbrs {
                let Some(sids) = self.sr.adj.get(&(i, *k)) else { continue };
                let (lan, IpAddr::V4(na)) = (f.multi_access(), n.addr) else { continue };
                let other = lan && n.ident(false) != f.dr;
                let v = links.entry(if lan { 0 } else { na.into() }).or_insert_with(|| {
                    let mut v = vec![if lan { 2 } else { 1 }, 0, 0, 0];
                    v.p32(if lan { f.dr } else { n.rid });
                    v.put(&addr.octets());
                    v
                });
                for (backup, sid) in [true, false].into_iter().zip([sids[1], sids[0]]) {
                    let Some(sid) = sid else { continue };
                    let mut x = vec![A_VALUE | A_LOCAL | if backup { A_BACKUP } else { 0 }, 0, 0, 0];
                    if other {
                        x.p32(n.rid);
                    }
                    x.p24(sid);
                    put_tlv(v, if other { 3 } else { 2 }, &x);
                }
                if !lan {
                    put_tlv(v, 0x8000, &na.octets());
                }
            }
            for (n, v) in links {
                let mut b = vec![];
                put_tlv(&mut b, 1, &v);
                let id = self.opaque_id(EXT_LINK, i, n);
                self.put_opaque(want, Scope::Area(area), EXT_LINK, id, b);
            }
        }
    }

    /// Configured segments of prefixes on our loopback interfaces, with area and
    /// interface.
    fn own_segments(&self) -> Vec<(Prefix, u32, IfId)> {
        let on = |p: &Prefix| self.ifs.iter().find(|(_, f)| f.kind == NetType::Loopback && f.state != IfState::Down && f.subnet() == *p);
        self.conf.sr.prefixes.keys().filter_map(|p| on(p).map(|(i, f)| (*p, f.area, *i))).collect()
    }

    // ---- what others announce ----

    fn sr_nodes(&self) -> BTreeMap<u32, SrNode> {
        let mut out: BTreeMap<u32, SrNode> = BTreeMap::new();
        for a in self.areas.values() {
            for (k, l) in a.db.of(v2::OPAQUE_AREA).filter(|(k, l)| k.adv != self.rid && !l.max_aged(self.now) && a.spf.at(&Node::Router(k.adv)).is_some()) {
                if matches!(k.id >> 24, ROUTER_INFO | EXT_PREFIX | EXT_LINK) {
                    out.entry(k.adv).or_default().add(k.id >> 24, l.body());
                }
            }
        }
        out.retain(|_, n| n.srgb.is_some());
        out
    }

    /// The label that a neighbour wants on packets for the segment.
    pub(crate) fn out_label(&self, s: &PrefixSid, to: u32) -> Option<u32> {
        let n = self.sr.db.get(&to)?;
        if let Some(s) = n.prefixes.iter().find(|x| x.prefix == s.prefix) {
            if s.flags & P_NO_PHP == 0 {
                return Some(Labels::IMPLICIT_NULL);
            }
            if s.flags & P_EXPLICIT_NULL != 0 {
                return Some(0);
            }
        }
        let (base, size) = n.srgb?;
        (s.sid < size).then(|| base + s.sid)
    }

    fn in_label(&self, sid: u32) -> Option<u32> {
        let (first, last) = self.conf.sr.srgb;
        (sid <= last - first).then(|| first + sid)
    }

    fn path(&self, s: &PrefixSid, nhs: &[Nh]) -> Path {
        Path { sid: *s, label: self.in_label(s.sid), out: nhs.iter().map(|n| self.out_label(s, n.rid)).collect() }
    }

    /// Bring the segments of all routes up to date. Returns the old ones.
    pub(crate) fn sr_paths(&mut self) -> BTreeMap<Prefix, Path> {
        self.sr.db = if self.sr_on() { self.sr_nodes() } else { BTreeMap::new() };
        let mut new = BTreeMap::new();
        for (id, n) in &self.sr.db {
            for s in &n.prefixes {
                let Some(r) = self.routes.table.get(&s.prefix) else { continue };
                // For a prefix that several have, the one that the route leads to decides.
                if (!new.contains_key(&s.prefix) || r.adv == *id) && r.nhs.iter().any(|n| n.gw.is_some()) {
                    new.insert(s.prefix, self.path(s, &r.nhs));
                }
            }
        }
        std::mem::replace(&mut self.sr.paths, new)
    }

    pub fn sr_encap(&self, p: &Prefix, r: &Route, n: &Nh, h: &mut NextHop) {
        let i = r.nhs.iter().position(|x| x == n);
        let out = self.sr.paths.get(p).zip(i).and_then(|(s, i)| *s.out.get(i)?);
        if let Some(l) = out.filter(|l| *l != Labels::IMPLICIT_NULL) {
            h.encap = Labels::new(&[l]).map_or(Encap::None, Encap::Mpls);
        }
    }

    /// Tell the RIB which labels have changed.
    pub fn sr_labels(&mut self) {
        if self.restarting {
            return;
        }
        let mut want = BTreeMap::new();
        if self.sr_on() {
            for (p, _, _) in self.own_segments() {
                let s = &self.conf.sr.prefixes[&p];
                if s.no_php && !s.explicit_null {
                    want.extend(self.in_label(s.index).map(|l| (l, LabelAction::PopToVrf(self.vrf))));
                }
            }
            for (p, s) in &self.sr.paths {
                let (Some(l), Some(r)) = (s.label, self.routes.table.get(p)) else { continue };
                let one = |n: &Nh| {
                    let out = r.nhs.iter().position(|x| x == n).and_then(|i| s.out.get(i))?;
                    let mut h = self.via(n);
                    if out.as_ref()? != &Labels::IMPLICIT_NULL {
                        h.encap = Encap::Mpls(Labels::new(&[(*out)?])?);
                    }
                    Some(h)
                };
                let mut hops: Vec<NextHop> = self.usable(p, r).filter_map(one).take(self.conf.max_paths).collect();
                hops.extend(self.backups(p, true));
                if !hops.is_empty() {
                    want.entry(l).or_insert(LabelAction::Forward(NextHopGroup::new(hops, false)));
                }
            }
            for ((i, k), sids) in &self.sr.adj {
                let Some((f, n)) = self.ifs.get(i).and_then(|f| Some((f, f.nbrs.get(k)?))) else { continue };
                let h = self.via(&Nh { iface: *i, ifindex: f.ifindex, gw: Some(n.addr), rid: n.rid });
                let [plain, backup] = sids.map(|l| l.map(|l| (l, vec![h])));
                let ways = self.routes.backups.adjs.get(&(*i, *k)).map_or(vec![], |w| self.next_hops(w, false));
                let backup = backup.map(|(l, h)| (l, [h, ways].concat()));
                want.extend([plain, backup].into_iter().flatten().map(|(l, h)| (l, LabelAction::Forward(NextHopGroup::new(h, false)))));
            }
        }
        let diff = igp::sr::replace(&mut self.sr.labels, want);
        if !diff.is_empty() {
            self.out.push(Out::Labels(diff));
        }
    }
}

impl SrNode {
    fn add(&mut self, kind: u32, b: &[u8]) {
        for (t, v) in Tlvs(b) {
            match (kind, t) {
                (ROUTER_INFO, 8) if self.algos.is_empty() => self.algos = v.to_vec(),
                (ROUTER_INFO, 9 | 14) => {
                    let ok = |(size, base): &(u32, u32)| *base >= 16 && *size > 0 && base + size <= 1 << 20;
                    let r = range(v).filter(ok).map(|(size, base)| (base, size));
                    let at = if t == 9 { &mut self.srgb } else { &mut self.srlb };
                    *at = at.or(r);
                }
                (ROUTER_INFO, 12) => v.chunks_exact(2).filter(|x| x[0] == 1).for_each(|x| self.msd = x[1]),
                (EXT_PREFIX, 1) if v.len() >= 8 && v[1] <= 32 && v[2] == 0 => {
                    let prefix = Prefix::new(IpAddr::V4(ip4(be32(v, 4))), v[1]);
                    let subs = Tlvs(&v[8..]).filter(|(t, v)| *t == 2 && v.len() == 8 && v[3] == 0 && v[0] & (P_VALUE | P_LOCAL) == 0);
                    self.prefixes.extend(subs.map(|(_, v)| PrefixSid { prefix, flags: v[0], sid: be32(v, 4) }));
                }
                (EXT_LINK, 1) if v.len() >= 12 => {
                    let rmt = Tlvs(&v[12..]).find(|(t, v)| *t == 0x8000 && v.len() == 4).map(|(_, v)| be32(v, 0));
                    for (t, x) in Tlvs(&v[12..]) {
                        let at = match (t, x.len()) {
                            (2, 7..) => 4,
                            (3, 11..) => 8,
                            _ => continue,
                        };
                        let Some(sid) = sid(&x[at..], x[0] & A_VALUE != 0) else { continue };
                        let peer = be32(if t == 3 { x } else { v }, 4);
                        // On a network the link itself is named after the designated router.
                        let rid = if t == 2 && v[0] == 2 { 0 } else { peer };
                        self.links.push(AdjSid { local: be32(v, 8), remote: rmt.unwrap_or(peer), rid, backup: x[0] & A_BACKUP != 0, sid });
                    }
                }
                _ => {}
            }
        }
    }
}

/// `show ip ospf database segment-routing`
pub fn show(e: &Engine, a: &[&str], js: bool) -> Option<String> {
    if !e.conf.sr.on {
        return Some("Segment Routing is disabled on this router\n".into());
    }
    if !e.sr_on() && !js {
        return Some(if e.conf.opaque { e.sr.blocks.problem() } else { "Segment Routing is not active: it needs `capability opaque`\n".into() });
    }
    let me = [e.rid];
    let ids: Vec<u32> = match a {
        [] => me.iter().chain(e.sr.db.keys()).copied().collect(),
        ["self-originate"] => me.to_vec(),
        ["adv-router", r] => vec![r.parse::<std::net::Ipv4Addr>().ok()?.into()],
        _ => return None,
    };
    let mut o = format!("\n\t\tOSPF Segment Routing database for ID {}\n\n", ip4(e.rid));
    let mut all = vec![];
    for r in ids {
        let own;
        let n = if r == e.rid {
            own = e.own_node();
            &own
        } else {
            let Some(n) = e.sr.db.get(&r) else { continue };
            n
        };
        all.push(node(e, r, n, &mut o));
    }
    Some(if js { crate::show::pretty(&json!({"srdbID": ip4(e.rid).to_string(), "srNodes": all})) } else { o })
}

impl Engine {
    fn own_node(&self) -> SrNode {
        let c = &self.conf.sr;
        let block = |(a, b): (u32, u32)| Some((a, b - a + 1));
        SrNode { srgb: block(c.srgb), srlb: block(c.srlb), algos: vec![0], msd: c.msd.unwrap_or(0), prefixes: vec![], links: vec![] }
    }
}

fn node(e: &Engine, r: u32, n: &SrNode, o: &mut String) -> Value {
    let name = |i: u32| e.links.get(&i).map_or("-", |l| &l.name).to_string();
    let ((gb, gs), (lb, ls)) = (n.srgb.unwrap_or_default(), n.srlb.unwrap_or_default());
    let algo = |a: &u8| if *a == 0 { "SPF" } else { "S-SPF" };
    let names: Vec<&str> = n.algos.iter().map(algo).collect();
    let _ = write!(
        o,
        "SR-Node: {}\tSRGB: [{gb}/{}]\tSRLB: [{lb}/{}]\tAlgo.(s): {}",
        ip4(r), (gb + gs).wrapping_sub(1), (lb + ls).wrapping_sub(1), if names.is_empty() { "SPF".into() } else { names.join("/") }
    );
    let mut j = json!({
        "routerID": ip4(r).to_string(), "srgbSize": gs, "srgbLabel": gb, "srlbSize": ls, "srlbLabel": lb,
        "algorithms": names.iter().enumerate().map(|(i, a)| json!({(i.to_string()): a})).collect::<Vec<_>>(),
    });
    if n.msd != 0 {
        let _ = write!(o, "\tMSD: {}", n.msd);
        j["nodeMsd"] = json!(n.msd);
    }
    o.push_str("\n\n    Prefix or Link       Node or Adj. SID       Label Operation  Interface          Nexthop\n");
    o.push_str("------------------  ---------------------  --------------------  ---------  ---------------\n");
    let (mut prefixes, mut links) = (vec![], vec![]);
    let mut prefix = |p: &Prefix, sid: u32, label: Option<u32>, hops: Vec<(Option<u32>, String, String)>| {
        let _ = write!(o, "{:>18}  {:>21}  ", p.to_string(), format!("SR Pfx (idx {sid})"));
        let mut m = Map::new();
        m.insert("prefix".into(), json!(p.to_string()));
        m.insert("sid".into(), json!(sid));
        m.insert("inputLabel".into(), json!(label.unwrap_or(0)));
        for (i, (out, dev, gw)) in hops.iter().enumerate() {
            let indent = if i == 0 { 0 } else { 43 };
            let _ = writeln!(o, "{:indent$}{:>20}  {dev:>9}  {gw:>15}", "", operation(label, *out));
        }
        if hops.is_empty() {
            o.push('\n');
        } else {
            m.insert("prefixRoute".into(), hops.iter().map(|(out, dev, gw)| json!({"outputLabel": out.unwrap_or(0), "interface": dev, "nexthop": gw})).collect());
        }
        prefixes.push(Value::Object(m));
    };
    if r == e.rid {
        for (p, _, i) in e.own_segments() {
            let s = &e.conf.sr.prefixes[&p];
            let label = e.in_label(s.index).filter(|_| s.no_php && !s.explicit_null);
            prefix(&p, s.index, label, vec![(label.map(|_| Labels::IMPLICIT_NULL), name(e.ifs[&i].ifindex), "0.0.0.0".into())]);
        }
        // Configured, but on no loopback interface of ours in OSPF, so nobody hears of them.
        let ours = e.own_segments();
        for (p, s) in e.conf.sr.prefixes.iter().filter(|(p, _)| ours.iter().all(|o| o.0 != **p)) {
            prefix(p, s.index, None, vec![]);
        }
    }
    for s in &n.prefixes {
        let nhs = e.routes.table.get(&s.prefix).map_or(&[][..], |r| &r.nhs);
        let path = e.path(s, nhs);
        let hops = nhs.iter().zip(&path.out).map(|(n, out)| (*out, name(n.ifindex), n.gw.map_or("0.0.0.0".into(), |a| a.to_string()))).collect();
        prefix(&s.prefix, s.sid, path.label, hops);
    }
    let mut link = |local: String, remote: String, sid: u32, own: Option<u32>| {
        let (label, out, dev) = own.map_or((None, None, "-".to_string()), |i| (Some(sid), Some(Labels::IMPLICIT_NULL), name(i)));
        let _ = writeln!(o, "{:>18}  {:>21}  {:>20}  {dev:>9}  {remote:>15}", format!("{local}/32"), format!("SR Adj. (lbl {sid})"), operation(label, out));
        links.push(json!({
            "prefix": format!("{local}/32"), "sid": sid, "inputLabel": label.unwrap_or(0), "outputLabel": out.unwrap_or(0), "interface": dev, "nexthop": remote,
        }));
    };
    if r == e.rid {
        for ((i, k), sids) in &e.sr.adj {
            let Some((f, n)) = e.ifs.get(i).and_then(|f| Some((f, f.nbrs.get(k)?))) else { continue };
            sids.iter().flatten().for_each(|s| link(f.addr.to_string(), n.addr.to_string(), *s, Some(f.ifindex)));
        }
    }
    n.links.iter().for_each(|l| link(ip4(l.local).to_string(), ip4(l.remote).to_string(), l.sid, None));
    o.push('\n');
    if !prefixes.is_empty() {
        j["extendedPrefix"] = json!(prefixes);
    }
    if !links.is_empty() {
        j["extendedLink"] = json!(links);
    }
    j
}
