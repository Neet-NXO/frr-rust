//! Feature tests of the engine. Simulated neighbours exchange real encoded
//! messages with it; only TCP is left out.

use super::*;
use crate::store::hash_of;
use crate::wire::attr::{EncodeCtx, ParseCtx};
use crate::wire::aspath;
use crate::wire::nlri::{self, Key, Nlri};
use crate::wire::open::{negotiate, GrCap, Negotiated, Open};
use crate::wire::update::{build_announce, build_withdraw, parse, Batch, Packed, Run};
use std::sync::Mutex;
use Family::*;

mod features;
mod families;
mod rib;

/// One simulated neighbour, 10.0.0.<n>.
struct Sim {
    id: PeerId,
    neg: Negotiated,
    ebgp: bool,
    epoch: u32,
    rx: tokio::sync::mpsc::UnboundedReceiver<Out>,
    queued: Arc<AtomicUsize>,
    /// What we advertised to it: "prefix" or "prefix#pathid" -> attributes.
    adj: BTreeMap<String, String>,
    eor: Vec<Family>,
    refresh: Vec<(Family, u8)>,
    closed: Option<Notification>,
    /// Routes announced and withdrawn since the last `clear`.
    log: Vec<String>,
}

struct Net {
    e: Engine,
    ctl: tokio::sync::mpsc::UnboundedReceiver<Ctl>,
    sims: BTreeMap<u8, Sim>,
    started: BTreeMap<PeerId, (PeerConf, SessionConf)>,
    epoch: u32,
}

fn ip(n: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(10, 0, 0, n))
}

const HEAD: &str = "router bgp 65000\n bgp router-id 10.0.0.1\n no bgp ebgp-requires-policy\n";

/// eBGP neighbours 11.. (AS 65011..) and iBGP neighbours 2..9.
fn conf(peers: &[u8], more: &str) -> String {
    let mut s = HEAD.to_string();
    for p in peers {
        let asn = if *p < 10 { 65000 } else { 65000 + *p as u32 };
        s += &format!(" neighbor 10.0.0.{p} remote-as {asn}\n");
    }
    s + more
}

fn net(peers: &[u8], more: &str) -> Net {
    let mut n = Net::new(None, &conf(peers, more));
    for p in peers {
        n.up(*p);
    }
    n.run();
    n
}

/// Attributes from "key=value" words. Default: a route of neighbour `n`.
fn attrs(n: u8, ebgp: bool, s: &str) -> Attrs {
    let mut a = Attrs { origin: 0, nexthop: ip(n), flags: attr::F_NEXTHOP, ..Default::default() };
    if ebgp {
        a.as_path = aspath::from_seq(&[65000 + n as u32]);
    }
    for w in s.split_whitespace() {
        let (k, v) = w.split_once('=').unwrap();
        match k {
            "nh" => a.nexthop = v.parse().unwrap(),
            "path" => a.as_path = aspath::from_seq(&v.split(',').filter(|x| !x.is_empty()).map(|x| x.parse().unwrap()).collect::<Vec<_>>()),
            "med" => {
                a.med = v.parse().unwrap();
                a.flags |= attr::F_MED;
            }
            "lp" => {
                a.local_pref = v.parse().unwrap();
                a.flags |= attr::F_LOCAL_PREF;
            }
            "origin" => a.origin = v.parse().unwrap(),
            "comm" => a.set_communities(v.split(',').map(|c| attr::parse_community(c).unwrap()).collect()),
            "lcomm" => a.lcomm = attr::canon_list(&attr::parse_lcomm(v).unwrap(), 12),
            "rt" => a.ecomm = attr::canon_list(&v.split(',').flat_map(|x| attr::parse_ecomm(2, x).unwrap()).collect::<Vec<_>>(), 8),
            "ecomm" => a.ecomm = crate::blob::Blob::new(&(0..v.len() / 2).map(|i| u8::from_str_radix(&v[2 * i..2 * i + 2], 16).unwrap()).collect::<Vec<_>>()),
            "otc" => a.edit_extra(|x| x.otc = Some(v.parse().unwrap())),
            "aigp" => a.edit_extra(|x| x.aigp = Some(v.parse().unwrap())),
            "orig" => a.edit_extra(|x| x.originator = Some(v.parse::<Ipv4Addr>().unwrap().octets())),
            "cluster" => a.edit_extra(|x| x.cluster = crate::blob::Blob::new(&v.parse::<Ipv4Addr>().unwrap().octets())),
            "other" => a.edit_extra(|x| x.other = vec![(0xc0, v.parse().unwrap(), crate::blob::Blob::new(&[1, 2]))]),
            "label" => a.label = v.parse::<u32>().unwrap() << 4 | 1,
            _ => panic!("{k}"),
        }
    }
    a
}

/// Compact text form of received attributes; absent ones are left out.
fn text(a: &Attrs) -> String {
    let mut o = format!("nh={} path={}", a.nexthop, aspath::to_string(&a.as_path).replace(' ', ","));
    let mut add = |k: &str, v: String| {
        if !v.is_empty() {
            o += &format!(" {k}={}", v.replace(' ', ","));
        }
    };
    add("origin", if a.origin == 0 { String::new() } else { a.origin.to_string() });
    add("med", if a.has(attr::F_MED) { a.med.to_string() } else { String::new() });
    add("lp", if a.has(attr::F_LOCAL_PREF) { a.local_pref.to_string() } else { String::new() });
    add("comm", attr::comm_string(a));
    add("lcomm", attr::lcomm_string(a));
    add("ecomm", attr::ecomm_string(a));
    let x = a.x();
    add("agg", x.aggregator.map_or(String::new(), |(n, r)| format!("{n}/{}", Ipv4Addr::from(r))));
    add("atomic", if a.has(attr::F_ATOMIC) { "1".into() } else { String::new() });
    add("orig", x.originator.map_or(String::new(), |r| Ipv4Addr::from(r).to_string()));
    add("cluster", x.cluster.chunks(4).map(|c| Ipv4Addr::from(<[u8; 4]>::try_from(c).unwrap()).to_string()).collect::<Vec<_>>().join(","));
    add("otc", x.otc.map_or(String::new(), |x| x.to_string()));
    add("aigp", x.aigp.map_or(String::new(), |x| x.to_string()));
    add("other", x.other.iter().map(|o| o.1.to_string()).collect::<Vec<_>>().join(","));
    add("label", if a.label != 0 { (a.label >> 4).to_string() } else { String::new() });
    o
}

impl Net {
    fn new(rib: Option<Arc<dyn RibClient>>, conf: &str) -> Net {
        let (mut e, h) = Engine::new(rib);
        std::mem::forget(h.tx);
        let w = e.configure(conf).unwrap();
        assert!(w.is_empty(), "unsupported: {w:?}");
        let mut n = Net { e, ctl: h.ctl, sims: BTreeMap::new(), started: BTreeMap::new(), epoch: 0 };
        n.run();
        n
    }

    fn conf(&mut self, text: &str) {
        let w = self.e.configure(text).unwrap();
        assert!(w.is_empty(), "unsupported: {w:?}");
        self.run();
    }

    fn up(&mut self, n: u8) {
        self.up_with(n, |_| {});
    }

    /// Establish a session; `f` changes the neighbour's OPEN.
    fn up_with(&mut self, n: u8, f: impl FnOnce(&mut Open)) {
        self.up_in(n, 0, f)
    }

    fn up_in(&mut self, n: u8, inst: usize, f: impl FnOnce(&mut Open)) {
        self.run();
        let id = self.e.by_addr[&(inst, ip(n))];
        let (c, s) = self.started.get(&id).expect("session was not started").clone();
        let mine = crate::session::open_message(&c, &s);
        let mut o = Open {
            asn: match c.remote_as { RemoteAs::As(a) => a, _ => s.local_as },
            hold: 90,
            router_id: [10, 0, 0, n],
            as4: true,
            refresh: true,
            enhanced_refresh: true,
            families: mine.families.clone(),
            enhe: mine.enhe.clone(),
            ..Default::default()
        };
        f(&mut o);
        let o = Open::decode(&o.encode()).unwrap();
        let neg = negotiate(&Open::decode(&mine.encode()).unwrap(), &o);
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let queued = Arc::new(AtomicUsize::new(0));
        self.epoch += 1;
        self.e.handle(Event::Established {
            peer: id,
            epoch: self.epoch,
            neg: Box::new(neg.clone()),
            local: SocketAddr::new(ip(1), 179),
            remote: SocketAddr::new(ip(n), 30000),
            out: Outbox { tx, queued: queued.clone() },
        });
        let sim = Sim { id, neg, ebgp: s.ebgp, epoch: self.epoch, rx, queued, adj: BTreeMap::new(), eor: vec![], refresh: vec![], closed: None, log: vec![] };
        self.sims.insert(n, sim);
    }

    fn down(&mut self, n: u8, why: Down) {
        let s = self.sims.remove(&n).unwrap();
        self.e.handle(Event::Down { peer: s.id, epoch: s.epoch, why });
        self.run();
    }

    fn lost(&mut self, n: u8) {
        self.down(n, Down::Lost("test"));
    }

    fn feed(&mut self, n: u8, data: &[u8]) {
        let s = &self.sims[&n];
        let (c, sc) = &self.started[&s.id];
        let ctx = ParseCtx { as4: s.neg.as4, ebgp: sc.ebgp, confed: sc.confed, martian: sc.martian, discard: c.discard_attrs.clone(), withdraw: c.withdraw_attrs.clone() };
        let mut b = Batch::default();
        let mut o = 0;
        while o < data.len() {
            let l = u16::from_be_bytes([data[o + 16], data[o + 17]]) as usize;
            parse(&data[o..o + l], &ctx, &s.neg.families, &s.neg.addpath_rx, hash_of, &mut b).unwrap();
            o += l;
        }
        self.e.handle(Event::Updates { peer: s.id, epoch: s.epoch, batch: b, permit: None });
    }

    fn encode(&self, n: u8, f: Family, items: &[Nlri], a: Option<&Attrs>) -> Vec<u8> {
        let s = &self.sims[&n];
        let ap = s.neg.addpath_rx.contains(&f);
        let mut p = Packed::default();
        let w = |x: &Nlri, o: &mut Vec<u8>| {
            let raw = if let (Key::Raw(b), true) = (&x.key, f == Evpn) { Some(&b[..]) } else { None };
            nlri::encode(f, x.key.as_ref(), ap.then_some(x.path_id), x.label, raw, o)
        };
        match a {
            Some(a) => build_announce(a, f, EncodeCtx { as4: s.neg.as4, ibgp: !s.ebgp }, 4096, false, items, w, &mut p),
            None => build_withdraw(f, 4096, items, w, &mut p),
        }
        p.data
    }

    fn item(&self, s: &str) -> (Family, Nlri) {
        let (p, id) = s.split_once('#').unwrap_or((s, "0"));
        let p: Prefix = p.parse().unwrap();
        (if p.addr.is_ipv6() { V6Unicast } else { V4Unicast }, Nlri { key: p.key(), path_id: id.parse().unwrap(), label: 0 })
    }

    /// Neighbour `n` announces a prefix ("prefix" or "prefix#pathid").
    fn send(&mut self, n: u8, p: &str, a: &str) {
        let (f, i) = self.item(p);
        let a = attrs(n, self.sims[&n].ebgp, a);
        let d = self.encode(n, f, &[i], Some(&a));
        self.feed(n, &d);
        self.run();
    }

    fn withdraw(&mut self, n: u8, p: &str) {
        let (f, i) = self.item(p);
        let d = self.encode(n, f, &[i], None);
        self.feed(n, &d);
        self.run();
    }

    fn eor(&mut self, n: u8, f: Family) {
        self.feed(n, &end_of_rib(f));
        self.run();
    }

    /// Let the engine work and deliver its messages.
    fn run(&mut self) {
        for _ in 0..3 {
            self.e.settle(true);
        }
        while let Ok(c) = self.ctl.try_recv() {
            match c {
                Ctl::Start { peer, conf, sess, .. } => {
                    self.started.insert(peer, (*conf, *sess));
                }
                Ctl::Listen { .. } => {}
                Ctl::Stop { peer, .. } => {
                    self.started.remove(&peer);
                }
            }
        }
        for s in self.sims.values_mut() {
            while let Ok(o) = s.rx.try_recv() {
                let d = match o {
                    Out::Close(n) => {
                        s.closed = Some(n);
                        continue;
                    }
                    Out::Own(d) => d,
                    Out::Shared(p, patch) => {
                        let mut d = p.data.clone();
                        for &o in &p.nh_offsets {
                            d[o as usize..o as usize + patch.len()].copy_from_slice(&patch);
                        }
                        d
                    }
                };
                s.queued.fetch_sub(d.len(), Relaxed);
                s.receive(&d);
            }
        }
    }

    /// Attributes advertised to `n`, or "-".
    fn adv(&self, n: u8, p: &str) -> &str {
        self.sims[&n].adj.get(p).map_or("-", |s| s.as_str())
    }

    fn log(&mut self, n: u8) -> Vec<String> {
        std::mem::take(&mut self.sims.get_mut(&n).unwrap().log)
    }

    fn cmd(&mut self, c: &str) -> String {
        let o = self.e.command(c);
        self.run();
        o
    }

    /// Neighbour whose path is selected for a prefix ("local" or "-").
    fn best(&mut self, p: &str) -> String {
        let (f, i) = self.item(p);
        let Some(t) = self.e.insts[0].tabs[f as usize].as_ref() else { return "-".into() };
        match t.t.find(i.key.as_ref()).and_then(|d| t.t.best(d)) {
            None => "-".into(),
            Some(b) if b.peer == LOCAL => "local".into(),
            Some(b) => self.e.peer(b.peer).conf.addr.to_string().rsplit('.').next().unwrap().into(),
        }
    }

    /// Everything withdrawn and all sessions gone: nothing may be left over.
    fn finish(mut self) {
        let ids: Vec<u8> = self.sims.keys().copied().collect();
        for n in ids {
            if self.e.peers[self.sims[&n].id as usize].as_ref().is_some_and(|p| p.sess.is_some()) {
                self.down(n, Down::Received(Notification::cease(2, "")));
            }
        }
        let vrfs: Vec<_> = self.e.insts.iter().map(|i| (i.conf.asn, i.conf.vrf.clone())).collect();
        for (asn, v) in vrfs.into_iter().rev() {
            self.conf(&format!("no router bgp {asn}{}", v.map_or(String::new(), |v| format!(" vrf {v}"))));
        }
        self.e.tick();
        self.run();
        assert_eq!(self.e.store.len(), 0, "attribute sets leaked");
        for t in self.e.insts.iter().flat_map(|i| i.tabs.iter().flatten()) {
            assert_eq!(t.t.path_count(), 0);
            assert_eq!(t.t.len(), 0, "destinations leaked in {}", t.t.family.name());
        }
        assert!(self.e.nhs.list.iter().all(|n| n.refs == 0), "next hops leaked");
    }
}

impl Sim {
    fn receive(&mut self, d: &[u8]) {
        let max = if self.neg.ext_msg { wire::MAX_EXT_MSG } else { wire::MAX_MSG };
        let ctx = ParseCtx { as4: self.neg.as4, confed: true, ..Default::default() };
        let mut o = 0;
        while o < d.len() {
            let (l, t) = wire::parse_header(&d[o..o + 19], max).unwrap();
            let m = &d[o..o + l];
            o += l;
            if t == wire::MSG_ROUTE_REFRESH {
                self.refresh.push((Family::from_afi_safi(u16::from_be_bytes([m[19], m[20]]), m[22]).unwrap(), m[21]));
                continue;
            }
            let mut b = Batch::default();
            parse(m, &ctx, &self.neg.families, &self.neg.addpath_tx, |_| 0, &mut b).unwrap();
            assert_eq!(b.errors, 0, "{:?}", b.last_error);
            for r in b.runs {
                let name = |f: Family, x: &Nlri| {
                    let k = x.key.as_ref().display(f);
                    if self.neg.addpath_tx.contains(&f) { format!("{k}#{}", x.path_id) } else { k }
                };
                match r {
                    Run::Announce(f, a, _, r) => {
                        for x in &b.nlri[r.start as usize..r.end as usize] {
                            let mut a = (*a).clone();
                            a.label = x.label;
                            let k = name(f, x);
                            self.log.push(format!("+{k}"));
                            self.adj.insert(k, text(&a));
                        }
                    }
                    Run::Withdraw(f, r) => {
                        for x in &b.nlri[r.start as usize..r.end as usize] {
                            let k = name(f, x);
                            self.log.push(format!("-{k}"));
                            self.adj.remove(&k);
                        }
                    }
                    Run::EndOfRib(f) => self.eor.push(f),
                    Run::Refresh(..) => unreachable!(),
                }
            }
        }
    }
}
