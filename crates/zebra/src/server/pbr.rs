//! Policy routing: kernel rules that lead to tables of our own. The tables are
//! VRFs for the RIB, so their next hops are resolved and followed like all others.

use super::*;
use std::fmt::Write;

/// Priority of the rule for a sequence number, as in FRR: 300 for the first one, and for the
/// last one, 700, just before the kernel's rule for VRFs.
fn priority(seq: u32) -> u32 {
    299 + seq
}
/// Rules for packets marked by a filter come before all others.
pub(super) const MARK_RULE: u32 = 200;
/// The part of the packet mark that says where a filter has redirected to.
pub const MARK_MASK: u32 = 0x00ff_ffff;
pub const FIRST_MARK: u32 = 0x5f_0000;
const LAST_MARK: u32 = 0x5f_ffff;
pub const FIRST_TABLE: u32 = 10_000;

/// A rule as it is in the kernel.
// Another process can get it as it is: see `server::handover`.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(default)]
pub struct Rule {
    pub v6: bool,
    pub priority: u32,
    /// Empty: any.
    pub iif: String,
    pub src: Option<Prefix>,
    pub dst: Option<Prefix>,
    pub proto: u8,
    pub sport: Option<(u16, u16)>,
    pub dport: Option<(u16, u16)>,
    pub dscp: Option<u8>,
    /// Mark and mask.
    pub mark: Option<(u32, u32)>,
    pub table: u32,
}

/// Where a filter sends packets.
// Another process can get it as it is: see `server::handover`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub(super) enum Redirect {
    Vrf(u32),
    /// An address reachable in a VRF.
    To(u32, IpAddr),
}

/// What a table of ours is for.
// Another process can get it as it is: see `server::handover`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
enum Use {
    Sequence(String, u32),
    Group(String),
    Redirect(Redirect),
}

// Another process can get it as it is: see `server::handover`.
#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct Pbr {
    /// Pseudo VRF, table, and what is routed there.
    tables: BTreeMap<Use, (u32, u32, NextHopGroup, Option<rib::Resilient>)>,
    rules: BTreeSet<Rule>,
    failed: BTreeMap<Rule, String>,
    pub marks: BTreeMap<Redirect, u32>,
    /// For rules that need a filter, by map and sequence number.
    pub sequence_marks: BTreeMap<(String, u32), u32>,
    logged: bool,
    #[serde(skip)]
    no_marks: bool,
    next_mark: u32,
    /// Somebody touched the rules.
    pub check: bool,
    /// The kernel is still being told about tables; the rules for them follow.
    pub unfinished: bool,
    /// There may be rules and tables that are not needed any more.
    stale: bool,
    watching: bool,
}

fn have_ipv6() -> bool {
    std::path::Path::new("/proc/sys/net/ipv6").exists()
}

impl Server {
    fn hops(&self, v: &[Hop], backup: &[Hop]) -> NextHopGroup {
        let vrf = |n: &str| if n == "default" { Some(0) } else { self.net.by_name(n).filter(|l| l.is_vrf()).map(|l| l.index) };
        let one = |h: &Hop| {
            let ifindex = match &h.ifname {
                Some(i) => self.net.by_name(i)?.index,
                None => 0,
            };
            Some(NextHop {
                gateway: h.gateway, ifindex, vrf: Some(VrfId(vrf(h.vrf.as_deref().unwrap_or("default"))?)), weight: h.weight,
                encap: h.encap, onlink: h.onlink, blackhole: h.blackhole, ..NextHop::interface(0)
            })
        };
        let backup = backup.iter().filter_map(one).map(|n| NextHop { backup: true, ..n });
        NextHopGroup::new(v.iter().filter_map(one).chain(backup).collect(), true)
    }

    /// Has the rule a way for packets of this family?
    pub(super) fn pbr_usable(&self, k: &(String, u32), m: &PbrRule, v6: bool) -> bool {
        let of = |u: Use| self.pbr.tables.get(&u).is_some_and(|t| self.rib.owns(t.0, &any(v6)));
        match &m.set {
            Some(PbrSet::Nexthop(_)) => of(Use::Sequence(k.0.clone(), k.1)),
            Some(PbrSet::Group(g)) => of(Use::Group(g.clone())),
            // What is in the tables of VRFs cannot be told in general.
            Some(PbrSet::Vrf(_) | PbrSet::Unchanged) => true,
            None => false,
        }
    }

    /// `n` of them, or as many as there are. They were not in use lately either: a filter that
    /// is about to be replaced may still set them.
    fn free_marks(&mut self, n: usize) -> Vec<u32> {
        if n == 0 {
            return vec![];
        }
        let used: HashSet<u32> = self.pbr.marks.values().chain(self.pbr.sequence_marks.values()).chain(self.rules.old_marks()).copied().collect();
        let next = self.pbr.next_mark.clamp(FIRST_MARK, LAST_MARK);
        let free: Vec<u32> = (next..=LAST_MARK).chain(FIRST_MARK..next).filter(|m| !used.contains(m)).take(n).collect();
        if let Some(m) = free.last() {
            self.pbr.next_mark = m + 1;
        }
        if free.len() < n && !std::mem::replace(&mut self.pbr.no_marks, true) {
            crate::log!("policy routing: there are no more than {} destinations for packets that a filter chooses; {} are left out", LAST_MARK - FIRST_MARK + 1, n - free.len());
        }
        free
    }

    /// The VRFs that stand for tables of policy routing.
    pub(super) fn pbr_vrfs(&self) -> Vec<u32> {
        self.pbr.tables.values().map(|t| t.0).collect()
    }

    /// Resilient groups, if the kernel has them.
    fn resilience(&mut self, g: Option<rib::Resilient>) -> Option<rib::Resilient> {
        let g = g?;
        let there = net::has_resilient_groups(&mut self.ctl);
        let need = if there { "next hop objects (`zebra nexthop kernel enable`)" } else { "Linux 5.13 or later" };
        if !(there && self.uses_objects()) && !std::mem::replace(&mut self.pbr.logged, true) {
            crate::log!("nexthop-group: resilient groups need {need}; flows can move to other next hops when a group changes");
        }
        there.then_some(g)
    }

    /// Bring rules and tables in line with configuration, interfaces and filters.
    pub(super) fn sync_pbr(&mut self) {
        let redirects = self.redirects();
        if self.conf.pbr_maps.is_empty() && redirects.is_empty() && self.pbr.tables.is_empty() && self.pbr.rules.is_empty() {
            return;
        }
        if !self.pbr.watching {
            self.pbr.watching = true;
            for g in [nl::RTNLGRP_IPV4_RULE, nl::RTNLGRP_IPV6_RULE] {
                let _ = self.mon.join(g);
            }
        }
        self.pbr.marks.retain(|r, _| redirects.contains(r));
        let new: Vec<Redirect> = redirects.iter().filter(|r| !self.pbr.marks.contains_key(r)).copied().collect();
        let marks = self.free_marks(new.len());
        self.pbr.marks.extend(new.into_iter().zip(marks));
        let maps = &self.conf.pbr_maps;
        self.pbr.sequence_marks.retain(|k, _| maps.get(k).is_some_and(|m| m.needs_filter()));
        let new: Vec<(String, u32)> = maps.iter().filter(|m| m.1.needs_filter() && !self.pbr.sequence_marks.contains_key(m.0)).map(|m| m.0.clone()).collect();
        let marks = self.free_marks(new.len());
        self.pbr.sequence_marks.extend(new.into_iter().zip(marks));

        // Tables. Those in use, and by where the search for a free one begins, where to go on.
        let mut used: Option<HashSet<u32>> = None;
        let mut next: BTreeMap<u32, u32> = BTreeMap::new();
        for (k, nhs) in self.wanted_tables() {
            let old = self.pbr.tables.get(&k).cloned();
            let resilient = if let Use::Group(g) = &k { self.conf.nexthop_groups.get(g).and_then(|g| g.resilient) } else { None };
            if old.as_ref().is_some_and(|o| o.2 == nhs && o.3 == resilient) {
                continue;
            }
            let range = self.conf.table_range.filter(|_| matches!(k, Use::Redirect(_)));
            let first = range.map(|r| r.0).or(self.conf.pbr_table).unwrap_or(FIRST_TABLE);
            let (vrf, table) = old.map_or_else(|| {
                let used = used.get_or_insert_with(|| {
                    self.pbr.tables.values().map(|t| t.1).chain(self.net.links.values().filter(|l| l.is_vrf()).map(|l| l.table)).chain(self.rib.extra_tables()).chain(self.rules.old_tables()).collect()
                });
                let next = next.entry(first).or_insert(first);
                let table = (*next..).find(|t| !used.contains(t)).expect("a free table");
                used.insert(table);
                *next = table + 1;
                if range.is_some_and(|r| table > r.1) {
                    crate::log!("ip table range: all tables are in use; continuing with {table}");
                }
                let vrf = rib::INTERNAL | table;
                self.rib.add_vrf(vrf, table);
                (vrf, table)
            }, |o| (o.0, o.1));
            let r = self.resilience(resilient);
            self.rib.set_resilient(vrf, r);
            for v6 in [false, true] {
                // A gateway of the other family would need rules that nobody has asked for.
                let fits: Vec<NextHop> = nhs.nexthops().iter().filter(|n| n.gateway.is_none_or(|g| g.is_ipv6() == v6)).copied().collect();
                let a = RouteAttrs::new(NextHopGroup::new(fits, true), 1);
                let there = !a.group.nexthops().is_empty() && (!v6 || have_ipv6());
                self.rib.set(vrf, any(v6), Proto::Static, if there { Ok(&a) } else { Err(1) });
            }
            self.pbr.tables.insert(k, (vrf, table, nhs, resilient));
            self.pbr.unfinished = true;
        }
        if !self.pbr.unfinished {
            self.add_rules();
        }
    }

    fn wanted_tables(&self) -> BTreeMap<Use, NextHopGroup> {
        let mut want: BTreeMap<Use, NextHopGroup> = BTreeMap::new();
        for ((map, seq), m) in &self.conf.pbr_maps {
            match &m.set {
                Some(PbrSet::Nexthop(h)) => drop(want.insert(Use::Sequence(map.clone(), *seq), self.hops(std::slice::from_ref(h), &[]))),
                Some(PbrSet::Group(g)) => {
                    let of = |g: &String| self.conf.nexthop_groups.get(g);
                    let backup = of(g).and_then(|v| of(v.backup.as_ref()?));
                    let hops = |g: Option<&HopGroup>| g.map_or(vec![], |g| g.hops.clone());
                    want.insert(Use::Group(g.clone()), self.hops(&hops(of(g)), &hops(backup)));
                }
                _ => {}
            }
        }
        for r in self.redirects() {
            if let Redirect::To(vrf, a) = r {
                let n = NextHop { vrf: Some(VrfId(vrf)), ..NextHop::gateway(a) };
                want.insert(Use::Redirect(r), NextHopGroup::new(vec![n], true));
            }
        }
        want
    }

    /// Go on with a change of the rules when the kernel has what they lead to. Each step
    /// waits for the one before, so that packets meet either the old rules or the new ones:
    /// tables, rules that lead to them, filters, and last the removal of what was before.
    pub(super) fn settle_pbr(&mut self) {
        if self.pbr.unfinished && self.in_flight == 0 && !self.rib.queued_in(self.pbr_vrfs()) {
            self.pbr.unfinished = false;
            self.add_rules();
        }
    }

    /// The last step. True if there was something to do.
    pub(super) fn finish_pbr(&mut self) -> bool {
        if !self.pbr.stale || self.pbr.unfinished || self.filters_dirty || self.filters.pending() {
            return false;
        }
        self.pbr.stale = false;
        self.remove_old_rules();
        true
    }

    fn add_rules(&mut self) {
        self.filters_dirty |= !self.pbr.sequence_marks.is_empty() || !self.pbr.tables.is_empty();
        let rules = self.wanted_rules();
        if std::mem::take(&mut self.pbr.check) {
            self.pbr.rules = net::dump_rules(&mut self.ctl).into_iter().collect();
        }
        self.pbr.stale = true;
        self.pbr.failed.retain(|r, _| rules.contains(r));
        for r in rules {
            if self.pbr.rules.contains(&r) || self.pbr.failed.contains_key(&r) {
                continue;
            }
            self.debug("pbr", || format!("new rule {} from {} to table {}", r.priority, r.iif, r.table));
            match net::rule(&mut self.ctl, true, &r) {
                Err(e) if e.errno != libc::EEXIST => {
                    crate::log!("policy routing rule {}: {e}", r.priority);
                    self.pbr.failed.insert(r, e.to_string());
                }
                _ => drop(self.pbr.rules.insert(r)),
            }
        }
    }

    fn remove_old_rules(&mut self) {
        let rules = self.wanted_rules();
        let old: Vec<Rule> = self.pbr.rules.iter().filter(|r| !rules.contains(r) && !self.rules.needs(r)).cloned().collect();
        for r in old {
            self.pbr.rules.remove(&r);
            let _ = net::rule(&mut self.ctl, false, &r);
        }
        let want = self.wanted_tables();
        let gone: Vec<Use> = self.pbr.tables.keys().filter(|k| !want.contains_key(k)).cloned().collect();
        for k in gone {
            if let Some((vrf, ..)) = self.pbr.tables.remove(&k) {
                for v6 in [false, true] {
                    self.rib.set(vrf, any(v6), Proto::Static, Err(1));
                }
                self.rib.remove_vrf(vrf);
            }
        }
    }

    fn wanted_rules(&self) -> BTreeSet<Rule> {
        let mut rules = BTreeSet::new();
        let table_of_vrf = |i: u32| if i == 0 { Some(libc::RT_TABLE_MAIN as u32) } else { self.net.links.get(&i).filter(|l| l.is_vrf()).map(|l| l.table) };
        let families = if have_ipv6() { &[false, true][..] } else { &[false] };
        for (ifname, map) in self.conf.ifs.iter().filter_map(|(n, c)| Some((n, c.pbr_policy.as_ref()?))) {
            let Some(l) = self.net.by_name(ifname) else { continue };
            for ((_, seq), m) in self.conf.pbr_maps.range((map.clone(), 0)..).take_while(|m| m.0 .0 == *map) {
                let table = match &m.set {
                    Some(PbrSet::Nexthop(_)) => self.pbr.tables.get(&Use::Sequence(map.clone(), *seq)).map(|t| t.1),
                    Some(PbrSet::Group(g)) => self.pbr.tables.get(&Use::Group(g.clone())).map(|t| t.1),
                    Some(PbrSet::Vrf(v)) if v == "default" => Some(libc::RT_TABLE_MAIN as u32),
                    Some(PbrSet::Vrf(v)) => self.net.by_name(v).filter(|l| l.is_vrf()).map(|l| l.table),
                    Some(PbrSet::Unchanged) => table_of_vrf(self.net.vrf_of(l)),
                    None => None,
                };
                let Some(table) = table else { continue };
                if let Some(mark) = self.pbr.sequence_marks.get(&(map.clone(), *seq)) {
                    // The filter has looked at all the rest.
                    for v6 in families.iter().filter(|v6| m.fits(**v6)) {
                        rules.insert(Rule { v6: *v6, priority: priority(*seq), iif: ifname.clone(), mark: Some((*mark, MARK_MASK)), table, ..Default::default() });
                    }
                    continue;
                }
                for v6 in families.iter().filter(|v6| m.fits(**v6)) {
                    rules.insert(Rule {
                        v6: *v6, priority: priority(*seq), iif: ifname.clone(), src: m.src, dst: m.dst, proto: m.proto.unwrap_or(0),
                        sport: m.sport.map(|p| (p, p)), dport: m.dport.map(|p| (p, p)), dscp: m.dscp, mark: m.mark.map(|m| (m, u32::MAX)), table,
                    });
                }
            }
        }
        for (r, mark) in &self.pbr.marks {
            let (table, only) = match r {
                Redirect::Vrf(v) => (table_of_vrf(*v), None),
                Redirect::To(_, a) => (self.pbr.tables.get(&Use::Redirect(*r)).map(|t| t.1), Some(a.is_ipv6())),
            };
            let Some(table) = table else { continue };
            for v6 in families.iter().filter(|v| only.is_none_or(|o| o == **v)) {
                rules.insert(Rule { v6: *v6, priority: MARK_RULE, mark: Some((*mark, MARK_MASK)), table, ..Default::default() });
            }
        }
        rules
    }

    /// Remove rules of a previous run (`all`: ours as well).
    pub(super) fn sweep_rules(&mut self, all: bool) {
        for r in net::dump_rules(&mut self.ctl) {
            if all || !self.pbr.rules.contains(&r) && !self.rules.needs(&r) {
                let _ = net::rule(&mut self.ctl, false, &r);
            }
        }
    }

    /// `pbr-map NAME seq N ...`
    pub(super) fn configure_pbr(&mut self, name: &str, seq: &str, on: bool, w: &[&str]) -> Result<(), CmdError> {
        let seq: u32 = seq.parse().ok().filter(|s| (1..=700).contains(s)).ok_or("the sequence number must be 1 to 700")?;
        let key = (name.to_string(), seq);
        if !on && w.is_empty() {
            self.conf.pbr_maps.remove(&key).ok_or(CmdError::Absent("no such rule"))?;
            return Ok(());
        }
        let mut m = self.conf.pbr_maps.get(&key).cloned().unwrap_or_default();
        let ecn = |e: &str| e.parse::<u8>().ok().filter(|e| *e < 4).ok_or(format!("invalid ECN '{e}'"));
        let address = |a: &str| a.parse::<IpAddr>().map_err(|_| format!("invalid address '{a}'"));
        let port = |p: &str| p.parse::<u16>().ok().filter(|p| *p != 0).ok_or(format!("invalid port '{p}'"));
        match (on, w) {
            (true, []) => {}
            (true, ["match", "src-ip", p]) => m.src = Some(p.parse()?),
            (true, ["match", "dst-ip", p]) => m.dst = Some(p.parse()?),
            (true, ["match", "ip-protocol", p]) => m.proto = Some(parse_protocol(p)?),
            (true, ["match", "src-port", p]) => m.sport = Some(port(p)?),
            (true, ["match", "dst-port", p]) => m.dport = Some(port(p)?),
            (true, ["match", "mark", x]) => m.mark = Some(x.parse().map_err(|_| "invalid mark")?),
            (true, ["match", "dscp", d]) => m.dscp = Some(parse_dscp(d)?),
            (true, ["match", "ecn", e]) => m.ecn = Some(ecn(e)?),
            (true, ["set", "src-ip", a]) => m.rewrite.src = Some(address(a)?),
            (true, ["set", "dst-ip", a]) => m.rewrite.dst = Some(address(a)?),
            (true, ["set", "src-port", p]) => m.rewrite.sport = Some(port(p)?),
            (true, ["set", "dst-port", p]) => m.rewrite.dport = Some(port(p)?),
            (true, ["set", "dscp", d]) => m.rewrite.dscp = Some(parse_dscp(d)?),
            (true, ["set", "ecn", e]) => m.rewrite.ecn = Some(ecn(e)?),
            (false, ["set", what @ ("src-ip" | "dst-ip" | "src-port" | "dst-port" | "dscp" | "ecn"), ..]) => match *what {
                "src-ip" => m.rewrite.src = None,
                "dst-ip" => m.rewrite.dst = None,
                "src-port" => m.rewrite.sport = None,
                "dst-port" => m.rewrite.dport = None,
                "dscp" => m.rewrite.dscp = None,
                _ => m.rewrite.ecn = None,
            },
            (false, ["match", what, ..]) => match *what {
                "src-ip" => m.src = None,
                "dst-ip" => m.dst = None,
                "ip-protocol" => m.proto = None,
                "src-port" => m.sport = None,
                "dst-port" => m.dport = None,
                "mark" => m.mark = None,
                "dscp" => m.dscp = None,
                "ecn" => m.ecn = None,
                _ => return Err(CmdError::Unknown),
            },
            (true, ["set", "nexthop-group", g]) => m.set = Some(PbrSet::Group(g.to_string())),
            (true, ["set", "nexthop", h @ ..]) => m.set = Some(PbrSet::Nexthop(Hop::parse(h)?)),
            (true, ["set", "vrf", "unchanged"]) => m.set = Some(PbrSet::Unchanged),
            (true, ["set", "vrf", v]) => m.set = Some(PbrSet::Vrf(check_name(v)?)),
            (false, ["set", "nexthop-group" | "nexthop" | "vrf", ..]) => m.set = None,
            (true, ["match", "vlan" | "pcp", _]) => {
                return Err("Linux takes the VLAN tag off before it routes; give the policy to the interface of the VLAN instead".into())
            }
            _ => return Err(CmdError::Unknown),
        }
        if !m.fits(false) && !m.fits(true) {
            return Err("source and destination are of different address families".into());
        }
        self.conf.pbr_maps.insert(key, m);
        self.pbr.failed.clear();
        Ok(())
    }

    pub(super) fn configure_nexthop_group(&mut self, name: &str, on: bool, w: &[&str]) -> Result<(), CmdError> {
        match (on, w) {
            (true, []) => drop(self.conf.nexthop_groups.entry(name.into()).or_default()),
            (false, []) => {
                self.conf.nexthop_groups.remove(name).ok_or(CmdError::Absent("no such group"))?;
            }
            (true, ["backup-group", b]) => self.conf.nexthop_groups.entry(name.into()).or_default().backup = Some(b.to_string()),
            (true, ["resilient", "buckets", b, "idle-timer", i, "unbalanced-timer", u]) => {
                let timer = |t: &str| t.parse::<u32>().ok().filter(|t| *t != 0).ok_or(format!("invalid time '{t}'"));
                let buckets = b.parse::<u16>().ok().filter(|b| (1..=256).contains(b)).ok_or("the number of buckets must be 1 to 256")?;
                let r = rib::Resilient { buckets, idle: timer(i)?, unbalanced: timer(u)? };
                self.conf.nexthop_groups.entry(name.into()).or_default().resilient = Some(r);
            }
            (false, [what @ ("backup-group" | "resilient"), ..]) => {
                let g = self.conf.nexthop_groups.get_mut(name).ok_or(CmdError::Absent("no such group"))?;
                if *what == "resilient" { g.resilient = None } else { g.backup = None }
            }
            (_, ["nexthop", h @ ..]) => {
                let h = Hop::parse(h)?;
                let g = &mut self.conf.nexthop_groups.entry(name.into()).or_default().hops;
                let same = |o: &Hop| (o.gateway, &o.ifname, &o.vrf, o.blackhole) == (h.gateway, &h.ifname, &h.vrf, h.blackhole);
                let n = g.len();
                g.retain(|o| !same(o));
                if on {
                    g.push(h);
                } else if g.len() == n {
                    return Err(CmdError::Absent("no such next hop"));
                }
            }
            _ => return Err(CmdError::Unknown),
        }
        Ok(())
    }

    /// Tables of next hops, by the names that FRR has for them.
    fn groups_shown(&self, only: Option<&str>) -> Vec<ShownGroup> {
        let valid = |h: &Hop| match self.hops(std::slice::from_ref(h), &[]).nexthops() {
            [NextHop { blackhole: true, .. }] => true,
            [n] => match n.gateway {
                Some(a) if n.ifindex == 0 => !self.rib.reach(n.vrf.map_or(0, |v| v.0), a).is_empty(),
                _ => self.net.links.get(&n.ifindex).is_some_and(|l| l.up()),
            },
            _ => false,
        };
        let shown = |h: &Hop| (h.to_string(), valid(h));
        self.pbr.tables.iter().filter_map(|(u, (vrf, table, g, _))| {
            let (name, hops) = match u {
                Use::Group(g) => (g.clone(), self.conf.nexthop_groups.get(g).map_or(vec![], |g| g.hops.iter().map(shown).collect())),
                Use::Sequence(m, q) => {
                    let set = self.conf.pbr_maps.get(&(m.clone(), *q)).and_then(|r| r.set.as_ref());
                    (format!("{m}{q}"), set.map_or(vec![], |s| if let PbrSet::Nexthop(h) = s { vec![shown(h)] } else { vec![] }))
                }
                Use::Redirect(Redirect::To(v, a)) => (format!("to {a}"), vec![(a.to_string(), !self.rib.reach(*v, *a).is_empty())]),
                Use::Redirect(Redirect::Vrf(_)) => return None,
            };
            let ok = [false, true].iter().any(|v6| self.rib.owns(*vrf, &any(*v6)));
            Some(ShownGroup { name, table: *table, ok, usable: !g.nexthops().is_empty(), hops })
        }).filter(|g| only.is_none_or(|n| n == g.name)).collect()
    }

    /// Where a rule sends packets, if it is to a table of next hops.
    fn group_of(&self, map: &str, seq: u32, r: &PbrRule) -> Option<ShownGroup> {
        let name = match r.set.as_ref()? {
            PbrSet::Group(g) => g.clone(),
            PbrSet::Nexthop(_) => format!("{map}{seq}"),
            _ => return None,
        };
        self.groups_shown(Some(&name)).pop()
    }

    /// The interfaces with a rule, and what was refused.
    fn rule_state(&self, map: &str, seq: u32) -> (BTreeSet<&str>, Vec<String>) {
        let at = priority(seq);
        let uses = |i: &str| self.conf.ifs.get(i).is_some_and(|c| c.pbr_policy.as_deref() == Some(map));
        let users = self.pbr.rules.iter().filter(|r| r.priority == at && uses(&r.iif)).map(|r| r.iif.as_str()).collect();
        (users, self.pbr.failed.iter().filter(|r| r.0.priority == at && uses(&r.0.iif)).map(|r| r.1.to_string()).collect())
    }

    /// Why a rule is in force, or why not.
    fn reason(&self, map: &str, seq: u32, r: &PbrRule) -> &'static str {
        let used = self.conf.ifs.values().any(|c| c.pbr_policy.as_deref() == Some(map));
        match &r.set {
            None => "Nothing to set",
            Some(PbrSet::Group(g)) if !self.conf.nexthop_groups.contains_key(g) => "The next hop group does not exist",
            Some(PbrSet::Vrf(v)) if v != "default" && self.net.by_name(v).is_none_or(|l| !l.is_vrf()) => "The VRF does not exist",
            _ if !used => "No interface uses the map",
            _ if self.group_of(map, seq, r).is_some_and(|g| !g.ok) => "No usable next hop",
            _ if !self.rule_state(map, seq).1.is_empty() => "Refused by the kernel",
            _ => "Valid",
        }
    }

    pub(super) fn show_pbr(&self, w: &[&str]) -> Result<String, CmdError> {
        let mut s = String::new();
        match w {
            ["map", name @ ..] => {
                let (name, detail) = names(name);
                for ((n, seq), m) in self.conf.pbr_maps.iter().filter(|m| name.is_none_or(|n| *n == m.0 .0)) {
                    let _ = writeln!(s, "pbr-map {n} seq {seq} rule {}", priority(*seq));
                    s += &m.render();
                    let (users, refused) = self.rule_state(n, *seq);
                    let _ = writeln!(s, " installed for: {}", if users.is_empty() { "-".into() } else { users.into_iter().collect::<Vec<_>>().join(" ") });
                    let why = self.reason(n, *seq, m);
                    if why != "Valid" {
                        let _ = writeln!(s, " reason: {why}");
                    }
                    if let Some(g) = self.group_of(n, *seq, m) {
                        let _ = writeln!(s, " table: {}, {}", g.table, if g.ok { "installed" } else { "no usable next hop" });
                        if detail {
                            g.hops.iter().for_each(|(h, ok)| s += &format!("  nexthop {h}{}\n", if *ok { "" } else { " unreachable" }));
                        }
                    }
                    if let Some(m) = self.pbr.sequence_marks.get(&(n.clone(), *seq)).filter(|_| detail) {
                        let _ = writeln!(s, " packets are selected by a filter, with mark {m:#x}");
                    }
                    refused.iter().for_each(|e| s += &format!(" refused: {e}\n"));
                }
            }
            ["interface", name @ ..] => {
                for (n, p) in self.conf.ifs.iter().filter_map(|(n, c)| Some((n, c.pbr_policy.as_ref()?))).filter(|x| name.first().is_none_or(|n| n == x.0)) {
                    let known = self.conf.pbr_maps.keys().any(|k| k.0 == *p);
                    let index = self.net.by_name(n).map_or(String::new(), |l| format!("({})", l.index));
                    let _ = writeln!(s, "{n}{index} with pbr-policy {p}{}", if known { "" } else { " (map does not exist)" });
                }
            }
            ["nexthop-groups", one @ ..] => {
                for g in self.groups_shown(one.first().copied()) {
                    let _ = writeln!(s, "{} table {} {}", g.name, g.table, if g.ok { "installed" } else { "no usable next hop" });
                    g.hops.iter().for_each(|(h, ok)| s += &format!("  nexthop {h}{}\n", if *ok { "" } else { " unreachable" }));
                }
            }
            ["rule"] => {
                let _ = writeln!(s, "{:<10}{:<6}{:<16}{:<8}Match", "Priority", "IP", "Interface", "Table");
                for r in &self.pbr.rules {
                    let port = |p: Option<(u16, u16)>| p.map(|(a, b)| if a == b { a.to_string() } else { format!("{a}-{b}") });
                    let m = [
                        ("src", r.src.map(|p| p.to_string())), ("dst", r.dst.map(|p| p.to_string())), ("protocol", (r.proto != 0).then(|| r.proto.to_string())),
                        ("src-port", port(r.sport)), ("dst-port", port(r.dport)), ("dscp", r.dscp.map(|d| d.to_string())), ("mark", r.mark.map(|(m, k)| format!("{m:#x}/{k:#x}"))),
                    ];
                    let m: Vec<String> = m.into_iter().filter_map(|(n, v)| Some(format!("{n} {}", v?))).collect();
                    let _ = writeln!(s, "{:<10}{:<6}{:<16}{:<8}{}", r.priority, if r.v6 { "IPv6" } else { "IPv4" }, if r.iif.is_empty() { "any" } else { &r.iif }, r.table, if m.is_empty() { "any".into() } else { m.join(" ") });
                }
            }
            ["ipset" | "iptable", ..] => s += "Not used: packets that rules cannot select go through filters of nftables, see 'nft list ruleset'\n",
            [] => {
                for part in ["map", "interface", "nexthop-groups"] {
                    s += &self.show_pbr(&[part])?;
                }
            }
            _ => return Err("expected: show pbr (map [NAME] [detail] | interface | nexthop-groups | rule)".into()),
        }
        Ok(s)
    }
}

struct ShownGroup {
    name: String,
    table: u32,
    /// There is a route in the table.
    ok: bool,
    usable: bool,
    /// And whether they can be used.
    hops: Vec<(String, bool)>,
}

/// `[NAME] [detail]`
fn names<'a>(w: &[&'a str]) -> (Option<&'a str>, bool) {
    match w {
        ["detail"] => (None, true),
        [n, "detail"] => (Some(n), true),
        w => (w.first().copied(), false),
    }
}

impl Server {
    fn json_rule(&self, map: &str, seq: u32, m: &PbrRule) -> Json {
        let (users, refused) = self.rule_state(map, seq);
        let rules: Vec<Json> = m.render().lines().map(|l| l.trim().into()).collect();
        let mut j = json!({
            "sequenceNumber": seq, "ruleNumber": priority(seq), "vrfUnchanged": m.set == Some(PbrSet::Unchanged), "installed": !users.is_empty(),
            "installedReason": self.reason(map, seq, m), "interfaces": users, "refused": refused,
        });
        if let Some(PbrSet::Vrf(v)) = &m.set {
            j["vrfName"] = json!(v);
        }
        if let Some(g) = self.group_of(map, seq, m) {
            j["nexthopGroup"] = json!({ "tableId": g.table, "name": g.name, "installed": g.ok, "nexthops": g.hops.iter().map(|h| &h.0).collect::<Vec<_>>() });
        }
        let r = &m.rewrite;
        let numbers = [
            ("matchIpProtocol", m.proto.map(u32::from)), ("matchSrcPort", m.sport.map(u32::from)), ("matchDstPort", m.dport.map(u32::from)), ("matchDscp", m.dscp.map(u32::from)),
            ("matchEcn", m.ecn.map(u32::from)), ("matchMark", m.mark), ("actionSetSrcPort", r.sport.map(u32::from)), ("actionSetDstPort", r.dport.map(u32::from)),
            ("actionSetDscp", r.dscp.map(u32::from)), ("actionSetEcn", r.ecn.map(u32::from)),
        ];
        let texts = [
            ("matchSrc", m.src.map(|p| p.to_string())), ("matchDst", m.dst.map(|p| p.to_string())),
            ("actionSetSrcIpAddr", r.src.map(|a| a.to_string())), ("actionSetDstIpAddr", r.dst.map(|a| a.to_string())),
        ];
        numbers.into_iter().filter_map(|(k, v)| Some((k, json!(v?)))).chain(texts.into_iter().filter_map(|(k, v)| Some((k, json!(v?))))).for_each(|(k, v)| j[k] = v);
        j["rules"] = json!(rules);
        j
    }

    pub(super) fn json_pbr(&self, w: &[&str]) -> Result<Json, CmdError> {
        Ok(match w {
            ["map", name @ ..] => {
                let (name, _) = names(name);
                let mut all: BTreeMap<&str, Vec<Json>> = BTreeMap::new();
                for ((n, seq), m) in self.conf.pbr_maps.iter().filter(|m| name.is_none_or(|n| *n == m.0 .0)) {
                    all.entry(n).or_default().push(self.json_rule(n, *seq, m));
                }
                all.into_iter().map(|(n, p)| json!({ "name": n, "valid": p.iter().any(|p| p["installedReason"] == "Valid" || p["installed"] == true), "policies": p })).collect()
            }
            ["interface", name @ ..] => Json::Array(self.conf.ifs.iter().filter(|x| name.first().is_none_or(|n| n == x.0)).filter_map(|(n, c)| {
                let p = c.pbr_policy.as_ref()?;
                let mut j = json!({ "name": n.as_str(), "policy": p.as_str(), "valid": self.conf.pbr_maps.keys().any(|k| k.0 == *p) });
                if let Some(l) = self.net.by_name(n) {
                    j["index"] = json!(l.index);
                }
                Some(j)
            }).collect()),
            ["nexthop-groups", one @ ..] => self.groups_shown(one.first().copied()).into_iter().map(|g| {
                json!({ "id": g.table, "name": g.name, "valid": g.usable, "installed": g.ok, "nexthops": g.hops.iter().map(|(h, ok)| json!({ "nexthop": h, "valid": ok })).collect::<Vec<_>>() })
            }).collect(),
            _ => return Err("expected: show pbr (map [NAME] | interface | nexthop-groups) json".into()),
        })
    }
}

fn any(v6: bool) -> Prefix {
    if v6 { Prefix::v6(0, 0) } else { Prefix::v4(0, 0) }
}
