//! Policy routing: kernel rules that lead to tables of our own. The tables are
//! VRFs for the RIB, so their next hops are resolved and followed like all others.

use super::*;
use std::fmt::Write;

/// Priority of the rule for sequence number 0, as in FRR.
const FIRST_RULE: u32 = 300;
/// Rules for packets marked by a filter come before all others.
const MARK_RULE: u32 = 200;
/// The part of the packet mark that says where a filter has redirected to.
pub const MARK_MASK: u32 = 0x00ff_ffff;
const FIRST_MARK: u32 = 0x5f_0000;
pub const FIRST_TABLE: u32 = 10_000;

/// A rule as it is in the kernel.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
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
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) enum Redirect {
    Vrf(u32),
    /// An address reachable in a VRF.
    To(u32, IpAddr),
}

/// What a table of ours is for.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Use {
    Sequence(String, u32),
    Group(String),
    Redirect(Redirect),
}

#[derive(Default)]
pub(super) struct Pbr {
    /// Pseudo VRF, table, and what is routed there.
    tables: BTreeMap<Use, (u32, u32, NextHopGroup)>,
    rules: BTreeSet<Rule>,
    failed: BTreeMap<Rule, String>,
    pub marks: BTreeMap<Redirect, u32>,
    /// Somebody touched the rules.
    pub check: bool,
    watching: bool,
}

fn have_ipv6() -> bool {
    std::path::Path::new("/proc/sys/net/ipv6").exists()
}

impl Server {
    fn hops(&self, v: &[Hop]) -> NextHopGroup {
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
        NextHopGroup::new(v.iter().filter_map(one).collect(), true)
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
        for r in &redirects {
            let free = (FIRST_MARK..).find(|m| !self.pbr.marks.values().any(|o| o == m)).expect("a free mark");
            self.pbr.marks.entry(*r).or_insert(free);
        }

        // Tables.
        let mut want: BTreeMap<Use, NextHopGroup> = BTreeMap::new();
        for ((map, seq), m) in &self.conf.pbr_maps {
            match &m.set {
                Some(PbrSet::Nexthop(h)) => drop(want.insert(Use::Sequence(map.clone(), *seq), self.hops(std::slice::from_ref(h)))),
                Some(PbrSet::Group(g)) => {
                    let hops = self.conf.nexthop_groups.get(g).map_or(&[][..], |v| v);
                    want.insert(Use::Group(g.clone()), self.hops(hops));
                }
                _ => {}
            }
        }
        for r in &redirects {
            if let Redirect::To(vrf, a) = r {
                let n = NextHop { vrf: Some(VrfId(*vrf)), ..NextHop::gateway(*a) };
                want.insert(Use::Redirect(*r), NextHopGroup::new(vec![n], true));
            }
        }
        let gone: Vec<Use> = self.pbr.tables.keys().filter(|k| !want.contains_key(k)).cloned().collect();
        for k in gone {
            if let Some((vrf, ..)) = self.pbr.tables.remove(&k) {
                for v6 in [false, true] {
                    self.rib.set(vrf, any(v6), Proto::Static, Err(1));
                }
                self.rib.remove_vrf(vrf);
            }
        }
        for (k, nhs) in want {
            let old = self.pbr.tables.get(&k).cloned();
            if old.as_ref().is_some_and(|o| o.2 == nhs) {
                continue;
            }
            let (vrf, table) = old.map_or_else(|| {
                let used: HashSet<u32> = self.pbr.tables.values().map(|t| t.1).chain(self.net.links.values().filter(|l| l.is_vrf()).map(|l| l.table)).chain(self.rib.extra_tables()).collect();
                let table = (self.conf.pbr_table.unwrap_or(FIRST_TABLE)..).find(|t| !used.contains(t)).expect("a free table");
                let vrf = rib::INTERNAL | table;
                self.rib.add_vrf(vrf, table);
                (vrf, table)
            }, |o| (o.0, o.1));
            for v6 in [false, true] {
                // A gateway of the other family would need rules that nobody has asked for.
                let fits: Vec<NextHop> = nhs.nexthops().iter().filter(|n| n.gateway.is_none_or(|g| g.is_ipv6() == v6)).copied().collect();
                let a = RouteAttrs::new(NextHopGroup::new(fits, true), 1);
                let there = !a.group.nexthops().is_empty() && (!v6 || have_ipv6());
                self.rib.set(vrf, any(v6), Proto::Static, if there { Ok(&a) } else { Err(1) });
            }
            self.pbr.tables.insert(k, (vrf, table, nhs));
        }

        // Rules.
        let rules = self.wanted_rules();
        if std::mem::take(&mut self.pbr.check) {
            self.pbr.rules = self.kernel_rules().into_iter().collect();
        }
        let old: Vec<Rule> = self.pbr.rules.iter().filter(|r| !rules.contains(r)).cloned().collect();
        for r in old {
            self.pbr.rules.remove(&r);
            let _ = net::rule(&mut self.ctl, false, &r);
        }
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
                for v6 in families.iter().filter(|v6| m.src.iter().chain(&m.dst).all(|p| p.is_ipv6() == **v6)) {
                    rules.insert(Rule {
                        v6: *v6, priority: FIRST_RULE + seq, iif: ifname.clone(), src: m.src, dst: m.dst, proto: m.proto.unwrap_or(0),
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

    fn kernel_rules(&mut self) -> Vec<Rule> {
        let mut v = vec![];
        for f in [libc::AF_INET, libc::AF_INET6] {
            let _ = self.ctl.dump(libc::RTM_GETRULE, &[f as u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], |_| {}, |m| v.extend(net::parse_rule(m.body)));
        }
        v
    }

    /// Remove rules of a previous run (`all`: ours as well).
    pub(super) fn sweep_rules(&mut self, all: bool) {
        for r in self.kernel_rules() {
            if all || !self.pbr.rules.contains(&r) {
                let _ = net::rule(&mut self.ctl, false, &r);
            }
        }
    }

    /// `pbr-map NAME seq N ...`
    pub(super) fn configure_pbr(&mut self, name: &str, seq: &str, on: bool, w: &[&str]) -> Result<(), CmdError> {
        let seq: u32 = seq.parse().ok().filter(|s| (1..=700).contains(s)).ok_or("the sequence number must be 1 to 700")?;
        let key = (name.to_string(), seq);
        if !on && w.is_empty() {
            self.conf.pbr_maps.remove(&key).ok_or("no such rule")?;
            return Ok(());
        }
        let mut m = self.conf.pbr_maps.get(&key).cloned().unwrap_or_default();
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
            (false, ["match", what, ..]) => match *what {
                "src-ip" => m.src = None,
                "dst-ip" => m.dst = None,
                "ip-protocol" => m.proto = None,
                "src-port" => m.sport = None,
                "dst-port" => m.dport = None,
                "mark" => m.mark = None,
                "dscp" => m.dscp = None,
                _ => return Err(CmdError::Unknown),
            },
            (true, ["set", "nexthop-group", g]) => m.set = Some(PbrSet::Group(g.to_string())),
            (true, ["set", "nexthop", h @ ..]) => m.set = Some(PbrSet::Nexthop(Hop::parse(h)?)),
            (true, ["set", "vrf", "unchanged"]) => m.set = Some(PbrSet::Unchanged),
            (true, ["set", "vrf", v]) => m.set = Some(PbrSet::Vrf(check_name(v)?)),
            (false, ["set", "nexthop-group" | "nexthop" | "vrf", ..]) => m.set = None,
            (true, ["set" | "match", "ecn" | "pcp" | "vlan" | "queue-id" | "src-ip" | "dst-ip" | "src-port" | "dst-port" | "dscp", _] | ["strip", "vlan"]) => {
                return Err("this needs forwarding hardware; the Linux kernel's rules do not have it".into())
            }
            _ => return Err(CmdError::Unknown),
        }
        if let (Some(a), Some(b)) = (m.src, m.dst) {
            if a.is_ipv6() != b.is_ipv6() {
                return Err("source and destination are of different address families".into());
            }
        }
        self.conf.pbr_maps.insert(key, m);
        self.pbr.failed.clear();
        Ok(())
    }

    pub(super) fn configure_nexthop_group(&mut self, name: &str, on: bool, w: &[&str]) -> Result<(), CmdError> {
        match (on, w) {
            (true, []) => drop(self.conf.nexthop_groups.entry(name.into()).or_default()),
            (false, []) => {
                self.conf.nexthop_groups.remove(name).ok_or("no such group")?;
            }
            (_, ["nexthop", h @ ..]) => {
                let h = Hop::parse(h)?;
                let g = self.conf.nexthop_groups.entry(name.into()).or_default();
                let same = |o: &Hop| (o.gateway, &o.ifname, &o.vrf, o.blackhole) == (h.gateway, &h.ifname, &h.vrf, h.blackhole);
                let n = g.len();
                g.retain(|o| !same(o));
                if on {
                    g.push(h);
                } else if g.len() == n {
                    return Err("no such next hop".into());
                }
            }
            _ => return Err(CmdError::Unknown),
        }
        Ok(())
    }

    pub(super) fn show_pbr(&self, w: &[&str]) -> Result<String, CmdError> {
        let mut s = String::new();
        match w {
            ["map", name @ ..] => {
                for ((n, seq), m) in self.conf.pbr_maps.iter().filter(|m| name.first().is_none_or(|n| *n == m.0 .0)) {
                    let _ = writeln!(s, "pbr-map {n} seq {seq} rule {}", FIRST_RULE + seq);
                    s += &m.render();
                    let at = FIRST_RULE + seq;
                    let users: Vec<&str> = self.pbr.rules.iter().filter(|r| r.priority == at && self.conf.ifs.get(&r.iif).is_some_and(|c| c.pbr_policy.as_ref() == Some(n))).map(|r| r.iif.as_str()).collect::<BTreeSet<_>>().into_iter().collect();
                    let _ = writeln!(s, " installed for: {}", if users.is_empty() { "-".into() } else { users.join(" ") });
                    for (_, e) in self.pbr.failed.iter().filter(|r| r.0.priority == at) {
                        let _ = writeln!(s, " refused: {e}");
                    }
                }
            }
            ["interface", ..] => {
                for (n, p) in self.conf.ifs.iter().filter_map(|(n, c)| Some((n, c.pbr_policy.as_ref()?))) {
                    let known = self.conf.pbr_maps.keys().any(|k| k.0 == *p);
                    let _ = writeln!(s, "{n} with pbr-policy {p}{}", if known { "" } else { " (map does not exist)" });
                }
            }
            ["nexthop-groups", ..] => {
                for (u, (vrf, table, _)) in &self.pbr.tables {
                    let name = match u {
                        Use::Group(g) => g.clone(),
                        Use::Sequence(m, q) => format!("{m}{q}"),
                        Use::Redirect(Redirect::To(_, a)) => format!("to {a}"),
                        Use::Redirect(Redirect::Vrf(_)) => continue,
                    };
                    let ok = [false, true].iter().any(|v6| self.rib.owns(*vrf, &any(*v6)));
                    let _ = writeln!(s, "{name} table {table} {}", if ok { "installed" } else { "no usable next hop" });
                }
            }
            _ => return Err("expected: show pbr (map [NAME] | interface | nexthop-groups)".into()),
        }
        Ok(s)
    }
}

impl Server {
    pub(super) fn json_pbr(&self, w: &[&str]) -> Result<Json, CmdError> {
        let policy = |n: &str| self.conf.ifs.get(n).and_then(|c| c.pbr_policy.as_ref());
        Ok(match w {
            ["map", name @ ..] => Json::Array(self.conf.pbr_maps.iter().filter(|m| name.first().is_none_or(|n| *n == m.0 .0)).map(|((n, seq), m)| {
                let at = FIRST_RULE + seq;
                let users: BTreeSet<&str> = self.pbr.rules.iter().filter(|r| r.priority == at && policy(&r.iif) == Some(n)).map(|r| r.iif.as_str()).collect();
                let rules: Vec<Json> = m.render().lines().map(|l| l.trim().into()).collect();
                let refused: Vec<Json> = self.pbr.failed.iter().filter(|r| r.0.priority == at).map(|r| text(r.1)).collect();
                obj! {
                    "name" => n.as_str(), "sequenceNumber" => *seq, "ruleNumber" => at, "rules" => rules, "installed" => !users.is_empty(),
                    "interfaces" => users.into_iter().map(Json::from).collect::<Vec<_>>(), "refused" => refused,
                }
            }).collect()),
            ["interface", ..] => Json::Array(self.conf.ifs.keys().filter_map(|n| {
                let p = policy(n)?;
                Some(obj! { "name" => n.as_str(), "policy" => p.as_str(), "valid" => self.conf.pbr_maps.keys().any(|k| k.0 == *p) })
            }).collect()),
            ["nexthop-groups", ..] => Json::Array(self.pbr.tables.iter().filter_map(|(u, (vrf, table, _))| {
                let name = match u {
                    Use::Group(g) => g.clone(),
                    Use::Sequence(m, q) => format!("{m}{q}"),
                    Use::Redirect(Redirect::To(_, a)) => format!("to {a}"),
                    Use::Redirect(Redirect::Vrf(_)) => return None,
                };
                let ok = [false, true].iter().any(|v6| self.rib.owns(*vrf, &any(*v6)));
                Some(obj! { "name" => name, "table" => *table, "installed" => ok })
            }).collect()),
            _ => return Err("expected: show pbr (map [NAME] | interface | nexthop-groups) json".into()),
        })
    }
}

fn any(v6: bool) -> Prefix {
    if v6 { Prefix::v6(0, 0) } else { Prefix::v4(0, 0) }
}
