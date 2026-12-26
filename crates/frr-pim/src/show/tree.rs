//! Groups and sources: what is wanted, from where, and what the kernel has.

use super::*;
use serde_json::json;

/// (*,G) or (S,G).
pub struct Item<'a> {
    pub g: IpAddr,
    pub s: Option<IpAddr>,
    pub group: &'a Group,
    pub e: &'a Entry,
    pub sg: Option<&'a Sg>,
}

impl Item<'_> {
    fn rpf(&self) -> Rpf {
        self.sg.map_or(self.group.rpf, |x| x.rpf)
    }
    /// The kernel gets all packets of our own RP through the register interface.
    /// Shown is the interface with the address of the RP.
    fn iif_name<'v>(&self, v: &View<'v>) -> Option<&'v str> {
        match self.iif()? {
            REG_VIF => Some(rp_interface(v, self.group.rp)),
            n => Some(v.e.vif_name(n)),
        }
    }
    fn iif(&self) -> Option<u8> {
        if self.sg.is_none() && self.group.rp_is_me { Some(REG_VIF) } else { self.rpf().vif }
    }
    /// Packets come over the tree of the RP.
    fn on_rp_tree(&self) -> bool {
        self.sg.is_none_or(|x| !x.spt && self.group.kind == Kind::Asm && !(x.rpf.connected && x.kat != 0) && self.group.rp.is_some())
    }
    /// Reasons to have the entry.
    fn users(&self) -> usize {
        let x = self.sg;
        (self.e.joins.len() + self.e.include.count_ones() as usize + x.map_or(0, |x| x.rpt.len() + (x.kat != 0) as usize + x.msdp as usize)).max(1)
    }
}

pub fn rp_interface<'v>(v: &View<'v>, rp: Option<IpAddr>) -> &'v str {
    v.e.vif_name(rp.and_then(|a| v.e.active().find(|x| x.is_mine(a))).map_or(REG_VIF, |x| x.vif))
}

pub fn is_first_hop(x: &Sg) -> bool {
    x.rpf.connected && x.kat != 0
}

pub fn items<'a>(v: &View<'a>) -> Vec<Item<'a>> {
    let mut l = vec![];
    for (g, group) in &v.e.groups {
        l.extend(group.star.iter().map(|x| Item { g: *g, s: None, group, e: &x.e, sg: None }));
        l.extend(group.sources.iter().map(|(s, x)| Item { g: *g, s: Some(*s), group, e: &x.e, sg: Some(x) }));
    }
    l
}

/// State of a group or source on an interface.
pub struct Channel<'a> {
    pub vif: &'a Vif,
    pub i: Item<'a>,
    join: Option<&'a Down>,
    /// The join, or rather prune, is about the tree of the RP.
    rpt: bool,
    member: bool,
}

impl Channel<'_> {
    fn state(&self) -> &'static str {
        match (self.join, self.rpt) {
            (None, _) => "NOINFO",
            (Some(d), true) => if d.prune_at == 0 { "SGRpt(P)" } else { "SGRpt(PP)" },
            (Some(d), false) => if d.prune_at == 0 { "JOIN" } else { "PRUNEP" },
        }
    }
    fn lost(&self) -> bool {
        self.i.e.losers() & bit(self.vif.vif) != 0
    }
    fn included(&self, dr: VifSet) -> bool {
        self.i.e.include & self.i.e.responsible(dr) & bit(self.vif.vif) != 0
    }
}

pub fn channels<'a>(v: &View<'a>) -> Vec<Channel<'a>> {
    let mut l = vec![];
    for vif in v.vifs() {
        let b = bit(vif.vif);
        for i in items(v) {
            let join = i.e.joins.iter().find(|d| d.vif == vif.vif);
            let member = i.e.include & b != 0;
            let excluded = i.sg.is_some_and(|x| x.exclude & b != 0);
            let rpt = i.sg.and_then(|x| x.rpt.iter().find(|d| d.vif == vif.vif));
            let (g, s, group, e, sg) = (i.g, i.s, i.group, i.e, i.sg);
            if join.is_some() || member || excluded && rpt.is_none() || e.asserts.iter().any(|a| a.vif == vif.vif) {
                l.push(Channel { vif, i, join, rpt: false, member });
            }
            if rpt.is_some() {
                l.push(Channel { vif, i: Item { g, s, group, e, sg }, join: rpt, rpt: true, member: false });
            }
        }
    }
    l
}

pub fn joins(v: &View, args: &[&str], o: &mut Out) {
    let mut t = Table::new("Interface|Address|Source|Group|State|Uptime|Expire|Prune");
    for c in channels(v).iter().filter(|c| wanted(args, c.i.s, c.i.g)) {
        let (name, s, g) = (&c.vif.link.name, source(c.i.s), c.i.g);
        let up = c.join.map_or("--:--:--".into(), |d| v.since(d.since));
        let expire = v.left_short(c.join.map_or(0, |d| d.expires));
        let prune = v.left_short(c.join.map_or(0, |d| d.prune_at));
        if let Some(j) = &mut o.json {
            let mut r = obj(json!({"source": s, "group": g, "upTime": up, "expire": expire, "prune": prune, "channelJoinName": c.state()}));
            for (k, on) in [("sgRpt", c.rpt), ("protocolPim", c.join.is_some()), ("protocolIgmp", c.member)] {
                if on {
                    r.insert(k.into(), 1.into());
                }
            }
            let i = j.entry(name).or_insert_with(|| v.vif_json(c.vif).into()).as_object_mut().expect("object");
            at(i, &g.to_string()).insert(if c.rpt { format!("{s},S,Grpt") } else { s }, r.into());
        } else {
            t.row(&[name, &c.vif.addr, &s, &g, &c.state(), &up, &expire, &prune]);
        }
    }
    if o.json.is_none() {
        t.end(o);
    }
}

pub fn members(v: &View, _: &[&str], o: &mut Out) {
    let mut t = Table::new("Interface|Address|Source|Group|Membership");
    for c in &channels(v) {
        let (name, s, g, m) = (&c.vif.link.name, source(c.i.s), c.i.g, if c.member { "INCLUDE" } else { "NOINFO" });
        if let Some(j) = &mut o.json {
            let i = j.entry(name).or_insert_with(|| v.vif_json(c.vif).into()).as_object_mut().expect("object");
            i.insert(g.to_string(), json!({"source": s, "group": g, "localMembership": m}));
        } else {
            t.row(&[name, &c.vif.addr, &s, &g, &m]);
        }
    }
    if o.json.is_none() {
        t.end(o);
    }
}

pub fn channel(v: &View, _: &[&str], o: &mut Out) {
    let dr = v.e.active().filter(|x| x.is_dr()).fold(0, |s, x| s | bit(x.vif));
    let mut t = Table::new("Interface|Source|Group|LostAssert|Joins|PimInclude|JoinDesired|EvalJD");
    for c in &channels(v) {
        let (name, s, g) = (&c.vif.link.name, source(c.i.s), c.i.g);
        let (lost, joins, inc, jd) = (c.lost(), c.join.is_some() && !c.rpt, c.included(dr), c.i.e.joined);
        if let Some(j) = &mut o.json {
            let mut r = upstream_flags(v, &c.i);
            r.extend(obj(json!({"interface": name, "source": s, "group": g})));
            for (k, on) in [("lostAssert", lost), ("joins", joins), ("pimInclude", inc), ("evaluateJoinDesired", jd)] {
                if on {
                    r.insert(k.into(), true.into());
                }
            }
            at(j, &g.to_string()).insert(s, r.into());
        } else {
            t.row(&[name, &s, &g, &yes(lost), &yes(joins), &yes(inc), &yes(jd), &yes(jd)]);
        }
    }
    if o.json.is_none() {
        t.end(o);
    }
}

fn upstream_flags(v: &View, i: &Item) -> Obj {
    let x = i.sg;
    let last_hop = i.e.include != 0;
    let star = i.group.star.as_ref().is_some_and(|s| s.e.include != 0);
    obj(json!({
        "drJoinDesired": i.e.joined,
        "drJoinDesiredUpdated": false,
        "firstHopRouter": x.is_some_and(is_first_hop),
        "sourceIgmp": last_hop,
        "sourcePim": !i.e.joins.is_empty(),
        "sourceStream": x.is_some_and(|x| x.kat != 0),
        "sourceMsdp": x.is_some_and(|x| x.msdp),
        "sendSGRptPrune": x.is_some_and(|x| x.rpt_pruned),
        "lastHopRouter": (last_hop || star) && x.is_some_and(|x| !is_first_hop(x)),
        "disableKATExpiry": false,
        "staticIncomingInterface": false,
        "allowIncomingInterfaceinOil": false,
        "noPimRegistrationData": false,
        "forcePimRegistration": false,
        "sourceVxlanOrigination": false,
        "sourceVxlanTermination": false,
        "mlagVxlan": x.is_none() && v.e.vxlan.contains_key(&(v.e.any(), i.g)),
        "mlagNonDesignatedForwarder": v.e.mlag.pair.is_some() && x.map_or_else(|| i.group.star.as_ref().map_or(0, |s| s.mute), |x| x.mute) != 0,
    }))
}

pub fn upstream(v: &View, args: &[&str], o: &mut Out) {
    let mut t = Table::new("Iif|Source|Group|State|Uptime|JoinTimer|RSTimer|KATimer|RefCnt");
    for i in items(v).iter().filter(|i| wanted(args, i.s, i.g)) {
        let iif = i.iif_name(v).unwrap_or("Unknown");
        let s = source(i.s);
        let reg = i.sg.map_or(Reg::NoInfo, |x| x.reg);
        let state = format!("{}{}", if i.e.joined { "J" } else { "NotJ" }, match reg {
            Reg::NoInfo => "",
            Reg::Join => ",RegJ",
            Reg::Prune | Reg::JoinPending => ",RegP",
        });
        let up = v.ago(i.e.changed);
        let join = v.left(i.e.join_at);
        let rs = v.left(i.sg.map_or(0, |x| x.reg_at));
        let ka = v.left(i.sg.map_or(0, |x| x.kat));
        if let Some(j) = &mut o.json {
            let mut r = upstream_flags(v, i);
            let to = i.s.filter(|_| !i.sg.is_some_and(is_first_hop)).or(i.group.rp).unwrap_or(v.e.any());
            r.extend(obj(json!({
                "inboundInterface": iif, "rpfAddress": to, "source": s, "group": i.g, "state": state,
                "joinState": if i.e.joined { "Joined" } else { "NotJoined" },
                "regState": match reg {
                    Reg::NoInfo => "RegNoInfo",
                    Reg::Join => "RegJoined",
                    Reg::JoinPending => "RegJoinPend",
                    Reg::Prune => "RegPrune",
                },
                "upTime": up, "joinTimer": join, "resetTimer": rs, "keepaliveTimer": ka, "msdpRegTimer": "--:--:--",
                "refCount": i.users(), "sptBit": i.sg.is_some_and(|x| x.spt) as u8,
            })));
            at(j, &i.g.to_string()).insert(s, r.into());
        } else {
            t.row(&[&iif, &s, &i.g, &state, &up, &join, &rs, &ka, &i.users()]);
        }
    }
    if o.json.is_none() {
        t.end(o);
    }
}

pub fn join_desired(v: &View, _: &[&str], o: &mut Out) {
    let mut t = Table::new("Source|Group|EvalJD");
    for i in &items(v) {
        let s = source(i.s);
        if let Some(j) = &mut o.json {
            let mut r = upstream_flags(v, i);
            r.extend(obj(json!({"source": s, "group": i.g})));
            if i.e.joined {
                r.insert("evaluateJoinDesired".into(), true.into());
            }
            at(j, &i.g.to_string()).insert(s, r.into());
        } else {
            t.row(&[&s, &i.g, &yes(i.e.joined)]);
        }
    }
    if o.json.is_none() {
        t.end(o);
    }
}

/// Interface, next hop in the RIB, and neighbor that Joins are sent to.
fn path(v: &View, i: &Item) -> (String, IpAddr, IpAddr) {
    let r = i.rpf();
    let any = v.e.any();
    let to = i.e.joined_to.map(|t| t.1).or(r.neighbor);
    // The next hop to a connected address is that address.
    let hop = r.gateway.or_else(|| i.iif().and_then(|_| i.s.or(i.group.rp)));
    (i.iif_name(v).unwrap_or("<ifname?>").into(), hop.unwrap_or(any), to.unwrap_or(any))
}

pub fn upstream_rpf(v: &View, _: &[&str], o: &mut Out) {
    let mut t = Table::new("Source|Group|RpfIface|RibNextHop|RpfAddress");
    for i in &items(v) {
        let (s, (iface, hop, to)) = (source(i.s), path(v, i));
        if let Some(j) = &mut o.json {
            let mut r = upstream_flags(v, i);
            r.extend(obj(json!({"source": s, "group": i.g, "rpfInterface": iface, "ribNexthop": star(hop), "rpfAddress": to})));
            at(j, &i.g.to_string()).insert(s, r.into());
        } else {
            t.row(&[&s, &i.g, &iface, &star(hop), &to]);
        }
    }
    if o.json.is_none() {
        t.end(o);
    }
}

pub fn rpf_stats(v: &View, o: &mut Out) {
    let s = &v.e.ops;
    let last = v.since(s.scan_at);
    if let Some(j) = &mut o.json {
        j.extend(obj(json!({
            "rpfCacheRefreshDelayMsecs": 0, "rpfCacheRefreshTimer": 0, "rpfCacheRefreshRequests": s.scans, "rpfCacheRefreshEvents": s.scans,
            "rpfCacheRefreshLast": last, "nexthopLookups": s.lookups, "nexthopLookupsAvoided": 0,
        })));
        return;
    }
    out!(o, "RPF Cache Refresh Delay:    0 msecs\nRPF Cache Refresh Timer:    0 msecs");
    out!(o, "RPF Cache Refresh Requests: {}\nRPF Cache Refresh Events:   {}\nRPF Cache Refresh Last:     {last}", s.scans, s.scans);
    out!(o, "Nexthop Lookups:            {}\nNexthop Lookups Avoided:    0", s.lookups);
}

pub fn rpf(v: &View, _: &[&str], o: &mut Out) {
    rpf_stats(v, o);
    let mut t = Table::new("Source|Group|RpfIface|RpfAddress|RibNextHop|Metric|Pref");
    for i in &items(v) {
        let (s, r, (iface, hop, to)) = (source(i.s), i.rpf(), path(v, i));
        if let Some(j) = &mut o.json {
            at(j, &i.g.to_string()).insert(s.clone(), json!({
                "source": s, "group": i.g, "rpfInterface": iface, "rpfAddress": to, "ribNexthop": star(hop),
                "routeMetric": r.metric, "routePreference": r.distance,
            }));
        } else {
            t.row(&[&s, &i.g, &iface, &to, &star(hop), &r.metric, &r.distance]);
        }
    }
    if o.json.is_none() {
        out!(o, "");
        t.end(o);
    }
}

pub fn nexthops(v: &View, _: &[&str], o: &mut Out) {
    let mut l: Vec<_> = v.e.tracked().collect();
    l.sort_by_key(|x| x.0);
    if o.json.is_none() {
        out!(o, "Number of registered addresses: {}", l.len());
    }
    for (a, _, r) in l {
        let mut t = Table::new("Address|Interface|Nexthop|Table");
        let mut rows = vec![];
        for (h, mrib) in v.e.mrib_route(*a).iter().map(|h| (*h, true)).chain(r.iter().flat_map(|r| &r.nexthops).map(|h| (*h, false))) {
            let name = v.e.links.get(&h.ifindex).map_or("NULL", |l| &l.name);
            let gate = h.gateway.unwrap_or(*a);
            let table = if mrib { "MRIB" } else { "URIB" };
            t.row(&[a, &name, &gate, &table]);
            rows.push(json!({"interface": name, "pimEnabled": v.e.vif_by_index(h.ifindex).is_some_and(|x| x.conf.pim), "nexthop": gate, "table": table}));
        }
        if let Some(j) = &mut o.json {
            j.insert(a.to_string(), json!({"address": a, "nexthops": rows}));
        } else {
            t.end(o);
        }
    }
}

/// Only what the engine follows anyway is known without asking the RIB.
fn route(v: &View, a: IpAddr, g: IpAddr) -> Option<Rpf> {
    Some(v.e.rpf(a, g, &Rpf::default())).filter(|r| r.vif.is_some())
}

pub fn lookup(v: &View, args: &[&str], o: &mut Out) {
    let p = |i: usize| args.get(i).and_then(|a| a.parse::<IpAddr>().ok());
    let Some(s) = p(0) else {
        out!(o, "Invalid argument. Expected Valid Source Address.");
        return;
    };
    let g = p(1).unwrap_or(v.e.any());
    if s.is_multicast() {
        out!(o, "Invalid argument. Expected Valid Source Address.");
    } else if s.is_unspecified() && !g.is_multicast() {
        out!(o, "Invalid argument. Expected Valid Multicast Group Address.");
    } else {
        match if s.is_unspecified() { v.e.rp_for(g) } else { Some(s) } {
            None => { out!(o, "({}, {g}) --- Nexthop Lookup failed, no RP.", star(s)); }
            Some(a) => match route(v, a, g) {
                Some(r) => { out!(o, "({}, {}) --- Nexthop {} Interface {}", star(s), star(g), r.gateway.map_or(a.to_string(), |g| g.to_string()), r.vif.map_or("", |n| v.e.vif_name(n))); }
                None => { out!(o, "({}, {g}) --- Nexthop Lookup failed, no usable routes returned.", star(s)); }
            },
        }
    }
}

pub fn rib(v: &View, args: &[&str], o: &mut Out) {
    let a = args.first().copied().unwrap_or_default();
    match a.parse().ok().and_then(|x| route(v, x, v.e.any())) {
        Some(r) => {
            out!(o, "Address         NextHop         Interface Metric Preference");
            let hop = r.gateway.map_or(a.to_string(), |g| g.to_string());
            out!(o, "{a:<15} {hop:<15} {:<9} {:>6} {:>10}", r.vif.map_or("<ifname?>", |n| v.e.vif_name(n)), r.metric, r.distance);
        }
        None => { out!(o, "Failure querying RIB nexthop for unicast address {a}"); }
    }
}

/// What is repeated to the neighbors in every Join/Prune message.
pub fn pending(v: &View, _: &[&str], o: &mut Out) {
    let mut t = Table::new("Interface|RPF Nbr|Source|Group|State");
    for i in &items(v) {
        if let Some((n, to)) = i.e.joined_to {
            t.row(&[&v.e.vif_name(n), &to, &source(i.s), &i.g, &"J"]);
        }
        if let Some((n, to)) = i.group.upstream().filter(|_| i.sg.is_some_and(|x| x.rpt_pruned)) {
            t.row(&[&v.e.vif_name(n), &to, &source(i.s), &i.g, &"P"]);
        }
    }
    t.end(o);
}

// ---- The kernel's table ----

/// Why packets go out on an interface.
struct Reason {
    vif: u8,
    pim: bool,
    member: bool,
    vxlan: bool,
    inherited: bool,
}

/// Interfaces of an entry in the kernel, without the incoming one.
fn outgoing(v: &View, i: &Item) -> Vec<Reason> {
    let Some((iif, oifs)) = i.e.mfc else { return vec![] };
    let registers = i.sg.is_some_and(|x| x.reg == Reg::Join);
    // To the last hop router members are the reason to look at packets from the RP. If there are
    // none, or this is the RP, it only waits for the first packet of a source.
    let waits = !registers && (i.group.rp_is_me || i.group.star.as_ref().is_none_or(|s| s.include & !s.lost == 0));
    vifs(oifs & !bit(iif) & !if waits { bit(REG_VIF) } else { 0 }).map(|vif| {
        let b = bit(vif);
        let last_hop = vif == REG_VIF && !registers;
        let pim = i.e.join_set() & b != 0 || vif == REG_VIF && !last_hop || i.group.kind == Kind::Dense;
        let vxlan = i.group.star.as_ref().is_some_and(|s| s.e.include & b != 0) && v.e.vxlan.values().any(|t| t.oif == Some(vif));
        let member = (i.e.include & b != 0 || last_hop) && !vxlan;
        let star = i.group.star.as_ref().filter(|_| i.s.is_some()).is_some_and(|s| (s.e.join_set() | s.e.include) & b != 0);
        Reason { vif, pim, member, vxlan, inherited: star || !pim && !member && !vxlan }
    }).collect()
}

/// In the kernel, by configuration.
struct Fixed {
    s: Option<IpAddr>,
    g: IpAddr,
    iif: String,
    oifs: Vec<u8>,
    installed: bool,
}
fn fixed(v: &View) -> Vec<Fixed> {
    v.e.static_routes().map(|((s, g), r)| Fixed { s: Some(*s).filter(|s| !s.is_unspecified()), g: *g, iif: v.e.vif_name(r.iif).into(), oifs: vifs(r.oifs).collect(), installed: r.installed }).collect()
}

pub fn state(v: &View, args: &[&str], o: &mut Out) {
    if o.json.is_none() {
        out!(o, "Codes: J -> Pim Join, I -> {} Report, S -> Source, * -> Inherited from (*,G), V -> VxLAN, M -> Muted", if v.v6 { "MLD" } else { "IGMP" });
        if !v.v6 {
            out!(o, "Active Source           Group            RPT  IIF               OIL");
        }
    }
    let mut t = Table::new("Active|Source|Group|RPT|IIF|OIL");
    for i in items(v).iter().filter(|i| wanted(args, i.s, i.g)) {
        let (s, g, rpt, on) = (source(i.s), i.g, i.on_rp_tree(), i.e.mfc.is_some());
        let iif = i.iif_name(v).unwrap_or("<iif?>");
        let l = outgoing(v, i);
        if let Some(j) = &mut o.json {
            let c = if on { v.count(i.s, g) } else { Counters::default() };
            let mut oil = Obj::new();
            for r in &l {
                let name = v.e.vif_name(r.vif);
                oil.insert(name.into(), json!({"source": s, "group": g, "inboundInterface": iif, "outboundInterface": name, "installed": on as u8}));
            }
            at(j, &g.to_string()).insert(s, json!({
                iif: oil, "installed": on as u8, "isRpt": rpt, "refCount": i.users(), "oilListSize": l.len(), "oilRescan": 0,
                "lastUsed": idle(v, i) * 100, "packetCount": c.packets, "byteCount": c.bytes, "wrongInterface": c.wrong_if,
            }));
            continue;
        }
        let oil: Vec<String> = l.iter().map(|r| {
            let f = |on: bool, c: &'static str| if on { c } else { " " };
            format!("{}({}{}{}{} )", v.e.vif_name(r.vif), f(r.member, "I"), f(r.pim, "J"), f(r.vxlan, "V"), f(r.inherited, "*"))
        }).collect();
        if v.v6 {
            let mut oil = oil.iter();
            t.row(&[&(on as u8), &s, &g, &if rpt { "y" } else { "n" }, &iif, &oil.next().map_or("", |x| x)]);
            for x in oil {
                t.row(&[&"", &"", &"", &"", &"", x]);
            }
        } else {
            out!(o, "{:<6} {s:<15}  {:<15}  {:<3}  {iif:<16}  {}", on as u8, g.to_string(), if rpt { "y" } else { "n" }, oil.join(", "));
        }
    }
    if o.json.is_none() {
        if v.v6 { t.end(o) } else { out!(o, ""); }
    }
}

/// Seconds since a source was last seen to send.
fn idle(v: &View, i: &Item) -> u64 {
    let life = v.e.conf.keep_alive as Ms * 1000;
    match i.sg.map_or(0, |x| x.kat.max(x.idle)) {
        0 => v.e.now.saturating_sub(i.e.since) / 1000,
        t => (v.e.now + life).saturating_sub(t) / 1000,
    }
}

pub fn mroute(v: &View, args: &[&str], o: &mut Out) {
    if o.json.is_none() {
        out!(o, "IP Multicast Routing Table");
        out!(o, "Flags: S - Sparse, D - Dense, C - Connected, P - Pruned");
        out!(o, "       R - SGRpt Pruned, F - Register flag, T - SPT-bit set");
    }
    let mut t = Table::new("Source|Group|Flags|Proto|Input|Output|TTL|Uptime");
    for i in items(v).iter().filter(|i| wanted(args, i.s, i.g)) {
        let Some((iif, _)) = i.e.mfc else { continue };
        let (s, g, input) = (source(i.s), i.g, if iif == REG_VIF { rp_interface(v, i.group.rp) } else { v.e.vif_name(iif) });
        let l = outgoing(v, i);
        let dense = i.group.kind == Kind::Dense;
        let mut flags = String::from(if dense { "" } else { "S" });
        for (c, on) in [
            ('C', i.e.include != 0),
            ('R', i.sg.is_some_and(|x| x.rpt_pruned)),
            ('F', i.sg.is_some_and(is_first_hop)),
            ('T', i.sg.is_some_and(|x| x.spt)),
            ('D', dense),
            ('P', l.is_empty()),
        ] {
            if on {
                flags.push(c);
            }
        }
        let up = v.ago(i.e.since);
        if let Some(j) = &mut o.json {
            let mut r = obj(json!({
                "source": s, "group": g, "installed": 1, "refCount": i.users(), "oilSize": l.len(), "oilInheritedRescan": 0,
                "iif": input, "upTime": up,
            }));
            let mut oil = Obj::new();
            for x in &l {
                let name = v.e.vif_name(x.vif);
                let mut e = obj(json!({"source": s, "group": g}));
                for (k, on) in [("protocolPim", x.pim), (if v.v6 { "protocolMld" } else { "protocolIgmp" }, x.member), ("protocolVxlan", x.vxlan), ("protocolInherited", x.inherited)] {
                    if on {
                        e.insert(k.into(), true.into());
                    }
                }
                e.extend(obj(json!({"inboundInterface": input, "iVifI": iif, "outboundInterface": name, "oVifI": x.vif, "ttl": 1, "upTime": up})));
                oil.insert(name.into(), e.into());
            }
            if !oil.is_empty() {
                r.insert("flags".into(), flags.into());
                r.insert("oil".into(), oil.into());
            }
            at(j, &g.to_string()).insert(s, r.into());
            continue;
        }
        if l.is_empty() {
            t.row(&[&s, &g, &flags, &"none", &input, &"none", &0, &"--:--:--"]);
        }
        for (n, x) in l.iter().enumerate() {
            let proto = if x.vxlan { "VxLAN" } else if x.inherited { "STAR" } else if !x.member { "PIM" } else if v.v6 { "MLD" } else { "IGMP" };
            let name = v.e.vif_name(x.vif);
            if n == 0 {
                t.row(&[&s, &g, &flags, &proto, &input, &name, &1, &up]);
            } else {
                t.row(&[&"", &"", &"", &proto, &"", &name, &1, &""]);
            }
        }
    }
    for r in fixed(v).iter().filter(|r| r.installed && wanted(args, r.s, r.g)) {
        let (s, g, up) = (source(r.s), r.g, v.ago(v.e.ops.since));
        if let Some(j) = &mut o.json {
            let oil: Obj = r.oifs.iter().map(|n| {
                let name = v.e.vif_name(*n);
                (name.to_string(), json!({
                    "source": s, "group": g, "protocolStatic": true, "inboundInterface": r.iif, "outboundInterface": name, "oVifI": n, "ttl": 1, "upTime": up,
                }))
            }).collect();
            at(j, &g.to_string()).insert(s, json!({"iif": r.iif, "oil": oil}));
        } else {
            for n in &r.oifs {
                t.row(&[&s, &g, &"-", &"STATIC", &r.iif, &v.e.vif_name(*n), &1, &up]);
            }
        }
    }
    if o.json.is_none() {
        t.end(o);
    }
}


pub fn mroute_count(v: &View, _: &[&str], o: &mut Out) {
    if o.json.is_none() {
        out!(o, "");
    }
    let mut t = Table::new("Source|Group|LastUsed|Packets|Bytes|WrongIf");
    let l: Vec<_> = items(v).iter().filter(|i| i.e.mfc.is_some()).map(|i| (i.s, i.g, idle(v, i))).collect();
    let l = l.into_iter().chain(fixed(v).into_iter().filter(|r| r.installed).map(|r| (r.s, r.g, 0)));
    for (s, g, last) in l {
        let c = v.count(s, g);
        if let Some(j) = &mut o.json {
            at(j, &g.to_string()).insert(source(s), json!({"lastUsed": last, "packets": c.packets, "bytes": c.bytes, "wrongIf": c.wrong_if}));
        } else {
            t.row(&[&source(s), &g, &last, &c.packets, &c.bytes, &c.wrong_if]);
        }
    }
    if o.json.is_none() {
        t.end(o);
    }
}

pub fn mroute_summary(v: &View, _: &[&str], o: &mut Out) {
    // Installed and all, for (*,G) and (S,G).
    let mut n = [[0u64; 2]; 2];
    let l: Vec<_> = items(v).iter().map(|i| (i.s, i.e.mfc.is_some())).collect();
    for (s, on) in l.into_iter().chain(fixed(v).into_iter().map(|r| (r.s, r.installed))) {
        let n = &mut n[s.is_some() as usize];
        n[0] += on as u64;
        n[1] += 1;
    }
    let sum = [n[0][0] + n[1][0], n[0][1] + n[1][1]];
    if let Some(j) = &mut o.json {
        *j = obj(json!({
            "wildcardGroup": {"installed": n[0][0], "total": n[0][1]}, "sourceGroup": {"installed": n[1][0], "total": n[1][1]},
            "totalNumOfInstalledMroutes": sum[0], "totalNumOfMroutes": sum[1],
        }));
        return;
    }
    out!(o, "Mroute Type    Installed/Total\n{:<20} {}/{}", "(*, G)", n[0][0], n[0][1]);
    out!(o, "{:<20} {}/{}\n------\n{:<20} {}/{}", "(S, G)", n[1][0], n[1][1], "Total", sum[0], sum[1]);
}

// ---- Asserts ----

pub fn asserts(v: &View, _: &[&str], o: &mut Out) {
    out!(o, "Interface        Address         Source          Group           State  Winner          Uptime   Timer");
    for x in v.vifs() {
        for i in items(v) {
            for a in i.e.asserts.iter().filter(|a| a.vif == x.vif) {
                out!(o, "{:<16} {:<15} {:<15} {:<15} {:<6} {:<15} {:<8} {:<5}", x.link.name, x.addr.to_string(), source(i.s), i.g.to_string(),
                    if a.won { "WINNER" } else { "LOSER" }, a.winner.to_string(), v.ago(a.since), v.left_short(a.at));
            }
        }
    }
}

pub fn assert_internal(v: &View, _: &[&str], o: &mut Out) {
    out!(o, "CA:   CouldAssert\nECA:  Evaluate CouldAssert\nATD:  AssertTrackingDesired\neATD: Evaluate AssertTrackingDesired\n");
    out!(o, "Interface        Address         Source          Group           CA  eCA ATD eATD");
    for c in channels(v) {
        let k = v.e.conditions(c.i.s, c.i.g);
        let on = |s: VifSet| yes(s & bit(c.vif.vif) != 0);
        out!(o, "{:<16} {:<15} {:<15} {:<15} {:<3} {:<3} {:<3} {:<4}", c.vif.link.name, c.vif.addr.to_string(), source(c.i.s), c.i.g.to_string(),
            on(k.could), on(k.could), on(k.tracking), on(k.tracking));
    }
}

const METRICS: &str = "Interface        Address         Source          Group           RPT Pref Metric Address        ";

pub fn assert_metric(v: &View, _: &[&str], o: &mut Out) {
    out!(o, "{METRICS}");
    for c in channels(v) {
        let r = c.i.rpf();
        out!(o, "{:<16} {:<15} {:<15} {:<15} {:<3} {:>4} {:>6} {:<15}", c.vif.link.name, c.vif.addr.to_string(), source(c.i.s), c.i.g.to_string(),
            yes(c.i.s.is_none()), r.distance, r.metric, c.vif.addr.to_string());
    }
}

pub fn assert_winner_metric(v: &View, _: &[&str], o: &mut Out) {
    out!(o, "{METRICS}");
    for c in channels(v) {
        let a = c.i.e.asserts.iter().find(|a| a.vif == c.vif.vif);
        let (rpt, pref, metric, by) = match a {
            Some(a) => (a.metric.rpt, format!("{:>4}", a.metric.pref), format!("{:>6}", a.metric.metric), a.winner),
            None => (true, "INFI".into(), "INFI".into(), v.e.any()),
        };
        out!(o, "{:<16} {:<15} {:<15} {:<15} {:<3} {pref:<4} {metric:<6} {:<15}", c.vif.link.name, c.vif.addr.to_string(), source(c.i.s), c.i.g.to_string(), yes(rpt), star(by));
    }
}

// ---- VXLAN and MLAG ----

pub fn vxlan_groups(v: &View, args: &[&str], o: &mut Out) {
    let one = args.len() > 1;
    if o.json.is_none() && !one {
        out!(o, "Codes: I -> installed\nSource          Group           Input           Output          Flags");
    }
    for ((s, g), x) in v.e.vxlan.iter().filter(|x| wanted(args, Some(x.0 .0), x.0 .1)) {
        let up = if s.is_unspecified() { v.e.find_star(*g).is_some() } else { v.e.find(*s, *g).is_some() };
        let (s, input) = (star(*s), x.iif.map_or("-", |n| v.e.vif_name(n)));
        let output = x.oif.map_or("", |n| v.e.vif_name(n));
        let r = json!({"source": s, "group": g, "input": input, "output": output, "installed": up});
        match &mut o.json {
            Some(j) if one => *j = obj(r),
            Some(j) => drop(at(j, &g.to_string()).insert(s, r)),
            None if one => { out!(o, "SG : ({s},{g})\n  Input     : {input}\n  Output    : {output}\n  installed : {}", yes(up)); }
            None => { out!(o, "{s:<15} {:<15} {input:<15} {output:<15} {:<5}", g.to_string(), if up { "I" } else { "" }); }
        }
    }
}

/// Entries that the routers of an MLAG pair compare.
pub fn mlag_upstream(v: &View, args: &[&str], o: &mut Out) {
    if o.json.is_none() {
        out!(o, "Owner codes:\nL: EVPN-MLAG Entry, I:PIM-MLAG Entry, P: Peer Entry");
        out!(o, "Source          Group           Owner  Local-cost  Peer-cost  DF");
    }
    let shared = |s: IpAddr, g: IpAddr| {
        let e = if s.is_unspecified() { v.e.find_star(g).map(|x| x.olist) } else { v.e.find(s, g).map(|x| x.olist | x.olist_rpt) };
        v.e.active().any(|x| x.conf.active_active && e.is_some_and(|e| e & bit(x.vif) != 0))
    };
    for (s, g, local, peer, df) in v.e.mlag_entries().into_iter().filter(|e| wanted(args, Some(e.0), e.1)) {
        let (link, src) = (shared(s, g), star(s));
        let (lc, pc) = (local.unwrap_or(u32::MAX), peer.unwrap_or(u32::MAX));
        if let Some(j) = &mut o.json {
            let owners: Vec<&str> = [(local.is_some(), "local"), (peer.is_some(), "peer"), (link, "Interface")].into_iter().filter(|x| x.0).map(|x| x.1).collect();
            at(j, &g.to_string()).insert(src.clone(), json!({"vrf": v.name, "source": src, "group": g, "owners": owners, "localCost": lc, "peerCost": pc, "df": df}));
        } else {
            let own: String = [(local.is_some(), 'L'), (peer.is_some(), 'P'), (link, 'I')].into_iter().filter(|x| x.0).map(|x| x.1).collect();
            out!(o, "{src:<15} {:<15} {own:<6} {lc:<11} {pc:<10} {:>2}", g.to_string(), if df { "y" } else { "n" });
        }
    }
}
