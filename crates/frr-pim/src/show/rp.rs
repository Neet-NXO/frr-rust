//! Rendezvous points and how they are learned.

use super::tree::rp_interface;
use super::*;
use rib_api::Prefix;
use serde_json::json;

struct Rp {
    addr: IpAddr,
    range: Prefix,
    list: Option<String>,
    source: &'static str,
}

fn all(v: &View) -> Vec<Rp> {
    let everything = crate::cli::all_groups(v.v6);
    let mut l: Vec<Rp> = v.e.conf.rps.iter().map(|(rp, r)| match r {
        RpRange::Prefix(p) => Rp { addr: *rp, range: *p, list: None, source: "Static" },
        RpRange::List(n) => Rp { addr: *rp, range: everything, list: Some(n.clone()), source: "Static" },
    }).collect();
    l.extend(v.e.rps.bsr.iter().map(|(p, rp)| Rp { addr: *rp, range: *p, list: None, source: "BSR" }));
    for (rp, a) in &v.e.autorp.learned {
        l.extend(a.ranges.iter().filter(|r| !r.1).map(|r| Rp { addr: *rp, range: r.0, list: None, source: "AutoRP" }));
    }
    for (g, x) in v.e.groups.iter().filter(|x| x.1.embedded) {
        if let Some(rp) = x.rp {
            l.push(Rp { addr: rp, range: Prefix::host(*g), list: None, source: "Embedded-RP" });
        }
    }
    l.sort_by_key(|r| r.addr);
    l
}

pub fn rp_info(v: &View, args: &[&str], o: &mut Out) {
    let only: Option<Prefix> = args.first().and_then(|p| p.parse().ok());
    let mut t = Table::new("RP address|group/prefix-list|OIF|I am RP|Source|Group-Type");
    for r in all(v).iter().filter(|r| only.is_none_or(|p| p.contains(r.range.addr()) && p.len() <= r.range.len())) {
        let me = v.e.is_me(r.addr);
        let way = v.e.rpf(r.addr, r.range.addr(), &Rpf::default());
        let oif = if me { rp_interface(v, Some(r.addr)) } else { way.vif.map_or("Unknown", |n| v.e.vif_name(n)) };
        let kind = if v.e.is_ssm(r.range.addr()) { "SSM" } else { "ASM" };
        if let Some(j) = &mut o.json {
            let mut x = obj(json!({"rpAddress": r.addr, "outboundInterface": oif, "iAmRP": me}));
            match &r.list {
                Some(n) => x.insert("prefixList".into(), n.as_str().into()),
                None => x.insert("group".into(), r.range.to_string().into()),
            };
            x.insert("source".into(), r.source.into());
            x.insert("groupType".into(), kind.into());
            if let Value::Array(l) = j.entry(r.addr.to_string()).or_insert_with(|| Value::Array(vec![])) {
                l.push(x.into());
            }
        } else {
            t.row(&[&r.addr, r.list.as_ref().map_or(&r.range as &dyn Display, |n| n), &oif, &yes(me), &r.source, &kind]);
        }
    }
    if o.json.is_none() {
        t.end(o);
    }
}

pub fn group_type(v: &View, args: &[&str], o: &mut Out) {
    let Some(a) = args.first() else {
        let standard = if v.v6 { "FF30::/32" } else { "232.0.0.0/8" };
        let list = v.e.conf.ssm_list.as_deref().unwrap_or(standard);
        match &mut o.json {
            Some(j) => drop(j.insert("ssmGroups".into(), list.into())),
            None => { out!(o, "SSM group range : {list}"); }
        }
        return;
    };
    let kind = match a.parse::<IpAddr>() {
        Err(_) => "invalid",
        Ok(g) if !g.is_multicast() => "not-multicast",
        Ok(g) if v.e.is_ssm(g) => "SSM",
        Ok(_) => "ASM",
    };
    match &mut o.json {
        Some(j) => drop(j.insert("groupType".into(), kind.into())),
        None => { out!(o, "Group type : {kind}"); }
    }
}

// ---- BSR ----

pub fn bsr(v: &View, _: &[&str], o: &mut Out) {
    let b = &v.e.bsr;
    let state = match b.state {
        BsrState::NoInfo => "NO_INFO",
        BsrState::AcceptAny => "ACCEPT_ANY",
        BsrState::AcceptPreferred => "ACCEPT_PREFERRED",
        BsrState::Pending => "BSR_PENDING",
        BsrState::Elected => "BSR_ELECTED",
    };
    let a = b.addr.unwrap_or(v.e.any());
    let t = |x: Ms| if b.addr.is_some() { v.ago(x) } else { hhmmss(0) };
    let (up, last) = (t(b.since), t(b.last));
    if let Some(j) = &mut o.json {
        *j = obj(json!({"bsr": a, "priority": b.prio, "fragmentTag": b.tag, "state": state, "upTime": up, "lastBsmSeen": last}));
        return;
    }
    out!(o, "PIMv2 Bootstrap Router information\nCurrent preferred BSR address: {a}");
    out!(o, "Priority        Fragment-Tag       State           UpTime\n  {:<12}    {:<12}    {state:<13}    {up:>7}\nLast BSM seen: {last}", b.prio, b.tag);
}

pub fn bsr_rps(v: &View, _: &[&str], o: &mut Out) {
    let b = &v.e.bsr;
    let a = b.addr.unwrap_or(v.e.any());
    match &mut o.json {
        Some(j) => drop(j.insert("BSR Address".into(), a.to_string().into())),
        None => { out!(o, "BSR Address  {a}"); }
    }
    const HEADER: &str = "Rp Address|priority|Holdtime|Hash";
    for (range, g) in &b.groups {
        let missing = (g.expected as usize).saturating_sub(g.pending.len());
        if let Some(j) = &mut o.json {
            let e = at(j, &range.to_string());
            let one = |r: &LearnedRp| (r.addr.to_string(), json!({"Rp Address": r.addr, "Rp HoldTime": r.holdtime, "Rp Priority": r.prio, "Hash Val": r.hash}));
            e.extend(g.rps.iter().map(one));
            e.insert("Pending RP count".into(), missing.into());
            e.extend(g.pending.iter().map(one));
            continue;
        }
        let list = |t: &mut Table, l: &[LearnedRp]| l.iter().for_each(|r| t.row(&[&r.addr, &r.prio, &r.holdtime, &r.hash]));
        out!(o, "Group Address {range}\n--------------------------");
        let mut t = Table::new(HEADER);
        t.row(&[&"(ACTIVE)", &" ", &" ", &" "]);
        list(&mut t, &g.rps);
        t.end(o);
        if g.rps.is_empty() {
            out!(o, "Active List is empty.");
        }
        out!(o, "(PENDING)\nPending RP count :{missing}");
        if missing != 0 {
            let mut t = Table::new(HEADER);
            list(&mut t, &g.pending);
            t.end(o);
        }
        if g.pending.is_empty() {
            out!(o, "Partial List is empty");
        }
        out!(o, "");
    }
}

pub fn bsm_database(v: &View, _: &[&str], o: &mut Out) {
    let l = &v.e.bsr.messages;
    match &mut o.json {
        Some(j) => drop(j.insert("Number of the fragments".into(), l.len().into())),
        None => { out!(o, "Scope Zone: Global\nNumber of the fragments: {}\n", l.len()); }
    }
    for (n, m) in l.iter().enumerate() {
        if let Some(j) = &mut o.json {
            j.extend(obj(json!({"BSR address": m.bsr, "BSR priority": m.prio, "Hashmask Length": m.hash_len, "Fragment Tag": m.tag})));
            for g in &m.groups {
                let e = at(j, &g.range.to_string());
                e.insert("Rp Count".into(), g.rp_count.into());
                e.insert("Fragment Rp count".into(), g.rps.len().into());
                e.extend(g.rps.iter().map(|r| (r.addr.to_string(), json!({"Rp Address": r.addr, "Rp HoldTime": r.holdtime, "Rp Priority": r.prio}))));
            }
            continue;
        }
        out!(o, "BSM Fragment : {}\n------------------", n + 1);
        out!(o, "{:<15} {:<15} {:<15} {:<15}", "BSR-Address", "BSR-Priority", "Hashmask-len", "Fragment-Tag");
        out!(o, "{:<15} {:<15} {:<15} {:<15}\n", m.bsr.to_string(), m.prio, m.hash_len, m.tag);
        for g in &m.groups {
            out!(o, "Group : {}\n-------------------\nRp Count:{}\nFragment Rp Count : {}", g.range, g.rp_count, g.rps.len());
            if g.rps.is_empty() {
                continue;
            }
            out!(o, "RpAddress     HoldTime     Priority");
            for r in &g.rps {
                out!(o, "{:<15} {:<12} {}", r.addr.to_string(), r.holdtime, r.prio);
            }
            out!(o, "");
        }
    }
}

pub fn candidate_bsr(v: &View, _: &[&str], o: &mut Out) {
    let Some(c) = &v.e.conf.cand_bsr else {
        if o.json.is_none() {
            out!(o, "This router is not currently operating as Candidate BSR");
        }
        return;
    };
    let (a, on) = (v.e.bsr.me.unwrap_or(v.e.any()), v.e.bsr.state == BsrState::Elected);
    if let Some(j) = &mut o.json {
        *j = obj(json!({"address": a, "priority": c.prio, "elected": on}));
        return;
    }
    out!(o, "Candidate-BSR\nAddress:   {a}\nPriority:  {}\nElected:   {}", c.prio, if on { "Yes" } else { "No" });
    if v.e.bsr.me.is_none() {
        out!(o, "\nThis router is not currently operating as Candidate BSR\nConfigure a BSR address to enable this feature\n");
    }
}

pub fn candidate_rp(v: &View, _: &[&str], o: &mut Out) {
    let (Some(c), Some(a)) = (&v.e.conf.cand_rp, v.e.bsr.rp) else {
        if o.json.is_none() {
            out!(o, "This router is not currently operating as Candidate RP");
        }
        return;
    };
    let next = v.e.bsr.adv_at.saturating_sub(v.e.now);
    if let Some(j) = &mut o.json {
        *j = obj(json!({"address": a, "priority": c.prio, "nextAdvertisementMsec": next}));
        return;
    }
    out!(o, "Candidate-RP\nAddress:   {a}\nPriority:  {}\n\nNext adv.: {next} msec", c.prio);
}

/// What the elected BSR announces, by range.
fn announced(v: &View, p: &Prefix, a: IpAddr) -> bool {
    v.e.bsr.messages.iter().flat_map(|m| &m.groups).any(|g| g.range == *p && g.rps.iter().any(|r| r.addr == a))
}

// These two have a `json` option in FRR that has no effect.
pub fn candidate_database(v: &View, _: &[&str], o: &mut Out) {
    if let Some(j) = &mut o.json {
        for (a, c) in &v.e.bsr.candidates {
            let l: Vec<Value> = c.groups.iter().map(|p| json!({"group": p.to_string(), "selected": announced(v, p, *a)})).collect();
            j.insert(a.to_string(), json!({"priority": c.prio, "holdtime": v.left_seconds(c.expires), "groups": l}));
        }
        return;
    }
    out!(o, "RP/Group             NHT  Prio  Uptime    Hold");
    for (a, c) in &v.e.bsr.candidates {
        out!(o, "{:<15}     {:>4}  {:>4}  {:>8}  {:>4}", a.to_string(), "UP", c.prio, v.e.now.saturating_sub(c.since) / 1000, v.left_seconds(c.expires));
        for p in &c.groups {
            out!(o, "{} {:<18}", if announced(v, p, *a) { '>' } else { ' ' }, p.to_string());
        }
    }
}

pub fn bsr_groups(v: &View, _: &[&str], o: &mut Out) {
    let b = &v.e.bsr;
    let mut l: std::collections::BTreeMap<Prefix, Vec<IpAddr>> = b.dead.keys().map(|p| (*p, vec![])).collect();
    for (a, c) in &b.candidates {
        c.groups.iter().for_each(|p| l.entry(*p).or_default().push(*a));
    }
    for (p, rps) in &l {
        if let Some(j) = &mut o.json {
            j.insert(p.to_string(), rps.iter().map(|a| json!({"rp": a, "selected": announced(v, p, *a)})).collect::<Vec<_>>().into());
        } else if rps.is_empty() {
            out!(o, "! {p} (dead {})", b.dead.get(p).copied().unwrap_or(0));
        } else {
            out!(o, "^ {p}");
            for a in rps {
                out!(o, "{}   {a}", if announced(v, p, *a) { '>' } else { ' ' });
            }
        }
    }
}

// ---- Auto-RP ----

pub fn autorp(v: &View, args: &[&str], o: &mut Out) {
    let is = |what: &str| args.first().is_none_or(|a| *a == what);
    let (c, s) = (&v.e.conf.autorp, &v.e.autorp);
    let on = |b| if b { "en" } else { "dis" };
    let ranges = |l: &[(Prefix, bool)]| l.iter().map(|(p, no)| json!({"negative": no, "prefix": p.to_string()})).collect::<Vec<_>>();
    let table = |l: &mut dyn Iterator<Item = (IpAddr, &[(Prefix, bool)])>, o: &mut Out| {
        let mut t = Table::new("RP address|Group Range");
        for (a, l) in l {
            for (n, (p, no)) in l.iter().enumerate() {
                let range = format!("{}{p}", if *no { "!" } else { " " });
                if n == 0 { t.row(&[&a, &range]) } else { t.row(&[&" ", &range]) }
            }
        }
        t.end(o);
    };
    if is("discovery") {
        if let Some(j) = &mut o.json {
            let mut r = obj(json!({"enabled": c.discovery}));
            if c.discovery {
                let l: Obj = s.learned.iter().map(|(a, x)| (a.to_string(), json!({"rpAddress": a, "holdtime": v.left_seconds(x.expires), "groupRanges": ranges(&x.ranges)}))).collect();
                r.insert("rpList".into(), l.into());
            }
            j.insert("discovery".into(), r.into());
        } else {
            out!(o, "AutoRP Discovery is {}abled\n", on(c.discovery));
            if c.discovery {
                out!(o, "Discovered RP's (count={})", s.learned.len());
                table(&mut s.learned.iter().map(|(a, x)| (*a, &x.ranges[..])), o);
            }
        }
    }
    if is("candidate") {
        let hold = c.announce_holdtime.unwrap_or(c.announce_interval.saturating_mul(3));
        let l = || c.announce.iter().flat_map(|(a, l)| l.iter().map(move |r| match r {
            RpRange::Prefix(p) => (*a, p.to_string(), "-".to_string()),
            RpRange::List(n) => (*a, "-".into(), n.clone()),
        }));
        let some = !c.announce.is_empty();
        if let Some(j) = &mut o.json {
            let mut r = obj(json!({"enabled": some}));
            if some {
                let l: Vec<Value> = l().map(|(a, p, n)| json!({"rpAddress": a, "groupRange": p, "prefixList": n})).collect();
                r.extend(obj(json!({"scope": c.announce_scope, "interval": c.announce_interval, "holdtime": hold, "rpList": l})));
            }
            j.insert("announce".into(), r.into());
        } else {
            out!(o, "AutoRP Announcement is {}abled", on(some));
            if some {
                out!(o, "  interval {}s scope {} holdtime {hold}s\n\nCandidate RP's (count={})", c.announce_interval, c.announce_scope, l().count());
                let mut t = Table::new("RP address|Group Range|Prefix-List");
                l().for_each(|(a, p, n)| t.row(&[&a, &p, &n]));
                t.end(o);
            } else {
                out!(o, "");
            }
        }
    }
    if is("mapping-agent") {
        let me = s.agent.unwrap_or(v.e.any());
        if let Some(j) = &mut o.json {
            let mut r = obj(json!({"enabled": c.mapping.is_some()}));
            if let Some(a) = &c.mapping {
                r.extend(obj(json!({
                    "active": s.active, "scope": c.discovery_scope, "interval": c.discovery_interval, "holdtime": c.discovery_holdtime,
                    "source": match a { AddrSelect::Loopback => "loopback", AddrSelect::Any => "any", AddrSelect::Interface(_) => "interface", AddrSelect::Address(_) => "address" },
                })));
                if let AddrSelect::Interface(n) = a {
                    r.insert("interface".into(), n.as_str().into());
                }
                r.insert("address".into(), me.to_string().into());
                let l: Obj = s.sent.iter().map(|x| (x.addr.to_string(), json!({"rpAddress": x.addr, "groupRanges": ranges(&x.groups)}))).collect();
                r.insert("rpList".into(), l.into());
            }
            j.insert("mapping-agent".into(), r.into());
            return;
        }
        out!(o, "AutoRP Mapping-Agent is {}abled", on(c.mapping.is_some()));
        let Some(a) = &c.mapping else { return out_end(o) };
        out!(o, "  interval {}s scope {} holdtime {}s", c.discovery_interval, c.discovery_scope, c.discovery_holdtime);
        out!(o, "  source {me} ({})", match a {
            AddrSelect::Loopback => "loopback".into(),
            AddrSelect::Any => "any".into(),
            AddrSelect::Interface(n) => format!("interface {n}"),
            AddrSelect::Address(_) => "explicit address".to_string(),
        });
        if s.active {
            out!(o, "\nAdvertised RP's (count={})", s.sent.len());
            table(&mut s.sent.iter().map(|x| (x.addr, &x.groups[..])), o);
        } else {
            out!(o, "  Mapping agent is inactive");
        }
    }
}
fn out_end(o: &mut Out) {
    o.text.push('\n');
}
