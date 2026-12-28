//! Members: IGMP and MLD.

use super::*;
use serde_json::json;
use std::collections::BTreeMap;

fn with_gm<'a>(v: &View<'a>) -> Vec<(&'a Vif, &'a GmIf)> {
    v.vifs().into_iter().filter_map(|x| Some((x, x.gm.as_deref()?))).collect()
}
fn total(v: &View) -> usize {
    with_gm(v).iter().map(|x| x.1.groups.len()).sum()
}
fn version(v: &View, x: &Vif) -> u8 {
    x.conf.igmp.newest(v.v6)
}

pub fn interface(v: &View, args: &[&str], o: &mut Out) {
    if let [name, ..] = args {
        return single(v, name, o);
    }
    if o.json.is_none() {
        out!(o, "Interface         State          Address  V  Querier          QuerierIp  Query Timer    Uptime");
    }
    for (x, m) in with_gm(v) {
        let mine = m.querier.is_none();
        let (up, next) = (v.ago(m.since), v.left(if mine { m.query_at } else { 0 }));
        let by = m.querier.unwrap_or(x.addr);
        if let Some(j) = &mut o.json {
            let mut r = v.vif_json(x);
            r.insert("upTime".into(), up.into());
            r.insert("version".into(), version(v, x).into());
            if mine {
                r.insert("querier".into(), true.into());
                r.insert("queryTimer".into(), next.into());
            }
            r.insert("querierIp".into(), by.to_string().into());
            j.insert(x.link.name.clone(), r.into());
        } else {
            out!(o, "{:<16}  {:>5}  {:>15}  {}  {:>7}  {:>17}  {next:>11}  {up:>8}", x.link.name, "up", x.addr.to_string(), version(v, x), if mine { "local" } else { "other" }, by.to_string());
        }
    }
}

fn single(v: &View, name: &str, o: &mut Out) {
    let mut found = false;
    for (x, m) in with_gm(v).into_iter().filter(|x| name == "detail" || x.0.link.name == name) {
        found = true;
        let c = &x.conf.igmp;
        let mine = m.querier.is_none();
        let (up, next, other) = (v.ago(m.since), v.left(if mine { m.query_at } else { 0 }), v.left(m.other_until));
        let by = m.querier.unwrap_or(x.addr);
        let who = if mine { "local" } else { "other" };
        let response = c.max_response as u64 * 100;
        let old_host = c.robustness as u64 * c.query_interval as u64 * 1000 + response;
        if let Some(j) = &mut o.json {
            let mut r = v.vif_json(x);
            r.extend(obj(json!({
                "upTime": up, "querier": who, "querierIp": by, "queryStartCount": m.startup, "queryQueryTimer": next, "queryOtherTimer": other,
                "version": version(v, x), "timerGroupMembershipIntervalMsec": c.membership(), "lastMemberQueryCount": c.last_member_count(),
                "timerLastMemberQueryMsec": c.last_member_time(), "timerOlderHostPresentIntervalMsec": old_host,
                "timerOtherQuerierPresentIntervalMsec": c.other_querier(), "timerQueryInterval": c.query_interval,
                "timerQueryResponseIntervalMsec": response, "timerRobustnessVariable": c.robustness, "timerStartupQueryInterval": c.query_interval / 4,
            })));
            j.insert(x.link.name.clone(), r.into());
            continue;
        }
        out!(o, "Interface : {}\nState     : up\nAddress   : {}\nUptime    : {up}\nVersion   : {}\n\n", x.link.name, x.addr, version(v, x));
        out!(o, "Querier\n-------\nQuerier     : {who}\nQuerierIp   : {by}{}", if mine { " (this router)" } else { "" });
        out!(o, "Start Count : {}\nQuery Timer : {next}\nOther Timer : {other}\n\n", m.startup);
        out!(o, "Timers\n------");
        out!(o, "Group Membership Interval      : {}s\nLast Member Query Count        : {}", c.membership() / 1000, c.last_member_count());
        out!(o, "Last Member Query Time         : {}s\nOlder Host Present Interval    : {}s", c.last_member_time() / 1000, old_host / 1000);
        out!(o, "Other Querier Present Interval : {}s\nQuery Interval                 : {}s", c.other_querier() / 1000, c.query_interval);
        out!(o, "Query Response Interval        : {}s\nRobustness Variable            : {}", response / 1000, c.robustness);
        out!(o, "Startup Query Interval         : {}s\n\n", c.query_interval / 4);
        super::interface::flags(&x.link, o);
    }
    if !found && o.json.is_none() {
        out!(o, "% No such interface");
    }
}

type Joined = std::collections::BTreeSet<(IpAddr, Option<IpAddr>)>;

/// Groups joined or fixed by configuration.
fn list(v: &View, o: &mut Out, joined: bool, which: impl Fn(&Vif, &GmIf) -> Joined) {
    if let Some(j) = &mut o.json {
        j.insert("vrf".into(), v.name.into());
    } else {
        out!(o, "Interface        Address         Source          Group{}", if joined { "           Socket Uptime  " } else { "" });
    }
    for (x, m) in with_gm(v) {
        for (g, s) in which(x, m) {
            let (fd, up) = v.kern.as_ref().and_then(|k| k.borrow().join_info(x.link.ifindex, g, s)).unwrap_or((-1, 0));
            let (name, s, up) = (&x.link.name, source(s), hhmmss(up));
            if let Some(j) = &mut o.json {
                let i = at(j, name);
                i.insert("name".into(), name.as_str().into());
                let mut r = obj(json!({"source": s, "group": g, "primaryAddr": x.addr}));
                if joined {
                    r.insert("sockFd".into(), fd.into());
                    r.insert("upTime".into(), up.into());
                }
                push(i, "groups", r);
            } else if joined {
                out!(o, "{name:<16} {:<15} {s:<15} {:<15} {fd:>6} {up:>8}", x.addr.to_string(), g.to_string());
            } else {
                out!(o, "{name:<16} {:<15} {s:<15} {:<15}", x.addr.to_string(), g.to_string());
            }
        }
    }
}
fn push(o: &mut Obj, key: &str, x: Obj) {
    if let Value::Array(l) = o.entry(key).or_insert_with(|| Value::Array(vec![])) {
        l.push(x.into());
    }
}

pub fn joins(v: &View, _: &[&str], o: &mut Out) {
    list(v, o, true, |x, m| m.joined.intersection(&x.conf.igmp.joins).copied().collect());
}
pub fn proxied(v: &View, _: &[&str], o: &mut Out) {
    list(v, o, true, |x, m| m.joined.difference(&x.conf.igmp.joins).copied().collect());
}
pub fn statics(v: &View, _: &[&str], o: &mut Out) {
    list(v, o, false, |x, _| x.conf.igmp.statics.clone());
}

/// The sources that are wanted, and whether each is.
fn group_sources(g: &GmGroup) -> Vec<(Option<IpAddr>, Ms, Ms, bool)> {
    let any = g.exclude.then_some((None, g.until, g.since, true));
    // The timer of a blocked source does not run.
    any.into_iter().chain(g.sources.iter().map(|(s, x)| (Some(*s), x.until, x.since, x.until != 0))).collect()
}
fn source_json(v: &View, s: &(Option<IpAddr>, Ms, Ms, bool)) -> Obj {
    obj(json!({"source": source(s.0), "timer": v.left_short(s.1), "forwarded": s.3, "uptime": v.ago(s.2)}))
}

/// `[INTERFACE [GROUP]]`, or a group alone.
fn chosen<'a>(v: &View<'a>, args: &[&str]) -> Vec<(&'a Vif, IpAddr, &'a GmGroup)> {
    let group = args.last().and_then(|a| a.parse::<IpAddr>().ok());
    let name = args.first().filter(|a| a.parse::<IpAddr>().is_err());
    let l = with_gm(v).into_iter().filter(|x| name.is_none_or(|n| x.0.link.name == *n));
    l.flat_map(|(x, m)| m.groups.iter().map(move |(g, e)| (x, *g, e))).filter(|x| group.is_none_or(|g| x.1 == g)).collect()
}

fn watermark(v: &View, o: &mut Out) {
    let (n, limit) = (total(v), v.e.conf.watermark.unwrap_or(0));
    if let Some(j) = &mut o.json {
        j.insert("totalGroups".into(), n.into());
        j.insert("watermarkLimit".into(), limit.into());
    } else {
        out!(o, "Total {} groups: {n}\nWatermark warn limit({}): {limit}", if v.v6 { "MLD" } else { "IGMP" }, if limit == 0 { "Not Set" } else { "Set" });
    }
}

pub fn groups(v: &View, args: &[&str], o: &mut Out) {
    if args == ["retransmissions"] {
        out!(o, "Interface        Group           RetTimer Counter RetSrcs");
        for (x, g, e) in chosen(v, &[]) {
            let n = e.sources.values().filter(|s| s.queries > 0).count();
            let left = v.left_short(if e.queries > 0 { e.query_at } else { 0 });
            if let Some(j) = &mut o.json {
                let i = j.entry(&x.link.name).or_insert_with(|| v.vif_json(x).into()).as_object_mut().expect("object");
                push(i, "groups", obj(json!({"group": g, "timer": left, "counter": e.queries, "retransmitSources": n})));
                continue;
            }
            out!(o, "{:<16} {:<15} {left:<8} {:>7} {n:>7}", x.link.name, g.to_string(), e.queries);
        }
        if o.json.is_some() {
            watermark(v, o);
        }
        return;
    }
    let (args, detail) = args.strip_suffix(&["detail"]).map_or((args, false), |a| (a, true));
    watermark(v, o);
    if o.json.is_none() {
        out!(o, "Interface        Group           Mode Timer    {} V Uptime", if detail { "Source         " } else { "Srcs" });
    }
    for (x, g, e) in chosen(v, args) {
        let ver = e.version(v.e.now, version(v, x));
        let (mode, left, up) = (if e.exclude { "EXCLUDE" } else { "INCLUDE" }, v.left(if e.exclude { e.until } else { 0 }), v.ago(e.since));
        let l = group_sources(e);
        let name = &x.link.name;
        if let Some(j) = &mut o.json {
            let i = j.entry(name).or_insert_with(|| v.vif_json(x).into()).as_object_mut().expect("object");
            let mut r = obj(json!({"group": g}));
            if ver == 3 {
                r.insert("mode".into(), mode.into());
            }
            r.extend(obj(json!({"timer": left, "sourcesCount": l.len(), "version": ver, "uptime": up})));
            if detail {
                r.insert("sources".into(), l.iter().map(|s| source_json(v, s)).collect::<Vec<_>>().into());
            }
            push(i, "groups", r);
            continue;
        }
        let mode = if ver == 3 { &mode[..4] } else { "----" };
        if detail {
            for s in &l {
                out!(o, "{name:<16} {:<15} {mode:>4} {left:>8} {:<15} {ver} {up:>8}", g.to_string(), source(s.0));
            }
        } else {
            out!(o, "{name:<16} {:<15} {mode:>4} {left:>8} {:>4} {ver} {up:>8}", g.to_string(), l.len());
        }
    }
}

pub fn sources(v: &View, args: &[&str], o: &mut Out) {
    if args == ["retransmissions"] {
        out!(o, "Interface        Group           Source          Counter");
        for (x, g, e) in chosen(v, &[]) {
            for (s, r) in &e.sources {
                if let Some(j) = &mut o.json {
                    let i = j.entry(&x.link.name).or_insert_with(|| v.vif_json(x).into()).as_object_mut().expect("object");
                    push(i, "groups", obj(json!({"group": g, "source": s, "counter": r.queries})));
                    continue;
                }
                out!(o, "{:<16} {:<15} {:<15} {:>7}", x.link.name, g.to_string(), s.to_string(), r.queries);
            }
        }
        return;
    }
    if o.json.is_none() {
        out!(o, "Interface        Group           Source          Timer Fwd Uptime{}", if args.is_empty() { "" } else { "  " });
    }
    for (x, g, e) in chosen(v, args) {
        let name = &x.link.name;
        for s in group_sources(e) {
            if let Some(j) = &mut o.json {
                let i = at(j, name);
                i.insert("name".into(), name.as_str().into());
                let r = at(i, &g.to_string());
                r.insert("group".into(), g.to_string().into());
                push(r, "sources", source_json(v, &s));
            } else {
                out!(o, "{name:<16} {:<15} {:<15} {:>5} {:>3} {:>8}", g.to_string(), source(s.0), v.left_short(s.1), if s.3 { "Y" } else { "N" }, v.ago(s.2));
            }
        }
    }
}

pub fn statistics(v: &View, args: &[&str], o: &mut Out) {
    let only = args.strip_prefix(&["interface"]).and_then(|a| a.first());
    let l: Vec<_> = with_gm(v).into_iter().filter(|x| only.is_none_or(|n| x.0.link.name == *n)).collect();
    if l.is_empty() && only.is_some() {
        if o.json.is_none() {
            out!(o, "% No such interface");
        }
        return;
    }
    let sum = |f: &dyn Fn(&GmStats) -> u32| l.iter().map(|x| f(&x.1.stats) as u64).sum::<u64>();
    let queries = |n: usize| sum(&|s| s.queries[n].iter().sum());
    let reports = |n: usize| sum(&|s| s.reports[n]);
    let groups: u64 = l.iter().map(|x| x.1.groups.len() as u64).sum();
    let sources: u64 = l.iter().flat_map(|x| x.1.groups.values()).map(|g| g.sources.len() as u64).sum();
    let name = only.copied().unwrap_or("global");
    // As text and as JSON, in the order of each.
    let n = [
        ("V1 query", "queryV1", queries(1)),
        ("V2 query", "queryV2", queries(2)),
        ("V3 query", "queryV3", queries(3)),
        ("V2 leave", "leaveV2", sum(&|s| s.leaves)),
        ("V1 report", "reportV1", reports(1)),
        ("V2 report", "reportV2", reports(2)),
        ("V3 report", "reportV3", reports(3)),
        ("mtrace response", "mtraceResponse", sum(&|s| s.mtrace_response)),
        ("mtrace request", "mtraceRequest", sum(&|s| s.mtrace_query)),
        ("unsupported", "unsupported", sum(&|s| s.unsupported)),
        ("total received messages", "totalReceivedMessages", sum(&|s| s.received)),
        ("joins failed", "joinsFailed", sum(&|s| s.joins_failed)),
        ("joins sent", "joinsSent", sum(&|s| s.joins_sent)),
        ("general queries sent", "generalQueriesSent", sum(&|s| s.queries_sent.iter().map(|q| q[0]).sum())),
        ("group queries sent", "groupQueriesSent", sum(&|s| s.queries_sent.iter().map(|q| q[1] + q[2]).sum())),
        ("peak groups", "peakGroups", sum(&|s| s.groups_peak)),
        ("total groups", "totalGroups", groups),
        ("total source groups", "totalSourceGroups", sources),
    ];
    if let Some(j) = &mut o.json {
        let mut r = obj(json!({"name": name}));
        for i in (0..11).chain(15..18).chain(11..15) {
            r.insert(n[i].1.into(), n[i].2.into());
        }
        j.insert(name.into(), r.into());
        return;
    }
    out!(o, "IGMP statistics\nInterface               : {name}");
    for (text, _, n) in n {
        out!(o, "{text:<23} : {n}");
    }
}

// ---- MLD ----

pub fn mld_groups(v: &View, _: &[&str], o: &mut Out) {
    watermark(v, o);
    let mut t = Table::new("Interface|Group|Version|Uptime");
    for (x, g, e) in chosen(v, &[]) {
        let (name, ver) = (&x.link.name, version(v, x));
        // One line for the group and each source.
        for (_, _, since, _) in group_sources(e) {
            let up = uptime(v, since);
            if let Some(j) = &mut o.json {
                let i = j.entry(name).or_insert_with(|| v.vif_json(x).into()).as_object_mut().expect("object");
                push(i, "groups", obj(json!({"group": g, "version": ver, "uptime": up})));
            } else {
                t.row(&[name, &g, &ver, &up]);
            }
        }
    }
    if o.json.is_none() {
        t.end(o);
    }
}

/// `H:MM:SS.mmm`, or shorter.
fn precise(ms: Ms) -> String {
    let (h, m, s, ms) = (ms / 3_600_000, ms / 60_000 % 60, ms / 1000 % 60, ms % 1000);
    match (h, m) {
        (0, 0) => format!("{s}.{ms:03}"),
        (0, m) => format!("{m}:{s:02}.{ms:03}"),
        (h, m) => format!("{h}:{m:02}:{s:02}.{ms:03}"),
    }
}
fn uptime(v: &View, t: Ms) -> String {
    precise(v.e.now.saturating_sub(t))
}

pub fn mld_interface(v: &View, args: &[&str], o: &mut Out) {
    let detail = args == ["detail"];
    let only = args.first().filter(|_| !detail);
    let mut t = Table::new("Interface|State|Address|V|Querier|QuerierIp|Query Timer|Uptime");
    for (x, m) in with_gm(v).into_iter().filter(|x| only.is_none_or(|n| x.0.link.name == *n)) {
        let c = &x.conf.igmp;
        let mine = m.querier.is_none();
        let by = m.querier.unwrap_or(x.addr);
        let (name, ver, up) = (&x.link.name, version(v, x), uptime(v, m.since));
        let (next, other) = (v.left(if mine { m.query_at } else { 0 }), v.left(m.other_until));
        let (query, response, last) = (c.query_interval as u64 * 1000, c.max_response as u64 * 100, c.last_member_interval as u64 * 100);
        if let Some(j) = &mut o.json {
            let mut r = obj(json!({"name": name, "address": x.addr, "state": "up", "version": ver.to_string(), "upTime": up, "querier": mine, "querierIp": by}));
            if mine { r.insert("queryTimer".into(), next.into()) } else { r.insert("otherQuerierTimer".into(), other.into()) };
            r.extend(obj(json!({
                "timerRobustnessValue": c.robustness, "lastMemberQueryCount": c.last_member_count(), "timerQueryIntervalMsec": query,
                "timerQueryResponseTimerMsec": response, "timerLastMemberQueryIntervalMsec": last,
            })));
            j.insert(name.clone(), r.into());
        } else if detail {
            out!(o, "Interface {name}: MLD running\n  Uptime:                  {up}\n  MLD version:             {ver}");
            out!(o, "  Querier:                 {by}{}\n  Query timer:             {next}\n  Other querier timer:     {other}", if mine { " (this system)" } else { "" });
            out!(o, "  Robustness value:        {}\n  Query interval:          {query}ms\n  Query response timer:    {response}ms", c.robustness);
            out!(o, "  Last member query intv.: {last}ms");
            let sg: usize = m.groups.values().map(|g| group_sources(g).len()).sum();
            let (gq, sq) = (m.groups.values().filter(|g| g.queries > 0).count(), m.groups.values().flat_map(|g| g.sources.values()).filter(|s| s.queries > 0).count());
            let hosts: std::collections::BTreeSet<_> = m.groups.values().filter_map(|g| g.last_reporter).collect();
            out!(o, "  {gq} expiry timers from *,G queries\n  {sq} expiry timers from S,G queries");
            out!(o, "  {sg} total *,G/S,G from {} hosts in {} bundles\n", hosts.len(), m.groups.len());
        } else {
            t.row(&[name, &"up", &x.addr, &ver, &if mine { "local" } else { "other" }, &by, &next, &up]);
        }
    }
    if o.json.is_none() && !detail {
        t.end(o);
    }
}

pub fn mld_statistics(v: &View, args: &[&str], o: &mut Out) {
    let only = args.strip_prefix(&["interface"]).and_then(|a| a.first());
    for (x, m) in with_gm(v).into_iter().filter(|x| only.is_none_or(|n| x.0.link.name == *n)) {
        let s = &m.stats;
        let n = [
            ("v2 reports received", "rxV2Reports", s.reports[2]),
            ("v1 reports received", "rxV1Reports", s.reports[1]),
            ("v1 done received", "rxV1Done", s.leaves),
            ("v2 *,* queries received", "rxV2QueryGeneral", s.queries[2][0]),
            ("v2 *,G queries received", "rxV2QueryGroup", s.queries[2][1]),
            ("v2 S,G queries received", "rxV2QueryGroupSource", s.queries[2][2]),
            ("v2 S-bit queries received", "rxV2QuerySBit", s.suppressed),
            ("v1 *,* queries received", "rxV1QueryGeneral", s.queries[1][0]),
            ("v1 *,G queries received", "rxV1QueryGroup", s.queries[1][1]),
            ("v2 *,* queries sent", "txV2QueryGeneral", s.queries_sent[2][0]),
            ("v2 *,G queries sent", "txV2QueryGroup", s.queries_sent[2][1]),
            ("v2 S,G queries sent", "txV2QueryGroupSource", s.queries_sent[2][2]),
            ("v1 *,* queries sent", "txV1QueryGeneral", s.queries_sent[1][0]),
            ("v1 *,G queries sent", "txV1QueryGroup", s.queries_sent[1][1]),
            ("TX errors", "txErrors", 0),
            ("RX dropped (checksum error)", "rxDropChecksum", s.bad_checksum),
            ("RX dropped (invalid source)", "rxDropSrcAddr", 0),
            ("RX dropped (invalid dest.)", "rxDropDstAddr", 0),
            ("RX dropped (missing alert)", "rxDropRtrAlert", s.no_alert),
            ("RX dropped (malformed pkt.)", "rxDropMalformed", s.unsupported),
            ("RX truncated reports", "rxTruncatedRep", 0),
        ];
        if let Some(j) = &mut o.json {
            j.insert(x.link.name.clone(), n.iter().map(|n| (n.1.to_string(), Value::from(n.2))).collect::<Obj>().into());
            continue;
        }
        out!(o, "Interface: {}", x.link.name);
        for (text, _, n) in n {
            out!(o, "  {text:<30}  {n}");
        }
        out!(o, "");
    }
}

pub fn mld_joins(v: &View, args: &[&str], o: &mut Out) {
    let word = |k: &str| args.iter().position(|a| *a == k).and_then(|i| args.get(i + 1));
    let range = |k: &str| word(k).and_then(|p| p.parse::<rib_api::Prefix>().ok());
    let (only, groups, sources) = (word("interface"), range("groups"), range("sources"));
    let detail = args.contains(&"detail");
    let seconds = |t: Ms| precise(v.e.now.saturating_sub(t) / 1000 * 1000).trim_end_matches(".000").to_string();
    if let Some(j) = &mut o.json {
        j.insert("vrf".into(), v.name.into());
    } else {
        out!(o, "{:<30}  {:<30}  {:<16}  {:>10}  {:>10}  {:>10}", "Group", "Source", "State", "LastSeen", "NonTrkSeen", "Created");
    }
    for (x, m) in with_gm(v).into_iter().filter(|x| only.is_none_or(|n| x.0.link.name == **n)) {
        if let Some(j) = &mut o.json {
            at(j, &x.link.name);
        } else if only.is_none() {
            out!(o, "\nOn interface {}:", x.link.name);
        }
        let life = x.conf.igmp.membership();
        for (g, e) in m.groups.iter().filter(|g| groups.is_none_or(|r| r.contains(*g.0))) {
            let mut by_source = BTreeMap::new();
            for (s, until, since, on) in group_sources(e) {
                if sources.is_some_and(|r| !r.contains(s.unwrap_or(v.e.any()))) {
                    continue;
                }
                let asked = if s.is_none() { e.queries > 0 } else { s.and_then(|s| e.sources.get(&s)).is_some_and(|x| x.queries > 0) };
                let state = match (on, asked) {
                    (false, _) => "PRUNE",
                    (true, true) => "JOIN_EXPIRING",
                    (true, false) => "JOIN",
                };
                // A blocked source was last heard of together with the group.
                let seen = (if on { until } else { e.until }).saturating_sub(life).max(since).min(v.e.now);
                by_source.insert(s, (state, seen, since, on));
            }
            for (s, (state, seen, since, on)) in by_source {
                let s = source(s);
                let who = e.last_reporter.filter(|_| detail);
                if let Some(j) = &mut o.json {
                    let mut r = obj(json!({"state": state, "created": uptime(v, since), "lastSeen": uptime(v, seen)}));
                    if detail {
                        let l: Obj = who.iter().map(|a| (a.to_string(), json!({"lastSeen": uptime(v, seen)}))).collect();
                        let (a, b) = if on { (l, Obj::new()) } else { (Obj::new(), l) };
                        r.insert("joinedBy".into(), a.into());
                        r.insert("prunedBy".into(), b.into());
                    }
                    at(at(j, &x.link.name), &g.to_string()).insert(s, r.into());
                    continue;
                }
                out!(o, "{:<30}  {s:<30}  {state:<16}  {:>10}  {:>10}  {:>10}", g.to_string(), seconds(seen), "", seconds(since));
                if let Some(a) = who {
                    out!(o, "    {:<58}  {:<16}  {:>10}", a.to_string(), if on { "(JOIN)" } else { "(PRUNE)" }, seconds(seen));
                }
            }
        }
    }
}
