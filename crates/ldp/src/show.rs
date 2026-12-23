//! `show mpls ldp ...` and `show l2vpn atom ...`

use crate::bindings::Binding;
use crate::engine::*;
use crate::packet::{Capabilities, PW_ETHERNET_TAGGED};
use module_api::CmdError;
use proto_rt::cli::{parse, show, strip, uptime};
use proto_rt::{put, putln};
use rib_api::{Labels, Prefix};
use serde_json::{json, Map, Value};
use std::net::{IpAddr, Ipv4Addr};
use std::time::Instant;

const CAPABILITIES: [(&str, &str); 3] = [
    ("Dynamic Announcement", "0x0506"),
    ("Typed Wildcard", "0x050B"),
    ("Unrecognized Notification", "0x0603"),
];

fn af(v6: bool) -> &'static str {
    if v6 {
        "ipv6"
    } else {
        "ipv4"
    }
}

fn label(l: Option<u32>) -> String {
    match l {
        None => "-".into(),
        Some(Labels::IMPLICIT_NULL) => "imp-null".into(),
        Some(0 | 2) => "exp-null".into(),
        Some(l) => l.to_string(),
    }
}

/// A column that is continued on the next line if the text is too long.
fn wide(o: &mut String, text: &str, width: usize, indent: usize) {
    put!(o, "{text:<width$}");
    if text.len() > width {
        put!(o, "\n{:indent$}", "");
    }
}

fn number(w: &str) -> Result<u32, CmdError> {
    parse(w, "number")
}

impl Ldp {
    pub fn show(&self, line: &str, now: Instant) -> Result<String, CmdError> {
        let w: Vec<&str> = line.split(' ').collect();
        let (w, json) = strip(&w, "json");
        if let ["show", "l2vpn", "atom", what, rest @ ..] = w {
            return match *what {
                "vc" => self.show_vc(rest, json),
                "binding" => self.show_pw_binding(rest, json),
                _ => Err(CmdError::Unknown),
            };
        }
        let ["show", "mpls", "ldp", rest @ ..] = w else {
            return Err(CmdError::Unknown);
        };
        let (family, rest) = match rest {
            ["ipv4", r @ ..] => (Some(false), r),
            ["ipv6", r @ ..] => (Some(true), r),
            r => (None, r),
        };
        let (rest, detail) = strip(rest, "detail");
        match (rest, family) {
            (["interface"], _) if !detail => self.show_interface(family, json, now),
            (["discovery"], _) if detail => self.show_discovery_detail(family, json, now),
            (["discovery"], _) => self.show_discovery(family, json),
            (["binding", r @ ..], _) => self.show_binding(family, r, detail, json),
            (["capabilities"], None) if !detail => self.show_capabilities(json),
            (["igp-sync"], None) if !detail => self.show_sync(json, now),
            (["neighbor", r @ ..], None) => {
                let (r, caps) = strip(r, "capabilities");
                let id: Option<Id> = match r {
                    [] => None,
                    [a] => Some(parse(a, "LSR id")?),
                    _ => return Err(CmdError::Unknown),
                };
                let l = self.nbrs.iter().filter(|n| id.is_none_or(|i| i == *n.0));
                if caps {
                    self.show_nbr_capabilities(l, json)
                } else if detail {
                    self.show_neighbor_detail(l, json, now)
                } else {
                    self.show_neighbor(l, json, now)
                }
            }
            _ => Err(CmdError::Unknown),
        }
    }

    fn show_interface(
        &self,
        family: Option<bool>,
        json: bool,
        now: Instant,
    ) -> Result<String, CmdError> {
        // Interfaces that are configured but down are listed as well.
        let mut rows = vec![];
        for v6 in [false, true] {
            if family.is_some_and(|f| f != v6)
                || !self.conf.enabled
                || !self.conf.af[v6 as usize].enabled
            {
                continue;
            }
            for (name, c) in &self.conf.af[v6 as usize].ifs {
                let i = self.ifaces.by_name(name).map_or(0, |i| i.ifindex);
                let since = self.links.get(&(i, v6)).map(|l| l.since);
                let n = self.adjs.keys().filter(|a| matches!(a.0, Source::Link { ifindex, v6: f, .. } if (ifindex, f) == (i, v6)));
                rows.push((name, v6, since, self.conf.link_times(v6, c), n.count()));
            }
        }
        rows.sort();
        let state = |s: &Option<Instant>| if s.is_some() { "ACTIVE" } else { "DOWN" };
        let time = |s: &Option<Instant>| uptime(s.map_or_else(Default::default, |s| now - s));
        show(
            json,
            || {
                rows.iter().map(|(name, v6, since, (hold, interval), n)| {
                    (format!("{name}: {}", af(*v6)), json!({
                        "name": name, "addressFamily": af(*v6), "state": state(since), "upTime": time(since),
                        "helloInterval": interval, "helloHoldtime": hold, "adjacencyCount": n,
                    }))
                }).collect::<Map<_, _>>().into()
            },
            || {
                let mut o = format!(
                    "{:<4} {:<11} {:<6} {:<8} {:<12} {:>3}\n",
                    "AF", "Interface", "State", "Uptime", "Hello Timers", "ac"
                );
                for (name, v6, since, (hold, interval), n) in &rows {
                    putln!(
                        o,
                        "{:<4} {name:<11} {:<6} {:<8} {:<12} {n:>3}",
                        af(*v6),
                        state(since),
                        time(since),
                        format!("{interval}/{hold}")
                    );
                }
                o + "\n"
            },
        )
    }

    fn show_discovery(&self, family: Option<bool>, json: bool) -> Result<String, CmdError> {
        let l = || {
            self.adjs
                .iter()
                .filter(|a| family.is_none_or(|f| f == a.0 .0.is_ipv6()))
        };
        show(
            json,
            || {
                let l: Vec<Value> = l().map(|((s, id), a)| match s {
                    Source::Link { ifindex, v6, .. } => json!({"addressFamily": af(*v6), "neighborId": id.to_string(), "type": "link",
                        "interface": self.ifaces.name(*ifindex), "helloHoldtime": a.hold}),
                    Source::Target(t) => json!({"addressFamily": af(t.is_ipv6()), "neighborId": id.to_string(), "type": "targeted",
                        "peer": t.to_string(), "helloHoldtime": a.hold}),
                }).collect();
                if l.is_empty() {
                    json!({})
                } else {
                    json!({ "adjacencies": l })
                }
            },
            || {
                let mut o = format!(
                    "{:<4} {:<15} {:<8} {:<15} {:>9}\n",
                    "AF", "ID", "Type", "Source", "Holdtime"
                );
                for ((s, id), a) in l() {
                    put!(o, "{:<4} {:<15} ", af(s.is_ipv6()), id.to_string());
                    match s {
                        Source::Link { ifindex, .. } => {
                            put!(o, "{:<8} {:<15} ", "Link", self.ifaces.name(*ifindex))
                        }
                        Source::Target(t) => {
                            put!(o, "{:<8} ", "Targeted");
                            wide(&mut o, &t.to_string(), 15, 46);
                            o.push(' ');
                        }
                    }
                    putln!(o, "{:>9}", a.hold);
                }
                o + "\n"
            },
        )
    }

    fn show_discovery_detail(
        &self,
        family: Option<bool>,
        json: bool,
        now: Instant,
    ) -> Result<String, CmdError> {
        let fam = |v6: bool| family.is_none_or(|f| f == v6);
        let src = |s: &Source| match s {
            Source::Link { src, .. } | Source::Target(src) => *src,
        };
        let left = |a: &Adj| {
            a.expires
                .map_or(0, |e| (e.saturating_duration_since(now)).as_secs())
        };
        let ids = || self.id.unwrap_or(Ipv4Addr::UNSPECIFIED);
        let mut names: Vec<(String, u32)> = self
            .links
            .keys()
            .filter(|l| fam(l.1))
            .map(|l| (self.ifaces.name(l.0), l.0))
            .collect();
        names.dedup();
        let on = |i: u32| {
            self.adjs.iter().filter(move |a| {
                fam(a.0 .0.is_ipv6())
                    && matches!(a.0 .0, Source::Link { ifindex, .. } if ifindex == i)
            })
        };
        let at = |t: IpAddr| {
            self.adjs
                .iter()
                .filter(move |a| a.0 .0 == Source::Target(t))
        };
        let targets = || self.targets.keys().copied().filter(|t| fam(t.is_ipv6()));
        let transport = |v6: bool| {
            self.conf.af[v6 as usize]
                .transport
                .filter(|_| self.conf.af[v6 as usize].enabled)
        };
        if json {
            let list = |l: Vec<(&(Source, Id), &Adj)>| {
                let l = l.into_iter().map(|((s, id), a)| json!({"lsrId": id.to_string(), "sourceAddress": src(s).to_string(),
                    "transportAddress": a.transport.to_string(), "helloHoldtime": a.hold, "helloHoldtimeRemaining": left(a),
                    "dualStackCapabilityTlv": a.dual as u8}));
                l.collect::<Vec<Value>>()
            };
            let mut o = Map::new();
            o.insert("lsrId".into(), ids().to_string().into());
            for (v6, k) in [
                (false, "transportAddressIPv4"),
                (true, "transportAddressIPv6"),
            ] {
                if let Some(a) = transport(v6) {
                    o.insert(k.into(), a.to_string().into());
                }
            }
            let ifs: Map<_, _> = names
                .iter()
                .map(|(n, i)| {
                    let l = list(on(*i).collect());
                    (
                        n.clone(),
                        if l.is_empty() {
                            json!({})
                        } else {
                            json!({ "adjacencies": l })
                        },
                    )
                })
                .collect();
            o.insert("interfaces".into(), ifs.into());
            let ts: Map<_, _> = targets()
                .map(|t| {
                    let mut v =
                        json!({"sourceAddress": transport(t.is_ipv6()).map(|a| a.to_string())});
                    let l = list(at(t).collect());
                    if !l.is_empty() {
                        v["adjacencies"] = l.into();
                    }
                    (t.to_string(), v)
                })
                .collect();
            o.insert("targetedHellos".into(), ts.into());
            return show(true, || o.into(), String::new);
        }
        let mut o = format!("Local:\n  LSR Id: {}:0\n", ids());
        for v6 in [false, true] {
            if let Some(a) = transport(v6) {
                putln!(
                    o,
                    "  Transport Address (IPv{}): {a}",
                    if v6 { 6 } else { 4 }
                );
            }
        }
        let list = |o: &mut String, l: Vec<(&(Source, Id), &Adj)>| {
            for ((s, id), a) in l {
                putln!(o, "      LSR Id: {id}:0\n          Source address: {}\n          Transport address: {}", src(s), a.transport);
                putln!(
                    o,
                    "          Hello hold time: {} secs (due in {} secs)",
                    a.hold,
                    left(a)
                );
                putln!(
                    o,
                    "          Dual-stack capability TLV: {}",
                    if a.dual { "yes" } else { "no" }
                );
            }
        };
        let none = |empty: bool| if empty { "(no adjacencies)" } else { "" };
        o += "Discovery Sources:\n  Interfaces:\n";
        for (n, i) in &names {
            putln!(o, "    {n}: {}", none(on(*i).next().is_none()));
            list(&mut o, on(*i).collect());
        }
        o += "  Targeted Hellos:\n";
        for t in targets() {
            let us = transport(t.is_ipv6())
                .map(|a| a.to_string())
                .unwrap_or_default();
            putln!(o, "    {us} -> {t}: {}", none(at(t).next().is_none()));
            list(&mut o, at(t).collect());
        }
        Ok(o + "\n")
    }

    fn show_capabilities(&self, json: bool) -> Result<String, CmdError> {
        show(
            json,
            || json!({"capabilities": caps_json(Capabilities::OURS)}),
            || {
                let mut o = String::from("Supported LDP Capabilities\n");
                for (n, c) in CAPABILITIES {
                    putln!(o, " * {n} ({c})");
                }
                o + "\n"
            },
        )
    }

    fn show_sync(&self, json: bool, now: Instant) -> Result<String, CmdError> {
        let wait = self.conf.sync_wait.unwrap_or(crate::config::SYNC_WAIT);
        let left = |s: &Sync| {
            s.waiting
                .map_or(0, |t| t.saturating_duration_since(now).as_secs())
        };
        show(
            json,
            || {
                self.syncs.iter().map(|(i, s)| {
                    (self.ifaces.name(*i), json!({
                        "state": if s.up { "labelExchangeComplete" } else { "labelExchangeNotComplete" },
                        "waitTime": wait, "waitTimeRemaining": left(s), "timerRunning": s.waiting.is_some(),
                        "peerLdpId": s.peer.map(|p| p.to_string()).unwrap_or_default(),
                    }))
                }).collect::<Map<_, _>>().into()
            },
            || {
                let mut o = String::new();
                for (i, s) in &self.syncs {
                    putln!(
                        o,
                        "{}:\n    Status: {}",
                        self.ifaces.name(*i),
                        if s.up {
                            "initial label exchange complete"
                        } else {
                            "label exchange not complete"
                        }
                    );
                    if s.waiting.is_some() {
                        putln!(
                            o,
                            "    Wait time: {wait} seconds ({} seconds left)\n    Timer is running",
                            left(s)
                        );
                    } else {
                        putln!(o, "    Wait time: {wait} seconds\n    Timer is not running");
                    }
                    if let Some(p) = s.peer {
                        putln!(o, "    Peer LDP Identifier: {p}:0");
                    }
                }
                o
            },
        )
    }

    fn show_neighbor<'a>(
        &self,
        l: impl Iterator<Item = (&'a Id, &'a Neighbor)>,
        json: bool,
        now: Instant,
    ) -> Result<String, CmdError> {
        let time = |n: &Neighbor| uptime(n.up_since.map_or_else(Default::default, |t| now - t));
        if json {
            let l: Vec<Value> = l.map(|(id, n)| json!({"addressFamily": af(n.is_ipv6()), "neighborId": id.to_string(),
                "state": n.state.name(), "transportAddress": n.remote.to_string(), "upTime": time(n)})).collect();
            return show(
                true,
                || {
                    if l.is_empty() {
                        json!({})
                    } else {
                        json!({ "neighbors": l })
                    }
                },
                String::new,
            );
        }
        let mut o = format!(
            "{:<4} {:<15} {:<11} {:<15} {:<8}\n",
            "AF", "ID", "State", "Remote Address", "Uptime"
        );
        for (id, n) in l {
            put!(
                o,
                "{:<4} {:<15} {:<11} ",
                af(n.is_ipv6()),
                id.to_string(),
                n.state.name()
            );
            wide(&mut o, &n.remote.to_string(), 15, 48);
            putln!(o, " {:<8}", time(n));
        }
        Ok(o)
    }

    fn show_nbr_capabilities<'a>(
        &self,
        l: impl Iterator<Item = (&'a Id, &'a Neighbor)>,
        json: bool,
    ) -> Result<String, CmdError> {
        let l: Vec<_> = l.filter(|n| n.1.operational()).collect();
        show(
            json,
            || {
                l.iter().map(|(id, n)| {
                    (id.to_string(), json!({"sentCapabilities": caps_json(Capabilities::OURS), "receivedCapabilities": caps_json(n.caps)}))
                }).collect::<Map<_, _>>().into()
            },
            || {
                let mut o = String::new();
                for (id, n) in &l {
                    putln!(o, "Peer LDP Identifier: {id}:0\n{}", caps_text(n.caps));
                }
                o + "\n"
            },
        )
    }

    fn show_neighbor_detail<'a>(
        &self,
        l: impl Iterator<Item = (&'a Id, &'a Neighbor)>,
        json: bool,
        now: Instant,
    ) -> Result<String, CmdError> {
        let mut all = Map::new();
        let mut o = String::new();
        for (id, n) in l {
            let time = uptime(n.up_since.map_or_else(Default::default, |t| now - t));
            let auth = match self.conf.nbrs.get(id).and_then(|c| c.password.as_ref()) {
                Some(_) => "TCP MD5 Signature",
                None => "none",
            };
            let sources = |v6: bool| {
                self.adjs
                    .keys()
                    .filter(move |k| k.1 == *id && k.0.is_ipv6() == v6)
                    .map(|k| k.0)
            };
            if json {
                let count = |s: &[u32; 10]| {
                    STATS
                        .iter()
                        .zip(s)
                        .map(|(k, v)| json!({ k.1: v }))
                        .collect::<Vec<_>>()
                };
                let mut disc = Map::new();
                for v6 in [false, true] {
                    let l: Vec<Value> = sources(v6)
                        .map(|s| match s {
                            Source::Link { ifindex, .. } => {
                                format!("interface: {}", self.ifaces.name(ifindex)).into()
                            }
                            Source::Target(a) => format!("targetedHello: {a}").into(),
                        })
                        .collect();
                    if !l.is_empty() {
                        disc.insert(af(v6).into(), l.into());
                    }
                }
                all.insert(id.to_string(), json!({
                    "peerId": id.to_string(),
                    "tcpLocalAddress": n.local.to_string(), "tcpLocalPort": n.ports.0,
                    "tcpRemoteAddress": n.remote.to_string(), "tcpRemotePort": n.ports.1,
                    "authentication": auth, "sessionHoldtime": n.keepalive, "keepAliveInterval": n.keepalive / 3,
                    "state": n.state.name(), "upTime": time,
                    "sentMessages": count(&n.stats.sent), "receivedMessages": count(&n.stats.received),
                    "sentCapabilities": caps_json(Capabilities::OURS), "receivedCapabilities": caps_json(n.caps),
                    "discoverySources": disc,
                }));
                continue;
            }
            putln!(
                o,
                "Peer LDP Identifier: {id}:0\n  TCP connection: {}:{} - {}:{}",
                n.local,
                n.ports.0,
                n.remote,
                n.ports.1
            );
            putln!(o, "  Authentication: {auth}\n  Session Holdtime: {} secs; KeepAlive interval: {} secs", n.keepalive, n.keepalive / 3);
            putln!(
                o,
                "  State: {}; Downstream-Unsolicited\n  Up time: {time}\n  Messages sent/rcvd:",
                n.state.name()
            );
            for (i, k) in STATS.iter().enumerate() {
                putln!(
                    o,
                    "   - {} Messages: {}/{}",
                    k.0,
                    n.stats.sent[i],
                    n.stats.received[i]
                );
            }
            o += &caps_text(n.caps);
            o += "  LDP Discovery Sources:\n";
            for v6 in [false, true] {
                if sources(v6).next().is_some() {
                    putln!(o, "    IPv{}:", if v6 { 6 } else { 4 });
                }
                for s in sources(v6) {
                    match s {
                        Source::Link { ifindex, .. } => {
                            putln!(o, "      Interface: {}", self.ifaces.name(ifindex))
                        }
                        Source::Target(a) => putln!(o, "      Targeted Hello: {a}"),
                    }
                }
            }
            o.push('\n');
        }
        show(json, || all.into(), || o)
    }

    fn show_binding(
        &self,
        family: Option<bool>,
        w: &[&str],
        detail: bool,
        json: bool,
    ) -> Result<String, CmdError> {
        let (mut prefix, mut longer, mut nbr, mut local, mut remote) =
            (None::<Prefix>, false, None::<Id>, None, None);
        let mut w = w;
        while let Some((k, r)) = w.split_first() {
            match (*k, r) {
                ("longer-prefixes", _) if prefix.is_some() => (longer, w) = (true, r),
                ("neighbor", [v, r @ ..]) => (nbr, w) = (Some(parse(v, "LSR id")?), r),
                ("local-label", [v, r @ ..]) => (local, w) = (Some(number(v)?), r),
                ("remote-label", [v, r @ ..]) => (remote, w) = (Some(number(v)?), r),
                (p, _) if p.contains('/') => (prefix, w) = (Some(p.parse()?), r),
                _ => return Err(CmdError::Unknown),
            }
        }
        let l: Vec<(&Prefix, &Binding)> = self.bindings().iter().filter(|(p, b)| {
            family.is_none_or(|f| f == p.is_ipv6())
                && prefix.is_none_or(|x| x == **p || (longer && x.len() <= p.len() && x.contains(p.addr())))
                && local.is_none_or(|l| b.local == Some(l))
                // Kept only until a neighbor has released the label.
                && (b.local.is_some() || !b.received.is_empty() || b.route.is_some())
        }).collect();
        let from = |b: &'_ Binding| {
            let f =
                |x: &(&Id, &u32)| nbr.is_none_or(|n| n == *x.0) && remote.is_none_or(|r| r == *x.1);
            b.received
                .iter()
                .filter(f)
                .map(|(i, l)| (*i, *l, b.in_use(self, *i)))
                .collect::<Vec<_>>()
        };
        let to = |b: &Binding| {
            b.sent
                .keys()
                .filter(|i| nbr.is_none_or(|n| n == **i))
                .copied()
                .collect::<Vec<Id>>()
        };
        if detail {
            if json {
                let m: Map<_, _> = l.iter().map(|(p, b)| {
                    let to: Vec<Value> = to(b).iter().map(|i| json!({"neighborId": i.to_string()})).collect();
                    let from: Vec<Value> = from(b).iter().map(|(i, l, u)| json!({"neighborId": i.to_string(), "label": label(Some(*l)), "inUse": *u as u8})).collect();
                    (p.to_string(), json!({"localLabel": label(b.local), "advertisedTo": to, "remoteLabels": from}))
                }).collect();
                return show(true, || m.into(), String::new);
            }
            let mut o = String::new();
            for (p, b) in l {
                let (to, from) = (to(b), from(b));
                if remote.is_some() && from.is_empty() {
                    continue;
                }
                putln!(o, "{p}\n        Local binding: label: {}", label(b.local));
                if !to.is_empty() {
                    o += "        Advertised to:\n";
                }
                to.iter().for_each(|i| putln!(o, "            {i}:0"));
                o += if from.is_empty() {
                    "        No remote bindings\n"
                } else {
                    "        Remote bindings:\n"
                };
                for (i, l, used) in from {
                    putln!(
                        o,
                        "            {i}:0, label {}{}",
                        label(Some(l)),
                        if used { " (in use)" } else { "" }
                    );
                }
            }
            return Ok(o + "\n");
        }
        type Row<'a> = (&'a Prefix, Id, Option<u32>, Option<u32>, bool);
        let mut rows: Vec<Row> = vec![];
        for (p, b) in l {
            if b.received.is_empty() && remote.is_none() {
                rows.push((p, Ipv4Addr::UNSPECIFIED, b.local, None, false));
            }
            rows.extend(
                from(b)
                    .into_iter()
                    .map(|(i, l, u)| (p, i, b.local, Some(l), u)),
            );
        }
        show(
            json,
            || {
                let l: Vec<Value> = rows.iter().map(|(p, i, l, r, u)| json!({"addressFamily": af(p.is_ipv6()), "prefix": p.to_string(),
                    "neighborId": i.to_string(), "localLabel": label(*l), "remoteLabel": label(*r), "inUse": *u as u8})).collect();
                if l.is_empty() {
                    json!({})
                } else {
                    json!({ "bindings": l })
                }
            },
            || {
                let mut o = format!(
                    "{:<4} {:<20} {:<15} {:<11} {:<13} {:>6}\n",
                    "AF", "Destination", "Nexthop", "Local Label", "Remote Label", "In Use"
                );
                for (p, i, l, r, u) in &rows {
                    put!(o, "{:<4} ", af(p.is_ipv6()));
                    wide(&mut o, &p.to_string(), 20, 25);
                    putln!(
                        o,
                        " {:<15} {:<11} {:<13} {:>6}",
                        i.to_string(),
                        label(*l),
                        label(*r),
                        if *u { "yes" } else { "no" }
                    );
                }
                o + "\n"
            },
        )
    }

    fn show_vc(&self, w: &[&str], json: bool) -> Result<String, CmdError> {
        let (mut peer, mut name, mut vc, mut w) = (None::<Id>, None, None, w);
        while let Some((k, r)) = w.split_first() {
            match (*k, r) {
                ("interface", [v, r @ ..]) => (name, w) = (Some(*v), r),
                ("vc-id", [v, r @ ..]) => (vc, w) = (Some(number(v)?), r),
                (a, _) => (peer, w) = (Some(parse(a, "LSR id")?), r),
            }
        }
        let l = || {
            self.pws().iter().filter(|p| {
                peer.is_none_or(|x| x == p.lsr)
                    && name.is_none_or(|x| x == p.name)
                    && vc.is_none_or(|x| x == p.id)
            })
        };
        show(
            json,
            || {
                l().map(|p| {
                    let status = if self.pw_state(p).is_ok() { "up" } else { "down" };
                    (p.name.clone(), json!({"peerId": p.lsr.to_string(), "vcId": p.id, "vpnName": p.l2vpn, "status": status}))
                }).collect::<Map<_, _>>().into()
            },
            || {
                let mut o = format!(
                    "{:<9} {:<15} {:<10} {:<16} {:<10}\n",
                    "Interface", "Peer ID", "VC ID", "Name", "Status"
                );
                putln!(
                    o,
                    "{:<9} {:<15} {:<10} {:<16} {:<10}",
                    "---------",
                    "---------------",
                    "----------",
                    "----------------",
                    "----------"
                );
                for p in l() {
                    let status = if self.pw_state(p).is_ok() {
                        "UP"
                    } else {
                        "DOWN"
                    };
                    putln!(
                        o,
                        "{:<9} {:<15} {:<10} {:<16} {status:<10}",
                        p.name,
                        p.lsr.to_string(),
                        p.id,
                        p.l2vpn
                    );
                }
                o + "\n"
            },
        )
    }

    fn show_pw_binding(&self, w: &[&str], json: bool) -> Result<String, CmdError> {
        let (mut peer, mut local, mut remote, mut w) = (None::<Id>, None, None, w);
        while let Some((k, r)) = w.split_first() {
            match (*k, r) {
                ("local-label", [v, r @ ..]) => (local, w) = (Some(number(v)?), r),
                ("remote-label", [v, r @ ..]) => (remote, w) = (Some(number(v)?), r),
                (a, _) => (peer, w) = (Some(parse(a, "LSR id")?), r),
            }
        }
        let l = || {
            self.pws().iter().filter(|p| {
                peer.is_none_or(|x| x == p.lsr)
                    && local.is_none_or(|x| p.sent.is_some_and(|s| s.label == x))
                    && remote.is_none_or(|x| p.remote.is_some_and(|r| r.label == x))
            })
        };
        let ty = |t: u16| {
            if t == PW_ETHERNET_TAGGED {
                "Eth Tagged"
            } else {
                "Ethernet"
            }
        };
        show(
            json,
            || {
                l().map(|p| {
                    let mut v = json!({"destination": p.lsr.to_string(), "vcId": p.id, "localLabel": "unassigned", "remoteLabel": "unassigned"});
                    if let Some(s) = p.sent {
                        v["localLabel"] = s.label.into();
                        v["localControlWord"] = (s.fec.control_word as u8).into();
                        v["localVcType"] = ty(p.ty).into();
                        v["localGroupID"] = 0.into();
                        v["localIfMtu"] = p.mtu.into();
                        v["lastFailureReason"] = self.pw_state(p).err().unwrap_or("No Error").into();
                    }
                    if let Some(r) = p.remote {
                        v["remoteLabel"] = r.label.into();
                        v["remoteControlWord"] = (r.fec.control_word as u8).into();
                        v["remoteVcType"] = ty(p.ty).into();
                        v["remoteGroupID"] = r.fec.group.into();
                        v["remoteIfMtu"] = r.fec.mtu.unwrap_or(0).into();
                    }
                    (format!("{}: {}", p.lsr, p.id), v)
                }).collect::<Map<_, _>>().into()
            },
            || {
                let mut o = String::new();
                for p in l() {
                    putln!(o, "  Destination Address: {}, VC ID: {}", p.lsr, p.id);
                    match p.sent {
                        Some(s) => {
                            putln!(o, "    Local Label:  {}\n        Cbit: {},    VC Type: {},    GroupID: 0", s.label, s.fec.control_word as u8, ty(p.ty));
                            putln!(
                                o,
                                "        MTU: {}\n        Last failure: {}",
                                p.mtu,
                                self.pw_state(p).err().unwrap_or("No Error")
                            );
                        }
                        None => o += "    Local Label: unassigned\n",
                    }
                    match p.remote {
                        Some(r) => {
                            putln!(o, "    Remote Label: {}\n        Cbit: {},    VC Type: {},    GroupID: {}", r.label, r.fec.control_word as u8, ty(p.ty), r.fec.group);
                            putln!(o, "        MTU: {}", r.fec.mtu.unwrap_or(0));
                        }
                        None => o += "    Remote Label: unassigned\n",
                    }
                }
                o + "\n"
            },
        )
    }
}

fn on(c: Capabilities) -> impl Iterator<Item = (&'static str, &'static str)> {
    let on = [c.dynamic, c.typed_wildcard, c.unrecognized_notification];
    CAPABILITIES
        .into_iter()
        .zip(on)
        .filter(|x| x.1)
        .map(|x| x.0)
}

fn caps_json(c: Capabilities) -> Vec<Value> {
    on(c)
        .map(|(n, t)| json!({"description": n, "tlvType": t}))
        .collect()
}

fn caps_text(c: Capabilities) -> String {
    let mut o = String::from("  Capabilities Sent:\n");
    for (n, t) in on(Capabilities::OURS) {
        putln!(o, "   - {n} ({t})");
    }
    o += "  Capabilities Received:\n";
    for (n, t) in on(c) {
        putln!(o, "   - {n} ({t})");
    }
    o
}
