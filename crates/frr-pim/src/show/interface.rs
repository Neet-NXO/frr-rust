//! Interfaces and neighbors.

use super::*;
use serde_json::json;

/// How many (*,G) and (S,G) have state on an interface.
fn channels(v: &View, vif: u8) -> usize {
    tree::channels(v).iter().filter(|c| c.vif.vif == vif).count()
}

/// Sources next to us that we are the first hop router for.
fn first_hop<'a>(v: &View<'a>, vif: u8) -> Vec<(IpAddr, IpAddr, &'a Sg)> {
    let l = v.e.groups.iter().flat_map(|(g, x)| x.sources.iter().map(move |(s, x)| (*s, *g, &**x)));
    l.filter(|x| x.2.rpf.vif == Some(vif) && tree::is_first_hop(x.2)).collect()
}

pub fn mlag_interfaces(v: &View, args: &[&str], o: &mut Out) {
    list(v, args, true, o)
}
pub fn interfaces(v: &View, args: &[&str], o: &mut Out) {
    list(v, args, false, o)
}

fn list(v: &View, args: &[&str], mlag: bool, o: &mut Out) {
    let ifs: Vec<If> = v.ifs().into_iter().filter(|i| !mlag || i.vif.is_some_and(|x| x.conf.active_active)).collect();
    if let [name, ..] = args {
        return single(v, &ifs, name, o);
    }
    let mut t = Table::new("Interface|State|Address|PIM Nbrs|PIM DR|FHR|IfChannels");
    for i in &ifs {
        let (addr, nbrs, dr, n, fhr) = match i.vif {
            Some(x) => (x.addr, x.neighbors.len(), Some(x.dr).filter(|_| !x.is_dr()), channels(v, x.vif), first_hop(v, x.vif).len()),
            None => (v.e.any(), 0, None, 0, 0),
        };
        if let Some(j) = &mut o.json {
            let mut r = v.if_json(i);
            r.insert("pimNeighbors".into(), nbrs.into());
            r.insert("pimIfChannels".into(), n.into());
            r.insert("firstHopRouterCount".into(), fhr.into());
            r.insert("pimDesignatedRouter".into(), star(dr.unwrap_or(addr)).into());
            if dr.is_none() {
                r.insert("pimDesignatedRouterLocal".into(), true.into());
            }
            j.insert(i.name.into(), r.into());
        } else {
            let dr = dr.map_or("local".to_string(), |d| d.to_string());
            // FRR means to print the number of sources, but always prints 0.
            t.row(&[&i.name, &if i.up() { "up" } else { "down" }, &addr, &nbrs, &dr, &fhr, &n]);
        }
    }
    if o.json.is_none() {
        t.end(o);
    }
}

fn single(v: &View, ifs: &[If], name: &str, o: &mut Out) {
    let mut found = false;
    for i in ifs.iter().filter(|i| name == "detail" || i.name == name) {
        found = true;
        let Some(x) = i.vif else {
            if let Some(j) = &mut o.json {
                j.insert(i.name.into(), v.if_json(i).into());
            } else {
                out!(o, "Interface  : {}\nState      : {}\nAddress    : {}\n", i.name, if i.up() { "up" } else { "down" }, v.e.any());
            }
            continue;
        };
        let (c, st) = (&x.conf, &x.stats);
        let more: Vec<_> = x.link.addrs.iter().filter(|a| a.0 != x.addr && a.0.is_ipv6() == v.v6 && !a.0.is_loopback()).collect();
        let sources = first_hop(v, x.vif);
        let hello = v.left(if c.passive { 0 } else { x.hello_at() });
        let up = v.ago(x.since);
        let highest = x.neighbors.values().filter_map(|n| n.hello.lan_delay).fold((0, 0), |a, d| (a.0.max(d.0), a.1.max(d.1)));
        let delay = v.e.lan_delay(x.vif);
        if let Some(j) = &mut o.json {
            let mut r = v.if_json(i);
            let mut set = |k: &str, x: Value| drop(r.insert(k.into(), x));
            if let Some(a) = c.use_source {
                set("useSource", a.to_string().into());
            }
            set("secondaryAddressList", more.iter().map(|a| a.0.to_string()).collect::<Vec<_>>().into());
            if c.passive {
                set("passive", true.into());
            }
            if !x.neighbors.is_empty() {
                let l: Obj = x.neighbors.iter().map(|(a, n)| (a.to_string(), json!({"address": a, "upTime": v.ago(n.since), "holdtime": v.left(n.expires)}))).collect();
                set("neighbors", l.into());
            }
            set("drAddress", x.dr.to_string().into());
            set("drPriority", c.dr_priority.into());
            set("drUptime", v.since(x.dr_since).into());
            set("drElections", x.dr_changes.into());
            set("drChanges", x.dr_changes.into());
            if !sources.is_empty() {
                let mut f = Obj::new();
                for (s, g, e) in &sources {
                    at(&mut f, &g.to_string()).insert(s.to_string(), json!({"source": s, "group": g, "upTime": v.ago(e.e.changed)}));
                }
                set("firstHopRouter", f.into());
            }
            let jp = c.join_prune.unwrap_or(v.e.conf.join_prune);
            for (k, n) in [
                ("helloPeriod", c.hello as u64), ("holdTime", c.holdtime() as u64), ("joinPruneInterval", jp as u64),
                ("assertInterval", c.assert_interval as u64), ("assertOverrideInterval", c.assert_override() as u64),
            ] {
                set(k, n.into());
            }
            set("helloTimer", hello.into());
            set("helloStatStart", up.into());
            for (k, n) in [
                ("helloReceived", st.hello_rx as u64), ("helloReceivedFailed", st.hello_errors as u64), ("helloSend", st.hello_tx as u64),
                ("hellosendFailed", 0), ("helloGenerationId", x.gen_id as u64),
                ("effectivePropagationDelay", delay.0), ("effectiveOverrideInterval", delay.1), ("joinPruneOverrideInterval", delay.0 + delay.1),
                ("propagationDelay", c.propagation_delay as u64), ("propagationDelayHighest", highest.0 as u64),
                ("overrideInterval", c.override_interval as u64), ("overrideIntervalHighest", highest.1 as u64),
            ] {
                set(k, n.into());
            }
            if c.bsm {
                set("bsmEnabled", true.into());
            }
            if c.unicast_bsm {
                set("ucastBsmEnabled", true.into());
            }
            j.insert(i.name.into(), r.into());
            continue;
        }
        out!(o, "Interface  : {}", i.name);
        out!(o, "State      : {}", if i.up() { "up" } else { "down" });
        if let Some(a) = c.use_source {
            out!(o, "Use Source : {a}");
        }
        out!(o, "Address    : {} (primary)", x.addr);
        for a in &more {
            out!(o, "             {}/{}", a.0, a.1);
        }
        if c.passive {
            out!(o, "Passive    : yes");
        }
        out!(o, "");
        if !x.neighbors.is_empty() {
            out!(o, "PIM Neighbors\n-------------");
            for (a, n) in &x.neighbors {
                out!(o, "{:<15} : up for {}, holdtime expires in {}", a.to_string(), v.ago(n.since), v.left(n.expires));
            }
            out!(o, "\n");
        }
        out!(o, "Designated Router\n-----------------");
        out!(o, "Address   : {}", x.dr);
        out!(o, "Priority  : {}({})", c.dr_priority, x.neighbors.values().filter(|n| n.hello.dr_priority.is_none()).count());
        out!(o, "Uptime    : {}", v.since(x.dr_since));
        out!(o, "Elections : {}\nChanges   : {}\n\n", x.dr_changes, x.dr_changes);
        if !sources.is_empty() {
            out!(o, "FHR - First Hop Router\n----------------------");
            for (s, g, e) in &sources {
                out!(o, "{g} : {s} is a source, uptime is {}", v.ago(e.e.changed));
            }
            out!(o, "\n");
        }
        out!(o, "Hellos\n------");
        out!(o, "Period         : {}\nHoldTime       : {}\nTimer          : {hello}\nStatStart      : {up}", c.hello, c.holdtime());
        out!(o, "Receive        : {}\nReceive Failed : {}\nSend           : {}\nSend Failed    : 0", st.hello_rx, st.hello_errors, st.hello_tx);
        out!(o, "Generation ID  : {:08x}\n\n", x.gen_id);
        flags(&x.link, o);
        out!(o, "Join Prune Interval\n-------------------");
        out!(o, "LAN Delay                    : {}", yes(x.neighbors.values().all(|n| n.hello.lan_delay.is_some())));
        out!(o, "Effective Propagation Delay  : {} msec", delay.0);
        out!(o, "Effective Override Interval  : {} msec", delay.1);
        out!(o, "Join Prune Override Interval : {} msec\n\n", delay.0 + delay.1);
        out!(o, "LAN Prune Delay\n---------------");
        out!(o, "Propagation Delay           : {} msec", c.propagation_delay);
        out!(o, "Propagation Delay (Highest) : {} msec", highest.0);
        out!(o, "Override Interval           : {} msec", c.override_interval);
        out!(o, "Override Interval (Highest) : {} msec\n\n", highest.1);
        out!(o, "BSM Status\n----------");
        out!(o, "Bsm Enabled          : {}\nUnicast Bsm Enabled  : {}\n\n", yes(c.bsm), yes(c.unicast_bsm));
    }
    if !found && o.json.is_none() {
        out!(o, "% No such interface");
    }
}

pub fn flags(l: &Link, o: &mut Out) {
    out!(o, "Flags\n-----");
    out!(o, "All Multicast   : no");
    out!(o, "Broadcast       : {}", yes(!l.loopback && !l.pointopoint));
    out!(o, "Deleted         : no");
    out!(o, "Interface Index : {}", l.ifindex);
    out!(o, "Multicast       : {}", yes(l.multicast));
    out!(o, "Promiscuous     : no\n\n");
}

pub fn neighbors(v: &View, args: &[&str], o: &mut Out) {
    if let [name, ..] = args {
        return neighbor(v, name, o);
    }
    let mut t = Table::new("Interface|Neighbor|Uptime|Holdtime|DR Pri");
    for x in v.vifs().into_iter().filter(|x| x.conf.pim) {
        let name = &x.link.name;
        if let Some(j) = &mut o.json {
            at(j, name);
        }
        for (a, n) in &x.neighbors {
            let (up, hold, prio) = (v.ago(n.since), v.left(n.expires), n.hello.dr_priority.unwrap_or(0));
            if let Some(j) = &mut o.json {
                at(j, name).insert(a.to_string(), json!({
                    "interface": name, "neighbor": a, "upTime": up, "holdTime": hold, "holdTimeMax": n.holdtime(), "drPriority": prio,
                }));
            } else {
                t.row(&[name, a, &up, &hold, &prio]);
            }
        }
    }
    if o.json.is_none() {
        t.end(o);
    }
}

/// By interface or address, or `detail`.
fn neighbor(v: &View, name: &str, o: &mut Out) {
    let mut found = false;
    for x in v.vifs() {
        for (a, n) in x.neighbors.iter().filter(|n| name == "detail" || name == x.link.name || name == n.0.to_string()) {
            found = true;
            let h = &n.hello;
            let (up, hold, prio, id) = (v.ago(n.since), v.left(n.expires), h.dr_priority.unwrap_or(0), h.gen_id.unwrap_or(0));
            let bfd = x.conf.bfd.as_ref().and_then(|_| v.e.io.bfd_info(x.link.ifindex, x.addr, *a));
            let options = [
                ("Address List", "helloOptionAddressList", !h.addresses.is_empty()),
                ("DR Priority", "helloOptionDrPriority", h.dr_priority.is_some()),
                ("Generation ID", "helloOptionGenerationId", h.gen_id.is_some()),
                ("Holdtime", "helloOptionHoldtime", h.holdtime.is_some()),
                ("LAN Prune Delay", "helloOptionLanPruneDelay", h.lan_delay.is_some()),
                ("T-bit", "helloOptionTBit", h.lan_delay.is_some_and(|d| d.2)),
            ];
            if let Some(j) = &mut o.json {
                let mut r = obj(json!({"interface": x.link.name, "address": a, "upTime": up, "holdtime": hold, "drPriority": prio, "generationId": id}));
                r.extend(options.iter().filter(|p| p.2).map(|p| (p.1.to_string(), true.into())));
                r.extend(bfd.map(|b| ("peerBfdInfo".to_string(), b.json())));
                j.entry(&x.link.name).or_insert_with(|| v.vif_json(x).into()).as_object_mut().expect("object").insert(a.to_string(), r.into());
                continue;
            }
            let (p, i, _) = h.lan_delay.unwrap_or_default();
            out!(o, "Interface : {}\nNeighbor  : {a}", x.link.name);
            out!(o, "    Uptime                         : {up}");
            out!(o, "    Holdtime                       : {hold}");
            out!(o, "    DR Priority                    : {prio}");
            out!(o, "    Generation ID                  : {id:08x}");
            out!(o, "    Override Interval (msec)       : {i}");
            out!(o, "    Propagation Delay (msec)       : {p}");
            for (text, _, on) in options {
                out!(o, "    Hello Option - {text:<15} : {}", yes(on));
            }
            if let Some(b) = bfd {
                out!(o, "{}", b.text().trim_end());
            }
            out!(o, "");
        }
    }
    if !found && o.json.is_none() {
        out!(o, "% No such interface or neighbor");
    }
}

pub fn secondary(v: &View, _: &[&str], o: &mut Out) {
    let mut t = Table::new("Interface|Address|Neighbor|Secondary");
    for x in v.vifs() {
        for (a, n) in &x.neighbors {
            for s in &n.hello.addresses {
                t.row(&[&x.link.name, &x.addr, a, &rib_api::Prefix::host(*s)]);
            }
        }
    }
    t.end(o);
}

pub fn traffic(v: &View, args: &[&str], o: &mut Out) {
    const NAMES: [&str; 7] = ["hello", "join", "prune", "register", "registerStop", "assert", "bsm"];
    if o.json.is_none() {
        out!(o, "\n{:<16}{:<17}{:<17}{:<17}{:<17}{:<17}{:<17}{:<17}", "Interface", "    HELLO", "    JOIN", "   PRUNE", "   REGISTER", "  REGISTER-STOP", "  ASSERT", "    BSM");
        out!(o, "{:<14}{:<18}{:<17}{:<17}{:<17}{:<17}{:<17}{:<17}", "", "      Rx/Tx", "     Rx/Tx", "    Rx/Tx", "    Rx/Tx", "     Rx/Tx", "    Rx/Tx", "    Rx/Tx");
        out!(o, "{}", "-".repeat(111));
    }
    let mut found = false;
    for i in v.ifs().iter().filter(|i| args.first().is_none_or(|n| *n == i.name)) {
        found = true;
        let s = i.vif.map(|x| x.stats).unwrap_or_default();
        let n = [
            (s.hello_rx, s.hello_tx), (s.join_rx, s.join_tx), (s.prune_rx, s.prune_tx), (s.register_rx, s.register_tx),
            (s.register_stop_rx, s.register_stop_tx), (s.assert_rx, s.assert_tx), (s.bsm_rx, s.bsm_tx),
        ];
        if let Some(j) = &mut o.json {
            let mut r = v.if_json(i);
            for (name, (rx, tx)) in NAMES.iter().zip(n) {
                r.insert(format!("{name}Rx"), rx.into());
                r.insert(format!("{name}Tx"), tx.into());
            }
            j.insert(i.name.into(), r.into());
        } else {
            let _ = write!(o.text, "{:<16} {:>8}/{:<8}", i.name, n[0].0, n[0].1);
            for (rx, tx) in &n[1..] {
                let _ = write!(o.text, " {rx:>7}/{tx:<7}");
            }
            o.text.push('\n');
        }
    }
    if !found && !args.is_empty() && o.json.is_none() {
        out!(o, "% No such interface");
    }
}

pub fn statistics(v: &View, args: &[&str], o: &mut Out) {
    let b = &v.e.bsr;
    if let Some(j) = &mut o.json {
        j.insert("bsmRx".into(), b.received.into());
        j.insert("bsmTx".into(), b.sent.into());
        j.insert("bsmDropped".into(), b.dropped.into());
    } else {
        out!(o, "BSM Statistics :\n----------------");
        out!(o, "Number of Received BSMs : {}\nNumber of Forwared BSMs : {}\nNumber of Dropped BSMs  : {}\n", b.received, b.sent, b.dropped);
    }
    let only = args.strip_prefix(&["interface"]).and_then(|a| a.first());
    for i in v.ifs().iter().filter(|i| only.is_none_or(|n| *n == i.name)) {
        let [off, unicast, scope] = i.vif.map(|x| x.stats.bsm_refused).unwrap_or_default();
        if let Some(j) = &mut o.json {
            j.insert(i.name.into(), json!({"If Name": i.name, "bsmDroppedConfig": off, "bsmDroppedUnicast": unicast, "bsmDroppedInvalidScopeZone": scope}));
        } else {
            out!(o, "Interface : {}\n-------------------", i.name);
            out!(o, "Number of BSMs dropped due to config miss : {off}");
            out!(o, "Number of unicast BSMs dropped : {unicast}");
            out!(o, "Number of BSMs dropped due to invalid scope zone : {scope}\n");
        }
    }
}

pub fn multicast(v: &View, _: &[&str], o: &mut Out) {
    let k = v.kern.as_ref().map(|k| k.borrow());
    let (m, p) = k.as_ref().map_or((-1, -1), |k| k.descriptors());
    let since = v.e.active().map(|x| x.since).min();
    out!(o, "Router MLAG Role: {}", k.as_ref().map_or(Role::None, |k| k.shared.mlag.borrow().role()).name());
    out!(o, "Mroute socket descriptor: {m}({})\nPIM Register socket descriptor: {p}({})", v.name, v.name);
    out!(o, "Mroute socket uptime: {}\n", since.map_or("--:--:--".into(), |t| v.ago(t)));
    out!(o, "Maximum highest VifIndex: {}\n", MAX_VIFS - 1);
    let c = &v.e.conf;
    out!(o, "Upstream Join Timer: {} secs\nJoin/Prune Holdtime: {} secs", c.join_prune, c.join_prune as u32 * 7 / 2);
    let on = |b| if b { "Enable" } else { "Disable" };
    out!(o, "PIM ECMP: {}\nPIM ECMP Rebalance: {}\n", on(c.ecmp || c.ecmp_rebalance), on(c.ecmp_rebalance));
    tree::rpf_stats(v, o);
    let s = &v.e.ops;
    out!(o, "\nScan OIL - Last: {}  Events: {}", v.since(s.scan_at), s.scans);
    out!(o, "MFC Add  - Last: {}  Events: {}", v.since(s.mfc_add_at), s.mfc_adds);
    out!(o, "MFC Del  - Last: {}  Events: {}", v.since(s.mfc_del_at), s.mfc_dels);
    multicast_count(v, &[], o);
}

pub fn multicast_count(v: &View, _: &[&str], o: &mut Out) {
    let k = v.kern.as_ref().map(|k| k.borrow());
    let mut t = Table::new("Interface|Address|ifi|Vif|PktsIn|PktsOut|BytesIn|BytesOut");
    for i in v.ifs() {
        let addr = i.vif.map_or(v.e.any(), |x| x.addr);
        let n = u8::try_from(i.number()).ok().and_then(|n| k.as_ref()?.vif_count(n)).unwrap_or_default();
        if let Some(j) = &mut o.json {
            j.insert(i.name.into(), json!({
                "name": i.name, "state": if i.up() { "up" } else { "down" }, "address": addr, "ifIndex": i.index(), "vif": i.number(),
                "pktsIn": n[0], "pktsOut": n[1], "bytesIn": n[2], "bytesOut": n[3],
            }));
        } else {
            t.row(&[&i.name, &star(addr), &i.index(), &i.number(), &n[0], &n[1], &n[2], &n[3]]);
        }
    }
    if o.json.is_none() {
        out!(o, "");
        t.end(o);
    }
}

pub fn ssmpingd(v: &View, _: &[&str], o: &mut Out) {
    out!(o, "Source          Socket Address          Port Uptime   Requests");
    let Some(k) = &v.kern else { return };
    for (a, p) in &k.borrow().pings {
        out!(o, "{:<15} {:>6} {:<15} {:>5} {:>8} {:>8}", star(*a), p.fd(), a.to_string(), crate::io::SSMPING_PORT, hhmmss(p.since.elapsed().as_secs()), p.requests);
    }
}

/// What is known about the other router of a pair, see `crate::mlag`. The names are FRR's.
pub fn mlag_summary(v: &View, _: &[&str], o: &mut Out) {
    let none = crate::mlag::Link::default();
    let k = v.kern.as_ref().map(|k| k.borrow().shared.clone());
    let link = k.as_ref().map(|s| s.mlag.borrow());
    let m = link.as_deref().unwrap_or(&none);
    let p = m.pair().unwrap_or_default();
    let (role, local, anycast) = (p.role.name(), p.local.unwrap_or(v.e.any()), m.anycast().unwrap_or(v.e.any()));
    let s = &m.stats;
    if let Some(j) = &mut o.json {
        *j = obj(json!({
            "mlagConnUp": m.connected(), "mlagPeerConnUp": p.peer, "mlagPeerZebraUp": p.peer_frr, "mlagRole": role,
            "localVtepIp": local, "anycastVtepIp": anycast, "peerlinkRif": p.peerlink,
            "connStats": {
                "mlagConnFlaps": s.conn_downs, "mlagPeerConnFlaps": s.peer_downs, "mlagPeerZebraFlaps": s.peer_frr_downs,
                "mrouteAddRx": s.add_rx, "mrouteAddTx": s.add_tx, "mrouteDelRx": s.del_rx, "mrouteDelTx": s.del_tx,
                "mlagStatusUpdates": s.status, "peerZebraStatusUpdates": s.status, "pimStatusUpdates": 0, "vxlanUpdates": s.status,
            },
        }));
        return;
    }
    let up = |b| if b { "up" } else { "down" };
    out!(o, "MLAG daemon connection: {}\nMLAG peer state: {}\nZebra peer state: {}", up(m.connected()), up(p.peer), up(p.peer_frr));
    out!(o, "MLAG role: {role}\nLocal VTEP IP: {local}\nAnycast VTEP IP: {anycast}\nPeerlink: {}", p.peerlink);
    out!(o, "Session flaps: mlagd: {} mlag-peer: {} zebra-peer: {}\nMessage Statistics:", s.conn_downs, s.peer_downs, s.peer_frr_downs);
    out!(o, "  mroute adds: rx: {}, tx: {}\n  mroute dels: rx: {}, tx: {}\n  peer zebra status updates: {}", s.add_rx, s.add_tx, s.del_rx, s.del_tx, s.status);
    out!(o, "  PIM status updates: 0\n  VxLAN updates: {}", s.status);
}
