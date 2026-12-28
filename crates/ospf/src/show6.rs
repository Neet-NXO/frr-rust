//! `show ipv6 ospf6 ...`, as FRR prints it.

use crate::codec::*;
use crate::conf::*;
use crate::engine::*;
use crate::lsa::*;
use crate::module::Member;
use crate::show::{border_routers, due, obj, pretty, reason, Args};
use crate::spf::{Kind, Nh, Node, Route, RouterPath};
use igp::timer::Ms;
use igp::wire::{be32, ip4};
use rib_api::{InterfaceInfo, Prefix, Proto};
use serde_json::{json, Map, Value};
use std::collections::BTreeSet;
use std::fmt::Write;
use std::net::{IpAddr, Ipv4Addr};

/// Hours, minutes and seconds.
fn clock(ms: Ms) -> String {
    let s = ms / 1000;
    match s / 86_400 {
        0 => format!("{:02}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60),
        d if d < 7 => format!("{d}d{:02}h{:02}m", s / 3600 % 24, s / 60 % 60),
        d => format!("{:02}w{}d{:02}h", d / 7, d % 7, s / 3600 % 24),
    }
}

fn options(o: u32) -> String {
    let b = |bit, on, off| if o & bit != 0 { on } else { off };
    format!(
        "{}|{}|{}|-|-|{}|{}|{}|{}|{}|{}",
        b(v3::O_AT, "AT", "--"), b(0x200, "L", "-"), b(0x100, "AF", "--"), b(v3::O_DC, "DC", "--"), b(v3::O_R, "R", "-"), b(v3::O_N, "N", "-"),
        b(4, "MC", "--"), b(v3::O_E, "E", "-"), b(v3::O_V6, "V6", "--")
    )
}

fn prefix_options(o: u8) -> String {
    let b = |bit, on| if o & bit != 0 { on } else { "--" };
    format!("{}|{}|{}|{}|{}", b(v3::P_DN, "DN"), b(v3::P_P, "P"), b(4, "MC"), b(v3::P_LA, "LA"), b(v3::P_NU, "NU"))
}

fn router_bits(f: u8) -> String {
    let b = |bit, on| if f & bit != 0 { on } else { '-' };
    format!("----{}{}{}{}", b(8, 'W'), b(R_V, 'V'), b(R_E, 'E'), b(R_B, 'B'))
}

/// Areas are named the way they were configured; a small number is most likely.
fn area_name(a: u32) -> String {
    if a < 256 { a.to_string() } else { ip4(a).to_string() }
}

fn if_state(s: IfState) -> &'static str {
    match s {
        IfState::Down => "Down",
        IfState::Loopback => "Loopback",
        IfState::Waiting => "Waiting",
        IfState::P2p => "PointToPoint",
        IfState::DrOther => "DROther",
        IfState::Backup => "BDR",
        IfState::Dr => "DR",
    }
}

fn nbr_state(s: NbrState) -> &'static str {
    match s {
        NbrState::TwoWay => "Twoway",
        s => crate::show::nbr_state(s),
    }
}

fn iface_kind(l: &InterfaceInfo) -> &'static str {
    match () {
        _ if l.loopback => "LOOPBACK",
        _ if l.pointopoint => "POINTOPOINT",
        _ if l.broadcast => "BROADCAST",
        _ => "BROADCAST",
    }
}

pub fn show(ms: &mut [Member], a: &[&str], now: Ms) -> Option<String> {
    let a = Args::new(a);
    let mut o = String::new();
    let mut all = Map::new();
    if a.words == ["vrfs"] {
        ms.iter_mut().for_each(|m| m.e.now = now);
        return Some(crate::show::vrfs(ms, a.json));
    }
    for m in ms {
        m.e.now = now;
        if !a.takes(m) {
            continue;
        }
        let e = &m.e;
        if a.vrf.is_some() && !a.json {
            let _ = writeln!(o, "VRF Name: {}", m.name.1);
        }
        let mut j = Map::new();
        if a.vrf == Some("all") {
            j.insert("vrfName".into(), json!(m.name.1));
            j.insert("vrfId".into(), json!(e.vrf.0));
        }
        match &a.words[..] {
            [] => general(e, &mut o, &mut j),
            ["interface", "traffic", r @ ..] => traffic(e, r.first().copied(), &mut o, &mut j),
            ["interface", "prefix", r @ ..] => connected(e, None, r, &mut o, &mut j)?,
            ["interface", n, "prefix", r @ ..] => connected(e, Some(n), r, &mut o, &mut j)?,
            ["interface", r @ ..] => interfaces(e, r.first().copied(), &mut o, &mut j),
            ["neighbor", r @ ..] => neighbors(e, r, &mut o, &mut j),
            ["route", r @ ..] => routes(e, r, &mut o, &mut j)?,
            ["border-routers", r @ ..] if !a.json => routers(e, r, &mut o),
            ["database", r @ ..] => database(e, r, a.json, &mut o, &mut j)?,
            ["redistribute"] => redistribute(e, &mut o, &mut j),
            ["spf", "tree"] => {
                for id in e.areas.keys() {
                    j.insert(area_name(*id), tree(e, *id, &mut o));
                }
            }
            ["area", id, "spf", "tree"] if !a.json => drop(tree(e, igp::cfg::dotted(id).ok()?, &mut o)),
            ["linkstate", r @ ..] if !a.json => linkstate(e, r, &mut o)?,
            ["summary-address", ..] => aggregates(e, &m.name.1, a.words.len() > 1, &mut o, &mut j),
            ["graceful-restart", "helper", ..] => helper(e, a.words.len() > 2, &mut o, &mut j),
            ["zebra"] => {
                let l: Vec<&str> = e.conf.redist_protos().iter().map(|p| p.name()).collect();
                let _ = writeln!(o, "Zebra Information\n  fail: 0\n  redistribute default: 0\n  redistribute: {}", l.join(" "));
                j.insert("zebraInformation".into(), json!({"fail": 0, "redistributeDefault": 0, "redistribute": l}));
            }
            ["statistics"] => {
                let _ = writeln!(o, "{:#?}", e.stats);
            }
            _ => return None,
        }
        if a.json {
            if a.vrf == Some("all") || a.words.first() == Some(&"summary-address") {
                all.insert(m.name.1.clone(), Value::Object(j));
            } else {
                all.append(&mut j);
            }
        }
    }
    Some(if a.json { pretty(&Value::Object(all)) } else { o })
}

fn general(e: &Engine, o: &mut String, j: &mut Map<String, Value>) {
    let c = &e.conf;
    let up = clock(e.now.saturating_sub(e.started));
    let t = &c.spf;
    let hold = (e.throttle.hold() / t.initial.max(1)).max(1);
    let distance = c.distance.all.unwrap_or(110);
    let seq = e.crypt_seq;
    let _ = write!(
        o,
        " OSPFv3 Routing Process (0) with Router-ID {}\n Running {up}\n LSA minimum arrival {} msecs\n Maximum-paths {}\n \
         Administrative distance {distance}\n Initial SPF scheduling delay {} millisec(s)\n \
         Minimum hold time between consecutive SPFs {} millsecond(s)\n Maximum hold time between consecutive SPFs {} millsecond(s)\n \
         Hold time multiplier is currently {hold}\n SPF algorithm ",
        ip4(e.rid), c.min_arrival, c.max_paths, t.delay, t.initial, t.max
    );
    for (k, v) in obj(json!({
        "routerId": ip4(e.rid).to_string(), "running": up, "lsaMinimumArrivalMsecs": c.min_arrival, "spfScheduleDelayMsecs": t.delay,
        "holdTimeMinMsecs": t.initial, "holdTimeMaxMsecs": t.max, "holdTimeMultiplier": hold, "maximumPaths": c.max_paths, "preference": distance,
        "spfHasRun": e.stats.spf_runs > 0,
    })) {
        j.insert(k, v);
    }
    if e.stats.spf_runs > 0 {
        let ago = clock(e.now.saturating_sub(e.stats.spf_last));
        let us = e.stats.spf_us;
        let why = match &e.stats.spf_why {
            x if x.is_empty() => String::new(),
            x => format!(", reason {x}"),
        };
        j.insert("spfLastExecutedReason".into(), json!(e.stats.spf_why));
        let _ = write!(o, "last executed {ago} ago{why}\n Last SPF duration {} sec {} usec\n", us / 1_000_000, us % 1_000_000);
        j.insert("spfLastExecutedMsecs".into(), json!(ago));
        j.insert("spfLastDurationSecs".into(), json!(us / 1_000_000));
        j.insert("spfLastDurationMsecs".into(), json!(us % 1_000_000));
    } else {
        o.push_str("has not been run\n");
    }
    let next = due(e, T::Spf);
    match next {
        Some(d) => {
            let _ = writeln!(o, " SPF timer due in {}", clock(d));
        }
        None => o.push_str(" SPF timer is inactive\n"),
    }
    j.insert("spfTimerActive".into(), json!(next.is_some()));
    if let Some(d) = next {
        j.insert("spfTimerDueInMsecs".into(), json!(clock(d)));
    }
    if c.max_metric {
        o.push_str(" Router Is Stub Router\n");
    }
    let _ = write!(
        o,
        " Number of AS scoped LSAs is {}\n Number of areas in this router is {}\n Authentication Sequence number info\n  \
         Higher sequence no {}, Lower sequence no {}\n",
        e.as_db.len(), e.areas.len(), seq >> 32, seq & 0xffff_ffff
    );
    if c.log_adj {
        let _ = writeln!(o, " {}djacency changes are logged", if c.log_adj_detail { "All a" } else { "A" });
    }
    o.push('\n');
    for (k, v) in obj(json!({
        "routerIsStubRouter": c.max_metric, "numberOfAsScopedLsa": e.as_db.len(), "numberOfAreaInRouter": e.areas.len(),
        "AuthTrailerHigherSeqNo": seq >> 32, "AuthTrailerLowerSeqNo": seq & 0xffff_ffff,
        "adjacencyChanges": match (c.log_adj, c.log_adj_detail) { (_, true) => "LoggedAll", (true, _) => "Logged", _ => "NotLogged" },
    })) {
        j.insert(k, v);
    }
    let mut areas = Map::new();
    for (id, a) in &e.areas {
        let kind = match (a.conf.kind, a.conf.no_summary) {
            (AreaKind::Normal, _) => "",
            (AreaKind::Stub, false) => "[Stub]",
            (AreaKind::Stub, true) => "[Stub, No Summary]",
            (AreaKind::Nssa, false) => "[NSSA]",
            (AreaKind::Nssa, true) => "[NSSA, No Summary]",
        };
        let names: Vec<&str> = e.ifs.values().filter(|f| f.area == *id && f.vlink.is_none()).map(|f| f.name.as_str()).collect();
        let ago = e.now.saturating_sub(e.stats.spf_last);
        let _ = write!(
            o,
            " Area {}{kind}\n     Number of Area scoped LSAs is {}\n     Interface attached to this area:{}\n",
            area_name(*id), a.db.len(), names.iter().map(|n| format!(" {n}")).collect::<String>()
        );
        let mut v = obj(json!({"areaIsStub": a.conf.kind == AreaKind::Stub, "areaIsNSSA": a.conf.kind == AreaKind::Nssa}));
        if a.conf.kind != AreaKind::Normal {
            v.insert("areaNoSummary".into(), json!(a.conf.no_summary));
        }
        v.insert("numberOfAreaScopedLsa".into(), json!(a.db.len()));
        // By function code of the type.
        let mut count = [0; 12];
        for k in a.db.0.keys() {
            if let Some(n) = count.get_mut(k.kind as usize & 0x1fff) {
                *n += 1;
            }
        }
        v.insert("lsaStatistics".into(), json!(count));
        v.insert("interfacesAttachedToArea".into(), json!(names));
        v.insert("spfHasRun".into(), json!(a.spf_runs > 0));
        if a.spf_runs > 0 {
            let _ = writeln!(o, "     SPF last executed {}.{:03}s ago", ago / 1000, ago % 1000);
            v.insert("spfLastExecutedSecs".into(), json!(ago / 1000));
            v.insert("spfLastExecutedMicroSecs".into(), json!(ago % 1000 * 1000));
        } else {
            o.push_str("     SPF has not been run\n");
        }
        areas.insert(area_name(*id), Value::Object(v));
    }
    j.insert("areas".into(), Value::Object(areas));
}

fn interfaces(e: &Engine, only: Option<&str>, o: &mut String, j: &mut Map<String, Value>) {
    let mut links: Vec<&InterfaceInfo> = e.links.values().filter(|l| only.is_none_or(|n| n == l.name)).collect();
    links.sort_by(|a, b| a.name.cmp(&b.name));
    if let (Some(n), true) = (only, links.is_empty()) {
        let _ = writeln!(o, "No such Interface: {n}");
        j.insert("noSuchInterface".into(), json!(n));
        return;
    }
    for l in links {
        let up = l.admin_up && l.oper_up;
        let status = if up { "up" } else { "down" };
        let _ = write!(o, "{} is {status}, type {}\n  Interface ID: {}\n", l.name, iface_kind(l), l.ifindex);
        let mut v = obj(json!({"status": status, "type": iface_kind(l), "interfaceId": l.ifindex}));
        let own = e.ifs.iter().find(|(_, f)| f.ifindex == l.ifindex && f.vlink.is_none());
        let Some((i, f)) = own else {
            o.push_str("   OSPF not enabled on this interface\n");
            j.insert(l.name.clone(), Value::Object(v));
            continue;
        };
        let operating = f.params.kind.filter(|k| *k != NetType::Broadcast || !l.broadcast).map(|k| match k {
            NetType::P2p => "POINTOPOINT",
            NetType::P2mp => "POINTOMULTIPOINT",
            NetType::Loopback => "LOOPBACK",
            _ => "BROADCAST",
        });
        if let Some(t) = operating {
            let _ = writeln!(o, "  Operating as type {t}");
            v.insert("operatingAsType".into(), json!(t));
        }
        o.push_str("  Internet Address:\n");
        let mut addrs = vec![];
        for a in l.addrs.iter().filter(|a| !a.addr.is_loopback()) {
            let t = if a.addr.is_ipv4() { "inet " } else { "inet6" };
            let s = format!("{}/{}", a.addr, a.len);
            let _ = writeln!(o, "    {t}: {s}");
            addrs.push(json!({"type": t.trim(), "address": s}));
        }
        v.insert("internetAddress".into(), json!(addrs));
        let wait = |d: Option<Ms>| d.map_or_else(|| "-".into(), |d| format!("{}.{:03}", d / 1000, d % 1000));
        let hello = if f.passive { None } else { due(e, T::Hello(*i)) };
        let (h, d, r) = (f.hello() / 1000, f.dead() / 1000, f.retransmit() / 1000);
        let id = f.params.instance_id.unwrap_or(0);
        let ignore = f.params.mtu_ignore == Some(true);
        let gr = f.params.hello_delay.unwrap_or(10);
        let _ = write!(
            o,
            "  Instance ID {id}, Interface MTU {} (autodetect: {})\n  MTU mismatch detection: {}\n  Area ID {}, Cost {}\n  \
             State {}, Transmit Delay {} sec, Priority {}\n  Timer intervals configured:\n{}  DR: {} BDR: {}\n  \
             Number of I/F scoped LSAs is {}\n    0 Pending LSAs for LSUpdate in Time 00:00:00 [thread off]\n    \
             {} Pending LSAs for LSAck in Time 00:00:00 [thread {}]\n  Graceful Restart hello delay: {gr}s\n",
            f.mtu, l.mtu, if ignore { "disabled" } else { "enabled" }, ip4(f.area), f.cost, if_state(f.state), f.delay(), f.prio(),
            if f.passive && f.kind != NetType::Loopback { "   No Hellos (Passive interface)\n".into() } else { format!("   Hello {h}({}), Dead {d}, Retransmit {r}\n", wait(hello)) },
            ip4(f.dr), ip4(f.bdr), f.db.len(), f.acks.len(), if f.acks.is_empty() { "off" } else { "on" }
        );
        for (k, x) in obj(json!({
            "attachedToArea": true, "instanceId": id, "interfaceMtu": f.mtu, "autoDetect": l.mtu,
            "mtuMismatchDetection": if ignore { "disabled" } else { "enabled" }, "areaId": ip4(f.area).to_string(), "cost": f.cost,
            "ospf6InterfaceState": if_state(f.state), "transmitDelaySec": f.delay(), "priority": f.prio(), "timerIntervalsConfigHello": h,
            "timerIntervalsConfigDead": d, "timerIntervalsConfigRetransmit": r, "timerPassiveIface": f.passive && f.kind != NetType::Loopback,
            "dr": ip4(f.dr).to_string(), "bdr": ip4(f.bdr).to_string(), "numberOfInterfaceScopedLsa": f.db.len(), "pendingLsaLsUpdateCount": 0,
            "pendingLsaLsUpdateTime": "00:00:00", "lsUpdateSendThread": "off", "pendingLsaLsUpdate": [], "pendingLsaLsAckCount": f.acks.len(),
            "pendingLsaLsAckTime": "00:00:00", "lsAckSendThread": if f.acks.is_empty() { "off" } else { "on" }, "pendingLsaLsAck": [],
            "grHelloDelaySecs": gr,
        })) {
            v.insert(k, x);
        }
        let auth = match (&f.params.auth, &f.params.manual_key) {
            (_, Some((id, a, _))) => {
                let _ = writeln!(o, "  Authentication Trailer is enabled with manual key\n    key ID: {id}, algorithm: {a:?}");
                json!({"authType": "manualkey", "keyId": id, "authAlgo": format!("{a:?}")})
            }
            (Some(AuthKind::KeyChain(n)), _) => {
                let _ = writeln!(o, "  Authentication Trailer is enabled with key-chain {n}");
                json!({"authType": "keychain", "keychainName": n})
            }
            _ => {
                o.push_str("  Authentication Trailer is disabled\n");
                json!({"authType": "NULL"})
            }
        };
        v.insert("authInfo".into(), auth);
        if let Some(b) = &f.params.bfd {
            let (m, r, t) = b.timers.unwrap_or((3, 300, 300));
            let _ = writeln!(o, "  BFD: Detect Multiplier: {m}, Min Rx interval: {r}, Min Tx interval: {t}");
            v.insert("peerBfdInfo".into(), json!({"detectMultiplier": m, "rxMinInterval": r, "txMinInterval": t}));
        }
        j.insert(l.name.clone(), Value::Object(v));
    }
}

fn traffic(e: &Engine, only: Option<&str>, o: &mut String, j: &mut Map<String, Value>) {
    let _ = write!(
        o,
        "\nInterface       HELLO            DB-Desc         LS-Req           LS-Update        LS-Ack        \n                {}Rx/Tx        \n{}\n",
        "Rx/Tx            ".repeat(4), "-".repeat(92)
    );
    let mut ifs: Vec<&Iface> = e.ifs.values().filter(|f| only.is_none_or(|n| n == f.name)).collect();
    ifs.sort_by(|a, b| a.name.cmp(&b.name));
    for f in ifs {
        let (r, t) = (&f.rx, &f.tx);
        let _ = writeln!(
            o,
            "{:<10} {:>8}/{:<8} {:>7}/{:<7} {:>7}/{:<7} {:>7}/{:<7} {:>7}/{:<7}",
            f.name, r[0], t[0], r[1], t[1], r[2], t[2], r[3], t[3], r[4], t[4]
        );
        j.insert(f.name.clone(), json!({
            "helloRx": r[0], "helloTx": t[0], "dbDescRx": r[1], "dbDescTx": t[1], "lsReqRx": r[2], "lsReqTx": t[2],
            "lsUpdateRx": r[3], "lsUpdateTx": t[3], "lsAckRx": r[4], "lsAckTx": t[4],
        }));
    }
}

/// The interface as FRR shows it for a neighbor, when there is no designated router.
fn role(f: &Iface, n: &Nbr) -> &'static str {
    match () {
        _ if !f.multi_access() => "PointToPoint",
        _ if f.dr == n.rid => "DR",
        _ if f.bdr == n.rid => "BDR",
        _ => "DROther",
    }
}

fn neighbors(e: &Engine, a: &[&str], o: &mut String, j: &mut Map<String, Value>) {
    let mut a = a.to_vec();
    let rid = a.iter().find_map(|x| x.parse::<Ipv4Addr>().ok()).map(u32::from);
    a.retain(|x| x.parse::<Ipv4Addr>().is_err());
    let list = || e.ifs.iter().flat_map(|(i, f)| f.nbrs.iter().map(move |(x, n)| (*i, f, *x, n))).filter(|x| rid.is_none_or(|r| r == x.3.rid));
    if a == ["detail"] || rid.is_some() {
        for (i, f, x, n) in list() {
            neighbor(e, i, f, x, n, o, j);
        }
        return;
    }
    let choice = a == ["drchoice"];
    let _ = if choice {
        writeln!(o, "{:<15} {:>6}/{:<12} {:<15} {:<15} I/F[State]", "RouterID", "State", "Duration", "DR", "BDR")
    } else {
        writeln!(o, "{:<15} {:>3} {:>11} {:>8}/{:<12} {:>11} I/F[State]", "Neighbor ID", "Pri", "DeadTime", "State", "IfState", "Duration")
    };
    let mut out = vec![];
    for (i, f, x, n) in list() {
        let up = clock(e.now.saturating_sub(n.last_change));
        let id = ip4(n.rid).to_string();
        let at = if_state(f.state);
        if choice {
            let (dr, bdr) = (ip4(n.dr).to_string(), ip4(n.bdr).to_string());
            let _ = writeln!(o, "{id:<15} {:>8}/{up:<11} {dr:<15} {bdr:<15} {}[{at}]", nbr_state(n.state), f.name);
            out.push(json!({"routerId": id, "state": nbr_state(n.state), "duration": up, "dRouter": dr, "bdRouter": bdr, "interfaceName": f.name, "interfaceState": at}));
        } else {
            let dead = clock(due(e, T::Inactive(i, x)).unwrap_or(0));
            let _ = writeln!(o, "{id:<15} {:>3} {dead:>11} {:>8}/{:<12} {up:>11} {}[{at}]", n.prio, nbr_state(n.state), role(f, n), f.name);
            out.push(json!({
                "neighborId": id, "priority": n.prio, "deadTime": dead, "state": nbr_state(n.state), "ifState": role(f, n), "duration": up,
                "interfaceName": f.name, "interfaceState": at,
            }));
        }
    }
    j.insert("neighbors".into(), json!(out));
}

fn neighbor(e: &Engine, i: IfId, f: &Iface, x: NbrId, n: &Nbr, o: &mut String, j: &mut Map<String, Value>) {
    let up = clock(e.now.saturating_sub(n.last_change));
    let name = format!("{}%{}", ip4(n.rid), f.name);
    // The role of the neighbor.
    let status = if n.master { "Slave" } else { "Master" };
    let _ = write!(
        o,
        " Neighbor {name}\n    Area {} via interface {} (ifindex {})\n    His IfIndex: {} Link-local address: {}\n    \
         State {} for a duration of {up}\n    His choice of DR/BDR {}/{}, Priority {}\n    DbDesc status: {status} SeqNum: 0x{:x}\n    \
         Summary-List: {} LSAs\n",
        area_name(f.area), f.name, f.ifindex, n.iface_id, n.addr, nbr_state(n.state), ip4(n.dr), ip4(n.bdr), n.prio, n.dd_seq, n.summary.len()
    );
    let key = |k: &LsaKey| format!("[{} Id:{} Adv:{}]", type_name(true, k.kind), ip4(k.id), ip4(k.adv));
    let lists = [
        (n.summary.iter().map(|k| key(&k.1)).collect::<Vec<_>>(), "", "summaryList"),
        (n.requests.keys().map(key).collect(), "    Request-List", "requestList"),
        (n.rxmt.keys().map(|k| key(&k.1)).collect(), "    Retrans-List", "reTransList"),
    ];
    let mut v = obj(json!({
        "area": area_name(f.area), "interface": f.name, "interfaceIndex": f.ifindex, "neighborInterfaceIndex": n.iface_id,
        "localLinkLocalAddress": f.addr.to_string(), "linkLocalAddress": n.addr.to_string(), "neighborState": nbr_state(n.state),
        "neighborStateDuration": up, "neighborDRouter": ip4(n.dr).to_string(), "neighborBdRouter": ip4(n.bdr).to_string(),
        "dbDescStatus": status, "dbDescSeqNumber": n.dd_seq,
    }));
    for (l, title, k) in lists {
        if !title.is_empty() {
            let _ = writeln!(o, "{title}: {} LSAs", l.len());
        }
        l.iter().for_each(|x| {
            let _ = writeln!(o, "      {x}");
        });
        v.insert(format!("{k}Count"), json!(l.len()));
        v.insert(format!("{k}Lsa"), json!(l));
    }
    for (t, name, k, count, on) in [
        ("DbDesc", "DbDesc", "dbDesc", 0, due(e, T::Dd(i, x)).is_some()), ("LSReq", "LsReq", "lsReq", n.requests.len(), due(e, T::Req(i, x)).is_some()),
        ("LSUpdate", "LsUpdate", "lsUpdate", 0, due(e, T::Rxmt(i, x)).is_some()), ("LSAck", "LsAck", "lsAck", 0, false),
    ] {
        let on = if on { "on" } else { "off" };
        let _ = writeln!(o, "    {count} Pending LSAs for {t} in Time 00:00:00 [thread {on}]");
        v.insert(format!("pendingLsa{name}Count"), json!(count));
        v.insert(format!("pendingLsa{name}Time"), json!("00:00:00"));
        v.insert(format!("{k}SendThread"), json!(on));
        v.insert(format!("pendingLsa{name}"), json!([]));
    }
    let auth = n.options & v3::O_AT != 0;
    let _ = writeln!(o, "    Authentication header {}present", if auth { "" } else { "not " });
    v.insert("authStatus".into(), json!(if auth { "enabled" } else { "disabled" }));
    if let Some(b) = e.bfd_info.get(&(f.ifindex, n.addr)).filter(|_| n.bfd) {
        let _ = writeln!(o, "{}", b.text());
        v.insert("peerBfdInfo".into(), b.json());
    }
    if let Some(h) = &n.helper {
        let left = h.until.saturating_sub(e.now) / 1000;
        let _ = write!(
            o,
            "    Graceful Restart HELPER Status: In progress\n      Grace period: {} (seconds), remaining {left}\n      Reason: {}\n",
            h.period, reason(h.reason)
        );
        v.insert("grHelperStatus".into(), json!("Inprogress"));
        v.insert("grGracePeriod".into(), json!(h.period));
        v.insert("grRestartReason".into(), json!(reason(h.reason)));
    }
    o.push('\n');
    j.insert(name, Value::Object(v));
}

fn path(k: Kind) -> (&'static str, &'static str) {
    match k {
        Kind::Intra => ("IA", "Intra-Area"),
        Kind::Inter | Kind::Discard => ("IE", "Inter-Area"),
        Kind::E1 => ("E1", "External-1"),
        Kind::E2 => ("E2", "External-2"),
    }
}

fn hops(e: &Engine, nhs: &[Nh]) -> Vec<(String, String)> {
    nhs.iter().map(|n| (n.gw.map_or("::".into(), |g| g.to_string()), e.links.get(&n.ifindex).map_or(String::new(), |l| l.name.clone()))).collect()
}

fn hops_json(h: &[(String, String)]) -> Value {
    json!(h.iter().map(|(g, i)| json!({"nextHop": g, "interfaceName": i})).collect::<Vec<_>>())
}

fn route_line(e: &Engine, p: &str, r: &Route, h: &[(String, String)], o: &mut String) -> Value {
    let up = clock(e.now.saturating_sub(r.since.0));
    let none = [("::".to_string(), String::new())];
    for (i, (g, dev)) in if h.is_empty() { &none[..] } else { h }.iter().enumerate() {
        let _ = if i == 0 {
            writeln!(o, "*N {} {p:<30} {g:<25} {dev:>6} {up}", path(r.kind).0)
        } else {
            writeln!(o, "      {:<30} {g:<25} {dev:>6} {up}", "")
        };
    }
    json!([{"isBestRoute": true, "destinationType": "N", "pathType": path(r.kind).0, "duration": up, "nextHops": hops_json(h)}])
}

struct Detail<'a> {
    dest: String,
    kind: &'a str,
    since: Ms,
    area: u32,
    path: &'a str,
    /// LSA type, id, router.
    origin: (&'a str, u32, u32),
    options: u32,
    bits: u8,
    prefix_options: u8,
    cost: u32,
    cost2: u32,
    type2: bool,
    hops: Vec<(String, String)>,
}

fn route_detail(d: &Detail, o: &mut String) -> Value {
    let up = clock(d.since);
    let _ = write!(
        o,
        "Destination: {}\nDestination type: {}\nInstalled Time: {up} ago\nChanged Time: {up} ago\nLock: 2 Flags: BA--\nAssociated Area: {}\n\
         Path Type: {}\nLS Origin: {} Id: {} Adv: {}\nOptions: {}\nRouter Bits: {}\nPrefix Options: {}\nMetric Type: {}\nMetric: {} ({})\n\
         Paths count: 1\nNexthop count: {}\nNexthop:\n",
        d.dest, d.kind, ip4(d.area), d.path, d.origin.0, ip4(d.origin.1), ip4(d.origin.2), options(d.options), router_bits(d.bits),
        prefix_options(d.prefix_options), 1 + d.type2 as u8, d.cost, d.cost2, d.hops.len()
    );
    for (g, i) in &d.hops {
        let _ = writeln!(o, "  {g} {i}");
    }
    o.push('\n');
    json!({
        "destinationType": d.kind, "installedTimeSince": up, "changedTimeSince": up, "numberOfLock": 2, "flags": "BA--",
        "associatedArea": ip4(d.area).to_string(), "pathType": d.path, "lsOriginRoutePathType": d.origin.0, "lsId": ip4(d.origin.1).to_string(),
        "lsAdvertisingRouter": ip4(d.origin.2).to_string(), "options": options(d.options), "routerBits": router_bits(d.bits),
        "prefixOptions": prefix_options(d.prefix_options), "metricType": 1 + d.type2 as u8, "metricCost": d.cost, "metricCostE2": d.cost2,
        "pathsCount": 1, "nextHopCount": d.hops.len(), "nextHops": hops_json(&d.hops),
    })
}

/// The id of the LSA that a route comes from; 0 for one that many lead to.
fn lsa_of(e: &Engine, p: &Prefix, r: &Route) -> u32 {
    let says = |(k, l): &(&LsaKey, &Lsa)| {
        k.adv == r.adv
            && match k.kind {
                v3::INTER_PREFIX => parse_summary(true, k, l.body()).is_some_and(|x| x.0 == *p),
                _ => parse_external(true, k, 0, l.body()).is_some_and(|x| x.prefix == *p),
            }
    };
    let area = || e.areas.get(&r.area).map(|a| &a.db);
    let found = match r.kind {
        Kind::Intra | Kind::Discard => None,
        Kind::Inter => area().and_then(|db| db.of(v3::INTER_PREFIX).find(says)),
        _ => e.as_db.of(v3::EXTERNAL).find(says).or_else(|| e.areas.values().find_map(|a| a.db.of(v3::NSSA).find(says))),
    };
    found.map_or(0, |x| x.0.id)
}

fn describe_route(e: &Engine, p: &Prefix, r: &Route, o: &mut String) -> Value {
    describe(e, p, r, hops(e, &r.nhs), o)
}

fn describe(e: &Engine, p: &Prefix, r: &Route, hops: Vec<(String, String)>, o: &mut String) -> Value {
    let d = Detail {
        dest: p.to_string(), kind: "Network", since: e.now.saturating_sub(r.since.0), area: r.area, path: path(r.kind).1,
        origin: (match r.kind {
            Kind::Intra => "Intra-Prefix",
            Kind::Inter | Kind::Discard => "Inter-Prefix",
            _ => "AS-External",
        }, lsa_of(e, p, r), r.adv),
        options: 0, bits: 0, prefix_options: if p.len() == 128 { v3::P_LA } else { 0 }, cost: r.cost, cost2: r.cost2, type2: r.kind == Kind::E2, hops,
    };
    json!([route_detail(&d, o)])
}

/// `ADDRESS|PREFIX [match|longer] [detail]`: which of `all` are meant.
fn named(a: &[&str], all: &[Prefix]) -> Option<Box<dyn Fn(&Prefix) -> bool>> {
    let [x, r @ ..] = a else { return None };
    let addr: Option<IpAddr> = x.parse().ok();
    let want: Prefix = match addr {
        Some(a) => Prefix::host(a),
        None => x.parse().ok()?,
    };
    if !want.is_ipv6() {
        return None;
    }
    Some(match r {
        ["longer"] | ["longer", "detail"] => Box::new(move |p| want.contains(p.addr()) && p.len() >= want.len()),
        ["match"] | ["match", "detail"] => Box::new(move |p| p.contains(want.addr()) && p.len() <= want.len()),
        [] | ["detail"] if addr.is_some() => {
            let best = all.iter().filter(|p| p.contains(want.addr())).max_by_key(|p| p.len()).copied();
            Box::new(move |p| Some(*p) == best)
        }
        [] | ["detail"] => Box::new(move |p| *p == want),
        _ => return None,
    })
}

fn routes(e: &Engine, a: &[&str], o: &mut String, j: &mut Map<String, Value>) -> Option<()> {
    let table = &e.routes.table;
    if matches!(a, ["summary"] | ["summary", "detail"]) {
        let n = |k: &[Kind]| table.values().filter(|r| k.contains(&r.kind)).count();
        let ecmp = table.values().filter(|r| r.nhs.len() > 1).count();
        for (t, k, v) in [
            ("OSPFv3 routes", "numberOfOspfv3Routes", table.len()), ("Destination", "numberOfDestination", table.len()),
            ("Alternative routes", "numberOfAlternativeRoutes", 0), ("Equal Cost Multi Path", "numberOfEcmp", ecmp),
            ("Intra-Area routes", "numberOfIntraAreaRoutes", n(&[Kind::Intra])), ("Inter-Area routes", "numberOfInterAreaRoutes", n(&[Kind::Inter])),
            ("External-1 routes", "numberOfExternal1Routes", n(&[Kind::E1])), ("External-2 routes", "numberOfExternal2Routes", n(&[Kind::E2])),
        ] {
            let _ = writeln!(o, "Number of {t}: {v}");
            j.insert(k.into(), json!(v));
        }
        return Some(());
    }
    // A single destination is always shown in full.
    let one = matches!(a, [x] if x.starts_with(|c: char| c.is_ascii_hexdigit() || c == ':') && x.contains(':'));
    let detail = one || a.contains(&"detail");
    let mut keep: Box<dyn Fn(&Prefix, &Route) -> bool> = Box::new(|_, _| true);
    match a {
        [] | ["detail"] => {}
        ["intra-area", ..] => keep = Box::new(|_, r| r.kind == Kind::Intra),
        ["inter-area", ..] => keep = Box::new(|_, r| r.kind == Kind::Inter),
        ["external-1", ..] => keep = Box::new(|_, r| r.kind == Kind::E1),
        ["external-2", ..] => keep = Box::new(|_, r| r.kind == Kind::E2),
        a => {
            let these = named(a, &table.keys().copied().collect::<Vec<_>>())?;
            keep = Box::new(move |p, _| these(p));
        }
    }
    let mut out = Map::new();
    for (p, r) in table.iter().filter(|(p, r)| r.kind != Kind::Discard && keep(p, r)) {
        let v = if detail { describe_route(e, p, r, o) } else { route_line(e, &p.to_string(), r, &hops(e, &r.nhs), o) };
        out.insert(p.to_string(), v);
    }
    j.insert("routes".into(), Value::Object(out));
    Some(())
}

/// `show ipv6 ospf6 interface prefix`: what our interfaces contribute.
fn connected(e: &Engine, only: Option<&str>, a: &[&str], o: &mut String, j: &mut Map<String, Value>) -> Option<()> {
    let all: Vec<_> = e.ifs.values().filter(|f| f.vlink.is_none() && only.is_none_or(|n| n == f.name)).flat_map(|f| f.prefixes.iter().map(move |p| (f, *p))).collect();
    let keep: Box<dyn Fn(&Prefix) -> bool> = match a {
        [] | ["detail"] => Box::new(|_| true),
        a => named(a, &all.iter().map(|x| x.1).collect::<Vec<_>>())?,
    };
    // A single destination is always shown in full.
    let detail = a.contains(&"detail") || matches!(a, [_]);
    let mut out = Map::new();
    for (f, p) in all.iter().filter(|x| keep(&x.1)) {
        let mut r = crate::spf::discard();
        (r.kind, r.area, r.cost, r.since) = (Kind::Intra, f.area, f.cost, crate::spf::Since(e.started));
        let h = vec![("::1".to_string(), f.name.clone())];
        let v = if detail { describe(e, p, &r, h, o) } else { route_line(e, &p.to_string(), &r, &h, o) };
        out.insert(p.to_string(), v);
    }
    j.insert("routes".into(), Value::Object(out));
    Some(())
}

fn router_options(e: &Engine, area: u32, r: u32) -> (u32, u8) {
    let l = e.areas.get(&area).and_then(|a| a.db.of(v3::ROUTER).find(|(k, _)| k.adv == r));
    l.and_then(|(_, l)| parse_router(true, l.body())).map_or((0, 0), |(i, _)| (i.options, i.flags))
}

fn routers(e: &Engine, a: &[&str], o: &mut String) {
    let only = a.first().and_then(|x| x.parse::<Ipv4Addr>().ok()).map(u32::from);
    let detail = a == ["detail"] || only.is_some();
    if !detail {
        let _ = writeln!(o, "{:<15} {:<8} {:<14} {:<10} {:<15}", "Router-ID", "Rtr-Bits", "Options", "Path-Type", "Area");
    }
    let own: RouterPath;
    let mut list: Vec<(u32, &RouterPath)> = border_routers(e);
    if e.abr || e.asbr {
        own = RouterPath { kind: Kind::Intra, area: 0, cost: 0, nhs: std::sync::Arc::from([]), flags: 0 };
        let i = list.partition_point(|x| x.0 < e.rid);
        // Ourselves, once for each area.
        for _ in &e.areas {
            list.insert(i, (e.rid, &own));
        }
    }
    let mut areas = e.areas.keys();
    let mut any = false;
    for (r, p) in list {
        let area = if r == e.rid { areas.next().copied().unwrap_or(0) } else { p.area };
        if only.is_some_and(|x| x != r) {
            continue;
        }
        any = true;
        let (opt, bits) = if p.kind == Kind::Inter { (0, R_E) } else { router_options(e, area, r) };
        if detail {
            let since = e.now.saturating_sub(e.stats.spf_last);
            let d = Detail {
                dest: ip4(r).to_string(), kind: "Router", since, area, path: path(p.kind).1,
                origin: (if p.kind == Kind::Inter { "Inter-Router" } else { "Router" }, 0, r), options: opt, bits, prefix_options: 0, cost: p.cost, cost2: 0,
                type2: false, hops: hops(e, &p.nhs),
            };
            route_detail(&d, o);
        } else {
            let _ = writeln!(o, "{:<15} {:<8} {:<14} {:<10} {:<15}", ip4(r).to_string(), router_bits(bits), options(opt), path(p.kind).1, ip4(area).to_string());
        }
    }
    if let (Some(r), false) = (only, any) {
        let _ = writeln!(o, "No Route found for Router ID: {}", ip4(r));
    }
}

const KINDS: [(&str, u16, &str); 10] = [
    ("router", v3::ROUTER, "Rtr"), ("network", v3::NETWORK, "Net"), ("inter-prefix", v3::INTER_PREFIX, "IAP"), ("inter-router", v3::INTER_ROUTER, "IAR"),
    ("as-external", v3::EXTERNAL, "ASE"), ("type-7", v3::NSSA, "Type7"), ("link", v3::LINK, "Lnk"), ("intra-prefix", v3::INTRA_PREFIX, "INP"),
    ("grace", v3::GRACE, "GR"), ("group-membership", 0x2006, "MGM"),
];

fn database(e: &Engine, a: &[&str], js: bool, o: &mut String, j: &mut Map<String, Value>) -> Option<()> {
    let mut w = a.to_vec();
    let kind = w.first().and_then(|x| KINDS.iter().find(|k| k.0 == *x)).map(|k| k.1);
    if kind.is_some() || w.first() == Some(&"*") {
        w.remove(0);
    }
    let how = w.last().copied().filter(|x| matches!(*x, "detail" | "dump" | "internal"));
    if how.is_some() {
        w.pop();
    }
    let (mut id, mut adv) = (None, None);
    let mut own = false;
    let addr = |x: &str| x.parse::<Ipv4Addr>().ok().map(u32::from);
    let mut at = 0;
    let mut i = 0;
    while i < w.len() {
        match w[i] {
            "self-originated" => own = true,
            "adv-router" => {
                // `adv-router * X` is the same.
                i += 1 + (w.get(i + 1) == Some(&"*")) as usize;
                adv = Some(addr(w.get(i)?)?);
            }
            "linkstate-id" => {
                i += 1;
                id = Some(addr(w.get(i)?)?);
            }
            "*" => at += 1,
            x => {
                let v = Some(addr(x)?);
                match at {
                    0 => id = v,
                    1 => adv = v,
                    _ => return None,
                }
                at += 1;
            }
        }
        i += 1;
    }
    let list = |db: &Db, o: &mut String| -> Value {
        if how.is_none() {
            let _ = writeln!(o, "{:<4} {:<15}{:<15}{:>4} {:>8} {:>30}", "Type", "LSId", "AdvRouter", "Age", "SeqNum", "Payload");
        }
        let mut l = vec![];
        let mut none = String::new();
        let o = if js { &mut none } else { o };
        for (k, x) in &db.0 {
            if kind.is_some_and(|t| t != k.kind) || id.is_some_and(|i| i != k.id) || adv.is_some_and(|i| i != k.adv) || own && k.adv != e.rid {
                continue;
            }
            match how {
                Some("detail") => l.push(detail(e, k, x, o)),
                Some("internal") => l.push(internal(e, k, x, o)),
                Some(_) => {
                    // With its age as it is now.
                    let mut b = x.data.to_vec();
                    b[..2].copy_from_slice(&x.age(e.now).to_be_bytes());
                    let words: Vec<String> = b.chunks(4).map(|w| w.iter().map(|b| format!("{b:02x}")).collect()).collect();
                    let _ = writeln!(o, "\n[{} Id:{} Adv:{}]:\n", type_name(true, k.kind), ip4(k.id), ip4(k.adv));
                    for l in words.chunks(4) {
                        let _ = writeln!(o, "\t{}", l.join(" "));
                    }
                    o.push('\n');
                    l.push(json!({"linkStateId": ip4(k.id).to_string(), "advertisingRouter": ip4(k.adv).to_string(), "header": words.concat()}));
                }
                None => {
                    let t = KINDS.iter().find(|t| t.1 == k.kind).map_or_else(|| format!("0x{:04x}", k.kind), |t| t.2.to_string());
                    for p in payloads(k, x) {
                        let _ = writeln!(o, "{t:<4} {:<15}{:<15}{:>4} {:>8x} {p:>30}", ip4(k.id).to_string(), ip4(k.adv).to_string(), x.age(e.now), x.hdr().seq());
                        l.push(json!({"type": t, "lsId": ip4(k.id).to_string(), "advRouter": ip4(k.adv).to_string(), "age": x.age(e.now), "seqNum": x.hdr().seq() as u32, "payload": p}));
                    }
                }
            }
        }
        json!(l)
    };
    let scope = kind.map(|k| k >> 13 & 3);
    if scope.is_none_or(|s| s == 1) {
        let mut l = vec![];
        for (id, a) in &e.areas {
            let _ = write!(o, "\n        Area Scoped Link State Database (Area {})\n\n", area_name(*id));
            let v = list(&a.db, o);
            l.push(json!({"areaId": area_name(*id), "lsa": v}));
        }
        j.insert("areaScopedLinkStateDb".into(), json!(l));
    }
    if scope.is_none_or(|s| s == 0) {
        let mut l = vec![];
        for f in e.ifs.values().filter(|f| f.vlink.is_none()) {
            let _ = write!(o, "\n        I/F Scoped Link State Database (I/F {} in Area {})\n\n", f.name, area_name(f.area));
            let v = list(&f.db, o);
            l.push(json!({"areaId": area_name(f.area), "interface": f.name, "lsa": v}));
        }
        j.insert("interfaceScopedLinkStateDb".into(), json!(l));
    }
    if scope.is_none_or(|s| s == 2) {
        let _ = write!(o, "\n        AS Scoped Link State Database\n\n");
        let v = list(&e.as_db, o);
        j.insert("asScopedLinkStateDb".into(), json!([{"lsa": v}]));
    }
    o.push('\n');
    Some(())
}

/// What the brief list says about an LSA, a line for each.
fn payloads(k: &LsaKey, l: &Lsa) -> Vec<String> {
    let b = l.body();
    let two = |a: u32, b: u32| format!("{}/{}", ip4(a), ip4(b));
    let one = |s: Option<String>| s.into_iter().collect();
    match k.kind {
        v3::ROUTER => parse_router(true, b).map_or(vec![], |r| r.1.iter().map(|x| two(x.peer, x.id)).collect()),
        v3::NETWORK => parse_network(true, b).map_or(vec![], |r| r.1.iter().map(|x| ip4(*x).to_string()).collect()),
        v3::INTER_PREFIX => one(parse_summary(true, k, b).map(|x| x.0.to_string())),
        v3::INTER_ROUTER => one(parse_asbr_summary(true, k, b).map(|x| ip4(x.0).to_string())),
        v3::EXTERNAL | v3::NSSA => one(parse_external(true, k, 0, b).map(|x| x.prefix.to_string())),
        v3::INTRA_PREFIX => parse_intra(b).map_or(vec![], |r| r.3.iter().map(|x| x.0.to_string()).collect()),
        v3::LINK => parse_link(b).map_or(vec![], |r| {
            let rest = r.3.iter().skip(1).map(|x| x.0.addr().to_string());
            std::iter::once(r.2.to_string()).chain(rest).collect()
        }),
        _ => vec!["Unknown".into()],
    }
}

/// Its header, to how many neighbors it is still to be sent, and when it is due.
fn internal(e: &Engine, k: &LsaKey, l: &Lsa, o: &mut String) -> Value {
    let h = l.hdr();
    let (id, adv, age) = (ip4(k.id).to_string(), ip4(k.adv).to_string(), l.age(e.now));
    let waits = e.ifs.values().flat_map(|f| f.nbrs.values()).filter(|n| n.rxmt.keys().any(|x| x.1 == *k)).count();
    let _ = write!(
        o,
        "\nAge: {age:>4} Type: {}\nLink State ID: {id}\nAdvertising Router: {adv}\nLS Sequence Number: 0x{:08x}\nCheckSum: 0x{:04x} Length: {}\n\
         Self-originated: {}\nReTx Count: {waits}\n",
        type_name(true, k.kind), h.seq(), h.cksum(), h.len(), if l.own { "yes" } else { "no" }
    );
    let mut j = json!({
        "age": age, "type": type_name(true, k.kind), "linkStateId": id, "advertisingRouter": adv, "lsSequenceNumber": h.seq() as u32,
        "checksum": h.cksum(), "length": h.len(), "selfOriginated": l.own, "reTxCount": waits,
    });
    let left = MAX_AGE.saturating_sub(age);
    let _ = writeln!(o, "Expires in {left} s");
    j["expiresInSecs"] = json!(left);
    o.push('\n');
    j
}

fn detail(e: &Engine, k: &LsaKey, l: &Lsa, o: &mut String) -> Value {
    let h = l.hdr();
    let up = clock(e.now.saturating_sub(l.since));
    let (id, adv) = (ip4(k.id).to_string(), ip4(k.adv).to_string());
    let _ = write!(
        o,
        "Age: {:>4} Type: {}\nLink State ID: {id}\nAdvertising Router: {adv}\nLS Sequence Number: 0x{:08x}\nCheckSum: 0x{:04x} Length: {}\nDuration: {up}\n",
        l.age(e.now), type_name(true, k.kind), h.seq(), h.cksum(), h.len()
    );
    let mut j = obj(json!({
        "age": l.age(e.now), "type": type_name(true, k.kind), "linkStateId": id, "advertisingRouter": adv, "lsSequenceNumber": h.seq() as u32,
        "checksum": h.cksum(), "length": h.len(), "duration": up,
    }));
    let b = l.body();
    let fields = match k.kind {
        v3::ROUTER => parse_router(true, b).map(|(i, links)| {
            let _ = writeln!(o, "    Bits: {} Options: {}", router_bits(i.flags), options(i.options));
            let l: Vec<Value> = links.iter().map(|x| {
                let t = match x.kind {
                    1 => "Point-To-Point",
                    2 => "Transit-Network",
                    3 => "Stub-Network",
                    4 => "Virtual-Link",
                    _ => "Unknown",
                };
                let _ = write!(
                    o,
                    "    Type: {t} Metric: {}\n    Interface ID: {}\n    Neighbor Interface ID: {}\n    Neighbor Router ID: {}\n",
                    x.metric, ip4(x.data), ip4(x.id), ip4(x.peer)
                );
                json!({
                    "type": t, "metric": x.metric, "interfaceId": ip4(x.data).to_string(), "neighborInterfaceId": ip4(x.id).to_string(),
                    "neighborRouterId": ip4(x.peer).to_string(),
                })
            }).collect();
            json!({"bits": router_bits(i.flags), "options": options(i.options), "lsaDescription": l})
        }),
        v3::NETWORK => parse_network(true, b).map(|(opt, l)| {
            let _ = writeln!(o, "     Options: {}", options(opt));
            let l: Vec<String> = l.iter().map(|r| ip4(*r).to_string()).collect();
            for r in &l {
                let _ = writeln!(o, "     Attached Router: {r}");
            }
            json!({"options": options(opt), "attachedRouter": l})
        }),
        v3::INTER_PREFIX => parse_summary(true, k, b).map(|(p, metric)| {
            let po = prefix_options(b.get(5).copied().unwrap_or(0));
            let _ = write!(o, "     Metric: {metric}\n     Prefix Options: {po}\n     Prefix: {p}\n");
            json!({"metric": metric, "prefixOptions": po, "prefix": p.to_string()})
        }),
        v3::INTER_ROUTER => parse_asbr_summary(true, k, b).map(|(r, metric)| {
            let opt = options(be32(b, 0) & 0xff_ffff);
            let _ = write!(o, "     Options: {opt}\n     Metric: {metric}\n     Destination Router ID: {}\n", ip4(r));
            json!({"options": opt, "metric": metric, "destinationRouterId": ip4(r).to_string()})
        }),
        v3::EXTERNAL | v3::NSSA => parse_external(true, k, 0, b).map(|x| {
            let f = b[0];
            let bits = format!("{}{}{}", if f & 4 != 0 { 'E' } else { '-' }, if f & 2 != 0 { 'F' } else { '-' }, if f & 1 != 0 { 'T' } else { '-' });
            let po = prefix_options(b.get(5).copied().unwrap_or(0));
            let _ = write!(o, "     Bits: {bits}\n     Metric: {:>5}\n     Prefix Options: {po}\n     Referenced LSType: 0\n     Prefix: {}\n", x.metric, x.prefix);
            let mut v = obj(json!({
                "bits": bits, "metric": x.metric, "prefixOptions": po, "referenceLsType": 0, "prefix": x.prefix.to_string(),
                "forwardingAddressPresent": x.fwd.is_some(),
            }));
            if let Some(a) = x.fwd {
                let _ = writeln!(o, "     Forwarding-Address: {a}");
                v.insert("forwardingAddress".into(), json!(a.to_string()));
            }
            v.insert("tagPresent".into(), json!(f & 1 != 0));
            if f & 1 != 0 {
                let _ = writeln!(o, "     Tag: {}", x.tag);
                v.insert("tag".into(), json!(x.tag));
            }
            Value::Object(v)
        }),
        v3::LINK => parse_link(b).map(|(prio, opt, ll, l)| {
            let _ = write!(o, "     Priority: {prio} Options: {}\n     LinkLocal Address: {ll}\n     Number of Prefix: {}\n", options(opt), l.len());
            let v: Vec<Value> = l.iter().map(|(p, po)| {
                let _ = write!(o, "     Prefix Options: {}\n     Prefix: {p}\n", prefix_options(*po));
                json!({"prefixOption": prefix_options(*po), "prefix": p.to_string()})
            }).collect();
            json!({"priority": prio, "options": options(opt), "linkLocalAddress": ll.to_string(), "numberOfPrefix": l.len(), "prefix": v})
        }),
        v3::INTRA_PREFIX => parse_intra(b).map(|(kind, id, adv, l)| {
            let t = type_name(true, kind);
            let _ = write!(o, "     Number of Prefix: {}\n     Reference: {t} Id: {} Adv: {}\n", l.len(), ip4(id), ip4(adv));
            let v: Vec<Value> = l.iter().map(|(p, po, m)| {
                let _ = write!(o, "     Prefix Options: {}\n     Prefix: {p}\n     Metric: {m}\n", prefix_options(*po));
                json!({"prefixOption": prefix_options(*po), "prefix": p.to_string(), "metric": m})
            }).collect();
            json!({"numberOfPrefix": l.len(), "reference": t, "referenceId": ip4(id).to_string(), "referenceAdv": ip4(adv).to_string(), "prefix": v})
        }),
        _ => None,
    };
    for (k, v) in obj(fields.unwrap_or(Value::Null)) {
        j.insert(k, v);
    }
    o.push('\n');
    Value::Object(j)
}

fn redistribute(e: &Engine, o: &mut String, j: &mut Map<String, Value>) {
    let protos = &e.conf.redist;
    let ext = e.externals();
    let of = |p: &Prefix| e.redist.get(p).and_then(|m| m.keys().find(|x| protos.contains_key(x)));
    o.push_str("Redistributing External Routes from:\n");
    let mut l = vec![];
    for (p, r) in protos {
        let n = ext.keys().filter(|x| of(x) == Some(p)).count();
        let _ = writeln!(o, "    {n}: {}{}", p.name(), r.map.as_ref().map_or(String::new(), |m| format!(" with route-map \"{m}\"")));
        let mut v = obj(json!({"routeType": p.name(), "numberOfRoutes": n, "routeMapNamePresent": r.map.is_some()}));
        if let Some(m) = &r.map {
            v.insert("routeMapName".into(), json!(m));
        }
        l.push(Value::Object(v));
    }
    let _ = writeln!(o, "Total {} routes", ext.len());
    let mut routes = vec![];
    for (p, x) in &ext {
        let Some(t) = of(p) else { continue };
        let c = code(*t);
        let fwd = x.fwd.map_or("::".into(), |a| a.to_string());
        let kind = 1 + x.type2 as u8;
        // Of the LSA that has it: of the AS, else of an NSSA.
        let id = ip4(e.ids.of(v3::EXTERNAL, 0, *p).or_else(|| e.areas.keys().find_map(|a| e.ids.of(v3::NSSA, *a, *p))).unwrap_or(0)).to_string();
        let _ = writeln!(o, "{c} {:<32} {id:<15} type-{kind} {:>5} {fwd}", p.to_string(), x.metric);
        routes.push(json!({
            "routeType": c.to_string(), "destination": p.to_string(), "id": id, "metricType": kind, "metric": x.metric, "routeCost": x.metric, "forwarding": fwd,
        }));
    }
    j.insert("redistributedRoutes".into(), json!(l));
    j.insert("totalRoutes".into(), json!(ext.len()));
    j.insert("routes".into(), json!(routes));
}

fn node_name(n: &Node) -> String {
    match n {
        Node::Router(r) => ip4(*r).to_string(),
        Node::Net(id, adv) => format!("{} Net-ID: {}", ip4(*adv), ip4(*id)),
    }
}

fn tree(e: &Engine, area: u32, o: &mut String) -> Value {
    let Some(a) = e.areas.get(&area) else { return Value::Null };
    let s = &a.spf;
    if s.nodes.is_empty() {
        return json!({});
    }
    let mut kids = vec![vec![]; s.nodes.len()];
    let mut seen = vec![false; s.nodes.len()];
    seen[s.root as usize] = true;
    for &p in &s.spt.order {
        let d = s.spt.dist[p as usize];
        for x in s.graph.edges(p) {
            let to = x.to as usize;
            if !seen[to] && d.saturating_add(x.cost) == s.spt.dist[to] {
                seen[to] = true;
                kids[p as usize].push(x.to);
            }
        }
    }
    // A long chain of routers is cut off.
    fn go(s: &crate::spf::AreaSpf, kids: &[Vec<u32>], i: u32, depth: usize, o: &mut String) -> Value {
        let cost = s.spt.dist[i as usize];
        let _ = writeln!(o, "{:depth$}+-{} [{cost}]", "", node_name(&s.nodes[i as usize]));
        let k = &kids[i as usize];
        if k.is_empty() || depth > 600 {
            return json!({"cost": cost, "isLeafNode": true});
        }
        let c: Map<String, Value> = k.iter().map(|c| (node_name(&s.nodes[*c as usize]), go(s, kids, *c, depth + 3, o))).collect();
        json!({"cost": cost, "isLeafNode": false, "children": c})
    }
    let v = go(s, &kids, s.root, 0, o);
    json!({node_name(&s.nodes[s.root as usize]): v})
}

fn linkstate(e: &Engine, a: &[&str], o: &mut String) -> Option<()> {
    let addr = |x: &str| x.parse::<Ipv4Addr>().ok().map(u32::from);
    let want: Option<Node> = match a {
        ["detail"] => None,
        ["router", r] => Some(Node::Router(addr(r)?)),
        ["network", r, id] => Some(Node::Net(igp::cfg::dotted(id).ok()?, addr(r)?)),
        _ => return None,
    };
    for (id, area) in &e.areas {
        let _ = write!(o, "\n        SPF Result in Area {}\n\n", area_name(*id));
        for (i, n) in area.spf.nodes.iter().enumerate() {
            let i = i as u32;
            if want.is_some_and(|w| w != *n) || !area.spf.spt.reached(i) {
                continue;
            }
            let (origin, (opt, bits)) = match n {
                Node::Router(r) => (("Router", 0, *r), router_options(e, *id, *r)),
                Node::Net(net, adv) => {
                    let k = LsaKey { kind: v3::NETWORK, id: *net, adv: *adv };
                    (("Network", *net, *adv), (area.db.get(&k).and_then(|l| parse_network(true, l.body())).map_or(0, |x| x.0), 0))
                }
            };
            let d = Detail {
                dest: node_name(n), kind: "Linkstate", since: e.now.saturating_sub(e.stats.spf_last), area: *id, path: "Intra-Area", origin, options: opt,
                bits, prefix_options: 0, cost: area.spf.spt.dist[i as usize], cost2: 0, type2: false, hops: hops(e, &area.spf.nhs(i)),
            };
            route_detail(&d, o);
        }
        o.push('\n');
    }
    Some(())
}

fn aggregates(e: &Engine, vrf: &str, detail: bool, o: &mut String, j: &mut Map<String, Value>) {
    let delay = e.conf.aggregation_delay / 1000;
    let _ = write!(
        o,
        "VRF Name: {vrf}\naggregation delay interval: {delay}(in seconds)\n\nSummary-address       Metric-type     Metric     Tag         External_Rt_count\n"
    );
    j.insert("vrfName".into(), json!(vrf));
    j.insert("vrfId".into(), json!(e.vrf.0));
    j.insert("aggregationDelayInterval".into(), json!(delay));
    for (p, a) in &e.conf.aggregates {
        let under: BTreeSet<&Prefix> = e.redist.range(*p..).take_while(|(x, _)| p.contains(x.addr())).filter(|(_, m)| m.keys().any(|x| e.conf.redist.contains_key(x))).map(|x| x.0).collect();
        let t = if a.type1 { "E1" } else { "E2" };
        let metric = a.metric.unwrap_or(20);
        let _ = writeln!(o, "{:<22}{t:<16}{metric:<11}{:<12}{:<5}", p.to_string(), a.tag, under.len());
        let mut v = obj(json!({"summaryAddress": p.to_string(), "metricType": t, "metric": metric, "tag": a.tag, "externalRouteCount": under.len()}));
        if detail {
            o.push_str("Matched External routes:\n");
            for p in &under {
                let _ = writeln!(o, "    {p}");
            }
            v.insert("matchedExternalRoutes".into(), json!(under.iter().map(|p| p.to_string()).collect::<Vec<_>>()));
        }
        j.insert(p.to_string(), Value::Object(v));
    }
}

fn helper(e: &Engine, detail: bool, o: &mut String, j: &mut Map<String, Value>) {
    let _ = writeln!(o, " OSPFv3 Routing Process (0) with Router-ID {}", ip4(e.rid));
    crate::show::helper(e, detail, o, j);
}

fn code(p: Proto) -> char {
    match p {
        Proto::Kernel => 'K',
        Proto::Connected => 'C',
        Proto::Static => 'S',
        Proto::Bgp => 'B',
        Proto::Ospf | Proto::Ospf6 => 'O',
        Proto::Isis => 'I',
        Proto::OpenFabric => 'f',
        Proto::Rip | Proto::Ripng => 'R',
        Proto::Eigrp => 'E',
        Proto::Babel => 'A',
        Proto::Nhrp => 'N',
        Proto::Ldp => 'L',
        Proto::SrTe => 'T',
        Proto::Table | Proto::Vrrp | Proto::Bfd | Proto::Mlag | Proto::Pim | Proto::Pim6 => '-',
    }
}
