//! MSDP peers and what they tell.

use super::*;
use serde_json::json;

fn name(s: PeerState) -> &'static str {
    match s {
        PeerState::Inactive => "inactive",
        PeerState::Listen => "listen",
        PeerState::Connecting => "connecting",
        PeerState::Established => "established",
    }
}

pub fn mesh(v: &View, _: &[&str], o: &mut Out) {
    for (n, m) in &v.e.conf.msdp.mesh {
        let src = m.source.unwrap_or(v.e.any());
        let state = |a: &IpAddr| v.e.msdp.peers.get(a).map_or("disabled", |p| name(p.state));
        if let Some(j) = &mut o.json {
            let mut r = obj(json!({"name": n, "source": star(src)}));
            if !m.members.is_empty() {
                let l: Obj = m.members.iter().map(|a| (a.to_string(), json!({"member": a, "state": state(a)}))).collect();
                r.insert("members".into(), l.into());
            }
            j.insert(n.clone(), r.into());
            continue;
        }
        out!(o, "Mesh group : {n}\n  Source : {}\n  Member                 State", star(src));
        for a in &m.members {
            out!(o, "  {:<15}  {:>11}", a.to_string(), state(a));
        }
    }
}

pub fn peers(v: &View, args: &[&str], o: &mut Out) {
    if let [which, ..] = args {
        return details(v, which, o);
    }
    if o.json.is_none() {
        out!(o, "Peer                       Local        State    Uptime   SaCnt    AS");
    }
    for (a, p) in &v.e.msdp.peers {
        let (state, local) = (name(p.state), star(p.local.unwrap_or(v.e.any())));
        let up = if p.state == PeerState::Established { v.ago(p.since) } else { "-".into() };
        if let Some(j) = &mut o.json {
            let mut r = obj(json!({"peer": a, "local": local, "state": state, "upTime": up, "saCount": p.sources}));
            if let Some(n) = p.conf.asn {
                r.insert("asn".into(), n.into());
            }
            j.insert(a.to_string(), r.into());
        } else {
            out!(o, "{:<15}  {local:>15}  {state:>11}  {up:>8}  {:>6} {:>5}", a.to_string(), p.sources, p.conf.asn.map_or("-".into(), |n| n.to_string()));
        }
    }
}

fn details(v: &View, which: &str, o: &mut Out) {
    for (a, p) in v.e.msdp.peers.iter().filter(|p| which == "detail" || which == p.0.to_string()) {
        let on = p.state == PeerState::Established;
        let up = if on { v.ago(p.since) } else { "-".into() };
        let (ka, hold) = (v.left(if on { p.ka_at } else { 0 }), v.left(if on { p.hold_at } else { 0 }));
        let retry = v.left(if on { 0 } else { p.retry_at });
        if let Some(j) = &mut o.json {
            let mut r = Obj::new();
            let mut set = |k: &str, x: Value| drop(r.insert(k.into(), x));
            if let Some((l, r)) = v.kern.as_ref().and_then(|k| k.borrow().msdp_addrs(*a)).filter(|_| on) {
                set("local", l.ip().to_string().into());
                set("localPort", l.port().into());
                set("peer", r.ip().to_string().into());
                set("peerPort", r.port().into());
            }
            if let Some(m) = &p.mesh {
                set("meshGroupName", m.as_str().into());
            }
            for (k, x) in [("state", name(p.state)), ("upTime", &up), ("keepAliveTimer", &ka), ("connRetryTimer", &retry), ("holdTimer", &hold), ("lastReset", &p.last_reset)] {
                set(k, x.into());
            }
            for (k, n) in [
                ("connAttempts", p.attempts), ("establishedChanges", p.flaps), ("saCount", p.sources), ("kaSent", p.ka_tx), ("kaRcvd", p.ka_rx),
                ("saSent", p.sa_tx), ("saRcvd", p.sa_rx),
            ] {
                set(k, n.into());
            }
            if let Some(n) = p.conf.asn {
                set("asn", n.into());
            }
            set("saFilteredIn", p.filtered_in.into());
            if let Some(f) = &p.conf.filter_in {
                set("saFilterIn", f.as_str().into());
            }
            set("saFilteredOut", p.filtered_out.into());
            if let Some(f) = &p.conf.filter_out {
                // Spelled like this in FRR.
                set("saFilterout", f.as_str().into());
            }
            set("rpfLookupFailures", p.rpf_failures.into());
            j.insert(a.to_string(), r.into());
            continue;
        }
        out!(o, "Peer : {a}\n  Local               : {}", star(p.local.unwrap_or(v.e.any())));
        if let Some(m) = &p.mesh {
            out!(o, "  Mesh Group          : {m}");
        }
        out!(o, "  BGP/AS              : {}", p.conf.asn.map_or("-".into(), |n| n.to_string()));
        out!(o, "  State               : {}\n  Uptime              : {up}", name(p.state));
        out!(o, "  Keepalive Timer     : {ka}\n  Conn Retry Timer    : {retry}\n  Hold Timer          : {hold}");
        out!(o, "  Last Reset          : {}\n  Conn Attempts       : {}\n  Established Changes : {}", p.last_reset, p.attempts, p.flaps);
        out!(o, "  SA Count            : {}\n  Statistics          :\n                       Sent       Rcvd", p.sources);
        out!(o, "    Keepalives : {:>10} {:>10}\n    SAs        : {:>10} {:>10}\n", p.ka_tx, p.ka_rx, p.sa_tx, p.sa_rx);
    }
}

pub fn sources(v: &View, args: &[&str], o: &mut Out) {
    let detail = !args.is_empty();
    let args = if args == ["detail"] { &[] } else { args };
    if !detail && o.json.is_none() {
        out!(o, "Source                     Group               RP  Local  SPT    Uptime");
    }
    for ((g, s), x) in v.e.msdp.sources.iter().filter(|x| wanted(args, Some(x.0 .1), x.0 .0)) {
        let up = v.ago(x.since);
        let known = x.peer.is_some();
        let spt = if known { yes(v.e.find(*s, *g).is_some_and(|x| x.e.joined)) } else { "-" };
        let (rp, local) = (if known { x.rp.to_string() } else { "-".into() }, yes(x.local));
        let asn = x.peer.and_then(|p| v.e.msdp.peers.get(&p)?.conf.asn);
        // Our own do not run out.
        let left = v.left(if known { x.expires } else { 0 });
        if let Some(j) = &mut o.json {
            let mut r = obj(json!({"source": s, "group": g, "rp": rp, "local": local, "sptSetup": spt, "upTime": up}));
            if detail {
                r.insert("stateTimer".into(), left.into());
                if let Some(n) = asn {
                    r.insert("asn".into(), n.into());
                }
            }
            at(j, &g.to_string()).insert(s.to_string(), r.into());
        } else if detail {
            out!(o, "SA : ({s},{g})\n  RP          : {rp}\n  Peer        : {}\n  Local       : {local}", x.peer.map_or("-".into(), |p| p.to_string()));
            out!(o, "  SPT Setup   : {spt}\n  Uptime      : {up}\n  State Timer : {left}");
            if let Some(n) = asn {
                out!(o, "  BGP/AS      : {n}");
            }
            out!(o, "");
        } else {
            out!(o, "{:<15}  {:>15}  {rp:>15}  {:>5}  {:>3}  {up:>8}", s.to_string(), g.to_string(), &local[..1], &spt[..1]);
        }
    }
}
