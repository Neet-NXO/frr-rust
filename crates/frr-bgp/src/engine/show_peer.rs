//! What is known about neighbours, in the formats of FRR.

use super::show::uptime;
use super::*;
use crate::config::AddPathTx;
use crate::wire::open::{Open, Role};
use serde_json::{json, Map, Value};
use std::fmt::Write;

/// "IPv4 Unicast"
pub(super) fn title(f: Family) -> &'static str {
    match f {
        Family::V4Unicast => "IPv4 Unicast",
        Family::V6Unicast => "IPv6 Unicast",
        Family::V4Multicast => "IPv4 Multicast",
        Family::V6Multicast => "IPv6 Multicast",
        Family::V4Labeled => "IPv4 Labeled Unicast",
        Family::V6Labeled => "IPv6 Labeled Unicast",
        Family::V4Vpn => "IPv4 VPN",
        Family::V6Vpn => "IPv6 VPN",
        Family::Evpn => "L2VPN EVPN",
        Family::V4Flowspec => "IPv4 Flowspec",
        Family::V6Flowspec => "IPv6 Flowspec",
        Family::V4VpnFlowspec => "IPv4 VPN Flowspec",
        Family::V6VpnFlowspec => "IPv6 VPN Flowspec",
        Family::LinkState => "Link State",
    }
}

/// "ipv4Unicast"
pub(super) fn camel(f: Family) -> &'static str {
    match f {
        Family::V4Unicast => "ipv4Unicast",
        Family::V6Unicast => "ipv6Unicast",
        Family::V4Multicast => "ipv4Multicast",
        Family::V6Multicast => "ipv6Multicast",
        Family::V4Labeled => "ipv4LabeledUnicast",
        Family::V6Labeled => "ipv6LabeledUnicast",
        Family::V4Vpn => "ipv4Vpn",
        Family::V6Vpn => "ipv6Vpn",
        Family::Evpn => "l2VpnEvpn",
        Family::V4Flowspec => "ipv4Flowspec",
        Family::V6Flowspec => "ipv6Flowspec",
        Family::V4VpnFlowspec => "ipv4VpnFlowspec",
        Family::V6VpnFlowspec => "ipv6VpnFlowspec",
        Family::LinkState => "linkState",
    }
}

pub(super) fn epoch(at: Instant) -> u64 {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
    now.saturating_sub(at.elapsed().as_secs())
}

pub(super) fn pretty(v: &Value) -> String {
    serde_json::to_string_pretty(v).unwrap() + "\n"
}

/// Which neighbours `summary` lists, and how.
#[derive(Default)]
struct Pick<'a> {
    /// `Some(false)`: only those without a session.
    up: Option<bool>,
    only: Option<&'a str>,
    asn: Option<&'a str>,
    terse: bool,
    wide: bool,
}

const MESSAGES: [(&str, &str, u8); 6] = [
    ("Opens:", "opens", wire::MSG_OPEN),
    ("Notifications:", "notifications", wire::MSG_NOTIFICATION),
    ("Updates:", "updates", wire::MSG_UPDATE),
    ("Keepalives:", "keepalives", wire::MSG_KEEPALIVE),
    ("Route Refresh:", "routeRefresh", wire::MSG_ROUTE_REFRESH),
    ("Capability:", "capability", wire::MSG_CAPABILITY),
];

/// Access lists are kept under a name that prefix lists cannot have.
fn list_name(n: &str) -> &str {
    n.strip_prefix("acl:").unwrap_or(n)
}

/// A description for a column of `n` octets, cut at a space if it is longer.
fn strip(s: &str, n: usize) -> &str {
    if s.len() <= n {
        return s;
    }
    let cut = (0..=n).rev().find(|i| s.is_char_boundary(*i)).unwrap_or(0);
    let s = &s[..cut];
    s.rfind(' ').filter(|i| *i > 0).map_or(s, |i| s[..i].trim_end())
}

/// Options of the best path selection, in the summary.
fn best_path(c: &Instance) -> Value {
    let mut m = Map::new();
    let mut put = |on: bool, k: &str, v: Value| {
        if on {
            m.insert(k.into(), v);
        }
    };
    put(c.aspath_ignore, "asPath", "ignore".into());
    put(c.aspath_confed, "asPath", "confed".into());
    put(true, "multiPathRelax", if !c.multipath_relax { "false" } else if c.multipath_as_set { "as-set" } else { "true" }.into());
    put(c.peer_type_relax, "peerTypeRelax", true.into());
    put(c.compare_router_id, "compareRouterId", "true".into());
    put(c.med_confed, "med", "true".into());
    put(c.med_missing_worst, "med", "missing-as-worst".into());
    m.into()
}

fn role_name(r: Option<Role>) -> &'static str {
    match r {
        Some(Role::Provider) => "provider",
        Some(Role::RsServer) => "rs-server",
        Some(Role::RsClient) => "rs-client",
        Some(Role::Customer) => "customer",
        Some(Role::Peer) => "peer",
        None => "undefined",
    }
}

impl Engine {
    /// Number of an update group, unique in its instance.
    fn group_number(&self, inst: usize, f: Family, id: PeerId) -> Option<(usize, &Group)> {
        let mut n = 0;
        for t in self.insts[inst].tabs.iter().flatten() {
            for g in &t.groups {
                n += 1;
                if t.t.family == f && g.members.iter().any(|m| m.id == id) {
                    return Some((n, g));
                }
            }
        }
        None
    }

    fn accepted(p: &Peer, f: Family) -> u32 {
        let c = p.count[f.table() as usize];
        c.paths - c.filtered
    }

    pub(super) fn show_summary(&self, inst: usize, fam: Option<Family>, words: &[&str], js: bool) -> String {
        let mut k = Pick::default();
        let mut w = words;
        while let [x, rest @ ..] = w {
            w = rest;
            match (*x, rest) {
                ("established", _) => k.up = Some(true),
                ("failed", _) => k.up = Some(false),
                ("terse", _) => k.terse = true,
                ("wide", _) => k.wide = true,
                ("neighbor", [a, r @ ..]) => {
                    k.only = Some(a);
                    w = r;
                }
                ("remote-as", [a, r @ ..]) => {
                    k.asn = Some(a);
                    w = r;
                }
                _ => return "% Unknown command\n".into(),
            }
        }
        let i = &self.insts[inst];
        let filtered = k.up.is_some() || k.only.is_some() || k.asn.is_some();
        let picked = |p: &Peer, f: Family| {
            k.up.is_none_or(|u| u == p.active(f))
                && k.only.is_none_or(|n| p.name() == n)
                && k.asn.is_none_or(|a| match a {
                    "internal" => p.kind == PeerKind::Ibgp,
                    "external" => p.kind != PeerKind::Ibgp,
                    a => crate::config::parse_as(a) == Some(p.remote_as),
                })
        };
        let vrf = i.conf.vrf.as_deref().unwrap_or("default");
        let mut o = String::new();
        let mut all = Map::new();
        for f in FAMILIES {
            if fam.is_some_and(|x| x != f) {
                continue;
            }
            let peers: Vec<&Peer> = self.live_peers().filter(|p| p.inst == inst && p.af(f).is_some()).collect();
            if peers.is_empty() {
                continue;
            }
            let failures = peers.iter().filter(|p| !p.active(f)).count();
            let dynamic = self.live_peers().filter(|p| p.inst == inst && p.conf.dynamic).count();
            if k.up == Some(false) && failures == 0 {
                if fam.is_none() {
                    let _ = writeln!(o, "\n{} Summary:", title(f));
                }
                o += "% No failed BGP neighbors found\n";
                all.insert(camel(f).into(), json!({ "failedPeersCount": 0, "dynamicPeers": dynamic, "totalPeers": peers.len() }));
                continue;
            }
            let damped = i.conf.af[f as usize].damp.is_some();
            let groups = (i.conf.groups.len(), i.conf.groups.len() * std::mem::size_of::<PeerConf>());
            let tab = i.tabs[f.table() as usize].as_ref();
            let (n, mem, ver) = tab.map_or((0, 0, 0), |t| (t.t.len(), t.t.memory(), t.version));
            if fam.is_none() {
                let _ = writeln!(o, "\n{} Summary:", title(f));
            }
            let _ = writeln!(o, "BGP router identifier {}, local AS number {} VRF {vrf} vrf-id {}", i.router_id, self.asn(i.conf.asn), i.vrf.0);
            if !k.terse {
                let size = peers.len() * std::mem::size_of::<Peer>();
                if i.max_med_until.is_some() {
                    o += "Max-med on-startup active\n";
                }
                if i.conf.max_med.is_some() {
                    o += "Max-med administrative active\n";
                }
                let _ = writeln!(o, "BGP table version {ver}\nRIB entries {n}, using {} of memory\nPeers {}, using {} of memory", bytes(mem), peers.len(), bytes(size));
                if groups.0 > 0 {
                    let _ = writeln!(o, "Peer groups {}, using {} of memory", groups.0, bytes(groups.1));
                }
                if damped {
                    o += "Dampening enabled.\n";
                }
            }
            let width = peers.iter().map(|p| self.shown(p).len()).max().unwrap_or(0).max(15);
            let failed = k.up == Some(false);
            let _ = if failed {
                writeln!(o, "\n{:<width$} EstdCnt DropCnt ResetTime Reason", "Neighbor")
            } else {
                let las = if k.wide { "    LocalAS" } else { "" };
                writeln!(o, "\n{:<width$} V         AS{las}   MsgRcvd   MsgSent   TblVer  InQ OutQ  Up/Down State/PfxRcd   PfxSnt Desc", "Neighbor")
            };
            let mut m = Map::new();
            let (mut shown, total) = (0, peers.len());
            for p in peers.into_iter().filter(|p| picked(p, f)) {
                shown += 1;
                let up = p.active(f);
                let got = Self::accepted(p, f);
                let sent = self.group_number(inst, f.table(), p.id).map_or(0, |g| g.1.advertised);
                let since = p.sess.as_ref().map(|s| uptime(s.since.elapsed().as_secs())).unwrap_or("never".into());
                let q = p.sess.as_ref().map_or(0, |s| s.out.queued.load(Relaxed));
                // Without a policy, nothing is exchanged with an eBGP neighbour.
                let af = p.af(f).filter(|_| i.conf.ebgp_requires_policy && p.kind == PeerKind::Ebgp && f != Family::Evpn);
                let closed = (af.is_some_and(|a| !a.has_in_policy()), af.is_some_and(|a| !a.has_out_policy()));
                let st = if up && closed.0 { "(Policy)".into() } else if up { got.to_string() } else if p.sess.is_some() { "NoNeg".into() } else { Self::state_name(p).to_string() };
                let (mi, mo) = (Stats::total(&p.stats.rx), Stats::total(&p.stats.tx));
                let v = if p.sess.is_some() { ver } else { 0 };
                let desc = if p.conf.description.is_empty() { p.sess.as_ref().and_then(|s| s.neg.version.as_deref()).unwrap_or("N/A") } else { &p.conf.description };
                let desc = strip(desc, if k.wide { 64 } else { 20 });
                if js && failed {
                    let mut j = json!({
                        "connectionsEstablished": p.ups, "connectionsDropped": p.flaps, "peerUptime": since, "peerUptimeMsec": 0, "softwareVersion": "n/a",
                        "idType": if p.conf.unnumbered { "interface" } else if p.conf.addr.is_ipv4() { "ipv4" } else { "ipv6" },
                    });
                    self.reset_json(p, &mut |k, v| j[k] = v);
                    if p.conf.dynamic {
                        j["dynamicPeer"] = true.into();
                    }
                    m.insert(p.name(), j);
                } else if js {
                    let mut j = json!({
                        "remoteAs": p.remote_as, "localAs": self.local_as(p), "version": 4, "msgRcvd": mi, "msgSent": mo, "tableVersion": v,
                        "outq": q, "inq": 0, "peerUptime": since, "peerUptimeMsec": p.sess.as_ref().map_or(0, |s| s.since.elapsed().as_secs() * 1000),
                        "pfxRcd": got, "pfxSnt": sent, "state": Self::state_name(p), "peerState": if Self::peer_state(p) == "OK" && (closed.0 || closed.1) { "Policy" } else { Self::peer_state(p) },
                        "connectionsEstablished": p.ups, "connectionsDropped": p.flaps,
                        "softwareVersion": p.sess.as_ref().and_then(|s| s.neg.version.as_deref()).unwrap_or("n/a"),
                        "idType": if p.conf.unnumbered { "interface" } else if p.conf.addr.is_ipv4() { "ipv4" } else { "ipv6" },
                    });
                    if let Some(s) = &p.sess {
                        j["peerUptimeEstablishedEpoch"] = epoch(s.since).into();
                        if let Some(h) = &s.neg.hostname {
                            j["hostname"] = h.as_str().into();
                        }
                    }
                    if !p.conf.description.is_empty() {
                        j["desc"] = p.conf.description.as_str().into();
                    }
                    if p.conf.dynamic {
                        j["dynamicPeer"] = true.into();
                    }
                    m.insert(p.name(), j);
                } else if failed {
                    let at = p.reset_at.map_or("never".into(), |t| uptime(t.elapsed().as_secs()));
                    let _ = writeln!(o, "{:<width$} {:>7} {:>7} {at:>9} {}", self.shown(p), p.ups, p.flaps, self.reset_reason(p).0);
                } else {
                    let las = if k.wide { format!(" {:>10}", self.asn(self.local_as(p))) } else { String::new() };
                    let name = format!("{}{}", if p.conf.dynamic { "*" } else { "" }, self.shown(p));
                    let sent = if !up && p.sess.is_some() { "NoNeg".into() } else if up && closed.1 { "(Policy)".into() } else { sent.to_string() };
                    let _ = writeln!(o, "{name:<width$} 4 {:>10}{las} {mi:>9} {mo:>9} {v:>8} {:>4} {q:>4} {since:>8} {st:>12} {sent:>8} {desc}", self.asn(p.remote_as), 0);
                }
            }
            if shown == 0 {
                o += "\n% No matching neighbor\n";
            } else if filtered {
                let _ = writeln!(o, "\nDisplayed neighbors {shown}");
            } else {
                o.push('\n');
            }
            if shown > 0 {
                let _ = writeln!(o, "Total number of neighbors {total}");
            }
            if dynamic > 0 {
                let _ = writeln!(o, "* - dynamic neighbor\n{dynamic} dynamic neighbor(s), limit {}", i.conf.listen_limit);
            }
            let mut j = json!({
                "routerId": i.router_id.to_string(), "as": i.conf.asn, "vrfId": i.vrf.0, "vrfName": vrf, "tableVersion": ver,
                "ribCount": n, "ribMemory": mem, "peerCount": total, "peerMemory": total * std::mem::size_of::<Peer>(), "peers": m,
                "failedPeers": failures, "displayedPeers": shown, "totalPeers": total, "dynamicPeers": dynamic,
            });
            if groups.0 > 0 {
                j["peerGroupCount"] = groups.0.into();
                j["peerGroupMemory"] = groups.1.into();
            }
            if damped {
                j["dampeningEnabled"] = true.into();
            }
            if !failed {
                j["bestPath"] = best_path(&i.conf);
            }
            all.insert(camel(f).into(), j);
        }
        if js {
            return pretty(&match fam {
                Some(f) => all.remove(camel(f)).unwrap_or(json!({})),
                None => all.into(),
            });
        }
        if o.is_empty() {
            return format!("% No BGP neighbors found in VRF {vrf}\n");
        }
        o
    }

    pub(super) fn local_as(&self, p: &Peer) -> u32 {
        p.sess.as_ref().map(|s| s.neg.local_as).filter(|a| *a != 0).unwrap_or_else(|| {
            let c = &self.insts[p.inst].conf;
            p.local_as(c).map_or(if p.kind == PeerKind::Ebgp { c.public_as() } else { c.asn }, |l| l.asn)
        })
    }

    fn peer_state(p: &Peer) -> &'static str {
        match Self::state_name(p) {
            "Idle (Admin)" => "Admin",
            "Idle (PfxCt)" => "PfxCt",
            _ if p.conf.passive => "Passive",
            _ => "OK",
        }
    }

    /// Why there is no session, and FRR's number of the reason if it has one.
    fn reset_reason(&self, p: &Peer) -> (String, Option<u8>) {
        let told = |s: &str| format!("{s} (n/a)");
        match &p.last_notify {
            _ if p.conf.shutdown.as_deref() == Some(crate::config::NO_AS) => (told("No AS number"), None),
            _ if p.conf.shutdown.is_some() => (told("Admin. shutdown"), Some(11)),
            Some((sent, n)) => (format!("Notification {} ({})", if *sent { "sent" } else { "received" }, notification(n)), Some(if *sent { 14 } else { 13 })),
            None => match &p.last_reset {
                Some(r) => (told(r), Some(15)),
                None => ("Waiting for peer OPEN".into(), None),
            },
        }
    }

    /// When the session ended. One that is shut down counts from the start.
    fn reset_at(&self, p: &Peer) -> Option<Instant> {
        p.reset_at.or(p.conf.shutdown.is_some().then_some(self.start))
    }

    fn reset_json(&self, p: &Peer, put: &mut dyn FnMut(&str, Value)) {
        let (why, code) = self.reset_reason(p);
        match &p.last_notify {
            Some((sent, n)) if p.conf.shutdown.is_none() => {
                let inner = inner(n);
                put("lastErrorCodeSubcode", format!("{:02X}{:02X}", inner.0, inner.1).into());
                put("lastNotificationReason", notification(n).into());
                put("lastNotificationHardReset", ((n.code, n.sub) == (6, 9)).into());
                put("lastResetDueTo", if *sent { "BGP Notification send" } else { "BGP Notification received" }.into());
                if let Some(t) = n.shutdown_text().filter(|_| !sent) {
                    put("lastShutdownDescription", t.into());
                }
            }
            _ => put("lastResetDueTo", why.trim_end_matches(" (n/a)").into()),
        }
        if let Some(c) = code {
            put("lastResetCode", c.into());
        }
    }

    pub(super) fn show_neighbors(&self, inst: usize, fam: Option<Family>, only: Option<PeerId>, gr: bool, js: bool) -> String {
        let mut o = String::new();
        let mut all = Map::new();
        for p in self.live_peers().filter(|p| p.inst == inst && only.is_none_or(|i| p.id == i) && self.up.is_none_or(|u| u == p.sess.is_some())) {
            if fam.is_some_and(|f| only.is_none() && !p.conf.families().iter().any(|x| x.afi_safi().0 == f.afi_safi().0)) {
                continue;
            }
            if js {
                let mut v = self.neighbor_json(p);
                if let (true, Some(m)) = (gr, v.as_object_mut()) {
                    // Just what is about this.
                    m.retain(|k, _| {
                        matches!(k.as_str(), "neighborAddr" | "remoteAs" | "localAs" | "localAsReplaceAsDualAs" | "nbrInternalLink" | "nbrConfedExternalLink" | "nbrExternalLink")
                            || matches!(k.as_str(), "localRole" | "remoteRole" | "bgpState" | "neighborCapabilities" | "gracefulRestartInfo")
                            || k.starts_with("bgpTimerUp")
                    });
                    if let Some(c) = m.get_mut("neighborCapabilities").and_then(Value::as_object_mut) {
                        c.retain(|k, _| matches!(k.as_str(), "gracefulRestart" | "gracefulRestartRemoteTimerSec" | "rBitReceived" | "nBitReceived" | "addressFamiliesByPeer") || k.starts_with("longLived"));
                    }
                }
                all.insert(p.name(), v);
            } else if gr {
                if o.is_empty() {
                    o += "\nCodes: GR - Graceful Restart, * -  Inheriting Global GR Config,\n       Restart - GR Mode-Restarting, Helper - GR Mode-Helper,\n       Disable - GR Mode-Disable.\n\n";
                }
                let _ = writeln!(o, "BGP neighbor is {}, remote AS {}, local AS {}, {} link", p.name(), self.asn(p.remote_as), self.asn(self.local_as(p)), kind(p));
                let _ = writeln!(o, "  BGP state = {}\n  Neighbor GR capabilities:", self.state_line(p));
                if let Some((a, b)) = Self::opens(p) {
                    graceful_capability(&mut o, &a, &b);
                }
                let _ = writeln!(o, "  Graceful restart information:");
                self.graceful(&mut o, p);
            } else {
                self.neighbor_text(&mut o, p);
            }
        }
        if js { pretty(&all.into()) } else { o }
    }

    fn state_line(&self, p: &Peer) -> String {
        match &p.sess {
            Some(s) => format!("Established, up for {}", uptime(s.since.elapsed().as_secs())),
            None => Self::fsm(p).into(),
        }
    }

    /// The state itself. That the neighbour is shut down is told separately.
    fn fsm(p: &Peer) -> &'static str {
        Self::state_name(p).split(' ').next().unwrap_or_default()
    }

    /// The OPEN messages of the session: ours and theirs.
    pub(super) fn opens(p: &Peer) -> Option<(Open, Open)> {
        let o = &p.sess.as_ref()?.neg.opens;
        Some((Open::decode(&o.0).ok()?, Open::decode(&o.1).ok()?))
    }

    /// Mode of ourselves for this neighbour, and of the neighbour.
    fn gr_modes(&self, p: &Peer, theirs: Option<&Open>) -> (String, &'static str) {
        let c = &self.insts[p.inst].conf;
        let name = |m: GrMode| match m {
            GrMode::Restart => "Restart",
            GrMode::Helper => "Helper",
            GrMode::Disable => "Disable",
        };
        let ours = name(c.gr_mode(&p.conf)).to_string() + if p.conf.graceful_restart.is_none() { "*" } else { "" };
        let remote = match theirs {
            None => "NotApplicable",
            Some(o) => match &o.gr {
                Some(g) if !g.families.is_empty() => "Restart",
                Some(_) => "Helper",
                None => "Disable",
            },
        };
        (ours, remote)
    }

    fn graceful(&self, o: &mut String, p: &Peer) {
        let c = &self.insts[p.inst].conf;
        let opens = Self::opens(p);
        let theirs = opens.as_ref().map(|x| &x.1);
        let (ours, remote) = self.gr_modes(p, theirs);
        let cap = theirs.and_then(|t| t.gr.as_ref());
        let bool = |b: bool| if b { "True" } else { "False" };
        let yes = |b: bool| if b { "Yes" } else { "No" };
        let fams = || p.sess.iter().flat_map(|s| &s.neg.families);
        let names = |on: &dyn Fn(Family) -> bool| fams().filter(|f| on(**f)).map(|f| title(*f)).collect::<Vec<_>>().join(", ");
        for (what, l) in [("send", names(&|_| !c.gr_no_eor)), ("received", names(&|f| p.count[f.table() as usize].eor))] {
            if !l.is_empty() {
                let _ = writeln!(o, "    End-of-RIB {what}: {l}");
            }
        }
        let _ = writeln!(o, "    Local GR Mode: {ours}\n    Remote GR Mode: {remote}\n");
        let _ = writeln!(o, "    R bit: {}\n    N bit: {}", bool(cap.is_some_and(|g| g.restarting)), bool(p.sess.as_ref().is_some_and(|s| s.neg.gr_notification)));
        let _ = writeln!(
            o,
            "    Timers:\n      Configured Restart Time(sec): {}\n      Received Restart Time(sec): {}\n      Configured LLGR Stale Path Time(sec): {}",
            c.gr_restart_time, cap.map_or(0, |g| g.time), c.llgr_stale_time
        );
        if let Some(t) = p.gr_until {
            let _ = writeln!(o, "      Stale routes are removed in {} seconds", t.saturating_duration_since(Instant::now()).as_secs());
        }
        for f in fams() {
            let kept = cap.and_then(|g| g.families.iter().find(|x| x.0 == *f)).is_some_and(|x| x.1);
            let _ = writeln!(
                o,
                "    {}:\n      F bit: {}\n      End-of-RIB sent: {}\n      End-of-RIB sent after update: {}\n      End-of-RIB received: {}\n      Timers:\n        Configured Stale Path Time(sec): {}\n        LLGR Stale Path Time(sec): {}",
                title(*f), bool(kept), yes(!c.gr_no_eor), yes(!c.gr_no_eor), yes(p.count[f.table() as usize].eor), c.gr_stale_time, Self::llgr_wish(theirs, *f)
            );
        }
    }

    /// How long the neighbour wants its routes of this family to be kept beyond a restart.
    fn llgr_wish(theirs: Option<&Open>, f: Family) -> u32 {
        theirs.and_then(|t| t.llgr.iter().find(|x| x.0 == f)).map_or(0, |x| x.2)
    }

    /// The BFD session with a neighbour.
    fn bfd_info(&self, p: &Peer) -> Option<bfd_api::SessionInfo> {
        let (key, _) = p.bfd?;
        Some(self.bfd_states.info(&key, &self.bfd_params(p.id, key.multihop)?))
    }

    fn neighbor_text(&self, o: &mut String, p: &Peer) {
        let c = &self.insts[p.inst].conf;
        let who = match p.conf.unnumbered {
            true => format!("on {}: {}", p.name(), p.addr.map_or("(unspec)".into(), |a| scope::bare(a).to_string())),
            false => format!("is {}{}", if p.conf.dynamic { "*" } else { "" }, p.name()),
        };
        let remote = if p.remote_as == 0 { "Unspecified".into() } else { self.asn(p.remote_as) };
        let las = p.conf.local_as.as_ref();
        let extra = las.map_or("", |l| if l.dual_as { " no-prepend replace-as dual-as" } else if l.replace_as { " no-prepend replace-as" } else if l.no_prepend { " no-prepend" } else { "" });
        let _ = writeln!(o, "BGP neighbor {who}, remote AS {remote}, local AS {}{extra}, {} link", self.asn(self.local_as(p)), kind(p));
        let opens = Self::opens(p);
        let theirs = opens.as_ref().map(|x| &x.1);
        let _ = writeln!(o, "  Local Role: {}\n  Remote Role: {}", role_name(p.conf.role), role_name(theirs.and_then(|t| t.role)));
        if !p.conf.description.is_empty() {
            let _ = writeln!(o, " Description: {}", p.conf.description);
        }
        if let Some(h) = p.sess.as_ref().and_then(|s| s.neg.hostname.as_ref()) {
            let _ = writeln!(o, "Hostname: {h}");
        }
        if let Some(g) = &p.conf.group {
            let _ = writeln!(o, " Member of peer-group {g} for session parameters");
        }
        if p.conf.dynamic {
            if let Some((r, _)) = c.listen_ranges.iter().filter(|r| r.0.contains(&Prefix::host(p.conf.addr))).max_by_key(|r| r.0.len) {
                let _ = writeln!(o, " Belongs to the subnet range group: {r}");
            }
        }
        if p.conf.shutdown.as_deref().is_some_and(|m| m != crate::config::NO_AS) || c.shutdown {
            let _ = writeln!(o, " Administratively shut down");
        }
        let rid = p.sess.as_ref().map_or(Ipv4Addr::UNSPECIFIED, |_| Ipv4Addr::from(p.remote_id));
        let _ = writeln!(o, "  BGP version 4, remote router ID {rid}, local router ID {}", self.insts[p.inst].router_id);
        if p.kind == PeerKind::Confed {
            let _ = writeln!(o, "  Neighbor under common administration");
        }
        let _ = writeln!(o, "  BGP state = {}", self.state_line(p));
        let ago = |at: &AtomicU32| match at.load(Relaxed) {
            0 => "never".to_string(),
            t => uptime(clock().saturating_sub(t) as u64),
        };
        let _ = writeln!(o, "  Last read {}, Last write {}", ago(&p.stats.last_rx), ago(&p.stats.last_tx));
        let (hold, keep) = self.timers(p);
        let _ = writeln!(o, "  Hold time is {hold} seconds, keepalive interval is {keep} seconds");
        let _ = writeln!(o, "  Configured hold time is {} seconds, keepalive interval is {} seconds", p.conf.hold, p.conf.keepalive);
        if p.conf.delay_open > 0 {
            let _ = writeln!(o, "  Configured DelayOpenTime is {} seconds", p.conf.delay_open);
        }
        let mss = p.sess.as_ref().map_or(0, |_| p.stats.mss.load(Relaxed));
        let _ = writeln!(o, "  Configured tcp-mss is {}, synced tcp-mss is {mss}", p.conf.tcp_mss.unwrap_or(0));
        if p.conf.ext_opt_params {
            let _ = writeln!(o, "  Extended Optional Parameters Length is enabled");
        }
        let _ = writeln!(o, "  Configured conditional advertisements interval is {} seconds", c.cond_timer);
        if let Some((ours, theirs)) = &opens {
            capabilities(o, ours, theirs);
        }
        let _ = writeln!(o, "  Graceful restart information:");
        self.graceful(o, p);
        let q = p.sess.as_ref().map_or(0, |s| s.out.queued.load(Relaxed));
        let _ = writeln!(o, "  Message statistics:\n    Inq depth is 0\n    Outq depth is {q}\n                         Sent       Rcvd");
        for (name, _, k) in MESSAGES {
            let _ = writeln!(o, "    {name:<14} {:>10} {:>10}", p.stats.tx[k as usize].load(Relaxed), p.stats.rx[k as usize].load(Relaxed));
        }
        let _ = writeln!(o, "    Total:         {:>10} {:>10}\n", Stats::total(&p.stats.tx), Stats::total(&p.stats.rx));
        let r = |i: usize| p.stats.rejects[i].load(Relaxed);
        let _ = writeln!(
            o,
            "  Prefix statistics:\n    Inbound filtered: {}\n    AS-PATH loop: {}\n    Originator loop: {}\n    Cluster loop: {}\n    Invalid next-hop: {}\n    Withdrawn: {}\n    Attributes discarded: {}\n",
            r(FILTERED), r(AS_LOOP), r(ORIGINATOR_LOOP), r(CLUSTER_LOOP), r(OWN_NEXTHOP), r(UNKNOWN_WITHDRAW), r(MALFORMED) as u64 + p.errors
        );
        let left = self.insts[p.inst].hold_until.filter(|_| c.update_delay > 0).map_or(0, |t| t.saturating_duration_since(Instant::now()).as_secs());
        let _ = writeln!(o, "  Minimum time between advertisement runs is {} seconds\n  Update delay timer is {} seconds (remaining: {left})", p.conf.adv_interval, c.update_delay);
        if let Some(s) = &p.conf.update_source {
            let _ = writeln!(o, "  Update source is {s}");
        }
        o.push('\n');
        for f in p.conf.families() {
            self.family_text(o, p, f);
        }
        let _ = writeln!(o, "  Connections established {}; dropped {}", p.ups, p.flaps);
        let _ = match self.reset_at(p) {
            Some(t) => writeln!(o, "  Last reset {},  {}", uptime(t.elapsed().as_secs()), self.reset_reason(p).0),
            None => writeln!(o, "  Last reset never"),
        };
        if let Some(t) = p.held {
            let _ = writeln!(o, "  Peer had exceeded the max. no. of prefixes configured.");
            let _ = match t {
                Some(t) => writeln!(o, "  Reduce the no. of prefix from {}, will restart in {} seconds", p.name(), t.saturating_duration_since(Instant::now()).as_secs()),
                None => writeln!(o, "  Reduce the no. of prefix and clear ip bgp {} to restore peering", p.name()),
            };
        }
        let _ = writeln!(o, "  {} BGP neighbor may be up to {} hops away.", if p.kind == PeerKind::Ibgp { "Internal" } else { "External" }, self.hops(p));
        if let Some(s) = &p.sess {
            let (local, remote) = (scope::from_socket(s.local), scope::from_socket(s.remote));
            let v4 = if let IpAddr::V4(a) = local { a } else { Ipv4Addr::UNSPECIFIED };
            let v6 = if let IpAddr::V6(a) = scope::bare(local) { a } else { std::net::Ipv6Addr::UNSPECIFIED };
            let _ = writeln!(o, "Local host: {}, Local port: {}\nForeign host: {}, Foreign port: {}", scope::bare(local), s.local.port(), scope::bare(remote), s.remote.port());
            let _ = writeln!(o, "Nexthop: {v4}\nNexthop global: {v6}\nNexthop local: ::");
            let _ = writeln!(o, "BGP connection: {}", if p.info().addr == IpAddr::from([0, 0, 0, 0]) || self.direct(p) { "shared network" } else { "non shared network" });
        }
        let _ = writeln!(o, "BGP Connect Retry Timer in Seconds: {}", p.conf.connect_retry);
        if p.sess.is_some() {
            let _ = writeln!(o, "Estimated round trip time: {} ms", p.stats.rtt.load(Relaxed));
            if let Some((ms, n)) = p.conf.shutdown_rtt {
                let _ = writeln!(o, "Shutdown when RTT > {ms}ms, count > {n}");
            }
        }
        if p.conf.password.is_some() {
            let _ = writeln!(o, "Peer Authentication Enabled");
        }
        if let Some(b) = self.bfd_info(p) {
            *o += &b.text();
        }
        o.push('\n');
    }

    /// Negotiated hold time and keepalive interval.
    fn timers(&self, p: &Peer) -> (u16, u16) {
        match &p.sess {
            Some(s) => (s.neg.hold, p.conf.keepalive.min(s.neg.hold / 3)),
            None => (p.conf.hold, p.conf.keepalive),
        }
    }

    fn hops(&self, p: &Peer) -> u8 {
        match (p.kind, p.conf.ttl_security, p.conf.ebgp_multihop) {
            (_, Some(n), _) => n,
            (PeerKind::Ibgp, ..) => 255,
            (_, _, Some(n)) => n,
            _ => 1,
        }
    }

    fn direct(&self, p: &Peer) -> bool {
        self.nhs.map.get(&(p.inst as u16, p.ip(), 0)).map_or(p.kind != PeerKind::Ibgp, |&n| self.nhs.list[n as usize].connected)
    }

    /// Capability to send and to receive route filters: advertised, received.
    fn orf_modes(p: &Peer, f: Family) -> [(&'static str, bool, bool); 2] {
        let (a, b) = Self::opens(p).unwrap_or_default();
        let has = |o: &Open, send: bool| o.orf.iter().any(|x| x.0 == f && if send { x.2 } else { x.1 });
        [("Send", has(&a, true), has(&b, true)), ("Receive", has(&a, false), has(&b, false))]
    }

    fn family_text(&self, o: &mut String, p: &Peer, f: Family) {
        let Some(a) = p.af(f) else { return };
        let _ = writeln!(o, " For address family: {}", title(f));
        if let Some(g) = &p.conf.group {
            let _ = writeln!(o, "  {g} peer-group member");
        }
        let group = self.group_number(p.inst, f.table(), p.id);
        let _ = match &group {
            Some((n, _)) => writeln!(o, "  Update group {n}, subgroup {n}\n  Packet Queue length 0"),
            None => writeln!(o, "  Not part of any update group"),
        };
        let mut line = |on: bool, s: &str| {
            if on {
                let _ = writeln!(o, "  {s}");
            }
        };
        let modes: Vec<_> = Self::orf_modes(p, f).into_iter().filter(|m| m.1 || m.2).collect();
        line(!modes.is_empty(), "AF-dependant capabilities:");
        line(!modes.is_empty(), "  Outbound Route Filter (ORF) type (64) Prefix-list:");
        for (name, adv, rcv) in modes {
            line(true, &format!("    {name}-mode: {}{}{}", if adv { "advertised" } else { "" }, if adv && rcv { ", " } else { "" }, if rcv { "received" } else { "" }));
        }
        if let Some(l) = &p.orf[f as usize] {
            line(true, &format!("Outbound Route Filter (ORF): received ({} entries)", l.rules().len()));
        }
        line(p.orf_wait.contains(&f), "First update is deferred until ORF or ROUTE-REFRESH is received");
        line(a.rr_client, "Route-Reflector Client");
        line(a.rs_client, "Route-Server Client");
        line(a.soft_reconfig, "Inbound soft reconfiguration allowed");
        let how = if a.remove_private_replace { "replaced" } else { "removed" };
        line(a.remove_private, &format!("Private AS numbers {}{how} in updates to this neighbor", if a.remove_private_all { "(all) " } else { "" }));
        line(a.allowas_origin, "Local AS allowed as path origin");
        if let Some(n) = a.allowas_in.filter(|_| !a.allowas_origin) {
            line(true, &format!("Local AS allowed in path, {n} occurrences"));
        }
        if let Some(m) = &a.allowas_map {
            line(true, &format!("Local AS allowed with route-map: {m}"));
        }
        match a.addpath_tx {
            AddPathTx::None => {}
            AddPathTx::All => line(true, "Advertise all paths via addpath"),
            AddPathTx::BestPerAs => line(true, "Advertise bestpath per AS via addpath"),
            AddPathTx::BestSelected(n) => line(true, &format!("Advertise {n} best paths via addpath")),
        }
        line(a.as_override, "Override ASNs in outbound updates if aspath equals remote-as");
        line(a.nh_self || a.nh_self_force, "NEXT_HOP is always this router");
        line(a.as_unchanged, "AS_PATH is propagated unchanged to this neighbor");
        line(a.nh_unchanged, "NEXT_HOP is propagated unchanged to this neighbor");
        line(a.med_unchanged, "MED is propagated unchanged to this neighbor");
        let comm = match (a.no_send_comm, a.no_send_ecomm, a.no_send_lcomm) {
            (false, false, false) => "all",
            (_, _, false) => "large",
            (_, false, _) => "extended",
            (false, ..) => "standard",
            _ => "",
        };
        line(!comm.is_empty(), &format!("Community attribute sent to this neighbor({comm})"));
        if let Some(m) = &a.default_originate {
            let map = if m.is_empty() { String::new() } else { format!(" default route-map {}{m},", self.star(self.conf.policies.route_maps.contains_key(m))) };
            line(true, &format!("Default information originate,{map} default {}sent", if group.as_ref().is_some_and(|g| g.1.sends_default()) { "" } else { "not " }));
        }
        line(f == Family::Evpn && self.evpn.inst.is_some_and(|i| self.insts[i].conf.evpn.all_vni), "advertise-all-vni");
        line(a.has_in_policy(), "Inbound path policy configured");
        line(a.has_out_policy() || a.unsuppress.is_some(), "Outbound path policy configured");
        let q = &self.conf.policies;
        let v6 = f.afi_safi().0 == 2;
        for (name, what, on) in [
            (&a.plist_in, "Incoming update prefix filter list", 0),
            (&a.plist_out, "Outgoing update prefix filter list", 0),
            (&a.dlist_in, "Incoming update network filter list", 1),
            (&a.dlist_out, "Outgoing update network filter list", 1),
            (&a.flist_in, "Incoming update AS path filter list", 2),
            (&a.flist_out, "Outgoing update AS path filter list", 2),
            (&a.rmap_in, "Route map for incoming advertisements", 3),
            (&a.rmap_out, "Route map for outgoing advertisements", 3),
        ] {
            if let Some(n) = name {
                let there = match on {
                    0 => q.prefix_lists.contains_key(&(v6, n.clone())),
                    1 => q.prefix_lists.contains_key(&(v6, n.clone())),
                    2 => q.as_path_lists.contains_key(n),
                    _ => q.route_maps.contains_key(n),
                };
                line(true, &format!("{what} is {}{}", self.star(there), list_name(n)));
            }
        }
        let needs = self.insts[p.inst].conf.ebgp_requires_policy && p.kind == PeerKind::Ebgp;
        line(needs && !a.has_in_policy(), "Inbound updates discarded due to missing policy");
        line(needs && !a.has_out_policy(), "Outbound updates discarded due to missing policy");
        if let Some(m) = &a.unsuppress {
            line(true, &format!("Route map for selective unsuppress is {}{m}", self.star(q.route_maps.contains_key(m))));
        }
        if let Some(m) = &a.advertise {
            let ok = group.as_ref().is_some_and(|g| g.1.condition_holds());
            line(true, &format!(
                "Condition {}, Condition-map {}{}, Advertise-map {}{}, status: {}",
                if m.exist { "EXIST" } else { "NON_EXIST" }, self.star(q.route_maps.contains_key(&m.cond)), m.cond,
                self.star(q.route_maps.contains_key(&m.map)), m.map, if ok { "Advertise" } else { "Withdraw" }
            ));
        }
        let got = Self::accepted(p, f);
        line(true, &match &group {
            Some((_, g)) => format!("{got} accepted, {} sent prefixes, 0 received duplicates", g.advertised),
            None => format!("{got} accepted prefixes, 0 received duplicates"),
        });
        if let Some(n) = a.max_prefix_out {
            line(true, &format!("Maximum allowed prefixes sent {n}"));
        }
        if let Some(m) = &a.max_prefix {
            line(true, &format!("Maximum prefixes allowed {}{}", m.max, if m.warning_only { " (warning-only)" } else { "" }));
            line(true, &format!("Threshold for warning message {}%{}", m.threshold, m.restart.map_or(String::new(), |r| format!(", restart interval {r} min"))));
        }
        o.push('\n');
    }

    fn star(&self, there: bool) -> &'static str {
        if there { "*" } else { "" }
    }

    fn neighbor_json(&self, p: &Peer) -> Value {
        let i = &self.insts[p.inst];
        let c = &i.conf;
        let opens = Self::opens(p);
        let theirs = opens.as_ref().map(|x| &x.1);
        let (hold, keep) = self.timers(p);
        let mut m = Map::new();
        let mut put = |k: &str, v: Value| {
            m.insert(k.into(), v);
        };
        put("neighborAddr", p.addr.map_or(p.name(), |a| scope::bare(a).to_string()).into());
        put("remoteAs", p.remote_as.into());
        put("localAs", self.local_as(p).into());
        for (k, on) in [("localAsNoPrepend", p.conf.local_as.as_ref().is_some_and(|l| l.no_prepend)), ("localAsReplaceAs", p.conf.local_as.as_ref().is_some_and(|l| l.replace_as))] {
            if on {
                put(k, true.into());
            }
        }
        if let Some((ms, n)) = p.conf.shutdown_rtt {
            put("shutdownRttInMsecs", ms.into());
            put("shutdownRttAfterCount", n.into());
        }
        put("localAsReplaceAsDualAs", p.conf.local_as.as_ref().is_some_and(|l| l.dual_as).into());
        put(match p.kind { PeerKind::Ibgp => "nbrInternalLink", PeerKind::Confed => "nbrConfedExternalLink", PeerKind::Ebgp => "nbrExternalLink" }, true.into());
        put("localRole", role_name(p.conf.role).into());
        put("remoteRole", role_name(theirs.and_then(|t| t.role)).into());
        if !p.conf.description.is_empty() {
            put("nbrDesc", p.conf.description.as_str().into());
        }
        put("hostname", p.sess.as_ref().and_then(|s| s.neg.hostname.as_deref()).unwrap_or("Unknown").into());
        if let Some(g) = &p.conf.group {
            put("peerGroup", g.as_str().into());
        }
        if p.conf.dynamic {
            put("dynamicPeer", true.into());
        }
        if p.conf.shutdown.as_deref().is_some_and(|m| m != crate::config::NO_AS) || c.shutdown {
            put("adminShutDown", true.into());
        }
        put("bgpVersion", 4.into());
        put("remoteRouterId", p.sess.as_ref().map_or(Ipv4Addr::UNSPECIFIED, |_| Ipv4Addr::from(p.remote_id)).to_string().into());
        put("localRouterId", i.router_id.to_string().into());
        put("bgpState", Self::fsm(p).into());
        let ago = |at: &AtomicU32| clock().saturating_sub(at.load(Relaxed)) as u64 * 1000;
        if let Some(s) = &p.sess {
            let up = s.since.elapsed().as_secs();
            put("bgpTimerUpMsec", (up * 1000).into());
            put("bgpTimerUpString", uptime(up).into());
            put("bgpTimerUpEstablishedEpoch", epoch(s.since).into());
        }
        put("bgpTimerLastRead", ago(&p.stats.last_rx).into());
        put("bgpTimerLastWrite", ago(&p.stats.last_tx).into());
        put("bgpInUpdateElapsedTimeMsecs", ago(&p.stats.last_update).into());
        put("bgpTimerConfiguredHoldTimeMsecs", (p.conf.hold as u64 * 1000).into());
        put("bgpTimerConfiguredKeepAliveIntervalMsecs", (p.conf.keepalive as u64 * 1000).into());
        put("bgpTimerHoldTimeMsecs", (hold as u64 * 1000).into());
        put("bgpTimerKeepAliveIntervalMsecs", (keep as u64 * 1000).into());
        put("bgpTcpMssConfigured", p.conf.tcp_mss.unwrap_or(0).into());
        put("extendedOptionalParametersLength", p.conf.ext_opt_params.into());
        put("bgpTimerConfiguredConditionalAdvertisementsSec", c.cond_timer.into());
        if let Some((a, b)) = &opens {
            put("neighborCapabilities", capabilities_json(a, b));
        }
        let (ours, remote) = self.gr_modes(p, theirs);
        let cap = theirs.and_then(|t| t.gr.as_ref());
        let fams = |on: &dyn Fn(Family) -> bool| -> Map<String, Value> {
            p.sess.iter().flat_map(|s| &s.neg.families).filter(|f| on(**f)).map(|f| (camel(*f).into(), true.into())).collect()
        };
        let mut info = json!({
            "endOfRibSend": fams(&|_| !c.gr_no_eor), "endOfRibRecv": fams(&|f| p.count[f.table() as usize].eor),
            "localGrMode": ours, "remoteGrMode": remote,
            "rBit": cap.is_some_and(|g| g.restarting), "nBit": p.sess.as_ref().is_some_and(|s| s.neg.gr_notification),
            "timers": { "configuredRestartTimer": c.gr_restart_time, "configuredLlgrStaleTime": c.llgr_stale_time, "receivedRestartTimer": cap.map_or(0, |g| g.time) },
        });
        if let Some(t) = p.gr_until {
            info["timers"]["restartTimerRemaining"] = t.saturating_duration_since(Instant::now()).as_secs().into();
        }
        for f in p.sess.iter().flat_map(|s| &s.neg.families) {
            info[camel(*f)] = json!({
                "fBit": cap.and_then(|g| g.families.iter().find(|x| x.0 == *f)).is_some_and(|x| x.1),
                "endOfRibStatus": { "endOfRibSend": !c.gr_no_eor, "endOfRibSentAfterUpdate": !c.gr_no_eor, "endOfRibRecv": p.count[f.table() as usize].eor },
                "timers": { "stalePathTimer": c.gr_stale_time, "llgrStaleTime": Self::llgr_wish(theirs, *f) },
            });
        }
        put("gracefulRestartInfo", info);
        let mut st = json!({ "depthInq": 0, "depthOutq": p.sess.as_ref().map_or(0, |s| s.out.queued.load(Relaxed)) });
        for (_, n, k) in MESSAGES {
            st[format!("{n}Sent")] = p.stats.tx[k as usize].load(Relaxed).into();
            st[format!("{n}Recv")] = p.stats.rx[k as usize].load(Relaxed).into();
        }
        st["totalSent"] = Stats::total(&p.stats.tx).into();
        st["totalRecv"] = Stats::total(&p.stats.rx).into();
        put("messageStats", st);
        let r = |i: usize| p.stats.rejects[i].load(Relaxed);
        put("prefixStats", json!({
            "inboundFiltered": r(FILTERED), "aspathLoop": r(AS_LOOP), "originatorLoop": r(ORIGINATOR_LOOP), "clusterLoop": r(CLUSTER_LOOP),
            "invalidNextHop": r(OWN_NEXTHOP), "withdrawn": r(UNKNOWN_WITHDRAW), "attributesDiscarded": r(MALFORMED) as u64 + p.errors,
        }));
        put("minBtwnAdvertisementRunsTimerMsecs", (p.conf.adv_interval as u64 * 1000).into());
        put("bgpUpdateDelayTimerMsecs", (c.update_delay as u64 * 1000).into());
        put("bgpUpdateDelayTimerMsecsRemaining", i.hold_until.filter(|_| i.conf.update_delay > 0).map_or(0, |t| t.saturating_duration_since(Instant::now()).as_millis() as u64).into());
        if let Some(s) = &p.conf.update_source {
            put("updateSource", s.as_str().into());
        }
        put("addressFamilyInfo", p.conf.families().into_iter().map(|f| (camel(f).to_string(), self.family_json(p, f))).collect::<Map<_, _>>().into());
        put("connectionsEstablished", p.ups.into());
        put("connectionsDropped", p.flaps.into());
        match self.reset_at(p) {
            Some(t) => {
                put("lastResetTimerMsecs", (t.elapsed().as_secs() * 1000).into());
                self.reset_json(p, &mut put);
            }
            None => put("lastReset", "never".into()),
        }
        put("softwareVersion", p.sess.as_ref().and_then(|s| s.neg.version.as_deref()).unwrap_or("n/a").into());
        if p.held.is_some() {
            put("prefixesConfigExceedMax", true.into());
        }
        put(if p.kind == PeerKind::Ibgp { "internalBgpNbrMaxHopsAway" } else { "externalBgpNbrMaxHopsAway" }, self.hops(p).into());
        if let Some(s) = &p.sess {
            let (local, remote) = (scope::bare(scope::from_socket(s.local)), scope::bare(scope::from_socket(s.remote)));
            put("hostLocal", local.to_string().into());
            put("portLocal", s.local.port().into());
            put("hostForeign", remote.to_string().into());
            put("portForeign", s.remote.port().into());
            put("nexthop", if local.is_ipv4() { local.to_string() } else { "0.0.0.0".into() }.into());
            put("nexthopGlobal", if local.is_ipv6() { local.to_string() } else { "::".into() }.into());
            put("nexthopLocal", "::".into());
            put("bgpConnection", if self.direct(p) { "sharedNetwork" } else { "nonSharedNetwork" }.into());
        }
        put("connectRetryTimer", p.conf.connect_retry.into());
        if p.sess.is_some() {
            put("estimatedRttInMsecs", p.stats.rtt.load(Relaxed).into());
            put("bgpTcpMssSynced", p.stats.mss.load(Relaxed).into());
        }
        if p.conf.password.is_some() {
            put("authenticationEnabled", 1.into());
        }
        if let Some(b) = self.bfd_info(p) {
            put("peerBfdInfo", b.json());
        }
        let on = if p.sess.is_some() { "on" } else { "off" };
        put("readThread", on.into());
        put("writeThread", on.into());
        m.into()
    }

    fn family_json(&self, p: &Peer, f: Family) -> Value {
        let Some(a) = p.af(f) else { return json!({}) };
        let mut m = Map::new();
        let mut put = |k: &str, v: Value| {
            m.insert(k.into(), v);
        };
        let group = self.group_number(p.inst, f.table(), p.id);
        if let Some(g) = &p.conf.group {
            put("peerGroupMember", g.as_str().into());
        }
        if let Some((n, _)) = &group {
            put("updateGroupId", (*n).into());
            put("subGroupId", (*n).into());
            put("packetQueueLength", 0.into());
        }
        let modes = Self::orf_modes(p, f);
        if modes.iter().any(|m| m.1 || m.2) {
            let text = |a: bool, r: bool| match (a, r) {
                (true, true) => "advertisedAndReceived",
                (true, _) => "advertised",
                _ => "received",
            };
            let l: Map<String, Value> = modes.iter().zip(["sendMode", "recvMode"]).filter(|(m, _)| m.1 || m.2).map(|(m, k)| (k.into(), text(m.1, m.2).into())).collect();
            put("afDependentCap", json!({ "orfType": 64, "orfPrefixList": l }));
        }
        if let Some(l) = &p.orf[f as usize] {
            put("orfRecvdCounter", l.rules().len().into());
        }
        for (k, on) in [
            ("orfFirstUpdate", p.orf_wait.contains(&f)),
            ("routeReflectorClient", a.rr_client),
            ("routeServerClient", a.rs_client),
            ("inboundSoftConfigPermit", a.soft_reconfig),
            ("privateAsNumsAllReplacedInUpdatesToNbr", a.remove_private && a.remove_private_all && a.remove_private_replace),
            ("privateAsNumsReplacedInUpdatesToNbr", a.remove_private && !a.remove_private_all && a.remove_private_replace),
            ("privateAsNumsAllRemovedInUpdatesToNbr", a.remove_private && a.remove_private_all && !a.remove_private_replace),
            ("privateAsNumsRemovedInUpdatesToNbr", a.remove_private && !a.remove_private_all && !a.remove_private_replace),
            ("allowAsInOrigin", a.allowas_origin),
            ("addpathTxAllPaths", a.addpath_tx == AddPathTx::All),
            ("addpathTxBestpathPerAS", a.addpath_tx == AddPathTx::BestPerAs),
            ("routerAlwaysNextHop", a.nh_self || a.nh_self_force),
            ("unchangedAsPathPropogatedToNbr", a.as_unchanged),
            // EVPN routes always keep it.
            ("unchangedNextHopPropogatedToNbr", a.nh_unchanged || f == Family::Evpn && !a.nh_self && !a.nh_self_force),
            ("unchangedMedPropogatedToNbr", a.med_unchanged),
        ] {
            if on {
                put(k, true.into());
            }
        }
        if a.as_override {
            put("overrideASNsInOutboundUpdates", "ifAspathEqualRemoteAs".into());
        }
        if f == Family::Evpn && self.evpn.inst.is_some_and(|i| self.insts[i].conf.evpn.all_vni) {
            put("advertiseAllVnis", true.into());
        }
        if let Some(n) = a.allowas_in.filter(|_| !a.allowas_origin) {
            put("allowAsInCount", n.into());
        }
        let comm: Vec<&str> = [(a.no_send_comm, "standard"), (a.no_send_ecomm, "extended"), (a.no_send_lcomm, "large")].iter().filter(|x| !x.0).map(|x| x.1).collect();
        if !comm.is_empty() {
            put("commAttriSentToNbr", comm.join("And").into());
        }
        if let Some(d) = &a.default_originate {
            if !d.is_empty() {
                put("defaultRouteMap", d.as_str().into());
            }
            put(if group.as_ref().is_some_and(|g| g.1.sends_default()) { "defaultSent" } else { "defaultNotSent" }, true.into());
        }
        if a.has_in_policy() {
            put("inboundPathPolicyConfig", true.into());
        }
        if a.has_out_policy() || a.unsuppress.is_some() {
            put("outboundPathPolicyConfig", true.into());
        }
        for (k, v) in [
            ("incomingUpdatePrefixFilterList", &a.plist_in),
            ("outgoingUpdatePrefixFilterList", &a.plist_out),
            ("incomingUpdateNetworkFilterList", &a.dlist_in),
            ("outgoingUpdateNetworkFilterList", &a.dlist_out),
            ("incomingUpdateAsPathFilterList", &a.flist_in),
            ("outgoingUpdateAsPathFilterList", &a.flist_out),
            ("routeMapForIncomingAdvertisements", &a.rmap_in),
            ("routeMapForOutgoingAdvertisements", &a.rmap_out),
            ("selectiveUnsuppressRouteMap", &a.unsuppress),
        ] {
            if let Some(v) = v {
                put(k, list_name(v).into());
            }
        }
        if let Some(x) = &a.advertise {
            let ok = group.as_ref().is_some_and(|g| g.1.condition_holds());
            put("advertiseMap", json!({ "condition": if x.exist { "EXIST" } else { "NON_EXIST" }, "conditionMap": x.cond, "advertiseMap": x.map, "advertiseStatus": if ok { "Advertise" } else { "Withdraw" } }));
        }
        if self.insts[p.inst].conf.ebgp_requires_policy && p.kind == PeerKind::Ebgp {
            if !a.has_in_policy() {
                put("inboundEbgpRequiresPolicy", "Inbound updates discarded due to missing policy".into());
            }
            if !a.has_out_policy() {
                put("outboundEbgpRequiresPolicy", "Outbound updates discarded due to missing policy".into());
            }
        }
        put("acceptedPrefixCounter", Self::accepted(p, f).into());
        if let Some((_, g)) = &group {
            put("sentPrefixCounter", g.advertised.into());
        }
        put("receivedPrefixDup", 0.into());
        if let Some(n) = a.max_prefix_out {
            put("prefixOutAllowedMax", n.into());
        }
        if let Some(x) = &a.max_prefix {
            put("prefixAllowedMax", x.max.into());
            if x.warning_only {
                put("prefixAllowedMaxWarning", true.into());
            }
            put("prefixAllowedWarningThresh", x.threshold.into());
            if let Some(r) = x.restart {
                put("prefixAllowedRestartIntervalMsecs", (r as u64 * 60_000).into());
            }
        }
        m.into()
    }

    pub(super) fn show_peer_groups(&self, inst: usize, only: Option<&str>, js: bool) -> String {
        let c = &self.insts[inst].conf;
        let mut o = String::new();
        let mut all = Map::new();
        for (name, g) in c.groups.iter().filter(|x| only.is_none_or(|n| n == x.0)) {
            let fams: Vec<&str> = g.families().into_iter().map(title).collect();
            let ranges = |v6: bool| c.listen_ranges.iter().filter(move |r| r.1 == *name && r.0.addr.is_ipv6() == v6).map(|r| r.0.to_string()).collect::<Vec<_>>();
            let members: Vec<&Peer> = self.live_peers().filter(|p| p.inst == inst && p.conf.group.as_deref() == Some(name)).collect();
            let asn = match g.remote_as {
                RemoteAs::As(0) => None,
                RemoteAs::As(a) => Some(a),
                RemoteAs::Internal => Some(c.asn),
                _ => None,
            };
            let kind = match g.remote_as {
                RemoteAs::Auto => "auto",
                RemoteAs::External => "external",
                RemoteAs::Internal => "internal",
                RemoteAs::As(a) if a == c.asn => "internal",
                RemoteAs::As(_) => "external",
            };
            let _ = writeln!(o, "\nBGP peer-group {name}{}", asn.map_or(String::new(), |a| format!(", remote AS {}", self.asn(a))));
            if g.remote_as != RemoteAs::As(0) {
                let _ = writeln!(o, "  Peer-group type is {kind}");
            }
            let _ = writeln!(o, "  Configured address-families: {}", if fams.is_empty() { "none".into() } else { fams.iter().map(|f| format!("{f};")).collect::<Vec<_>>().join(" ") });
            let mut dynamic = Map::new();
            for (v6, afi) in [(false, "IPv4"), (true, "IPv6")] {
                let r = ranges(v6);
                if !r.is_empty() {
                    let _ = writeln!(o, "  {} {afi} listen range(s)", r.len());
                    r.iter().for_each(|r| ok(writeln!(o, "    {r}")));
                    dynamic.insert(afi.into(), json!({ "count": r.len(), "ranges": r }));
                }
            }
            if !members.is_empty() {
                let _ = writeln!(o, "  Peer-group members:");
            }
            let mut list = Map::new();
            for p in &members {
                let _ = writeln!(o, "    {} {} {} ", p.name(), if p.conf.dynamic { "(dynamic)" } else { "" }, Self::state_name(p));
                let mut v = json!({ "status": Self::state_name(p) });
                if p.conf.dynamic {
                    v["dynamic"] = true.into();
                }
                list.insert(p.name(), v);
            }
            let mut j = json!({ "type": kind, "addressFamiliesConfigured": fams, "dynamicRanges": dynamic, "memberCount": members.len(), "members": list });
            if let Some(a) = asn {
                j["remoteAs"] = a.into();
            }
            all.insert(name.clone(), j);
        }
        if js { pretty(&all.into()) } else { o }
    }
}

/// Writing to a string always works.
pub(super) fn ok(_: std::fmt::Result) {}

fn kind(p: &Peer) -> &'static str {
    match p.kind {
        PeerKind::Ebgp if p.remote_as == 0 => "unspecified",
        PeerKind::Ebgp => "external",
        PeerKind::Ibgp => "internal",
        PeerKind::Confed => "confed-external",
    }
}

pub(super) fn bytes(n: usize) -> String {
    match n {
        0..=10239 => format!("{n} bytes"),
        ..=10_485_759 => format!("{} KiB", n >> 10),
        _ => format!("{} MiB", n >> 20),
    }
}

/// Code and subcode, also of what a hard reset wraps.
pub(super) fn inner(n: &Notification) -> (u8, u8) {
    match (n.code, n.sub, &n.data[..]) {
        (6, 9, [c, s, ..]) => (*c, *s),
        _ => (n.code, n.sub),
    }
}

/// Without the numbers at the end.
fn notification(n: &Notification) -> String {
    let s = n.to_string();
    let hard = s.ends_with("(Hard Reset)");
    let s = s.strip_suffix(" (Hard Reset)").unwrap_or(&s);
    let s = s.rsplit_once(" (").map_or(s, |x| x.0);
    format!("{s}{}", if hard { "/Hard Reset" } else { "" })
}

/// "advertised and received"
fn both(a: bool, b: bool) -> Option<&'static str> {
    match (a, b) {
        (true, true) => Some("advertised and received"),
        (true, false) => Some("advertised"),
        (false, true) => Some("received"),
        _ => None,
    }
}

fn capabilities(o: &mut String, a: &Open, b: &Open) {
    let _ = writeln!(o, "  Neighbor capabilities:");
    let line = |o: &mut String, n: &str, x: bool, y: bool| {
        if let Some(t) = both(x, y) {
            let _ = writeln!(o, "    {n}: {t}");
        }
    };
    line(o, "4 Byte AS", a.as4, b.as4);
    line(o, "Extended Message", a.ext_msg, b.ext_msg);
    if !a.addpath.is_empty() || !b.addpath.is_empty() {
        let _ = writeln!(o, "    AddPath:");
        for f in FAMILIES {
            let get = |x: &Open| x.addpath.iter().find(|y| y.0 == f).map_or((false, false), |y| (y.1, y.2));
            let (x, y) = (get(a), get(b));
            for (dir, m, n) in [("TX", x.1, y.1), ("RX", x.0, y.0)] {
                if let Some(t) = both(m, n) {
                    let _ = writeln!(o, "      {}: {dir} {t}", title(f));
                }
            }
        }
    }
    if !a.paths_limit.is_empty() || !b.paths_limit.is_empty() {
        let _ = writeln!(o, "    Paths-Limit:");
        for f in FAMILIES {
            let get = |x: &Open| x.paths_limit.iter().find(|y| y.0 == f).map(|y| y.1);
            let t: Vec<String> = [(get(a), "advertised"), (get(b), "received")].iter().filter_map(|(n, w)| n.map(|n| format!("{w} ({n})"))).collect();
            if !t.is_empty() {
                let _ = writeln!(o, "      {}: {}", title(f), t.join(" and "));
            }
        }
    }
    line(o, "Dynamic", a.dynamic, b.dynamic);
    line(o, "Role", a.role.is_some(), b.role.is_some());
    line(o, "Extended nexthop", !a.enhe.is_empty(), !b.enhe.is_empty());
    if !b.enhe.is_empty() {
        let _ = writeln!(o, "      Address families by peer:");
        b.enhe.iter().for_each(|f| ok(writeln!(o, "                   {}", title(*f))));
    }
    line(o, "Long-lived Graceful Restart", a.codes.contains(&71) || !a.llgr.is_empty(), b.codes.contains(&71) || !b.llgr.is_empty());
    if !b.llgr.is_empty() {
        let _ = writeln!(o, "      Address families by peer:");
        b.llgr.iter().for_each(|f| ok(writeln!(o, "           {}", title(f.0))));
    }
    line(o, "Route refresh", a.refresh, b.refresh);
    line(o, "Enhanced Route Refresh", a.enhanced_refresh, b.enhanced_refresh);
    for f in FAMILIES {
        line(o, &format!("Address Family {}", title(f)), a.families.contains(&f), b.families.contains(&f));
    }
    let two = |o: &mut String, n: &str, x: Option<String>, y: Option<String>| {
        let t = |v: Option<String>, w: &str, on: &str| v.map_or(format!("not {w}"), |v| format!("{w} {on}{v}"));
        let _ = writeln!(o, "    {n}: {} {}", t(x, "advertised", ""), t(y, "received", ""));
    };
    let host = |x: &Open| x.hostname.as_ref().map(|h| format!("(name: {h},domain name: {})", domain(x)));
    two(o, "Hostname Capability", host(a), host(b));
    let version = |v: &Option<(String, bool)>| v.as_ref().map(|v| format!("software version ({})", v.0));
    two(o, "Version Capability", version(&a.version), version(&b.version));
    two(o, "Link-Local Next Hop Capability", a.link_local.then(|| "link-local".into()), b.link_local.then(|| "link-local".into()));
    graceful_capability(o, a, b);
}

/// The domain of a neighbour, next to its name.
fn domain(x: &Open) -> &str {
    if x.domainname.is_empty() { "n/a" } else { &x.domainname }
}

fn graceful_capability(o: &mut String, a: &Open, b: &Open) {
    if let Some(t) = both(a.gr.is_some(), b.gr.is_some()) {
        let _ = writeln!(o, "    Graceful Restart Capability: {t}");
    }
    if let Some(g) = &b.gr {
        let _ = writeln!(o, "      Remote Restart timer is {} seconds", g.time);
        for (on, text) in [(g.restarting, "Peer has restarted (R-bit is set)"), (g.notification, "Peer keeps routes after a NOTIFICATION (N-bit is set)")] {
            if on {
                let _ = writeln!(o, "      {text}");
            }
        }
        let _ = writeln!(o, "      Address families by peer:");
        if g.families.is_empty() {
            let _ = writeln!(o, "        none");
        }
        g.families.iter().for_each(|f| ok(writeln!(o, "        {}({})", title(f.0), if f.1 { "preserved" } else { "not preserved" })));
    }
}

fn capabilities_json(a: &Open, b: &Open) -> Value {
    let mut m = Map::new();
    let word = |x: bool, y: bool| match (x, y) {
        (true, true) => Some("advertisedAndReceived"),
        (true, false) => Some("advertised"),
        (false, true) => Some("received"),
        _ => None,
    };
    for (k, x, y) in [
        ("4byteAs", a.as4, b.as4),
        ("extendedMessage", a.ext_msg, b.ext_msg),
        ("dynamic", a.dynamic, b.dynamic),
        ("role", a.role.is_some(), b.role.is_some()),
        ("extendedNexthop", !a.enhe.is_empty(), !b.enhe.is_empty()),
        ("longLivedGracefulRestart", a.codes.contains(&71) || !a.llgr.is_empty(), b.codes.contains(&71) || !b.llgr.is_empty()),
        ("routeRefresh", a.refresh, b.refresh),
        ("enhancedRouteRefresh", a.enhanced_refresh, b.enhanced_refresh),
        ("gracefulRestart", a.gr.is_some(), b.gr.is_some()),
    ] {
        if let Some(w) = word(x, y) {
            m.insert(k.into(), w.into());
        }
    }
    let mut add = Map::new();
    let mut limits = Map::new();
    let mut fams = Map::new();
    for f in FAMILIES {
        let get = |x: &Open| x.addpath.iter().find(|y| y.0 == f).map_or((false, false), |y| (y.1, y.2));
        let (x, y) = (get(a), get(b));
        let mut j = Map::new();
        for (dir, m, n) in [("tx", x.1, y.1), ("rx", x.0, y.0)] {
            if m || n {
                j.insert(format!("{dir}AdvertisedAndReceived"), (m && n).into());
                j.insert(format!("{dir}Advertised"), m.into());
                j.insert(format!("{dir}Received"), n.into());
            }
        }
        if !j.is_empty() {
            add.insert(camel(f).into(), j.into());
        }
        let limit = |x: &Open| x.paths_limit.iter().find(|y| y.0 == f).map(|y| y.1);
        let mut j = Map::new();
        for (n, k, v) in [(limit(a), "advertised", "advertisedPathsLimit"), (limit(b), "received", "receivedPathsLimit")] {
            if let Some(n) = n {
                j.insert(k.into(), true.into());
                j.insert(v.into(), n.into());
            }
        }
        if limit(a).is_some() && limit(b).is_some() {
            j.insert("advertisedAndReceived".into(), true.into());
        }
        if !j.is_empty() {
            limits.insert(camel(f).into(), j.into());
        }
        if let Some(w) = word(a.families.contains(&f), b.families.contains(&f)) {
            fams.insert(camel(f).into(), json!({ w: true }));
        }
    }
    if !b.llgr.is_empty() {
        let f: Map<String, Value> = b.llgr.iter().map(|f| (camel(f.0).into(), json!({ "preserved": f.1, "staleTime": f.2 }))).collect();
        m.insert("longLivedGracefulRestartByPeer".into(), f.into());
    }
    m.insert("addPath".into(), add.into());
    m.insert("pathsLimit".into(), limits.into());
    m.insert("multiprotocolExtensions".into(), fams.into());
    let mut h = Map::new();
    let mut v = Map::new();
    for (x, k, w) in [(a, "adv", "advertised"), (b, "rcv", "received")] {
        if let Some(n) = &x.hostname {
            h.insert(format!("{k}HostName"), n.as_str().into());
            h.insert(format!("{k}DomainName"), domain(x).into());
        }
        if let Some(n) = &x.version {
            v.insert(format!("{w}SoftwareVersion"), n.0.as_str().into());
        }
    }
    m.insert("hostName".into(), h.into());
    m.insert("softwareVersion".into(), v.into());
    m.insert("linkLocalNextHop".into(), json!({ "advertised": a.link_local, "received": b.link_local }));
    if let Some(g) = &b.gr {
        m.insert("gracefulRestartRemoteTimerSec".into(), g.time.into());
        m.insert("rBitReceived".into(), g.restarting.into());
        m.insert("nBitReceived".into(), g.notification.into());
        let f: Map<String, Value> = g.families.iter().map(|f| (camel(f.0).into(), if f.1 { json!({ "preserved": true }) } else { json!({}) })).collect();
        m.insert("addressFamiliesByPeer".into(), if f.is_empty() { "none".into() } else { f.into() });
    }
    m.into()
}
