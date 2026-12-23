//! Operational commands.

use super::show_path::{Style, Want};
use super::*;
use crate::config::family;
use crate::wire::aspath;
use crate::wire::nlri::Key;
use serde_json::json;
use std::fmt::Write;

pub(super) fn uptime(s: u64) -> String {
    match s {
        0..=86_399 => format!("{:02}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60),
        86_400..=604_799 => format!("{}d{:02}h{:02}m", s / 86400, s / 3600 % 24, s / 60 % 60),
        _ => format!("{}w{}d{:02}h", s / 604800, s / 86400 % 7, s / 3600 % 24),
    }
}

/// Large tables are shown in parts, so that neither the engine is held up nor
/// all of the text is in memory at once. Changes in between are visible.
pub struct Cursor {
    keys: Vec<Key>,
    at: usize,
    /// Destinations and paths shown so far.
    pub(super) shown: usize,
    pub(super) paths: usize,
    /// Route distinguisher of the last route.
    pub(super) rd: Option<[u8; 8]>,
    /// Nothing was shown yet (with this distinguisher).
    pub(super) first: bool,
}

pub struct Page {
    pub text: String,
    pub more: Option<Cursor>,
}

/// Destinations looked at per part.
const PAGE: usize = 5000;

impl Cursor {
    pub(super) fn new(t: &Table) -> Cursor {
        let mut keys: Vec<Key> = t.sorted().into_iter().map(|d| t.key(d).to_key()).collect();
        if t.family == Family::Evpn {
            // By route distinguisher, then by type.
            keys.sort_by_cached_key(|k| if let Key::Raw(b) = k { (b.get(1..9).map(<[u8]>::to_vec), b.clone()) } else { Default::default() });
        }
        Cursor { keys, at: 0, shown: 0, paths: 0, rd: None, first: true }
    }

    /// Call `f` for the destinations of the next part. Returns true at the end.
    pub(super) fn step(&mut self, tab: &Tab, mut f: impl FnMut(&mut Cursor, DestId)) -> bool {
        let end = (self.at + PAGE).min(self.keys.len());
        for i in self.at..end {
            if let Some(d) = tab.t.find(self.keys[i].as_ref()) {
                f(self, d);
            }
        }
        self.at = end;
        end == self.keys.len()
    }
}

impl Engine {
    /// Execute a command and return all of its output.
    #[cfg(test)]
    pub(super) fn command(&mut self, line: &str) -> String {
        let mut o = String::new();
        let mut from = None;
        loop {
            let p = self.page(line, from);
            o += &p.text;
            if p.more.is_none() {
                return o;
            }
            from = p.more;
        }
    }

    /// Execute one operational or configuration command.
    pub(super) fn page(&mut self, line: &str, from: Option<Cursor>) -> Page {
        let mut cur = from;
        let text = self.run_command(line, &mut cur);
        Page { text, more: cur }
    }

    /// Commands that show a table advance `cur`, and set it to `None` at the end.
    fn run_command(&mut self, line: &str, cur: &mut Option<Cursor>) -> String {
        if let Some(text) = line.strip_prefix("configure\n") {
            return match self.configure(text) {
                Ok(w) => w.iter().map(|w| format!("% not supported, ignored: {w}\n")).collect(),
                Err(e) => format!("% {e}\n"),
            };
        }
        let mut t: Vec<&str> = line.split_whitespace().collect();
        let js = t.last() == Some(&"json");
        if js {
            t.pop();
        }
        match t[..] {
            ["show", "running-config"] => self.tree.to_text(),
            ["show", "memory"] | ["show", "bgp", "memory"] => self.show_memory(js),
            ["show", "bmp"] => self.show_bmp(),
            ["show", "rpki", ref r @ ..] => self.show_rpki(r, js),
            ["rpki", w @ ("start" | "stop" | "reset")] => self.rpki_command(w, None),
            ["rpki", w @ ("start" | "stop" | "reset"), "vrf", v] => self.rpki_command(w, Some(v.to_string()).filter(|v| v != "default")),
            ["show", "bgp" | "ip", ref r @ ..] => {
                let r = if t[1] == "ip" { r.get(1..).unwrap_or(&[]) } else { r };
                self.show_bgp(r, js, cur)
            }
            ["clear", "bgp" | "ip", ref r @ ..] => {
                let r = if t[1] == "ip" { r.get(1..).unwrap_or(&[]) } else { r };
                self.clear(r)
            }
            _ => "% Unknown command\n".into(),
        }
    }

    fn show_rpki(&self, r: &[&str], js: bool) -> String {
        let (r, vrf) = match r {
            [r @ .., "vrf", v] => (r, Some(v.to_string()).filter(|v| v != "default")),
            _ => (r, None),
        };
        let out = |text: String, j: serde_json::Value| if js { serde_json::to_string_pretty(&j).unwrap() + "\n" } else { text };
        let Some(s) = self.rpki.get(&vrf) else { return out(String::new(), json!({})) };
        let c = &s.conf;
        let mode = |x: &crate::rpki::Cache| if x.ssh.is_some() { "ssh" } else { "tcp" };
        match r {
            ["configuration"] => {
                let n = c.caches.len();
                let mut o = if n > 0 { format!("rpki is Enabled ({n} cache servers configured)\n") } else { "rpki is Disabled\n".into() };
                if n > 0 {
                    let _ = writeln!(o, "\tpolling period {}\n\tretry interval {}\n\texpire interval {}", c.polling, c.retry, c.expire);
                }
                return out(o, json!({
                    "enabled": n > 0, "serversCount": n, "pollingPeriodSeconds": c.polling,
                    "retryIntervalSeconds": c.retry, "expireIntervalSeconds": c.expire,
                }));
            }
            ["cache-server"] => {
                let mut o = String::new();
                let mut l = vec![];
                for x in &c.caches {
                    let mut j = json!({ "mode": mode(x), "host": x.host, "port": x.port.to_string(), "preference": x.preference });
                    if let Some(h) = &x.ssh {
                        let known = h.known_hosts.as_deref().unwrap_or("");
                        let _ = write!(o, "host: {}, port: {}, username: {}, server_hostkey_path: {known}, client_privkey_path: {}, preference: {}, protocol: ssh", x.host, x.port, h.user, h.key, x.preference);
                        j["port"] = x.port.into();
                        j["username"] = h.user.as_str().into();
                        j["serverHostkeyPath"] = known.into();
                        j["clientPrivkeyPath"] = h.key.as_str().into();
                    } else {
                        let _ = write!(o, "host: {} port: {}, preference: {}, protocol: tcp", x.host, x.port, x.preference);
                    }
                    if let Some(a) = x.source {
                        let _ = write!(o, ", source: {a}");
                        j["source"] = a.to_string().into();
                    }
                    o.push('\n');
                    l.push(j);
                }
                return out(o, json!({ "servers": l }));
            }
            _ => {}
        }
        let Some(group) = s.vrps.group() else {
            return out("No connection to RPKI cache server.\n".into(), json!({ "error": "No Connection to RPKI cache server." }));
        };
        let table = |v: Vec<crate::rpki::Vrp>, total: bool| {
            let mut o = format!("{:<40} Prefix Length  Origin-AS\n", "Prefix");
            let mut l = vec![];
            let n6 = v.iter().filter(|x| x.prefix.addr.is_ipv6()).count();
            for x in &v {
                if js {
                    l.push(json!({ "prefix": x.prefix.addr.to_string(), "prefixLenMin": x.prefix.len, "prefixLenMax": x.max_len, "asn": x.asn }));
                } else {
                    let _ = writeln!(o, "{:<40}   {:>3} - {:>3}   {}", x.prefix.addr.to_string(), x.prefix.len, x.max_len, self.asn(x.asn));
                }
            }
            let mut j = json!({ "prefixes": l });
            if total {
                let _ = write!(o, "Number of IPv4 Prefixes: {}\nNumber of IPv6 Prefixes: {n6}\n", v.len() - n6);
                j["ipv4PrefixCount"] = (v.len() - n6).into();
                j["ipv6PrefixCount"] = n6.into();
            }
            out(o, j)
        };
        match r {
            ["prefix-table"] => table(s.vrps.list(), true),
            ["prefix-count"] => {
                let v = s.vrps.list();
                let n6 = v.iter().filter(|x| x.prefix.addr.is_ipv6()).count();
                let n4 = v.len() - n6;
                out(
                    format!("Number of IPv4 Prefixes: {n4}\nNumber of IPv6 Prefixes: {n6}\n"),
                    json!({ "ipv4PrefixCount": n4, "ipv6PrefixCount": n6 }),
                )
            }
            ["as-number", a] => match crate::config::parse_as(a).or((*a == "0").then_some(0)) {
                Some(a) => table(s.vrps.list().into_iter().filter(|x| x.asn == a).collect(), true),
                None => "% Bad AS number\n".into(),
            },
            ["prefix", p, a @ ..] => {
                let asn = a.first().map(|a| crate::config::parse_as(a).unwrap_or(0));
                let Ok(p) = p.parse::<Prefix>() else { return "% Bad prefix\n".into() };
                table(s.vrps.covering(&p).into_iter().filter(|x| x.max_len >= p.len && asn.is_none_or(|a| a == x.asn)).collect(), false)
            }
            ["cache-connection"] => {
                let mut o = format!("Connected to group {group}\n");
                let mut l = vec![];
                for (i, x) in c.caches.iter().enumerate() {
                    let up = s.vrps.is_connected(i);
                    let _ = writeln!(o, "rpki {} cache {} {} pref {}{}", mode(x), x.host, x.port, x.preference, if up { " (connected)" } else { "" });
                    l.push(json!({ "mode": mode(x), "host": x.host, "port": x.port.to_string(), "preference": x.preference, "state": if up { "connected" } else { "disconnected" } }));
                }
                out(o, json!({ "connectedGroup": group, "connections": l }))
            }
            _ => "% Unknown command\n".into(),
        }
    }

    fn show_bgp(&self, mut r: &[&str], js: bool, cur: &mut Option<Cursor>) -> String {
        let mut inst = 0;
        if let ["vrf" | "view", v, rest @ ..] = r {
            let v = if *v == "default" { None } else { Some(v.to_string()) };
            match self.insts.iter().position(|i| i.conf.vrf == v) {
                Some(i) => inst = i,
                None => return "% BGP instance not found\n".into(),
            }
            r = rest;
        }
        if self.insts.is_empty() {
            return "% BGP is not configured\n".into();
        }
        let mut fam = None;
        for n in [2, 1] {
            if r.len() >= n && fam.is_none() {
                if let Some(f) = family(&r[..n]) {
                    fam = Some(f);
                    r = &r[n..];
                }
            }
        }
        let f = fam.unwrap_or(Family::V4Unicast);
        // Older form of the commands.
        let evpn = f == Family::Evpn || r.first() == Some(&"evpn") && fam.is_none();
        if evpn && fam.is_none() {
            r = &r[1..];
        }
        let table = |want: Want<'_>, cur: &mut Option<Cursor>| self.show_table(inst, f, Style::Short, js, cur, want);
        match r {
            ["summary"] => self.show_summary(inst, fam.or(evpn.then_some(Family::Evpn)), js),
            ["neighbors"] | ["neighbor"] => self.live_peers().filter(|p| p.inst == inst).map(|p| self.show_neighbor(p)).collect(),
            ["neighbors" | "neighbor", a, rest @ ..] => {
                let Some(p) = self.by_addr.get(&(inst, a.parse().unwrap_or_else(|_| crate::config::unnumbered_id(a)))) else {
                    return "% No such neighbor\n".into();
                };
                match rest {
                    [] => self.show_neighbor(self.peer(*p)),
                    ["advertised-routes"] => self.show_advertised(inst, f, *p, js, cur),
                    ["routes"] => table(&|_, _, x| x.peer == *p, cur),
                    ["received-routes"] => self.show_table(inst, f, Style::Received, js, cur, &|_, _, x| x.peer == *p),
                    ["filtered-routes"] => self.show_table(inst, f, Style::Received, js, cur, &|_, _, x| x.peer == *p && x.flags & P_FILTERED != 0),
                    _ => "% Unknown command\n".into(),
                }
            }
            ["vni"] if fam.is_none() && !evpn => self.show_vrf_vni(inst, js),
            ["vni", rest @ ..] if fam.is_none() && !evpn => self.evpn_show_tables(rest, true, js),
            ["segment-routing", "srv6"] => self.show_srv6(),
            ["update-groups"] => self.show_groups(inst),
            ["nexthop"] => {
                let mut o = String::new();
                for n in self.nhs.list.iter().filter(|n| n.refs > 0 && n.inst as usize == inst) {
                    let _ = writeln!(o, "{} {} metric {} used by {} attribute sets", n.addr, if n.ok { "valid" } else { "invalid" }, n.metric, n.refs);
                }
                o
            }
            [] => table(&|_, _, _| true, cur),
            ["detail" | "detail-routes"] => self.show_table(inst, f, Style::Detail, js, cur, &|_, _, _| true),
            [p, "longer-prefixes"] => match p.parse::<Prefix>() {
                Ok(q) => table(&|k, _, _| k.prefix(f).is_some_and(|x| q.contains(&x)), cur),
                Err(e) => format!("% {e}\n"),
            },
            ["community", c @ .., "exact-match"] | ["community", c @ ..] if !c.is_empty() => {
                let Some(mut l) = c.iter().map(|c| attr::parse_community(c)).collect::<Option<Vec<_>>>() else { return "% Bad community\n".into() };
                l.sort_unstable();
                let exact = r.last() == Some(&"exact-match");
                let has = |a: &Attrs| if exact { a.communities().eq(l.iter().copied()) } else { l.iter().all(|c| a.has_community(*c)) };
                table(&|_, _, x| has(&self.store.get(x.attr).attrs), cur)
            }
            ["large-community", c @ .., "exact-match"] | ["large-community", c @ ..] if !c.is_empty() => {
                let Some(mut l) = c.iter().map(|c| attr::parse_lcomm(c)).collect::<Option<Vec<_>>>() else { return "% Bad large community\n".into() };
                l.sort_unstable();
                let exact = r.last() == Some(&"exact-match");
                let has = |a: &Attrs| if exact { *a.lcomm == *l.concat() } else { l.iter().all(|c| a.lcomm.chunks_exact(12).any(|x| x == c)) };
                table(&|_, _, x| has(&self.store.get(x.attr).attrs), cur)
            }
            ["regexp", re @ ..] => match crate::policy::cisco_regex(&re.join(" ")) {
                Ok(re) => table(&|_, _, x| re.is_match(&aspath::to_string(&self.store.get(x.attr).attrs.as_path)), cur),
                Err(e) => format!("% {e}\n"),
            },
            [p] if evpn && p.contains(['.', '/', '[']) => self.show_route(inst, Family::Evpn, p, js, ""),
            _ if evpn => self.show_evpn(inst, r, js, cur),
            [p, only @ ("bestpath" | "multipath")] => self.show_route(inst, f, p, js, only),
            [p] => self.show_route(inst, f, p, js, ""),
            _ => "% Unknown command\n".into(),
        }
    }

    pub(super) fn asn(&self, a: u32) -> String {
        self.conf.notation.show(a)
    }
    pub(super) fn path_text(&self, a: &Attrs) -> String {
        aspath::to_text(&a.as_path, self.conf.notation)
    }

    pub fn state_name(p: &Peer) -> &'static str {
        if p.sess.is_some() {
            "Established"
        } else if p.conf.shutdown.is_some() {
            "Idle (Admin)"
        } else if p.held.is_some() {
            "Idle (PfxCt)"
        } else {
            crate::session::STATES[(p.stats.state.load(Relaxed) as usize).min(4)]
        }
    }

    fn show_summary(&self, inst: usize, fam: Option<Family>, js: bool) -> String {
        let i = &self.insts[inst];
        let mut o = String::new();
        let mut all = serde_json::Map::new();
        for f in FAMILIES {
            if fam.is_some_and(|x| x != f) {
                continue;
            }
            let peers: Vec<&Peer> = self.live_peers().filter(|p| p.inst == inst && p.af(f).is_some()).collect();
            if peers.is_empty() {
                continue;
            }
            let tab = i.tabs[f.table() as usize].as_ref();
            let (n, paths, ver) = tab.map_or((0, 0, 0), |t| (t.t.len(), t.t.path_count(), t.version));
            let _ = writeln!(o, "{} Summary (VRF {}):", f.name(), i.conf.vrf.as_deref().unwrap_or("default"));
            let _ = writeln!(o, "BGP router identifier {}, local AS number {}", i.router_id, self.asn(i.conf.asn));
            let _ = writeln!(o, "BGP table version {ver}, {n} prefixes, {paths} paths, {} attribute sets", self.store.len());
            let _ = writeln!(o, "\n{:<24} {:>10} {:>9} {:>9} {:>6} {:>10} {:>12} {:>9}", "Neighbor", "AS", "MsgRcvd", "MsgSent", "OutQ", "Up/Down", "State/PfxRcd", "PfxSnt");
            let mut m = serde_json::Map::new();
            for p in peers {
                let up = p.active(f);
                let c = p.count[f.table() as usize];
                let sent = tab.and_then(|t| t.groups.iter().find(|g| g.members.iter().any(|m| m.id == p.id))).map_or(0, |g| g.advertised);
                let since = p.sess.as_ref().map(|s| uptime(s.since.elapsed().as_secs())).unwrap_or("never".into());
                let q = p.sess.as_ref().map_or(0, |s| s.out.queued.load(Relaxed));
                let st = if up { (c.paths - c.filtered).to_string() } else if p.sess.is_some() { "NoNeg".into() } else { Self::state_name(p).to_string() };
                let (mi, mo) = (p.stats.msg_in.load(Relaxed), p.stats.msg_out.load(Relaxed));
                let _ = writeln!(o, "{:<24} {:>10} {mi:>9} {mo:>9} {q:>6} {since:>10} {st:>12} {sent:>9}", p.name(), self.asn(p.remote_as));
                m.insert(p.name(), json!({
                    "remoteAs": p.remote_as, "msgRcvd": mi, "msgSent": mo, "outq": q, "state": Self::state_name(p),
                    "pfxRcd": c.paths - c.filtered, "pfxFiltered": c.filtered, "pfxSnt": sent, "connectionsDropped": p.flaps,
                }));
            }
            o.push('\n');
            all.insert(f.name().into(), json!({
                "routerId": i.router_id.to_string(), "as": i.conf.asn, "tableVersion": ver,
                "ribCount": n, "pathCount": paths, "peers": m,
            }));
        }
        if js { serde_json::to_string_pretty(&all).unwrap() + "\n" } else { o }
    }

    fn show_neighbor(&self, p: &Peer) -> String {
        let mut o = String::new();
        let i = &self.insts[p.inst];
        let kind = match p.kind { PeerKind::Ebgp => "external", PeerKind::Ibgp => "internal", PeerKind::Confed => "confed-external" };
        let _ = writeln!(o, "BGP neighbor is {}, remote AS {}, local AS {}, {kind} link", p.name(), self.asn(p.remote_as), self.asn(i.conf.asn));
        if !p.conf.description.is_empty() {
            let _ = writeln!(o, "  Description: {}", p.conf.description);
        }
        let _ = writeln!(o, "  BGP state = {}", Self::state_name(p));
        if let Some(s) = &p.sess {
            let n = &s.neg;
            let _ = writeln!(o, "  Up for {}, remote router ID {}, {} -> {}", uptime(s.since.elapsed().as_secs()), Ipv4Addr::from(p.remote_id), s.local, s.remote);
            if let Some(h) = &n.hostname {
                let _ = writeln!(o, "  Hostname: {h}");
            }
            let _ = writeln!(o, "  Hold time {}, 4-octet AS {}, route refresh {}, enhanced {}, extended message {}", n.hold, n.as4, n.refresh, n.enhanced_refresh, n.ext_msg);
            if let Some(v) = &n.version {
                let _ = writeln!(o, "  Software version: {v}");
            }
            let _ = writeln!(o, "  Round trip time {} ms", p.stats.rtt.load(Relaxed));
            let names = |v: &[Family]| v.iter().map(|f| f.name()).collect::<Vec<_>>().join(", ");
            let _ = writeln!(o, "  Families: {}", names(&n.families));
            if !n.addpath_rx.is_empty() || !n.addpath_tx.is_empty() {
                let _ = writeln!(o, "  Add-path receive: {}; send: {}", names(&n.addpath_rx), names(&n.addpath_tx));
            }
            if let Some(g) = &n.gr {
                let _ = writeln!(o, "  Graceful restart: time {}, families {}", g.time, names(&g.families.iter().map(|f| f.0).collect::<Vec<_>>()));
            }
        }
        for f in p.conf.families() {
            let c = p.count[f.table() as usize];
            let _ = writeln!(o, "  For address family {}: {} accepted, {} filtered{}", f.name(), c.paths - c.filtered, c.filtered, if c.eor { ", End-of-RIB received" } else { "" });
        }
        let _ = writeln!(o, "  UPDATEs in {}, out {}, treated as withdraw {}", p.stats.upd_in.load(Relaxed), p.stats.upd_out.load(Relaxed), p.errors);
        let _ = writeln!(o, "  Connections dropped {}, last reset: {}", p.flaps, p.last_reset.as_deref().unwrap_or("never"));
        o.push('\n');
        o
    }

    fn show_groups(&self, inst: usize) -> String {
        let mut o = String::new();
        for t in self.insts[inst].tabs.iter().flatten() {
            for (i, g) in t.groups.iter().enumerate() {
                let m: Vec<String> = g.members.iter().map(|m| self.peer(m.id).name()).collect();
                let _ = writeln!(o, "{} group {}: {} prefixes, members {}", t.t.family.name(), i + 1, g.advertised, m.join(" "));
            }
        }
        o
    }

    pub fn show_memory(&self, js: bool) -> String {
        let mut tables = 0;
        let mut out = 0;
        let (mut paths, mut dests) = (0, 0);
        for t in self.insts.iter().flat_map(|i| i.tabs.iter().flatten()) {
            tables += t.t.memory();
            out += t.groups.iter().map(|g| g.memory()).sum::<usize>();
            paths += t.t.path_count();
            dests += t.t.len();
        }
        let attrs = self.store.memory();
        if js {
            return json!({ "prefixes": dests, "paths": paths, "attributes": self.store.len(), "asPaths": self.store.as_paths(),
                "tableBytes": tables, "attributeBytes": attrs, "adjRibOutBytes": out }).to_string() + "\n";
        }
        format!(
            "{dests} prefixes, {paths} paths\nRouting tables: {} KiB\n{} attribute sets, {} AS paths: {} KiB\nAdj-RIB-Out: {} KiB\n",
            tables >> 10, self.store.len(), self.store.as_paths(), attrs >> 10, out >> 10
        )
    }

    fn clear(&mut self, r: &[&str]) -> String {
        let (target, rest) = match r {
            [t, rest @ ..] => (*t, rest),
            [] => return "% Incomplete command\n".into(),
        };
        let ids: Vec<PeerId> = self
            .live_peers()
            .filter(|p| target == "*" || p.name() == target || target == p.remote_as.to_string())
            .map(|p| p.id)
            .collect();
        if ids.is_empty() {
            return "% No such neighbor\n".into();
        }
        for id in ids {
            match rest {
                [] => {
                    self.held_clear(id);
                    if self.peer(id).conf.dynamic {
                        self.remove_peer(id);
                    } else {
                        self.restart_peer(id, Notification::cease(4, ""));
                    }
                }
                ["soft", d @ ..] | [d @ ..] if matches!(d, [] | ["in"] | ["out"]) => {
                    for f in self.peer(id).sess.as_ref().map(|s| s.neg.families.clone()).unwrap_or_default() {
                        if d != ["out"] {
                            self.soft_in(id, f);
                        }
                        if d != ["in"] {
                            self.resend(id, f);
                        }
                    }
                }
                _ => return "% Unknown command\n".into(),
            }
        }
        String::new()
    }
}
