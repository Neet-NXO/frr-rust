//! Operational commands.

use super::show_path::{Style, Want};
use super::*;
use crate::config::family;
use crate::table::Order;
use crate::wire::aspath;
use crate::wire::nlri::{self, KeyRef};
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
#[derive(Default)]
pub struct Cursor {
    list: Order,
    at: usize,
    /// Memory for the next part.
    pub spare: String,
    /// Destinations and paths shown so far.
    pub(super) shown: usize,
    pub(super) paths: usize,
    /// Route distinguisher of the last route.
    pub(super) rd: Option<[u8; 8]>,
    /// `shown` before the first one with it.
    pub(super) rd_from: usize,
    /// Nothing was shown yet (with this distinguisher).
    pub(super) first: bool,
    /// Which of several tables this is about; `true`: not begun yet.
    stage: (usize, bool),
    /// The instances and families of a command about several tables, and how many instances there
    /// were at its beginning. Others can come meanwhile.
    parts: Vec<(usize, Option<Family>)>,
    insts: usize,
    /// The update group this is about (`Group::since`), whose number can change meanwhile.
    pub(super) group: Option<Instant>,
}

pub struct Page {
    pub text: String,
    pub more: Option<Cursor>,
}

/// Destinations looked at per part.
const PAGE: usize = if cfg!(test) { 3 } else { 5000 };

impl Cursor {
    pub(super) fn new(t: &Table) -> Cursor {
        let mut list = t.order();
        if let (Family::Evpn, Order::Raw(v)) = (t.family, &mut list) {
            // By route distinguisher, then by type.
            v.sort_by(|(a, ..), (b, ..)| a.get(1..9).cmp(&b.get(1..9)));
        }
        Cursor { list, first: true, ..Default::default() }
    }

    /// Where to write the next part.
    pub(super) fn paper(cur: &mut Option<Cursor>) -> String {
        let mut o = cur.as_mut().map_or(String::new(), |c| std::mem::take(&mut c.spare));
        o.clear();
        o
    }

    fn next(stage: usize) -> Cursor {
        Cursor { first: true, stage: (stage, true), ..Default::default() }
    }

    /// Call `f` for the destinations of the next part. Returns true at the end.
    pub(super) fn step(&mut self, tab: &Tab, mut f: impl FnMut(&mut Cursor, DestId)) -> bool {
        let end = (self.at + PAGE).min(self.list.len());
        for i in self.at..end {
            if let Some(d) = self.list.get(&tab.t, i) {
                f(self, d);
            }
        }
        self.at = end;
        end == self.list.len()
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
            let Some(mut c) = p.more else { return o };
            c.spare = p.text;
            from = Some(c);
        }
    }

    /// Execute one operational or configuration command.
    pub(super) fn page(&mut self, line: &str, from: Option<Cursor>) -> Page {
        let insts = from.as_ref().map_or(self.insts.len(), |c| c.insts);
        let at = from.as_ref().map(|c| (c.stage, c.at));
        let mut cur = from;
        let text = self.run_command(line, &mut cur);
        // Each part comes a bit further. If this one does not, what it is about has gone, and it
        // would never end.
        cur = cur.filter(|c| at != Some((c.stage, c.at)));
        if let Some(c) = &mut cur {
            c.insts = insts;
        }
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
        self.wide = t.last() == Some(&"wide") && !t.contains(&"summary");
        if self.wide {
            t.pop();
        }
        // More about each path than we would show otherwise: there is no more.
        if let Some(i) = t.windows(2).position(|w| matches!(w, ["detail" | "detail-routes", "internal"])) {
            t.remove(i + 1);
        }
        // `json`, `json detail` or `json brief`
        let mut js = false;
        self.up = None;
        self.brief = false;
        if let [.., "json", "brief", s @ ("established" | "failed")] = t[..] {
            self.up = Some(s == "established");
            t.pop();
        }
        if let [.., "json"] | [.., "json", "detail" | "brief"] = t[..] {
            js = true;
            let how = t.pop();
            if how != Some("json") {
                t.pop();
            }
            self.brief = how == Some("brief");
            if how == Some("detail") && t.last() != Some(&"detail") {
                t.push("detail");
            }
        }
        // `show bgp` is about IPv6 where it does not say it, `show ip bgp` is not.
        self.v6_first = t.get(1) == Some(&"bgp");
        match t[..] {
            ["show", "running-config"] => self.tree.to_text(),
            ["show", "memory"] | ["show", "bgp", "memory"] | ["show", "ip", "bgp", "memory"] => self.show_memory(js),
            ["show", "bmp"] => self.show_bmp(),
            ["show", "debugging"] | ["show", "debugging", "bgp"] => crate::debug::show(),
            ["debug", "bgp", ref r @ ..] => debug(&r.join(" "), true),
            ["no", "debug", "bgp", ref r @ ..] => debug(&r.join(" "), false),
            ["debug", "rpki"] => debug("rpki", true),
            ["no", "debug", "rpki"] => debug("rpki", false),
            ["show", "ip", "as-path-access-list", ref n @ ..] if n.len() < 2 => self.show_lists("as-path", n.first().copied(), js),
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
            ["clear", "evpn", "dup-addr", ref r @ ..] => self.dup_clear(r),
            ["show", "evpn", w @ ("mac" | "arp-cache"), ref r @ .., "duplicate"] => self.dup_show(w == "mac", r, js),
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

    /// The instance that `vrf NAME` or `view NAME` stands for.
    fn instance(&self, name: &str) -> Option<usize> {
        (0..self.insts.len()).find(|&i| self.vname(i) == name)
    }

    fn show_bgp(&self, mut r: &[&str], js: bool, cur: &mut Option<Cursor>) -> String {
        let mut insts = vec![0];
        if let ["vrf" | "view", v, rest @ ..] = r {
            insts = match self.instance(v) {
                Some(i) => vec![i],
                None if *v == "all" => (0..cur.as_ref().map_or(self.insts.len(), |c| c.insts)).collect(),
                None => return format!("% BGP instance {v} not found\n"),
            };
            r = rest;
        }
        // Commands that are not about one instance.
        match *r {
            ["community-list" | "large-community-list" | "extcommunity-list", ref n @ ..] if n.len() < 3 && !matches!(n, [_] | [_, "exact-match"]) => return self.show_lists(r[0], n.first().copied(), js),
            ["extcommunity-list", n] => return self.show_lists(r[0], Some(n), js),
            ["as-path-access-list", ref n @ ..] if n.len() < 2 => return self.show_lists("as-path", n.first().copied(), js),
            _ => {}
        }
        if self.insts.is_empty() {
            return if js { "{}\n".into() } else { "% BGP is not configured\n".into() };
        }
        match *r {
            ["vrfs"] => return self.show_vrfs(None, js),
            ["vrfs", v] => return self.show_vrfs(Some(v), js),
            ["views"] => return self.show_views(),
            ["router"] => return self.show_router(js),
            ["listeners"] => return self.show_listeners(),
            ["peerhash"] => return self.show_peer_hash(),
            ["mac", "hash"] => return self.show_macs(),
            ["labelpool", what] => return self.show_labelpool(what, js),
            ["paths"] | ["unicast" | "multicast" | "vpn", "paths"] => return self.show_attr_info("paths", false),
            [w @ ("attribute-info" | "community-info" | "large-community-info"), ref s @ ..] if matches!(s, [] | ["summary"]) => return self.show_attr_info(w, !s.is_empty()),
            ["segment-routing", "srv6"] => return self.show_srv6(),
            _ => {}
        }
        let mut fam = None;
        for n in [2, 1] {
            if let Some(f) = r.get(..n).and_then(family).filter(|_| fam.is_none()) {
                fam = Some(f);
                r = &r[n..];
            }
        }
        // An address says itself which family is meant.
        if fam.is_none() && r.first().is_some_and(|p| p.contains(':') && (p.parse::<Prefix>().is_ok() || p.parse::<IpAddr>().is_ok())) {
            fam = Some(Family::V6Unicast);
        } else if fam.is_none() && r.first().is_some_and(|p| p.parse::<Ipv4Addr>().is_ok() || p.parse::<Prefix>().is_ok()) {
            fam = Some(Family::V4Unicast);
        }
        // `all`: every family, or every one of this protocol.
        let mut fams = vec![fam.unwrap_or(Family::V4Unicast)];
        let mut every = false;
        if let ["all", rest @ ..] = r {
            if !matches!(fam, Some(Family::V4Vpn | Family::V6Vpn | Family::Evpn)) {
                let afi = fam.map(|f| f.afi_safi().0);
                fams = FAMILIES.into_iter().filter(|f| afi.is_none_or(|a| f.afi_safi().0 == a) && insts.iter().any(|&i| self.insts[i].tabs[f.table() as usize].is_some())).filter(|f| f.table() == *f).collect();
                // A summary has a part for every family anyway.
                every = rest.first() != Some(&"summary") || fam.is_some();
                r = rest;
            } else if fam == Some(Family::Evpn) && !matches!(rest, [] | ["tags" | "overlay"]) {
                r = rest;
            }
        }
        if insts.len() == 1 && !every {
            return self.show_one(insts[0], fam, r, js, cur);
        }
        // One after the other. The parts of a large table are parts of all this.
        let per_family = !matches!(r.first(), Some(&("summary" | "neighbors" | "nexthop" | "update-groups" | "peer-group" | "bestpath" | "statistics-all"))) || every;
        let mut list: Vec<(usize, Option<Family>)> = vec![];
        for &i in &insts {
            match per_family && every {
                true => list.extend(fams.iter().map(|f| (i, Some(*f)))),
                false => list.push((i, fam)),
            }
        }
        if let Some(c) = cur.as_mut().filter(|c| !c.parts.is_empty()) {
            list = std::mem::take(&mut c.parts);
        }
        let (stage, fresh) = cur.as_ref().map_or((0, true), |c| c.stage);
        if fresh {
            *cur = None;
        }
        let Some(&(i, f)) = list.get(stage) else {
            *cur = None;
            return if js { "{}\n".into() } else { String::new() };
        };
        let mut o = String::new();
        let first = |n: usize| list.iter().position(|x| x.0 == list[n].0) == Some(n);
        if fresh && js {
            o += if stage == 0 { "{" } else { "," };
            if insts.len() > 1 && first(stage) {
                let _ = write!(o, "\n\"{}\": ", self.vname(i));
                o += if every { "{" } else { "" };
            }
            if every {
                let _ = write!(o, "\n\"{}\": ", super::show_peer::camel(f.unwrap_or(Family::V4Unicast)));
            }
        } else if fresh {
            if insts.len() > 1 && first(stage) {
                let _ = writeln!(o, "\nInstance {}:", self.vname(i));
            }
            if every {
                let _ = writeln!(o, "\nFor address family: {}", super::show_peer::title(f.unwrap_or(Family::V4Unicast)));
            }
        }
        let part = self.show_one(i, f, r, js, cur);
        o += match js && part.starts_with("% ") {
            // It is wrong for all of them, or it went wrong in the middle of a table. So this is
            // all there is to say.
            true if stage == 0 || !fresh => {
                *cur = None;
                return part;
            }
            true => {
                *cur = None;
                "{}"
            }
            false => &part,
        };
        match cur {
            Some(c) => (c.stage, c.parts) = ((stage, false), list),
            None => {
                let last = stage + 1 == list.len();
                if js && every && insts.len() > 1 && (last || first(stage + 1)) {
                    o.push('}');
                }
                if last {
                    o += if js { "}\n" } else { "" };
                } else {
                    *cur = Some(Cursor { parts: list, ..Cursor::next(stage + 1) });
                }
            }
        }
        o
    }

    /// Commands about one instance, and about one family or none.
    fn show_one(&self, inst: usize, fam: Option<Family>, mut r: &[&str], js: bool, cur: &mut Option<Cursor>) -> String {
        const UNKNOWN: &str = "% Unknown command\n";
        let has_v6 = self.insts[inst].tabs[Family::V6Unicast as usize].is_some();
        let mut f = fam.unwrap_or(if self.v6_first && has_v6 { Family::V6Unicast } else { Family::V4Unicast });
        // Older form of the commands.
        let evpn = f == Family::Evpn || r.first() == Some(&"evpn") && fam.is_none();
        if evpn && fam.is_none() {
            r = &r[1..];
        }
        // VPN routes can be limited to a route distinguisher.
        let mut rd = None;
        if let ([..], Family::V4Vpn | Family::V6Vpn) | (["rd", _, "neighbors" | "neighbor", _, "advertised-routes", ..], Family::Evpn) = (r, f) {
            if let ["all", rest @ ..] = r {
                r = rest;
            }
            if let ["rd", x, rest @ ..] = r {
                r = rest;
                if *x != "all" {
                    match x.parse::<nlri::RouteDist>() {
                        Ok(x) => rd = Some(x),
                        Err(_) => return "% Malformed Route Distinguisher\n".into(),
                    }
                }
            }
        }
        let fams = || match fam {
            Some(f) => vec![f],
            None => FAMILIES.to_vec(),
        };
        let table_of = |f: Family, style: Style, want: Want<'_>, cur: &mut Option<Cursor>| match rd {
            Some(x) => self.show_table(inst, f, style, js, cur, &|k, d, p| super::show_path::rd_of(f, k) == Some(x) && want(k, d, p)),
            None => self.show_table(inst, f, style, js, cur, want),
        };
        // `json detail` behind a condition is for the routes that meet it.
        let mut full = false;
        if let [.., "detail"] = r {
            let words = match r[0] {
                "cidr-only" | "self-originate" | "community" | "large-community" => 1,
                "prefix-list" | "access-list" | "filter-list" | "community-list" | "large-community-list" | "alias" | "route-map" | "rpki" => 2,
                _ if r.get(1) == Some(&"longer-prefixes") => 2,
                _ => usize::MAX,
            };
            if js && r.len() > words {
                (full, r) = (true, &r[..r.len() - 1]);
            }
        }
        let style = if full { Style::Detail } else { Style::Short };
        let table = |style: Style, want: Want<'_>, cur: &mut Option<Cursor>| table_of(f, style, want, cur);
        match r {
            ["summary", rest @ ..] => self.show_summary(inst, fam.or(evpn.then_some(Family::Evpn)), rest, js),
            ["neighbors" | "neighbor"] => self.show_neighbors(inst, fam, None, false, js),
            ["neighbors" | "neighbor", "graceful-restart"] => self.show_neighbors(inst, fam, None, true, js),
            ["neighbors" | "neighbor", a, rest @ ..] => {
                let addr = |a: &str| a.parse().ok().and_then(|a| self.by_addr.get(&(inst, a)).copied());
                let by_name = || self.by_addr.get(&(inst, crate::config::unnumbered_id(a))).copied();
                let Some(p) = addr(a).or_else(by_name).or_else(|| self.live_peers().find(|p| p.inst == inst && (p.name() == *a || p.addr.is_some_and(|x| scope::bare(x).to_string() == *a))).map(|p| p.id)) else {
                    // It can have gone since the last part. That is an error in JSON as well, which is
                    // incomplete then.
                    let begun = cur.take().is_some();
                    return if js && !begun { "{\n  \"bgpNoSuchNeighbor\": true\n}\n".into() } else { "% No such neighbor in this view/vrf\n".into() };
                };
                // Without a family it is one that they exchange.
                let has = |f: Family| self.peer(p).conf.families().iter().any(|x| x.table() == f);
                if fam.is_none() && !has(f) {
                    f = super::vpn::UNICAST.into_iter().find(|f| has(*f)).unwrap_or(f);
                }
                match rest {
                    [] => self.show_neighbors(inst, fam, Some(p), false, js),
                    ["graceful-restart"] => self.show_neighbors(inst, fam, Some(p), true, js),
                    ["prefix-counts"] | ["prefix-counts", "detail"] => self.show_counts(inst, f, p, js),
                    ["dampening", "parameters"] => self.show_damp_conf(inst, &[f], Some(p), js),
                    ["flap-statistics"] | ["flap-statistics", "detail"] => self.show_flaps(inst, f, false, Some(p), js),
                    ["dampened-routes"] | ["dampened-routes", "detail"] => self.show_flaps(inst, f, true, Some(p), js),
                    ["received", "prefix-filter"] => self.show_prefix_filter(f, p, js),
                    ["routes", d @ ..] if matches!(d, [] | ["detail"]) => {
                        table_of(f, if d.is_empty() { Style::Short } else { Style::Detail }, &|_, _, x| x.peer == p, cur)
                    }
                    ["bestpath-routes", d @ ..] if matches!(d, [] | ["detail"]) => {
                        let tab = self.insts[inst].tabs[f.table() as usize].as_ref();
                        let style = if d.is_empty() { Style::Short } else { Style::Detail };
                        table_of(f, style, &|_, d, x| x.peer == p && tab.is_some_and(|t| t.t.best(d) == Some(x)), cur)
                    }
                    [what @ ("advertised-routes" | "received-routes" | "filtered-routes"), opt @ ..] => {
                        let (map, opt) = match opt {
                            ["route-map", m, o @ ..] => (Some(*m), o),
                            o => (None, o),
                        };
                        let (prefix, detail) = match opt {
                            [] => (None, false),
                            ["detail"] => (None, true),
                            [x] | [x, "detail"] => (Some(*x), true),
                            _ => return UNKNOWN.into(),
                        };
                        let prefix = match prefix.map(|p| p.parse::<Prefix>()) {
                            Some(Err(e)) => return format!("% {e}\n"),
                            Some(Ok(p)) => Some(p),
                            None => None,
                        };
                        let pol = &self.conf.policies;
                        if let Some(m) = map.filter(|m| !pol.route_maps.contains_key(*m)) {
                            return format!("% {m} is not a valid route-map name\n");
                        }
                        let ok = |k: KeyRef<'_>, a: &Attrs| rd.is_none_or(|x| super::show_path::rd_of(f, k) == Some(x)) && map.is_none_or(|m| pol.run(m, &mut a.clone(), &mut self.rm_ctx(p, f, k, a)));
                        if *what == "advertised-routes" {
                            return self.show_advertised(inst, f, p, prefix, detail, js, cur, &ok);
                        }
                        let refused = *what == "filtered-routes";
                        let style = if detail { Style::ReceivedDetail } else { Style::Received };
                        self.show_table(inst, f, style, js, cur, &|k, _, x| {
                            x.peer == p && prefix.is_none_or(|q| k.prefix(f) == Some(q)) && (!refused || x.flags & P_FILTERED != 0) && ok(k, &self.store.get(x.attr).attrs)
                        })
                    }
                    _ => UNKNOWN.into(),
                }
            }
            ["vni"] if fam.is_none() && !evpn => self.show_vrf_vni(inst, js),
            ["vni", rest @ ..] if fam.is_none() && !evpn => self.evpn_show_tables(rest, true, js),
            ["update-groups", rest @ ..] => self.show_groups(inst, fam, rest, js, cur),
            ["nexthop", rest @ ..] => self.show_nexthops(inst, rest, js),
            ["import-check-table", d @ ..] if matches!(d, [] | ["detail"]) => self.show_import_check(inst, !d.is_empty(), js),
            ["statistics"] => self.show_statistics(inst, &[f], js),
            ["statistics-all"] => {
                let l: Vec<Family> = FAMILIES.into_iter().filter(|f| self.insts[inst].tabs[*f as usize].is_some()).collect();
                self.show_statistics(inst, &l, js)
            }
            ["bestpath"] => self.show_bestpath(inst, js),
            ["route-leak"] => self.show_leaks(inst, f, js),
            ["redistribute"] => self.show_redistribute(inst, f, js),
            ["martian", "next-hop"] => self.show_martians(inst),
            ["label-nexthop", d @ ..] => self.show_label_nexthops(inst, d == ["detail"]),
            ["mplsvpn-nh-label-bind", d @ ..] => self.show_label_bind(inst, d == ["detail"]),
            ["peer-group"] => self.show_peer_groups(inst, None, js),
            ["peer-group", g] => self.show_peer_groups(inst, Some(g), js),
            ["dampening", "parameters"] => self.show_damp_conf(inst, &fams(), None, js),
            ["dampening", w @ ("flap-statistics" | "dampened-paths")] => self.show_flaps(inst, f, *w == "dampened-paths", None, js),
            [] => table(Style::Short, &|_, _, _| true, cur),
            ["detail" | "detail-routes", ..] => table(Style::Detail, &|_, _, _| true, cur),
            ["tags"] if !evpn => table(Style::Tags, &|_, _, _| true, cur),
            [p, "longer-prefixes"] => match p.parse::<Prefix>() {
                Ok(q) => table(style, &|k, _, _| k.prefix(f).is_some_and(|x| q.contains(&x)), cur),
                Err(e) => format!("% {e}\n"),
            },
            [w @ ("community" | "large-community"), "exact-match"] => match self.path_filter(inst, f, &[w]) {
                Ok(want) => table(style, &*want, cur),
                Err(e) => e,
            },
            ["community", c @ .., "exact-match"] | ["community", c @ ..] if !c.is_empty() => {
                let Some(mut l) = c.iter().map(|c| attr::parse_community(c)).collect::<Option<Vec<_>>>() else { return "% Community malformed\n".into() };
                l.sort_unstable();
                let exact = r.last() == Some(&"exact-match");
                let has = |a: &Attrs| if exact { a.communities().eq(l.iter().copied()) } else { l.iter().all(|c| a.has_community(*c)) };
                table(style, &|_, _, x| has(&self.store.get(x.attr).attrs), cur)
            }
            ["large-community", c @ .., "exact-match"] | ["large-community", c @ ..] if !c.is_empty() => {
                let Some(mut l) = c.iter().map(|c| attr::parse_lcomm(c)).collect::<Option<Vec<_>>>() else { return "% Large-community malformed\n".into() };
                l.sort_unstable();
                let exact = r.last() == Some(&"exact-match");
                let has = |a: &Attrs| if exact { *a.lcomm == *l.concat() } else { l.iter().all(|c| a.lcomm.chunks_exact(12).any(|x| x == c)) };
                table(style, &|_, _, x| has(&self.store.get(x.attr).attrs), cur)
            }
            ["regexp", re @ ..] => match crate::policy::cisco_regex(&re.join(" ")) {
                Ok(re) => table(Style::Short, &|_, _, x| re.is_match(&aspath::to_string(&self.store.get(x.attr).attrs.as_path)), cur),
                Err(e) => format!("% {e}\n"),
            },
            ["route", n] | [n] if f == Family::LinkState && n.starts_with('[') => self.ls_route(inst, n, js),
            [p, only @ ..] if evpn && p.contains(['.', '/', '[', ':']) && matches!(only, [] | ["internal"] | ["bestpath" | "multipath"] | ["internal", "bestpath" | "multipath"]) => {
                self.show_route(inst, Family::Evpn, p, js, [only.last().filter(|w| **w != "internal").unwrap_or(&""), ""], None)
            }
            [w @ ("cidr-only" | "community" | "large-community" | "self-originate" | "prefix-list" | "access-list" | "filter-list" | "community-list" | "large-community-list" | "alias" | "route-map" | "rpki"), rest @ ..] => {
                let words: Vec<&str> = [w].into_iter().chain(rest).copied().collect();
                match self.path_filter(inst, f, &words) {
                    Ok(want) => table(style, &*want, cur),
                    Err(e) => e,
                }
            }
            _ if evpn => self.show_evpn(inst, r, js, cur),
            [p, rest @ ..] => {
                let rest = rest.strip_prefix(&["internal"]).unwrap_or(rest);
                let (which, rest) = match rest {
                    [w @ ("bestpath" | "multipath"), rest @ ..] => (*w, rest),
                    _ => ("", rest),
                };
                match rest {
                    [] => self.show_route(inst, f, p, js, [which, ""], rd),
                    ["rpki", state @ ("valid" | "invalid" | "notfound")] => self.show_route(inst, f, p, js, [which, state], rd),
                    _ => UNKNOWN.into(),
                }
            }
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
        } else if p.conf.shutdown.as_deref() == Some(crate::config::NO_AS) {
            "Idle"
        } else if p.conf.shutdown.is_some() {
            "Idle (Admin)"
        } else if p.held.is_some() {
            "Idle (PfxCt)"
        } else {
            crate::session::STATES[(p.stats.state.load(Relaxed) as usize).min(4)]
        }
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
}

fn debug(cmd: &str, on: bool) -> String {
    match crate::debug::command(cmd, on) {
        Ok(()) => String::new(),
        Err(e) => format!("% {e}\n"),
    }
}
