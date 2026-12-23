//! `show sr-te`

use crate::config::{self, family, Config};
use crate::packet::{self, Capabilities};
use crate::pcep::{Engine, Peer, State};
use crate::policy::{Policies, Source};
use proto_rt::{put, putln};
use serde_json::{json, Map, Value};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Names of messages, by kind.
const MESSAGES: [(&str, &str); 14] = [
    ("Message Erroneous", "messageErroneous"),
    ("Message Open", "messageOpen"),
    ("Message KeepAlive", "messageKeepalive"),
    ("Message PcReq", "messagePcReq"),
    ("Message PcRep", "messagePcRep"),
    ("Message Notify", "messageNotify"),
    ("Message Error", "messageError"),
    ("Message Close", "messageClose"),
    ("", ""),
    ("", ""),
    ("Message Report", "messageReport"),
    ("Message Update", "messageUpdate"),
    ("Message Initiate", "messageInitiate"),
    ("Message StartTls", "messageStartTls"),
];

/// The order in which FRR shows them.
fn messages() -> impl Iterator<Item = usize> {
    (1..=7).chain(10..=13).chain([0])
}

/// A table like those of FRR.
fn table(head: &[&str], rows: &[Vec<String>]) -> String {
    let mut width: Vec<usize> = head.iter().map(|h| h.len()).collect();
    for r in rows {
        width.iter_mut().zip(r).for_each(|(w, c)| *w = c.len().max(*w));
    }
    let mut o = String::new();
    let line = |o: &mut String, cells: &mut dyn Iterator<Item = &str>| {
        o.push(' ');
        cells.zip(&width).for_each(|(c, w)| put!(o, "{c:w$}  "));
        o.push('\n');
    };
    line(&mut o, &mut head.iter().copied());
    putln!(o, " {}", "-".repeat(width.iter().map(|w| w + 2).sum()));
    rows.iter().for_each(|r| line(&mut o, &mut r.iter().map(|c| c.as_str())));
    o.push('\n');
    o
}

fn number(n: Option<u32>) -> String {
    n.map_or("-".into(), |n| n.to_string())
}

impl Policies {
    pub fn show(&self, detail: bool) -> String {
        if self.list.is_empty() {
            return "No SR Policies to display.\n\n".into();
        }
        let status = |k| if self.is_up(k) { "Active" } else { "Inactive" };
        if !detail {
            let rows: Vec<Vec<String>> = self
                .list
                .iter()
                .map(|(k, p)| vec![k.endpoint.to_string(), k.color.to_string(), p.name.clone().unwrap_or_default(), number(p.binding_sid), status(k).into()])
                .collect();
            return table(&["Endpoint", "Color", "Name", "BSID", "Status"], &rows);
        }
        let mut o = String::from("\n");
        for (k, p) in &self.list {
            putln!(o, "Endpoint: {}  Color: {}  Name: {}  BSID: {}  Status: {}", k.endpoint, k.color, p.name.as_deref().unwrap_or_default(), number(p.binding_sid), status(k));
            for (preference, c) in &p.candidates {
                let best = if p.best == Some(*preference) { "*" } else { " " };
                let list = match &c.source {
                    Source::None => "(undefined)",
                    Source::Server(_) => "(created by PCE)",
                    Source::Config(name) => name,
                };
                let kind = if c.dynamic { "dynamic" } else { "explicit" };
                let origin = if c.created.is_some() { "PCEP" } else { "Local" };
                putln!(o, "  {best} Preference: {preference}  Name: {}  Type: {kind}  Segment-List: {list}  Protocol-Origin: {origin}", c.name);
            }
            putln!(o);
        }
        o
    }
}

pub fn groups(c: &Config, name: Option<&str>) -> Result<String, String> {
    let mut o = String::new();
    let mut one = |name: &str, g: &config::Options| {
        putln!(o, "pce-config: {name}");
        g.write(&mut o);
    };
    match name {
        Some("default") => one("default", &config::Options::defaults()),
        Some(n) => one(n, c.pcep.groups.get(n).ok_or_else(|| format!("pce-config [{n}] does not exist."))?),
        None => c.pcep.groups.iter().for_each(|(n, g)| one(n, g)),
    }
    Ok(o)
}

pub fn servers(c: &Config, name: Option<&str>) -> Result<String, String> {
    if let Some(n) = name.filter(|n| !c.pcep.servers.contains_key(*n)) {
        return Err(format!("PCE [{n}] does not exist."));
    }
    let mut o = String::new();
    for (n, p) in c.pcep.servers.iter().filter(|p| name.is_none_or(|n| n == p.0)) {
        putln!(o, "PCE: {n}");
        if let Some(a) = p.address {
            putln!(o, "  address {} {a} port {}", family(a), p.port);
        }
        if let Some(c) = &p.config {
            putln!(o, "  pce-config: {c}");
        }
        c.pcep.options(p).write(&mut o);
    }
    Ok(o)
}

fn capabilities(c: &Capabilities) -> String {
    let mut o = String::new();
    let f = c.stateful.unwrap_or(0);
    for (bit, name) in [(packet::CAN_UPDATE, "Stateful PCE"), (2, "Include DB version"), (8, "LSP Triggered Resync"), (16, "LSP Delta Sync"), (32, "PCE triggered Initial Sync")] {
        if f & bit != 0 {
            put!(o, " [{name}]");
        }
    }
    if let Some((flags, _)) = c.segments {
        put!(o, " [SR TE PST]");
        if flags & 2 != 0 {
            put!(o, " [PCC can resolve NAI to SID]");
        }
    }
    o
}

/// Date and time of day.
fn utc(t: SystemTime) -> String {
    let s = t.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    let (days, s) = (s / 86400, s % 86400);
    // Years begin in March, so that the leap day is the last one.
    let d = days + 719_468;
    let (era, d) = (d / 146_097, d % 146_097);
    let y = (d - d / 1460 + d / 36_524 - d / 146_096) / 365;
    let d = d - (365 * y + y / 4 - y / 100);
    let m = (5 * d + 2) / 153;
    let (day, month) = (d - (153 * m + 2) / 5 + 1, if m < 10 { m + 3 } else { m - 9 });
    let year = y + era * 400 + (month <= 2) as u64;
    format!("{year}-{month:02}-{day:02} {:02}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60)
}

fn status(p: &Peer) -> &'static str {
    match p.state {
        State::Idle => "DISCONNECTED",
        State::Connecting | State::Opening { .. } => "CONNECTING",
        State::Up => "UP",
    }
}

impl Engine {
    fn show_session(&self, name: &str, p: &Peer) -> String {
        let mut o = String::new();
        let (s, opt) = (&p.server, &p.server.options);
        let kind = |a: std::net::IpAddr| if a.is_ipv4() { "IP" } else { "IPv6" };
        putln!(o, "\nPCE {name}");
        putln!(o, " PCE {} {} port {}", kind(s.address), s.address, s.port);
        if let Some(a) = p.local {
            putln!(o, " PCC {} {} port {}", kind(a.ip()), a.ip(), a.port());
        }
        putln!(o, " PCC MSD {}", s.msd);
        putln!(o, " Session Status {}", status(p));
        let best = if self.best.as_deref() == Some(name) { ", best candidate" } else { "" };
        putln!(o, " Precedence {}{best}", s.precedence);
        putln!(o, " Confidence {}", if p.failed_before { "low" } else { "normal" });
        let (up, timer) = (p.state == State::Up, |t| opt.timer(t));
        let told = |v: u8| if up { format!(" config {v}, pce-negotiated ") } else { format!(" {v}") };
        for (name, t, v) in [("KeepAlive", config::KEEPALIVE, p.keepalive), ("DeadTimer", config::DEAD, p.dead)] {
            put!(o, " Timer: {name}{}", told(timer(t)));
            if up {
                put!(o, "{v}");
            }
            putln!(o);
        }
        putln!(o, " Timer: PcRequest {}", timer(config::REQUEST));
        putln!(o, " Timer: SessionTimeout Interval {}", timer(config::SESSION_TIMEOUT));
        putln!(o, " Timer: Delegation Timeout {}", timer(config::DELEGATION));
        match &opt.md5 {
            Some(k) => putln!(o, " TCP MD5 Auth Str: {k}"),
            None => putln!(o, " No TCP MD5 Auth"),
        }
        putln!(o, " PCE SR Version {}", if opt.draft07 { "draft07" } else { "draft16 and RFC8408" });
        putln!(o, " Next PcReq ID {}", p.next_request);
        putln!(o, " Next PLSP  ID {}", p.next_id);
        if let Some(t) = p.since {
            putln!(o, " Connected for {} seconds, since {} UTC", t.elapsed().unwrap_or(Duration::ZERO).as_secs(), utc(t));
        }
        let by = if opt.initiated { "PCC and PCE Initiated LSPs" } else { "PCC Initiated LSPs" };
        putln!(o, " PCC Capabilities: [{by}]{}", capabilities(&p.capabilities()));
        let theirs = capabilities(&p.can);
        if up && !theirs.is_empty() {
            putln!(o, " PCE Capabilities:{theirs}");
        }
        putln!(o, " PCEP Message Statistics\n {:>27} {:>6}", "Sent", "Rcvd");
        for k in messages() {
            putln!(o, " {:>20}: {:5}  {:5}", MESSAGES[k].0, p.counters[0][k], p.counters[1][k]);
        }
        let total = |c: &[u32]| c.iter().sum::<u32>();
        putln!(o, " {:>20}: {:5}  {:5}", "Total", total(&p.counters[0]), total(&p.counters[1]));
        o
    }

    fn json_session(&self, name: &str, p: &Peer) -> Value {
        let (s, opt, up) = (&p.server, &p.server.options, p.state == State::Up);
        let count = |c: &[u32; 14]| {
            let mut m: Map<String, Value> = messages().map(|k| (MESSAGES[k].1.into(), c[k].into())).collect();
            m.insert("total".into(), c.iter().sum::<u32>().into());
            m
        };
        let by = if opt.initiated { "PCC and PCE Initiated LSPs" } else { "PCC Initiated LSPs" };
        let mut j = json!({
            "pceName": name,
            "pceAddress": s.address,
            "pcePort": s.port,
            "pccMsd": s.msd,
            "sessionStatus": status(p),
            "bestMultiPce": self.best.as_deref() == Some(name),
            "precedence": s.precedence,
            "confidence": if p.failed_before { "low" } else { "normal" },
            "keepaliveConfig": opt.timer(config::KEEPALIVE),
            "deadTimerConfig": opt.timer(config::DEAD),
            "pccPcepRequestTimerConfig": opt.timer(config::REQUEST),
            "sessionTimeoutIntervalSec": opt.timer(config::SESSION_TIMEOUT),
            "delegationTimeout": opt.timer(config::DELEGATION),
            "tcpMd5Authentication": opt.md5.is_some(),
            "draft07": opt.draft07,
            "draft16AndRfc8408": !opt.draft07,
            "nextPcRequestId": p.next_request,
            "nextPLspId": p.next_id,
            "pccCapabilities": format!(" [{by}]{}", capabilities(&p.capabilities())),
            "messageStatisticsReceived": count(&p.counters[1]),
            "messageStatisticsSent": count(&p.counters[0]),
        });
        let mut put = |k: &str, v: Value| drop(j.as_object_mut().unwrap().insert(k.into(), v));
        if let Some(a) = p.local {
            put("pccAddress", a.ip().to_string().into());
            put("pccPort", a.port().into());
        }
        if let Some(k) = &opt.md5 {
            put("tcpMd5AuthenticationString", k.as_str().into());
        }
        if up {
            put("sessionKeepalivePceNegotiatedSec", p.keepalive.into());
            put("sessionDeadTimerPceNegotiatedSec", p.dead.into());
            put("pceCapabilities", capabilities(&p.can).into());
        }
        if let Some(t) = p.since {
            put("sessionConnectionDurationSec", t.elapsed().unwrap_or(Duration::ZERO).as_secs().into());
            put("sessionConnectionStartTimeUTC", utc(t).into());
        }
        j
    }

    pub fn show_sessions(&self, c: &Config, name: Option<&str>, json: bool) -> Result<String, String> {
        if let Some(n) = name {
            let problem = match self.peers.get(n) {
                Some(p) if json => return Ok(format!("{:#}\n", self.json_session(n, p))),
                Some(p) => return Ok(self.show_session(n, p)),
                None if c.pcep.servers.contains_key(n) => format!("PCC is not connected to PCE [{n}]."),
                None => format!("PCE [{n}] does not exist."),
            };
            return if json { Ok(format!("{:#}\n", json!({ "pceName": n, "warning": problem }))) } else { Err(problem) };
        }
        let up = self.peers.values().filter(|p| p.state == State::Up).count();
        if json {
            let all: Vec<Value> = self.peers.iter().map(|(n, p)| self.json_session(n, p)).collect();
            return Ok(format!("{:#}\n", json!({ "pcepSessions": all, "pcepSessionsConfigured": self.peers.len(), "pcepSessionsConnected": up })));
        }
        let mut o: String = self.peers.iter().map(|(n, p)| self.show_session(n, p)).collect();
        putln!(o, "PCEP Sessions => Configured {} ; Connected {up}", self.peers.len());
        Ok(o)
    }

    /// Messages of all sessions together.
    pub fn show_counters(&self) -> String {
        if self.peers.is_empty() {
            return "No counters to display.\n\n".into();
        }
        let mut rows = vec![];
        for (way, group) in [(1, "RX Message counters"), (0, "TX Message counters")] {
            for (i, k) in messages().enumerate() {
                let n: u32 = self.peers.values().map(|p| p.counters[way][k]).sum();
                rows.push(vec![if i == 0 { group.into() } else { String::new() }, MESSAGES[k].0.into(), n.to_string()]);
            }
        }
        table(&["Group", "Name", "Value"], &rows)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates() {
        let at = |s| utc(UNIX_EPOCH + Duration::from_secs(s));
        assert_eq!(at(0), "1970-01-01 00:00:00");
        assert_eq!(at(951_782_399), "2000-02-28 23:59:59");
        assert_eq!(at(951_782_400), "2000-02-29 00:00:00");
        assert_eq!(at(1_798_675_200), "2026-12-31 00:00:00");
    }
}
