//! `debug bgp ...`: which activity to log in detail.
//!
//! A bit per topic is looked at first, so that nothing is spent on topics that
//! are off. Some topics can be limited to neighbours or prefixes.

use crate::wire::nlri::Prefix;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU32, Ordering::Relaxed};
use std::sync::{Mutex, MutexGuard};

pub type Topic = u32;

/// Topic, its words, and what `show debugging` calls it.
const TOPICS: [(Topic, &str, &str); 29] = [
    (AS4, "as4", "BGP as4 debugging is on"),
    (AS4_SEGMENT, "as4 segment", "BGP as4 aspath segment debugging is on"),
    (AGGREGATE, "aggregate", "BGP aggregate debugging is on"),
    (BESTPATH, "bestpath", "BGP bestpath debugging is on"),
    (KEEPALIVE, "keepalives", "BGP keepalives debugging is on"),
    (EVENTS, "neighbor-events", "BGP neighbor-events debugging is on"),
    (EVENTS_DETAIL, "neighbor-events detail", "BGP neighbor-events detail debugging is on"),
    (NHT, "nht", "BGP next-hop tracking debugging is on"),
    (GROUPS, "update-groups", "BGP update-groups debugging is on"),
    (UPDATE_IN | UPDATE_OUT, "updates", "BGP updates debugging is on"),
    (UPDATE_IN, "updates in", "BGP updates debugging is on (inbound)"),
    (UPDATE_OUT, "updates out", "BGP updates debugging is on (outbound)"),
    (UPDATE_DETAIL, "updates detail", "BGP updates detail debugging is on"),
    (ZEBRA, "zebra", "BGP zebra debugging is on"),
    (GR, "graceful-restart", "BGP graceful-restart debugging is on"),
    (LEAK_FROM, "vpn leak-from-vrf", "BGP route leak from vrf to vpn debugging is on"),
    (LEAK_TO, "vpn leak-to-vrf", "BGP route leak to vrf from vpn debugging is on"),
    (VPN_MAP, "vpn rmap-event", "BGP vpn route-map event debugging is on"),
    (VPN_LABEL, "vpn label", "BGP vpn label event debugging is on"),
    (FLOWSPEC, "flowspec", "BGP flowspec debugging is on"),
    (LABELPOOL, "labelpool", "BGP labelpool debugging is on"),
    (PBR, "pbr", "BGP policy based routing debugging is on"),
    (PBR_ERROR, "pbr error", "BGP policy based routing error debugging is on"),
    (EVPN_ES, "evpn mh es", "BGP EVPN-MH ES debugging is on"),
    (EVPN_ROUTE, "evpn mh route", "BGP EVPN-MH route debugging is on"),
    (BFD, "bfd", "BGP BFD library debugging is on"),
    (CONDITION, "conditional-advertisement", "BGP conditional advertisement debugging is on"),
    (LINK_STATE, "link-state", "BGP Link-State debugging is on"),
    (RPKI, "rpki", "RPKI debugging is on"),
];

pub const AS4: Topic = 1;
pub const AS4_SEGMENT: Topic = 1 << 1;
pub const AGGREGATE: Topic = 1 << 2;
pub const BESTPATH: Topic = 1 << 3;
pub const KEEPALIVE: Topic = 1 << 4;
pub const EVENTS: Topic = 1 << 5;
pub const EVENTS_DETAIL: Topic = 1 << 6;
pub const NHT: Topic = 1 << 7;
pub const GROUPS: Topic = 1 << 8;
pub const UPDATE_IN: Topic = 1 << 9;
pub const UPDATE_OUT: Topic = 1 << 10;
pub const UPDATE_DETAIL: Topic = 1 << 11;
pub const ZEBRA: Topic = 1 << 12;
pub const GR: Topic = 1 << 13;
pub const LEAK_FROM: Topic = 1 << 14;
pub const LEAK_TO: Topic = 1 << 15;
pub const VPN_MAP: Topic = 1 << 16;
pub const VPN_LABEL: Topic = 1 << 17;
pub const FLOWSPEC: Topic = 1 << 18;
pub const LABELPOOL: Topic = 1 << 19;
pub const PBR: Topic = 1 << 20;
pub const PBR_ERROR: Topic = 1 << 21;
pub const EVPN_ES: Topic = 1 << 22;
pub const EVPN_ROUTE: Topic = 1 << 23;
pub const BFD: Topic = 1 << 24;
pub const CONDITION: Topic = 1 << 25;
pub const LINK_STATE: Topic = 1 << 26;
pub const RPKI: Topic = 1 << 27;

/// What a topic is limited to. Empty: nothing.
#[derive(Default)]
struct Limit {
    peers: BTreeSet<String>,
    prefixes: BTreeSet<Prefix>,
    /// Prefix list per neighbour.
    lists: BTreeMap<String, String>,
}

/// Entered commands (without `debug`), and those of the configuration.
#[derive(Default)]
struct State {
    typed: BTreeSet<String>,
    conf: BTreeSet<String>,
    /// By the words of the topic.
    limits: BTreeMap<&'static str, Limit>,
}

static ON: AtomicU32 = AtomicU32::new(0);
static STATE: Mutex<Option<State>> = Mutex::new(None);

fn state() -> MutexGuard<'static, Option<State>> {
    let mut s = STATE.lock().unwrap_or_else(|e| e.into_inner());
    s.get_or_insert_with(State::default);
    s
}

#[inline]
pub fn on(t: Topic) -> bool {
    ON.load(Relaxed) & t != 0 && module_api::log::enabled(module_api::log::Level::Debug)
}

/// Topic and limits of a command: `updates in 192.0.2.1 prefix-list L`.
#[derive(Debug, PartialEq)]
struct Parsed<'a> {
    words: &'static str,
    peer: Option<&'a str>,
    prefix: Option<Prefix>,
    list: Option<&'a str>,
}

fn parse(cmd: &str) -> Option<Parsed<'_>> {
    // The longest topic that fits.
    let (_, words, _) = TOPICS.iter().filter(|t| cmd == t.1 || cmd.strip_prefix(t.1).is_some_and(|r| r.starts_with(' '))).max_by_key(|t| t.1.len())?;
    let rest: Vec<&str> = cmd[words.len()..].split_whitespace().collect();
    let mut p = Parsed { words, peer: None, prefix: None, list: None };
    match (*words, &rest[..]) {
        ("bestpath", [q]) | ("updates" | "zebra" | "aggregate", ["prefix", q]) => p.prefix = Some(q.parse().ok()?),
        ("keepalives" | "neighbor-events" | "updates in" | "updates out", [n]) => p.peer = Some(n),
        ("updates in" | "updates out", [n, "prefix-list", l]) => {
            p.peer = Some(n);
            p.list = Some(l);
        }
        (_, []) => {}
        _ => return None,
    }
    Some(p)
}

impl State {
    fn update(&mut self) {
        let mut bits = 0;
        self.limits.clear();
        let all: BTreeSet<&String> = self.typed.iter().chain(&self.conf).collect();
        for p in all.iter().filter_map(|c| parse(c)) {
            bits |= TOPICS.iter().find(|t| t.1 == p.words).map_or(0, |t| t.0);
            if p.peer.is_none() && p.prefix.is_none() {
                continue;
            }
            let l = self.limits.entry(p.words).or_default();
            l.peers.extend(p.peer.map(String::from));
            l.prefixes.extend(p.prefix);
            if let (Some(n), Some(x)) = (p.peer, p.list) {
                l.lists.insert(n.into(), x.into());
            }
        }
        // Without a limit, the topic applies to everybody.
        for p in all.iter().filter_map(|c| parse(c)).filter(|p| p.peer.is_none() && p.prefix.is_none()) {
            self.limits.remove(p.words);
        }
        ON.store(bits, Relaxed);
    }
}

/// `debug bgp CMD` or `no debug bgp CMD`; `CMD` is empty for all of them.
pub fn command(cmd: &str, on: bool) -> Result<(), String> {
    let mut g = state();
    let s = g.as_mut().expect("set");
    match cmd {
        "" if !on => s.typed.clear(),
        _ if parse(cmd).is_none() => return Err("Unknown command".into()),
        _ if on => drop(s.typed.insert(cmd.into())),
        // `no debug bgp updates` stops all of these.
        _ => s.typed.retain(|c| c != cmd && !c.strip_prefix(cmd).is_some_and(|r| r.starts_with(' '))),
    }
    s.update();
    Ok(())
}

/// What was entered, for another process.
pub fn typed() -> BTreeSet<String> {
    state().as_ref().expect("set").typed.clone()
}

pub fn restore(typed: BTreeSet<String>) {
    let mut g = state();
    let s = g.as_mut().expect("set");
    s.typed.extend(typed);
    s.update();
}

/// Commands of the configuration, without `debug bgp`.
pub fn configure(list: BTreeSet<String>) {
    let mut g = state();
    let s = g.as_mut().expect("set");
    if s.conf != list {
        s.conf = list;
        s.update();
    }
}

pub fn valid(cmd: &str) -> bool {
    parse(cmd).is_some()
}

pub fn show() -> String {
    let g = state();
    let s = g.as_ref().expect("set");
    let mut o = String::from("BGP debugging status:\n");
    let bits = ON.load(Relaxed);
    for (t, words, text) in TOPICS {
        let any = |x: &&String| parse(x).is_some_and(|p| p.words == words);
        if bits & t == 0 || !s.typed.iter().chain(&s.conf).any(|c| any(&c)) {
            continue;
        }
        match s.limits.get(words) {
            None => o += &format!("  {text}\n"),
            Some(l) => {
                let who = l.peers.iter().cloned().chain(l.prefixes.iter().map(|p| p.to_string()));
                who.for_each(|w| o += &format!("  {text} for {w}\n"));
            }
        }
    }
    o + "\n"
}

/// Is this topic on for a neighbour?
pub fn peer(t: Topic, name: &str) -> bool {
    on(t) && allowed(t, |l| l.peers.is_empty() || l.peers.contains(name))
}

/// Is this topic on for a prefix, or for a prefix of a neighbour?
pub fn prefix(t: Topic, p: &Prefix) -> bool {
    on(t) && allowed(t, |l| l.prefixes.is_empty() || l.prefixes.contains(p))
}

/// Is this prefix among those whose updates are logged?
pub fn update_prefix(p: &Prefix) -> bool {
    let g = state();
    g.as_ref().expect("set").limits.get("updates").is_none_or(|l| l.prefixes.contains(p))
}

fn allowed(t: Topic, f: impl Fn(&Limit) -> bool) -> bool {
    let g = state();
    let s = g.as_ref().expect("set");
    TOPICS.iter().filter(|x| x.0 & t != 0).filter(|x| s.typed.iter().chain(&s.conf).any(|c| parse(c).is_some_and(|p| p.words == x.1))).any(|x| s.limits.get(x.1).is_none_or(&f))
}

/// Prefix list that limits what is logged about updates of this neighbour.
pub fn list(t: Topic, name: &str) -> Option<String> {
    let g = state();
    let s = g.as_ref().expect("set");
    TOPICS.iter().filter(|x| x.0 & t != 0).find_map(|x| s.limits.get(x.1)?.lists.get(name).cloned())
}

/// Log if the topic is on.
macro_rules! dbg_log {
    ($t:expr, $($a:tt)*) => {
        if $crate::debug::on($t) {
            module_api::debug!($($a)*);
        }
    };
}
/// Log if the topic is on for this neighbour.
macro_rules! dbg_peer {
    ($t:expr, $name:expr, $($a:tt)*) => {
        if $crate::debug::on($t) && $crate::debug::peer($t, &$name) {
            module_api::debug!($($a)*);
        }
    };
}
pub(crate) use {dbg_log, dbg_peer};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commands() {
        assert!(valid("updates"));
        assert!(valid("updates in 192.0.2.1 prefix-list L"));
        assert!(valid("bestpath 192.0.2.0/24"));
        assert!(valid("neighbor-events detail"));
        assert!(!valid("updates sideways up"));
        assert!(!valid("bestpaths"));
        assert_eq!(parse("neighbor-events detail").unwrap().words, "neighbor-events detail");
        assert_eq!(parse("neighbor-events eth0").unwrap().peer, Some("eth0"));
        command("zebra prefix 192.0.2.0/24", true).unwrap();
        command("as4 segment", true).unwrap();
        assert!(show().contains("BGP zebra debugging is on for 192.0.2.0/24\n"));
        assert!(show().contains("aspath segment"));
        assert!(command("nonsense", true).is_err());
        command("as4", false).unwrap();
        command("zebra", false).unwrap();
        assert!(!show().contains("aspath segment") && !show().contains("zebra"));
    }
}
