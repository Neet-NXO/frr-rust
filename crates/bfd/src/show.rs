//! Output of `show bfd ...`, in the format of FRR.

use crate::config::PeerMode;
use crate::manager::{Entry, Manager};
use crate::session::Mode;
use bfd_api::{Diag, SessionState};
use proto_rt::{put, putln};
use serde_json::{json, Map, Value};
use std::time::Instant;

fn period(secs: u64) -> String {
    let mut s = String::new();
    for (n, what) in [
        (secs / 86400, "day"),
        (secs / 3600 % 24, "hour"),
        (secs / 60 % 60, "minute"),
    ] {
        if n > 0 || (!s.is_empty() && what != "day") {
            put!(s, "{n} {what}(s), ");
        }
    }
    format!("{s}{} second(s)", secs % 60)
}

fn status(e: &Entry) -> &'static str {
    match e.s.state {
        SessionState::AdminDown => "shutdown",
        SessionState::Down => "down",
        SessionState::Init => "init",
        SessionState::Up => "up",
    }
}

fn mode_words(e: &Entry) -> &'static str {
    match e.s.mode {
        Mode::Async => "",
        Mode::SbfdInit(_) => " bfd-mode sbfd-init",
        Mode::SbfdEcho => " bfd-mode sbfd-echo",
    }
}

impl Manager {
    fn heading(&self, e: &Entry) -> String {
        let mut s = format!("\tpeer {}{}", e.key.peer, mode_words(e));
        let conf = e.conf.as_ref();
        if let Some(n) = conf.and_then(|c| c.name.as_ref()) {
            put!(s, " bfd-name {n}");
        }
        if e.key.multihop {
            s += " multihop";
        }
        if let Some(l) = e.key.local {
            put!(s, " local-address {l}");
        }
        put!(s, " vrf {}", self.vrf_of(e));
        if let Some(i) = self.interface_of(e) {
            put!(s, " interface {i}");
        }
        if let Some(c) = conf {
            if let PeerMode::SbfdInit(d) = c.mode {
                put!(s, " remote-discr {d}");
            }
            if let Some((a, l)) = &c.srv6 {
                put!(s, " srv6-source-ipv6 {a} srv6-encap-data");
                l.iter().for_each(|x| put!(s, " {x}"));
            }
        }
        s + "\n"
    }

    pub fn show_peer(&self, e: &Entry, now: Instant) -> String {
        let (s, r) = (&e.s, &e.s.remote);
        let mut o = self.heading(e);
        let mut l = |t: String| putln!(o, "\t\t{t}");
        if let Some(c) = &s.p.key_chain {
            l(match s.auth_in_use(&self.keys) {
                Some(a) => {
                    let m = if s.p.meticulous && a != "cleartext" {
                        ", meticulous"
                    } else {
                        ""
                    };
                    format!("Authentication is enabled (key-chain-name {c}, crypto-used {a}{m})")
                }
                None => format!("Authentication is configured (key-chain-name {c})"),
            });
        }
        if let Some(a) = e.source.filter(|_| e.key.local.is_none()) {
            l(format!("Local address: {a}"));
        }
        l(format!("ID: {}", s.discr));
        l(format!("Remote ID: {}", r.discr));
        l(if s.p.passive {
            "Passive mode"
        } else {
            "Active mode"
        }
        .into());
        if s.p.log {
            l("Log session changes".into());
        }
        if e.key.multihop {
            l(format!("Minimum TTL: {}", s.p.min_ttl));
        }
        l(format!("Status: {}", status(e)));
        if let Some(t) = s.since {
            let p = period((now - t).as_secs());
            match s.state {
                SessionState::Up => l(format!("Uptime: {p}")),
                SessionState::Down => l(format!("Downtime: {p}")),
                _ => {}
            }
        }
        l(format!("Diagnostics: {}", s.diag));
        l(format!("Remote diagnostics: {}", Diag::from_wire(r.diag)));
        l(format!(
            "Peer Type: {}",
            match s.mode {
                Mode::SbfdInit(_) => "sbfd initiator",
                Mode::SbfdEcho => "echo",
                _ if e.conf.is_some() => "configured",
                _ => "dynamic",
            }
        ));
        if e.conf.is_none() {
            let names: Vec<&str> = e
                .users
                .iter()
                .filter_map(|(c, _)| self.client_name(*c))
                .collect();
            l(format!("Used by: {}", names.join(", ")));
        }
        if let Some((min, avg, max)) = s.rtt() {
            l(format!("RTT min/avg/max: {min}/{avg}/{max} usec"));
        }
        if let Some(p) = &e.profile {
            l(format!("Profile: {p}"));
        }
        l("Local timers:".into());
        l(format!("\tDetect-multiplier: {}", s.p.mult));
        l(format!("\tReceive interval: {}ms", s.p.min_rx / 1000));
        l(format!("\tTransmission interval: {}ms", s.p.min_tx / 1000));
        l(format!(
            "\tTransmission interval (actual with jitter): {}ms",
            s.gap.as_millis()
        ));
        if s.remote.heard {
            l(format!(
                "\tDetection timeout: {}ms",
                s.detection_time().as_millis()
            ));
        }
        l(match s.p.echo_rx {
            0 => "\tEcho receive interval: disabled".into(),
            v => format!("\tEcho receive interval: {}ms", v / 1000),
        });
        l(if s.p.echo {
            format!("\tEcho transmission interval: {}ms", s.p.echo_tx / 1000)
        } else {
            "\tEcho transmission interval: disabled".into()
        });
        l("Remote timers:".into());
        if s.mode == Mode::Async {
            l(format!("\tDetect-multiplier: {}", r.mult));
            l(format!("\tReceive interval: {}ms", r.min_rx / 1000));
            l(format!("\tTransmission interval: {}ms", r.min_tx / 1000));
            l(match r.min_echo_rx {
                0 => "\tEcho receive interval: disabled".into(),
                v => format!("\tEcho receive interval: {}ms", v / 1000),
            });
        } else {
            for t in [
                "Detect-multiplier",
                "Receive interval",
                "Transmission interval",
                "Echo receive interval",
            ] {
                l(format!("\t{t}: -"));
            }
        }
        o + "\n"
    }

    fn identity_json(&self, e: &Entry) -> Map<String, Value> {
        let mut m = Map::new();
        m.insert("multihop".into(), e.key.multihop.into());
        m.insert("peer".into(), e.key.peer.to_string().into());
        if let Some(l) = e.key.local.or(e.source) {
            m.insert("local".into(), l.to_string().into());
        }
        m.insert("vrf".into(), self.vrf_of(e).into());
        if let Some(i) = self.interface_of(e) {
            m.insert("interface".into(), i.into());
        }
        if let Some(n) = e.conf.as_ref().and_then(|c| c.name.as_ref()) {
            m.insert("bfd-name".into(), n.clone().into());
        }
        m
    }

    pub fn show_peer_json(&self, e: &Entry, now: Instant) -> Value {
        let (s, r) = (&e.s, &e.s.remote);
        let mut m = self.identity_json(e);
        let more = json!({
            "id": s.discr, "remote-id": r.discr, "passive-mode": s.p.passive, "log-session-changes": s.p.log, "status": status(e),
            "diagnostic": s.diag.to_string(), "remote-diagnostic": Diag::from_wire(r.diag).to_string(),
            "type": if e.conf.is_some() { "configured" } else { "dynamic" },
            "receive-interval": s.p.min_rx / 1000, "transmit-interval": s.p.min_tx / 1000,
            "transmit-interval-actual": s.gap.as_millis() as u64,
            "echo-receive-interval": s.p.echo_rx / 1000, "echo-transmit-interval": if s.p.echo { s.p.echo_tx / 1000 } else { 0 },
            "detect-multiplier": s.p.mult, "detection-timeout": s.detection_time().as_millis() as u64,
            "remote-receive-interval": r.min_rx / 1000, "remote-transmit-interval": r.min_tx / 1000,
            "remote-echo-receive-interval": r.min_echo_rx / 1000, "remote-detect-multiplier": r.mult,
        });
        m.extend(more.as_object().unwrap().clone());
        if e.key.multihop {
            m.insert("minimum-ttl".into(), s.p.min_ttl.into());
        }
        if let Some(t) = s.since {
            let k = match s.state {
                SessionState::Up => "uptime",
                _ => "downtime",
            };
            m.insert(k.into(), (now - t).as_secs().into());
        }
        // 0 without echo packets.
        let (min, avg, max) = s.rtt().unwrap_or_default();
        for (k, v) in [("rtt-min", min), ("rtt-avg", avg), ("rtt-max", max)] {
            m.insert(k.into(), v.into());
        }
        if let Some(p) = &e.profile {
            m.insert("profile".into(), p.clone().into());
        }
        let auth = match &s.p.key_chain {
            None => json!({"enabled": false, "configured": false}),
            Some(c) => match s.auth_in_use(&self.keys) {
                Some(a) => {
                    json!({"enabled": true, "configured": true, "key-chain-name": c, "cryptoName": a, "key-algorithm-meticulous": s.p.meticulous})
                }
                None => json!({"enabled": false, "configured": true, "key-chain-name": c}),
            },
        };
        m.insert("authentication".into(), auth);
        m.into()
    }

    pub fn show_counters(&self, e: &Entry) -> String {
        let c = &e.s.stats;
        let mut o = self.heading(e);
        putln!(o, "\t\tID: {}", e.s.discr);
        for (what, n, unit) in [
            ("Control packet input", c.rx, " packets"),
            ("Control packet output", c.tx, " packets"),
            ("Echo packet input", c.echo_rx, " packets"),
            ("Echo packet output", c.echo_tx, " packets"),
            ("Session up events", c.ups, ""),
            ("Session down events", c.downs, ""),
            ("Zebra notifications", c.notified, ""),
            ("Tx fail packet", c.tx_fail, ""),
            ("RX fail packet", c.rx_bad, ""),
        ] {
            putln!(o, "\t\t{what}: {n}{unit}");
        }
        if e.s.p.key_chain.is_some() {
            for (what, n) in [
                ("failure", c.auth_fail),
                ("type mismatch", c.auth_type),
                ("type simple password mismatch", c.auth_password),
                ("type keyed digest mismatch", c.auth_digest),
                ("sequence error", c.auth_seq),
            ] {
                putln!(o, "\t\tRx Authentication {what}: {n}");
            }
        }
        o + "\n"
    }

    pub fn show_counters_json(&self, e: &Entry) -> Value {
        let c = &e.s.stats;
        let mut m = self.identity_json(e);
        let more = json!({
            "id": e.s.discr, "control-packet-input": c.rx, "control-packet-output": c.tx, "echo-packet-input": c.echo_rx,
            "echo-packet-output": c.echo_tx, "session-up": c.ups, "session-down": c.downs, "zebra-notifications": c.notified,
            "tx-fail-packet": c.tx_fail, "controlPacketBadInput": c.rx_bad, "rx-pkt-authentication-failure": c.auth_fail,
            "rx-pkt-authentication-type-mismatch": c.auth_type, "rx-pkt-authentication-simple-password-mismatch": c.auth_password,
            "rx-pkt-authentication-keyed-sha1-mismatch": c.auth_digest, "rx-pkt-authentication-keyed-sha1-sequence-error": c.auth_seq,
        });
        m.extend(more.as_object().unwrap().clone());
        m.into()
    }

    pub fn show_brief(&self, all: &[&Entry]) -> String {
        let mut o = format!("Session count: {}\n", all.len());
        let mut row = |a: &str, b: &str, c: &str, d: &str, e: &str| {
            putln!(o, "{a:<10} {b:<40} {c:<40}{d:<15} {e:<20}")
        };
        row(
            "SessionId",
            "LocalAddress",
            "PeerAddress",
            "Status",
            "Profile",
        );
        row(
            "=========",
            "============",
            "===========",
            "======",
            "=======",
        );
        for e in all {
            let local = e
                .key
                .local
                .or(e.source)
                .map_or("unknown".into(), |l| l.to_string());
            row(
                &e.s.discr.to_string(),
                &local,
                &e.key.peer.to_string(),
                status(e),
                e.profile.as_deref().unwrap_or("-"),
            );
        }
        o
    }

    pub fn show_brief_json(&self, e: &Entry) -> Value {
        let mut m = self.identity_json(e);
        m.insert("id".into(), e.s.discr.into());
        m.insert("remote-id".into(), e.s.remote.discr.into());
        m.insert("status".into(), status(e).into());
        m.into()
    }
}

#[test]
fn periods() {
    assert_eq!(period(5), "5 second(s)");
    assert_eq!(period(3600), "1 hour(s), 0 minute(s), 0 second(s)");
    assert_eq!(
        period(90061),
        "1 day(s), 1 hour(s), 1 minute(s), 1 second(s)"
    );
}
