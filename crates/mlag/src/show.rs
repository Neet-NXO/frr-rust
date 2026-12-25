//! `show mlag ...`

use crate::config::show_mac;
use crate::handover::At;
use crate::engine::{ranges, Conflict, Verdict};
use crate::manager::Manager;
use mlag_api::Role;
use module_api::CmdError;
use proto_rt::cli::{self, uptime};
use proto_rt::putln;
use rib_api::{Mac, MlagPlace};
use serde_json::{json, Value};
use std::time::Instant;

pub fn show(m: &Manager, w: &[&str], json: bool, now: Instant) -> Result<String, CmdError> {
    if m.conf.pair.is_none() {
        return Ok(if json { "{}\n" } else { "MLAG is not configured\n" }.into());
    }
    match w {
        [] => cli::show(json, || pair_json(m, now), || pair(m, now)),
        ["interfaces"] => cli::show(json, || interfaces_json(m, now), || interfaces(m, now)),
        ["hosts"] => cli::show(json, || hosts_json(m), || hosts(m)),
        ["statistics"] => cli::show(json, || statistics_json(m), || statistics(m)),
        _ => Err(CmdError::Unknown),
    }
}

fn role(r: Role) -> &'static str {
    match r {
        Role::None => "none",
        Role::Primary => "primary",
        Role::Secondary => "secondary",
    }
}

fn state(v: Verdict) -> &'static str {
    match v {
        Verdict::Unknown => "looking for the other router",
        Verdict::Together => "together",
        Verdict::Apart => "apart: the other router is there, but the two cannot work together",
        Verdict::Alone => "alone",
    }
}
fn state_word(v: Verdict) -> &'static str {
    match v {
        Verdict::Unknown => "unknown",
        Verdict::Together => "together",
        Verdict::Apart => "apart",
        Verdict::Alone => "alone",
    }
}

fn mac(m: Option<Mac>) -> String {
    m.map_or("-".into(), |m| show_mac(&m))
}

fn conflicts(m: &Manager) -> Vec<Conflict> {
    let mut v = m.engine.conflicts();
    v.extend(m.obstacle().map(|text| Conflict { fatal: true, bond: None, text }));
    v
}

fn pair(m: &Manager, now: Instant) -> String {
    let e = &m.engine;
    let mut o = String::new();
    let p = m.conf.pair.as_ref().expect("checked");
    let ports = e.ports.clone().unwrap_or_default();
    putln!(o, "MLAG: {}", state(e.verdict));
    putln!(o, "  This router: {}, priority {}, address {}", role(e.role), p.priority, mac(e.hello(crate::wire::Way::Session).map(|h| h.id)));
    match (&e.session, m.peer_address()) {
        (Some(s), a) => {
            putln!(o, "  Other router: {} at {}, priority {}", show_mac(&s.hello.id), a.map_or("-".into(), |a| a.to_string()), s.hello.priority);
            putln!(o, "  Session: up for {}{}", uptime(now.saturating_duration_since(s.since)), if s.synced { "" } else { ", hosts are being exchanged" });
        }
        (None, a) => {
            putln!(o, "  Session: down{}", a.map_or(String::new(), |a| format!(", the other router is at {a}")));
            if !e.lost_why.is_empty() {
                putln!(o, "    the last one ended: {}", e.lost_why);
            }
            if let Some(t) = &m.trouble {
                putln!(o, "    {t}");
            }
        }
    }
    let link = ports.peer_link.as_ref();
    putln!(o, "  Peer link: {} {}{}", p.peer_link.as_deref().unwrap_or("-"), if link.is_some_and(|l| l.up) { "up" } else { "down" }, m.over().map_or(String::new(), |i| format!(", session over {}", i.name)));
    match (&p.backup, &e.backup) {
        (None, _) => o += "  Backup: not configured\n",
        (Some(b), Some(At(at, _))) if now < *at + p.hold => putln!(o, "  Backup: {} answers", b.addr),
        (Some(b), _) => putln!(o, "  Backup: {} does not answer", b.addr),
    }
    putln!(o, "  System MAC: {}, priority {}", mac(p.system_mac), p.system_priority);
    if let Some(a) = p.anycast {
        let own: Vec<String> = e.own.iter().map(|(n, a)| format!("{n} {a}")).collect();
        putln!(o, "  VXLAN: shared address {a}; own: {}", if own.is_empty() { "-".into() } else { own.join(", ") });
    }
    match (e.held(now), e.delay_left(now)) {
        (None, _) => o += "  Bonds: in service\n",
        (Some(w), Some(d)) => putln!(o, "  Bonds: held down ({w}, {} s left)", d.as_secs() + 1),
        (Some(w), None) => putln!(o, "  Bonds: held down ({w})"),
    }
    putln!(o, "  Hosts: {} heard here, {} by the other router", e.hosts.len(), e.peer_hosts.len());
    let c = conflicts(m);
    if c.is_empty() {
        o += "  Conflicts: none\n";
    } else {
        o += "  Conflicts:\n";
        c.iter().for_each(|c| putln!(o, "    {}{}", if c.fatal { "[serious] " } else { "" }, c.text));
    }
    o
}

fn pair_json(m: &Manager, now: Instant) -> Value {
    let e = &m.engine;
    let p = m.conf.pair.as_ref().expect("checked");
    let link = e.ports.as_ref().and_then(|p| p.peer_link.as_ref());
    json!({
        "state": state_word(e.verdict),
        "role": role(e.role),
        "priority": p.priority,
        "address": e.hello(crate::wire::Way::Session).map(|h| show_mac(&h.id)),
        "peer": e.session.as_ref().map(|s| json!({
            "address": show_mac(&s.hello.id),
            "ip": m.peer_address(),
            "priority": s.hello.priority,
            "uptimeSeconds": now.saturating_duration_since(s.since).as_secs(),
            "synchronized": s.synced,
            "inService": e.peer_state.as_ref().is_some_and(|s| s.serving),
        })),
        "sessionUp": e.session.is_some(),
        "lastSessionEnd": e.lost_why,
        "lastError": m.trouble,
        "peerLink": p.peer_link,
        "peerLinkUp": link.is_some_and(|l| l.up),
        "peerInterface": m.over().map(|i| &i.name),
        "backupAddress": p.backup.as_ref().map(|b| b.addr),
        "backupAlive": e.backup.as_ref().is_some_and(|b| now < b.0 + p.hold),
        "systemMac": p.system_mac.as_ref().map(show_mac),
        "systemPriority": p.system_priority,
        "vxlanAnycastAddress": p.anycast,
        "vxlanOwnAddresses": e.own,
        "inService": e.held(now).is_none(),
        "heldBecause": e.held(now),
        "startupDelayLeft": e.delay_left(now).map(|d| d.as_secs() + 1),
        "hosts": e.hosts.len(),
        "peerHosts": e.peer_hosts.len(),
        "conflicts": conflicts(m).iter().map(|c| json!({"serious": c.fatal, "bond": c.bond, "text": c.text})).collect::<Vec<_>>(),
    })
}

fn table(rows: &[Vec<String>]) -> String {
    let n = rows[0].len();
    let width: Vec<usize> = (0..n).map(|i| rows.iter().map(|r| r[i].chars().count()).max().unwrap_or(0)).collect();
    let mut o = String::new();
    for r in rows {
        let l: Vec<String> = r.iter().zip(&width).map(|(c, w)| format!("{c:<w$}")).collect();
        putln!(o, "{}", l.join("  ").trim_end());
    }
    o
}

struct Row {
    id: u16,
    name: Option<String>,
    here: &'static str,
    there: &'static str,
    peer_name: Option<String>,
    partner: Option<Mac>,
    vlans: Vec<(u16, u16)>,
    conflicts: Vec<String>,
}

fn rows(m: &Manager, now: Instant) -> Vec<Row> {
    let e = &m.engine;
    let held = e.held(now).is_some();
    let all = conflicts(m);
    let mut ids: Vec<u16> = m.conf.bonds.values().map(|b| b.1).chain(e.peer_bonds.iter().flat_map(|b| b.keys().copied())).collect();
    ids.sort_unstable();
    ids.dedup();
    ids.into_iter().map(|id| {
        let port = e.port(id);
        let there = e.peer_bonds.as_ref().and_then(|b| b.get(&id));
        let known = e.session.is_some();
        Row {
            id,
            name: m.conf.bonds.iter().find(|b| b.1 .1 == id).map(|b| b.0.clone()),
            here: match port {
                None => "absent",
                Some(p) if p.up => "up",
                _ if held => "held down",
                _ => "down",
            },
            there: match there {
                _ if !known => "unknown",
                None => "absent",
                Some(b) if b.up => "up",
                _ => "down",
            },
            peer_name: there.map(|b| b.name.clone()),
            partner: port.and_then(|p| p.bond).and_then(|b| b.partner),
            vlans: port.map_or(vec![], |p| p.vlans.clone()),
            conflicts: all.iter().filter(|c| c.bond == Some(id)).map(|c| c.text.clone()).collect(),
        }
    }).collect()
}

fn interfaces(m: &Manager, now: Instant) -> String {
    let mut t = vec![["ID", "Interface", "State", "Other router", "State", "Host", "VLANs"].map(String::from).to_vec()];
    let mut notes = String::new();
    for r in rows(m, now) {
        t.push(vec![r.id.to_string(), r.name.unwrap_or("-".into()), r.here.into(), r.peer_name.unwrap_or("-".into()), r.there.into(), mac(r.partner), if r.vlans.is_empty() { "-".into() } else { ranges(&r.vlans) }]);
        r.conflicts.iter().for_each(|c| putln!(notes, "  {c}"));
    }
    table(&t) + &if notes.is_empty() { String::new() } else { format!("Conflicts:\n{notes}") }
}

fn interfaces_json(m: &Manager, now: Instant) -> Value {
    rows(m, now).into_iter().map(|r| json!({
        "id": r.id, "interface": r.name, "state": r.here, "peerInterface": r.peer_name, "peerState": r.there, "partner": r.partner.as_ref().map(show_mac), "vlans": ranges(&r.vlans), "conflicts": r.conflicts,
    })).collect()
}

type Host = (u16, Mac, Option<MlagPlace>, Option<MlagPlace>);

fn all_hosts(m: &Manager) -> Vec<Host> {
    let e = &m.engine;
    let mut keys: Vec<_> = e.hosts.keys().chain(e.peer_hosts.keys()).copied().collect();
    keys.sort_unstable();
    keys.dedup();
    keys.into_iter().map(|k| (k.0, k.1, e.hosts.get(&k).map(|h| h.0), e.peer_hosts.get(&k).map(|h| h.0))).collect()
}

fn place(m: &Manager, p: Option<MlagPlace>) -> String {
    match p {
        None => "-".into(),
        Some(MlagPlace::Bond(i)) => m.conf.bonds.iter().find(|b| b.1 .1 == i).map_or(format!("bond {i}"), |b| format!("{} ({i})", b.0)),
        Some(MlagPlace::Port) => "other port".into(),
        Some(MlagPlace::Router) => "router".into(),
    }
}

fn hosts(m: &Manager) -> String {
    let mut t = vec![["VLAN", "MAC", "Here", "Other router"].map(String::from).to_vec()];
    for (vlan, a, here, there) in all_hosts(m) {
        t.push(vec![if vlan == 0 { "-".into() } else { vlan.to_string() }, show_mac(&a), place(m, here), place(m, there)]);
    }
    table(&t)
}

fn hosts_json(m: &Manager) -> Value {
    let at = |p: Option<MlagPlace>| match p {
        None => Value::Null,
        Some(MlagPlace::Bond(i)) => json!({"bond": i}),
        Some(MlagPlace::Port) => json!("port"),
        Some(MlagPlace::Router) => json!("router"),
    };
    all_hosts(m).into_iter().map(|(vlan, a, here, there)| json!({"vlan": vlan, "mac": show_mac(&a), "here": at(here), "peer": at(there)})).collect()
}

fn counters(m: &Manager) -> Vec<(&'static str, &'static str, u64)> {
    let s = &m.engine.stats;
    vec![
        ("Sessions", "sessions", s.sessions as u64),
        ("Sessions lost", "sessionsLost", s.losses as u64),
        ("Role changes", "roleChanges", s.role_changes as u64),
        ("Messages received", "messagesReceived", s.received),
        ("Messages of unknown kind", "messagesUnknown", s.unknown),
        ("Refused routers", "refused", s.refused),
        ("Hosts sent", "hostsSent", s.hosts_sent),
        ("Hosts received", "hostsReceived", s.hosts_received),
        ("Neighbors sent", "neighborsSent", s.neighbors_sent),
        ("Neighbors received", "neighborsReceived", s.neighbors_received),
        ("Multicast entries sent", "entriesSent", s.entries_sent),
        ("Multicast entries received", "entriesReceived", s.entries_received),
        ("Backup messages sent", "backupSent", s.backup_sent),
        ("Backup messages received", "backupReceived", s.backup_received),
    ]
}

fn statistics(m: &Manager) -> String {
    let mut o = String::new();
    counters(m).iter().for_each(|(k, _, n)| putln!(o, "{k:<28}{n:>12}"));
    o
}
fn statistics_json(m: &Manager) -> Value {
    counters(m).into_iter().map(|(_, k, n)| (k.to_string(), json!(n))).collect::<serde_json::Map<_, _>>().into()
}
