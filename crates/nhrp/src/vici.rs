//! The protocol of strongSwan's control socket (VICI), as far as it is needed here.

use crate::engine::Sa;
use proto_rt::wire::{Parse, Rd, Wr};
use std::net::IpAddr;

const COMMAND: u8 = 0;
const RESPONSE: u8 = 1;
const COMMAND_UNKNOWN: u8 = 2;
const REGISTER: u8 = 3;
const EVENT_UNKNOWN: u8 = 6;
const EVENT: u8 = 7;
const LIMIT: usize = 512 * 1024;

fn message(kind: u8, name: &str, f: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    let mut o = vec![0; 4];
    o.p8(kind).p8(name.len() as u8).bytes(name.as_bytes());
    f(&mut o);
    let n = (o.len() - 4) as u32;
    o[..4].copy_from_slice(&n.to_be_bytes());
    o
}

pub fn request(name: &str, values: &[(&str, &str)]) -> Vec<u8> {
    message(COMMAND, name, |o| {
        for (k, v) in values {
            o.p8(3).p8(k.len() as u8).bytes(k.as_bytes()).p16(v.len() as u16).bytes(v.as_bytes());
        }
    })
}

/// What to say first.
pub fn greeting() -> Vec<u8> {
    let events = ["child-state-installed", "child-state-rekeyed", "child-state-destroying", "list-sa"];
    let mut o: Vec<u8> = events.iter().flat_map(|e| message(REGISTER, e, |_| ())).collect();
    o.extend(request("list-sas", &[]));
    o
}

pub fn initiate(profile: &str, local: IpAddr, remote: IpAddr, prio: bool) -> Vec<u8> {
    let (l, r) = (local.to_string(), remote.to_string());
    let limits = if prio { "0" } else { "1" };
    request("initiate", &[("child", profile), ("timeout", "-1"), ("async", "1"), ("init-limits", limits), ("my-host", &l), ("other-host", &r)])
}

#[derive(Debug, PartialEq, Eq)]
pub enum Event {
    Up(Sa),
    Down(u32),
    /// Something has failed over there.
    Problem(String),
}

/// Takes the messages out of a stream.
#[derive(Default)]
pub struct Reader(pub Vec<u8>);

impl Reader {
    /// `None`: this is not VICI.
    pub fn feed(&mut self, b: &[u8]) -> Option<Vec<Event>> {
        self.0.extend_from_slice(b);
        let mut out = vec![];
        let mut at = 0;
        while let Ok(n) = Rd(&self.0[at..]).u32() {
            let n = n as usize;
            if n > LIMIT {
                return None;
            }
            let Some(m) = self.0.get(at + 4..at + 4 + n) else { break };
            parse(m, &mut out).ok()?;
            at += 4 + n;
        }
        self.0.drain(..at);
        Some(out)
    }
}

fn parse(m: &[u8], out: &mut Vec<Event>) -> Parse<()> {
    let mut r = Rd(m);
    match r.u8()? {
        EVENT => {
            let n = r.u8()? as usize;
            match r.take(n)? {
                b"list-sa" => sas(r, None, out)?,
                b"child-state-installed" | b"child-state-rekeyed" => sas(r, Some(true), out)?,
                b"child-state-destroying" => sas(r, Some(false), out)?,
                _ => {}
            }
        }
        RESPONSE => walk(r, |_, k, v| {
            if let (b"errmsg", Some(v)) = (k, v) {
                out.push(Event::Problem(text(v)));
            }
        })?,
        COMMAND_UNKNOWN | EVENT_UNKNOWN => out.push(Event::Problem("strongSwan does not support mandatory events (unpatched?)".into())),
        _ => {}
    }
    Ok(())
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

/// Calls `f` with the depth, name and value of all values; with an empty name and no
/// value at the end of a section.
fn walk<'a>(mut r: Rd<'a>, mut f: impl FnMut(usize, &'a [u8], Option<&'a [u8]>)) -> Parse<()> {
    let mut depth = 0;
    while !r.is_empty() {
        let kind = r.u8()?;
        let mut key = || {
            let n = r.u8()? as usize;
            r.take(n)
        };
        match kind {
            1 => {
                key()?;
                depth += 1;
            }
            2 => {
                f(depth, b"", None);
                depth = depth.saturating_sub(1);
            }
            3 => {
                let k = key()?;
                let n = r.u16()? as usize;
                f(depth, k, Some(r.take(n)?));
            }
            4 => drop(key()?),
            5 => {
                let n = r.u16()? as usize;
                r.take(n)?;
            }
            _ => {}
        }
    }
    Ok(())
}

/// A message holds IKE SAs with their values, and in those `child-sas` with a section
/// for each child. `up`: what the event says; otherwise the state of the child counts.
fn sas(r: Rd, up: Option<bool>, out: &mut Vec<Event>) -> Parse<()> {
    let mut ike = Sa::default();
    let mut children: Vec<(u32, bool)> = vec![];
    let (mut id, mut installed) = (0, false);
    walk(r, |depth, k, v| match (depth, k, v) {
        (1, _, Some(v)) => match k {
            b"uniqueid" => ike.ike = text(v).parse().unwrap_or(0),
            b"local-host" => ike.local = text(v).parse().ok(),
            b"remote-host" => ike.remote = text(v).parse().ok(),
            b"remote-id" => ike.id = text(v),
            b"local-cert-data" => ike.local_cert = v.to_vec(),
            b"remote-cert-data" => ike.cert = v.to_vec(),
            _ => {}
        },
        (3, b"uniqueid", Some(v)) => id = text(v).parse().unwrap_or(0),
        (3, b"state", Some(v)) => installed = matches!(v, b"INSTALLED" | b"REKEYED"),
        (3, _, None) => {
            children.push((id, up.unwrap_or(installed)));
            (id, installed) = (0, false);
        }
        (1, _, None) => {
            let ike = std::mem::take(&mut ike);
            for (child, up) in children.drain(..) {
                out.push(if up { Event::Up(Sa { child, ..ike.clone() }) } else { Event::Down(child) });
            }
        }
        _ => {}
    })
}

/// For tests: an event as strongSwan would send it.
pub fn sample_event(name: &str, local: &str, remote: &str, ids: (u32, u32), state: &str) -> Vec<u8> {
    message(EVENT, name, |o| {
        let start = |o: &mut Vec<u8>, n: &str| {
            o.p8(1).p8(n.len() as u8).bytes(n.as_bytes());
        };
        let kv = |o: &mut Vec<u8>, k: &str, v: &str| {
            o.p8(3).p8(k.len() as u8).bytes(k.as_bytes()).p16(v.len() as u16).bytes(v.as_bytes());
        };
        start(o, "dmvpn");
        kv(o, "uniqueid", &ids.0.to_string());
        kv(o, "local-host", local);
        kv(o, "remote-host", remote);
        kv(o, "remote-id", &format!("CN={remote}"));
        kv(o, "remote-cert-data", "cert");
        o.p8(4).p8(1).bytes(b"l").p8(5).p16(1).bytes(b"x").p8(6);
        start(o, "child-sas");
        start(o, "dmvpn-1");
        kv(o, "uniqueid", &ids.1.to_string());
        kv(o, "state", state);
        o.p8(2).p8(2).p8(2);
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests() {
        let b = initiate("dmvpn", "192.0.2.1".parse().unwrap(), "192.0.2.2".parse().unwrap(), true);
        assert_eq!(b[..4], ((b.len() - 4) as u32).to_be_bytes());
        assert!(b[4..].starts_with(b"\0\x08initiate\x03\x05child\0\x05dmvpn\x03\x07timeout\0\x02-1"));
        assert!(b.ends_with(b"\x03\x0aother-host\0\x09192.0.2.2"));
        assert!(greeting().ends_with(b"\0\0\0\x0a\0\x08list-sas"));
    }

    #[test]
    fn events() {
        let mut b = sample_event("list-sa", "192.0.2.1", "192.0.2.2", (5, 7), "INSTALLED");
        b.extend(sample_event("list-sa", "192.0.2.1", "192.0.2.3", (6, 8), "DELETED"));
        b.extend(sample_event("child-state-destroying", "192.0.2.1", "192.0.2.3", (6, 9), "INSTALLED"));
        b.extend(message(RESPONSE, "", |o| {
            o.truncate(5);
            o.p8(3).p8(6).bytes(b"errmsg").p16(2).bytes(b"no");
        }));
        b.extend([0, 0, 0, 1, EVENT_UNKNOWN]);
        // In any pieces.
        for n in [1, 7, 4096] {
            let mut r = Reader::default();
            let all: Vec<Event> = b.chunks(n).flat_map(|c| r.feed(c).unwrap()).collect();
            assert_eq!(all.len(), 5);
            let Event::Up(sa) = &all[0] else { panic!("{all:?}") };
            assert_eq!((sa.ike, sa.child, sa.remote, &sa.id[..], &sa.cert[..]), (5, 7, "192.0.2.2".parse().ok(), "CN=192.0.2.2", &b"cert"[..]));
            assert_eq!(all[1..4], [Event::Down(8), Event::Down(9), Event::Problem("no".into())]);
        }
        assert!(Reader::default().feed(&[0xff; 9]).is_none());
        for n in 6..60 {
            let mut m = sample_event("list-sa", "192.0.2.1", "192.0.2.2", (5, 7), "INSTALLED")[..n].to_vec();
            let len = (m.len() - 4) as u32;
            m[..4].copy_from_slice(&len.to_be_bytes());
            Reader::default().feed(&m);
        }
    }
}
