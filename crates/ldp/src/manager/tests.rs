//! The records of a hand-over.

use super::*;
use crate::bindings::Binding;
use crate::sim;
use handover::{pair, Record};
use rib_api::{RibClosed, RouteBatch};
use serde::de::{DeserializeOwned, MapAccess, SeqAccess, Visitor};
use serde::Deserializer;
use std::fmt::Write as _;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;

struct Rib;
impl RibClient for Rib {
    fn submit(&self, _: RouteBatch) -> Result<(), RibClosed> {
        Ok(())
    }
    fn subscribe(&self, _: rib_api::Subscription) -> Result<(), RibClosed> {
        Ok(())
    }
    fn track_nexthop(&self, _: VrfId, _: IpAddr) -> Result<(), RibClosed> {
        Ok(())
    }
    fn untrack_nexthop(&self, _: VrfId, _: IpAddr) -> Result<(), RibClosed> {
        Ok(())
    }
    fn flush(&self, _: Option<VrfId>) -> Result<(), RibClosed> {
        Ok(())
    }
}

fn manager() -> Manager {
    Manager::with(Arc::new(Rib), Arc::default(), true)
}

/// Something of everything.
fn everything() -> Manager {
    let mut m = manager();
    m.ldp = sim::everything();
    (m.conf, m.filters) = (m.ldp.conf.clone(), m.ldp.filters.clone());
    m.keys = m.ldp.passwords();
    for v6 in [false, true] {
        // There may be no IPv6 here.
        if let (Ok(udp), Ok(tcp)) = (Sock::udp(v6), Sock::tcp(v6)) {
            let tokens = [m.token(Token::Hello(v6)), m.token(Token::Listen(v6))];
            m.families[v6 as usize] = Some(Family { udp, tcp, tokens, joined: [1, 2].into() });
        }
    }
    let conns: Vec<Conn> = m.ldp.conns().copied().collect();
    conns.iter().for_each(|c| m.add(*c, Sock::tcp(false).unwrap(), false));
    m.streams.get_mut(&conns[0]).unwrap().backlog = vec![1, 2, 3];
    m.add(1000, Sock::tcp(false).unwrap(), true);
    m.add(1001, Sock::tcp(false).unwrap(), false);
    m.streams.get_mut(&1001).unwrap().closing = true;
    m
}

/// All that a manager writes down, record by record as it is sent.
fn written(m: &Manager) -> Vec<Vec<u8>> {
    let (a, mut b) = UnixStream::pair().unwrap();
    let mut all = vec![];
    std::thread::scope(|s| {
        s.spawn(|| b.read_to_end(&mut all).unwrap());
        let mut to = handover::Out::new(a, 1).unwrap();
        m.write_down(&mut to).unwrap();
        to.finish().unwrap();
    });
    let mut records = vec![];
    while !all.is_empty() {
        let n = u32::from_le_bytes(all[..4].try_into().unwrap()) as usize;
        let rest = all.split_off(4 + n);
        records.push(std::mem::replace(&mut all, rest));
    }
    records
}

/// Let a new one read what `write` writes.
fn hand_over(to: &mut Manager, write: impl FnOnce(&mut handover::Out) + Send) -> io::Result<()> {
    let (mut out, input) = pair(1).unwrap();
    std::thread::scope(|s| {
        s.spawn(move || {
            write(&mut out);
            let _ = out.finish();
        });
        to.take_over(&mut input().unwrap(), Instant::now())
    })
}

#[test]
fn a_successor_has_everything() {
    let old = everything();
    let mut new = manager();
    (new.conf, new.filters) = (old.conf.clone(), old.filters.clone());
    (new.ldp.ifaces, new.ldp.auto_id) = (old.ldp.ifaces.clone(), old.ldp.auto_id);
    let records = written(&old);
    hand_over(&mut new, |o| records_of(&old, o)).unwrap();
    assert_eq!(written(&new), records);
    assert_eq!((&new.keys, new.keys.len()), (&old.keys, 2));
    assert!(new.timers.iter().map(|t| *t.0).eq([Timer::Linger(1001)]));
    // One for each socket, which each finds its way with.
    let mut w = vec![];
    new.watches(&mut w);
    assert_eq!(new.tokens.len(), old.tokens.len());
    assert!(w.iter().all(|w| new.tokens.contains_key(&w.token)));
    new.hub.adopt(&new.ldp);
    assert_eq!(new.hub.wanted(), *old.ldp.remote.wanted());
}

fn records_of(m: &Manager, to: &mut handover::Out) {
    m.write_down(to).unwrap();
}

/// Then the old one goes on.
#[test]
fn what_cannot_be_taken_over() {
    let old = &everything();
    let fails = |write: &(dyn Fn(&mut handover::Out) + std::marker::Sync)| hand_over(&mut manager(), write).unwrap_err().to_string();
    assert!(fails(&|o| o.put("since", &Since(Instant::now())).unwrap()).contains("the state of LDP is missing"));
    assert!(fails(&|o| o.put("ldp", &old.ldp).unwrap()).contains("connection"));
    assert!(fails(&|o| { records_of(old, o); o.put("news", &1).unwrap() }).contains("unknown record 'news'"));
    let more = |o: &mut handover::Out| { records_of(old, o); o.put("?news", &1).unwrap() };
    hand_over(&mut manager(), more).unwrap();
}

/// The other side gets the last message and the end, although it has still sent something.
#[test]
fn a_goodbye() {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mut peer = std::net::TcpStream::connect(l.local_addr().unwrap()).unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let sock = l.accept().unwrap().0;
    sock.set_nonblocking(true).unwrap();
    let (mut m, now) = (manager(), Instant::now());
    m.add(1, Sock::from_fd(sock.into(), false, 0), false);
    m.one(Out::Send { conn: 1, data: b"bye".into() }, now);
    peer.write_all(b"before").unwrap();
    std::thread::sleep(Duration::from_millis(20));
    m.one(Out::Close(1), now);
    let mut b = [0; 9];
    assert_eq!(peer.read(&mut b).unwrap(), 3);
    peer.write_all(b"after").unwrap();
    assert_eq!(peer.read(&mut b).unwrap(), 0);
    m.stream_ready(1, now);
    assert_eq!(m.streams.len(), 1);
    drop(peer);
    std::thread::sleep(Duration::from_millis(20));
    m.stream_ready(1, now);
    assert!(m.streams.is_empty() && m.timers.iter().next().is_none());
}

/// Whatever it is.
#[derive(Debug, PartialEq)]
enum Any {
    Map(Vec<(Any, Any)>),
    List(Vec<Any>),
    Other(String),
}
impl<'a> Deserialize<'a> for Any {
    fn deserialize<D: Deserializer<'a>>(d: D) -> Result<Any, D::Error> {
        struct V;
        fn other<E>(v: impl std::fmt::Debug) -> Result<Any, E> {
            Ok(Any::Other(format!("{v:?}")))
        }
        impl<'a> Visitor<'a> for V {
            type Value = Any;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("anything")
            }
            fn visit_unit<E>(self) -> Result<Any, E> {
                other(())
            }
            fn visit_bool<E>(self, v: bool) -> Result<Any, E> {
                other(v)
            }
            fn visit_u64<E>(self, v: u64) -> Result<Any, E> {
                other(v)
            }
            fn visit_i64<E>(self, v: i64) -> Result<Any, E> {
                other(v)
            }
            fn visit_str<E>(self, v: &str) -> Result<Any, E> {
                other(v)
            }
            fn visit_bytes<E>(self, v: &[u8]) -> Result<Any, E> {
                other(v)
            }
            fn visit_seq<A: SeqAccess<'a>>(self, mut a: A) -> Result<Any, A::Error> {
                std::iter::from_fn(|| a.next_element().transpose()).collect::<Result<_, _>>().map(Any::List)
            }
            fn visit_map<A: MapAccess<'a>>(self, mut a: A) -> Result<Any, A::Error> {
                std::iter::from_fn(|| a.next_entry().transpose()).collect::<Result<_, _>>().map(Any::Map)
            }
        }
        d.deserialize_any(V)
    }
}

/// Is all of `a` in `b`, apart from what is new there?
fn within(a: &Any, b: &Any) -> bool {
    match (a, b) {
        (Any::Map(a), Any::Map(b)) => a.iter().all(|(k, v)| b.iter().any(|(l, w)| k == l && within(v, w))),
        (Any::List(a), Any::List(b)) => a.len() == b.len() && a.iter().zip(b).all(|(a, b)| within(a, b)),
        _ => a == b,
    }
}

/// A `T` loses nothing of what a record says.
fn keeps<T: Serialize + DeserializeOwned>(r: &Record) {
    let (mut out, input) = pair(1).unwrap();
    std::thread::scope(|s| {
        s.spawn(move || {
            out.put(r.kind(), &r.get::<T>().unwrap()).unwrap();
            out.finish().unwrap();
        });
        let again = input().unwrap().next().unwrap().unwrap();
        let (a, b): (Any, Any) = (r.get().unwrap(), again.get().unwrap());
        assert!(within(&a, &b), "{a:?}\n{b:?}");
    });
}

/// Here is what the first version that could hand over has written, record by record. It has
/// to be understood for as long as [`Protocol::HANDOVER`] allows that version. With GOLDEN=1
/// this writes a new file, which is right only if that begins anew.
#[test]
fn records_of_the_first_version() {
    if std::env::var_os("GOLDEN").is_some() {
        let mut s = String::new();
        for r in written(&everything()) {
            r.iter().for_each(|b| write!(s, "{b:02x}").unwrap());
            s.push('\n');
        }
        std::fs::write(concat!(env!("CARGO_MANIFEST_DIR"), "/src/manager/records.hex"), s).unwrap();
        return;
    }
    let (mut a, b) = UnixStream::pair().unwrap();
    std::thread::scope(|s| {
        s.spawn(move || {
            for l in include_str!("records.hex").lines() {
                let mut r: Vec<u8> = (0..l.len()).step_by(2).map(|i| u8::from_str_radix(&l[i..i + 2], 16).unwrap()).collect();
                // The number of descriptors, which are not in the file.
                r[4] = 0;
                a.write_all(&r).unwrap();
            }
        });
        let mut all = handover::In::new(b).unwrap();
        let mut kinds = BTreeSet::new();
        while let Some(r) = all.next().unwrap() {
            match r.kind() {
                "since" => keeps::<Since>(&r),
                "ldp" => keeps::<Ldp>(&r),
                "label" => keeps::<(Prefix, Binding)>(&r),
                "family" => keeps::<FamilyRecord>(&r),
                "stream" => keeps::<StreamRecord>(&r),
                k => panic!("{k}"),
            }
            kinds.insert(r.kind().to_string());
        }
        assert_eq!(kinds.len(), 5);
    });
}
