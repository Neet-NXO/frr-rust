//! What the two routers say to each other.
//!
//! Both start with a [`Hello`] of fixed size. Its layout stays the same in all versions, so
//! that routers with different ones can at least tell. It is used in three ways:
//!
//! | way | purpose |
//! |---|---|
//! | UDP to all on the peer link | to find each other, unless an address is configured |
//! | UDP to the backup address | to tell a dead router from a broken link |
//! | TCP on the peer link | to begin a session; [`Message`]s follow |
//!
//! A message has its length (4 bytes, of what follows), a kind (1 byte) and a body encoded by
//! postcard. Kinds that are not known are skipped, so that a minor version can add some.
//! With a password all ends in a digest: HMAC-SHA256 with a key made from it, which also
//! covers the direction and the number of the message.

use proto_rt::auth::{equal, Algo};
use proto_rt::wire::{Malformed, Parse, Rd, Wr};
use mlag_api::{Entry, EntryKey, Role};
use rib_api::{Mac, MlagNews};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

/// TCP for sessions, and UDP to find each other.
pub const PORT: u16 = 5347;
/// UDP over the backup address.
pub const BACKUP_PORT: u16 = 5348;
/// Of the transient, link-local groups: the letters MLAG.
pub const GROUP6: std::net::Ipv6Addr = std::net::Ipv6Addr::new(0xff12, 0, 0, 0, 0, 0, 0x4d4c, 0x4147);
/// All hosts on the link.
pub const GROUP4: std::net::Ipv4Addr = std::net::Ipv4Addr::new(224, 0, 0, 1);

const MAGIC: &[u8; 4] = b"MLAG";
/// Routers with different major versions do not understand each other.
pub const MAJOR: u8 = 1;
pub const MINOR: u8 = 0;
const SIGNED: u8 = 1;
const DIGEST: usize = 32;
pub const HELLO: usize = 64 + DIGEST;
/// No message is longer.
pub const MAX: usize = 1 << 20;
/// Hosts or entries in one message.
pub const BATCH: usize = 500;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Way {
    Session = 1,
    Discovery = 2,
    Backup = 3,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hello {
    pub way: Way,
    pub major: u8,
    /// Address of the router's end of the peer link.
    pub id: Mac,
    pub system: Mac,
    pub priority: u16,
    /// What it is already.
    pub role: Role,
    /// Another one for each run of the process.
    pub instance: u64,
    /// Another one for each session.
    pub nonce: [u8; 16],
    /// On the way to the backup address: a counter, and what was last heard from the other
    /// one, to show that this is new.
    pub seq: u32,
    pub echo: (u64, u32),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    NotOurs,
    /// Wrong password, or only one of the two has one. Somebody is there, but this is not to
    /// be relied on.
    Password(Hello),
}

fn hello_key(password: &str) -> Vec<u8> {
    Algo::Sha256.mac(password.as_bytes(), &[b"mlag hello"])
}

impl Hello {
    pub fn encode(&self, password: Option<&str>) -> Vec<u8> {
        let mut b = Vec::with_capacity(HELLO);
        b.bytes(MAGIC).p8(self.major).p8(MINOR).p8(self.way as u8).p8(if password.is_some() { SIGNED } else { 0 });
        let role = match self.role {
            Role::None => 0,
            Role::Primary => 1,
            Role::Secondary => 2,
        };
        b.bytes(&self.id).bytes(&self.system).p16(self.priority).p8(role).p8(0).p64(self.instance).bytes(&self.nonce);
        b.p32(self.seq).p64(self.echo.0).p32(self.echo.1);
        let digest = password.map_or(vec![0; DIGEST], |p| Algo::Sha256.mac(&hello_key(p), &[&b]));
        b.extend(digest);
        b
    }

    /// The major version may be another one than ours.
    pub fn decode(b: &[u8], password: Option<&str>) -> Result<Hello, Refused> {
        if b.len() != HELLO || !b.starts_with(MAGIC) {
            return Err(Refused::NotOurs);
        }
        let (b, digest) = b.split_at(HELLO - DIGEST);
        let signed = b[7] & SIGNED != 0;
        match password {
            Some(p) if signed && equal(digest, &Algo::Sha256.mac(&hello_key(p), &[b])) => {}
            None if !signed => {}
            _ => return Err(Hello::fields(&mut Rd(b)).map_or(Refused::NotOurs, Refused::Password)),
        }
        Hello::fields(&mut Rd(b)).map_err(|_| Refused::NotOurs)
    }

    fn fields(r: &mut Rd) -> Parse<Hello> {
        r.take(4)?;
        let major = r.u8()?;
        r.u8()?;
        let way = match r.u8()? {
            1 => Way::Session,
            2 => Way::Discovery,
            3 => Way::Backup,
            _ => return Err(Malformed),
        };
        r.u8()?;
        let (id, system, priority) = (r.array()?, r.array()?, r.u16()?);
        let role = match r.u8()? {
            1 => Role::Primary,
            2 => Role::Secondary,
            _ => Role::None,
        };
        r.u8()?;
        Ok(Hello { way, major, id, system, priority, role, instance: r.u64()?, nonce: r.array()?, seq: r.u32()?, echo: (r.u64()?, r.u32()?) })
    }
}

/// How a router is configured, as far as the other one has to be the same.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct State {
    pub system: Option<Mac>,
    pub system_priority: u16,
    pub anycast: Option<IpAddr>,
    /// The bridge keeps VLANs apart.
    pub filtering: bool,
    /// Of the peer link.
    pub vlans: Vec<(u16, u16)>,
    pub vnis: Vec<(u16, u32)>,
    /// The bridge has VXLAN devices.
    pub tunnels: bool,
    /// Frames from the other router cannot be kept from its hosts.
    pub no_filter: bool,
    /// Has begun to serve hosts, rather than waiting after its start.
    pub serving: bool,
    /// Milliseconds between signs of life.
    pub interval: u32,
    /// All that it has.
    pub addresses: Vec<IpAddr>,
}

/// A common bond at one of the routers.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct Bond {
    pub id: u16,
    pub name: String,
    pub up: bool,
    /// Counts how often that has changed.
    pub seq: u32,
    pub lacp: bool,
    pub partner: Option<Mac>,
    pub mtu: u32,
    pub vlans: Vec<(u16, u16)>,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum Leaving {
    /// The process starts again, or the kernel goes on alone: nothing changes for hosts.
    Back,
    /// Only the session ends, to elect the primary by priority alone.
    Elect,
    /// Its bonds are down.
    Down,
    /// Its bonds are ordinary ones from now on.
    Removed,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Message {
    Alive,
    State(State),
    /// Always all of them.
    Bonds(Vec<Bond>),
    /// Frames for these bonds, as they were with this `seq`, are no longer sent here.
    Closed(Vec<(u16, u32)>),
    /// At the beginning of a session: frames for these bonds are not sent here already.
    Shut(Vec<u16>),
    Hosts(Vec<MlagNews>),
    /// All hosts have been told.
    Complete,
    /// Entries of PIM, for IPv6 or not. The first ones after a new session, and until
    /// [`Message::Pim`], replace what there was.
    Entries(bool, Vec<(EntryKey, Option<Entry>)>),
    /// Whether PIM runs. If so, all its entries have been told.
    Pim(bool, bool),
    Bye(Leaving),
}

impl Message {
    fn kind(&self) -> u8 {
        match self {
            Message::Alive => 1,
            Message::State(_) => 2,
            Message::Bonds(_) => 3,
            Message::Closed(_) => 4,
            Message::Hosts(_) => 5,
            Message::Complete => 6,
            Message::Entries(..) => 7,
            Message::Pim(..) => 8,
            Message::Bye(_) => 9,
            Message::Shut(_) => 10,
        }
    }
    fn body(&self) -> Vec<u8> {
        let mut o = vec![];
        use rib_api::wire::put;
        match self {
            Message::Alive | Message::Complete => {}
            Message::State(s) => put(s, &mut o),
            Message::Bonds(b) => put(b, &mut o),
            Message::Closed(b) => put(b, &mut o),
            Message::Shut(b) => put(b, &mut o),
            Message::Hosts(h) => put(h, &mut o),
            Message::Entries(v6, e) => put(&(v6, e), &mut o),
            Message::Pim(v6, up) => put(&(v6, up), &mut o),
            Message::Bye(l) => put(l, &mut o),
        }
        o
    }
    /// `Ok(None)`: a kind of a later version.
    fn decode(kind: u8, b: &[u8]) -> Result<Option<Message>, Malformed> {
        use rib_api::wire::get;
        let m = match kind {
            1 => b.is_empty().then_some(Message::Alive),
            2 => get(b).map(Message::State),
            3 => get(b).map(Message::Bonds),
            4 => get(b).map(Message::Closed),
            5 => get(b).map(Message::Hosts),
            6 => b.is_empty().then_some(Message::Complete),
            7 => get(b).map(|(v6, e)| Message::Entries(v6, e)),
            8 => get(b).map(|(v6, up)| Message::Pim(v6, up)),
            9 => get(b).map(Message::Bye),
            10 => get(b).map(Message::Shut),
            _ => return Ok(None),
        };
        m.map(Some).ok_or(Malformed)
    }
}

/// One direction of a session.
pub struct Lane {
    key: Option<Vec<u8>>,
    from_lower: bool,
    /// Messages so far.
    pub(crate) count: u64,
}

/// The lanes for what `ours` sends and receives.
pub fn lanes(password: Option<&str>, ours: &Hello, theirs: &Hello) -> (Lane, Lane) {
    let lower = ours.id < theirs.id;
    let (a, b) = if lower { (ours, theirs) } else { (theirs, ours) };
    let key = password.map(|p| Algo::Sha256.mac(p.as_bytes(), &[b"mlag session", &a.nonce, &b.nonce]));
    (Lane { key: key.clone(), from_lower: lower, count: 0 }, Lane { key, from_lower: !lower, count: 0 })
}

impl Lane {
    fn digest(&mut self, m: &[u8]) -> Option<Vec<u8>> {
        let seq = self.count;
        self.count += 1;
        self.key.as_ref().map(|k| Algo::Sha256.mac(k, &[&[self.from_lower as u8], &seq.to_be_bytes(), m]))
    }

    pub fn put(&mut self, m: &Message, out: &mut Vec<u8>) {
        let body = m.body();
        let at = out.len();
        out.extend([0; 4]);
        out.push(m.kind());
        out.extend(body);
        let digest = self.digest(&out[at + 4..]);
        out.extend(digest.unwrap_or_default());
        let n = (out.len() - at - 4) as u32;
        out[at..at + 4].copy_from_slice(&n.to_be_bytes());
    }

    /// Take the first message off. `Ok(None)`: it is not complete. The inner `None` is one
    /// that we do not know.
    pub fn take(&mut self, b: &mut Vec<u8>) -> Result<Option<Option<Message>>, &'static str> {
        let Some(n) = b.first_chunk::<4>().map(|n| u32::from_be_bytes(*n) as usize) else { return Ok(None) };
        let digest = if self.key.is_some() { DIGEST } else { 0 };
        if n > MAX || n < 1 + digest {
            return Err("a message of a wrong length");
        }
        let Some(m) = b.get(4..4 + n) else { return Ok(None) };
        let (m, theirs) = m.split_at(n - digest);
        if self.digest(m).is_some_and(|d| !equal(&d, theirs)) {
            return Err("a message with a wrong digest");
        }
        let m = Message::decode(m[0], &m[1..]).map_err(|_| "a message that is not understood")?;
        b.drain(..4 + n);
        Ok(Some(m))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rib_api::MlagPlace;

    fn hello(id: u8) -> Hello {
        Hello { way: Way::Session, major: MAJOR, id: [2, 0, 0, 0, 0, id], system: [4; 6], priority: 9, role: Role::Secondary, instance: 7, nonce: [id; 16], seq: 5, echo: (u64::MAX, 6) }
    }

    fn messages() -> Vec<Message> {
        let k = ("red".to_string(), "2001:db8::1".parse().unwrap(), "ff0e::1".parse().unwrap());
        vec![
            Message::Alive,
            Message::State(State { system: Some([2; 6]), anycast: Some("10.0.0.1".parse().unwrap()), vlans: vec![(1, 4094)], vnis: vec![(10, 100)], ..State::default() }),
            Message::Bonds(vec![Bond { id: 1, name: "bond1".into(), up: true, seq: 3, partner: Some([3; 6]), ..Bond::default() }]),
            Message::Closed(vec![(1, 3)]),
            Message::Shut(vec![1, 1023]),
            Message::Hosts(vec![
                MlagNews::Host { vlan: 10, mac: [6; 6], at: Some((MlagPlace::Bond(1), 1)), failed: false },
                MlagNews::Host { vlan: 0, mac: [6; 6], at: Some((MlagPlace::Port, 0)), failed: false },
                MlagNews::Host { vlan: 0, mac: [6; 6], at: Some((MlagPlace::Router, 0)), failed: false },
                MlagNews::Host { vlan: 0, mac: [6; 6], at: None, failed: true },
                MlagNews::Neighbor { vlan: 10, ip: "10.0.0.1".parse().unwrap(), mac: [6; 6], router: true, fresh: true },
                MlagNews::Ask { vlan: 10, ip: "2001:db8::1".parse().unwrap() },
            ]),
            Message::Complete,
            Message::Entries(true, vec![(k, Some(Entry { cost: 5, forwarder: true }))]),
            Message::Pim(false, true),
            Message::Bye(Leaving::Back),
        ]
    }

    /// Routers with different versions of this program understand each other.
    #[test]
    fn messages_stay_as_they_are() {
        let all: Vec<(u8, Vec<u8>)> = messages().iter().map(|m| (m.kind(), m.body())).collect();
        rib_api::wire::golden(concat!(env!("CARGO_MANIFEST_DIR"), "/src/messages.hex"), &all);
        rib_api::wire::golden(concat!(env!("CARGO_MANIFEST_DIR"), "/src/hello.hex"), &[hello(1).encode(None), hello(1).encode(Some("secret"))]);
    }

    #[test]
    fn hellos() {
        let h = hello(1);
        for (p, q, r) in [(None, None, Ok(h)), (Some("a"), Some("a"), Ok(h)), (Some("a"), Some("b"), Err(Refused::Password(h))), (Some("a"), None, Err(Refused::Password(h))), (None, Some("a"), Err(Refused::Password(h)))] {
            let b = h.encode(p);
            assert_eq!((b.len(), Hello::decode(&b, q)), (HELLO, r));
            assert_eq!(Hello::decode(&b[1..], q), Err(Refused::NotOurs));
        }
        for i in 0..HELLO {
            let mut b = h.encode(Some("a"));
            b[i] ^= 0x10;
            assert!(Hello::decode(&b, Some("a")).is_err(), "{i}");
        }
        // The version of another router can be read.
        let new = Hello { major: 9, ..h };
        assert_eq!(Hello::decode(&new.encode(None), None), Ok(new));
    }

    #[test]
    fn sessions() {
        for p in [None, Some("secret")] {
            let ((mut a, _), (_, mut b)) = (lanes(p, &hello(1), &hello(2)), lanes(p, &hello(2), &hello(1)));
            let mut line = vec![];
            messages().iter().for_each(|m| a.put(m, &mut line));
            let all = line.clone();
            // In pieces.
            let (mut buf, mut got) = (vec![], vec![]);
            for x in line {
                buf.push(x);
                got.extend(b.take(&mut buf).unwrap().map(|m| m.unwrap()));
            }
            assert_eq!(got, messages());
            // The same once more, or sent back, does not pass if there is a password.
            for lane in [&mut b, &mut lanes(p, &hello(1), &hello(2)).1] {
                assert_eq!(lane.take(&mut all.clone()).is_err(), p.is_some());
            }
        }
    }

    #[test]
    fn garbage() {
        let (mut a, _) = lanes(None, &hello(1), &hello(2));
        let mut later = vec![0, 0, 0, 3, 200, 1, 2];
        assert_eq!(a.take(&mut later), Ok(Some(None)));
        assert!(later.is_empty());
        for b in [vec![0, 0, 0, 0], vec![0xff; 9], vec![0, 0x10, 0, 1], vec![0, 0, 0, 2, 1, 0], vec![0, 0, 0, 6, 5, 0xff, 0xff, 0xff, 0xff, 0x0f]] {
            assert!(a.take(&mut b.clone()).is_err(), "{b:?}");
        }
        // Whatever is changed: no panic, and no more memory than there is input.
        for m in messages() {
            let mut b = vec![];
            a.put(&m, &mut b);
            for i in 4..b.len() {
                for x in [0, 1, 0x7f, 0x80, 0xff] {
                    let mut c = b.clone();
                    c[i] = x;
                    let _ = a.take(&mut c);
                }
            }
        }
    }
}
