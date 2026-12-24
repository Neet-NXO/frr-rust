//! The daemon that looks after a pair of routers with common links (MLAG). It is not a
//! part of FRR, nor of this program: with FRR it is Cumulus' `clagd`. It watches the
//! other router and passes messages between the two. We speak to it as FRR's zebra does,
//! through the same socket with the same messages (`mlag.proto`), each with its length
//! in 4 bytes before it.

use crate::engine::{Pair, Role};
use prost::Message;
use std::collections::BTreeMap;
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::{Duration, Instant};

pub const SOCKET: &str = "/var/run/clag-zebra.socket";
const RETRY: Duration = Duration::from_secs(10);
/// Messages have a few names and numbers. FRR has room for 32 kB.
const MAX: usize = 1 << 16;
/// A daemon that takes nothing for so long is gone.
const MAX_UNSENT: usize = 16 << 20;

#[derive(Clone, PartialEq, Message)]
pub struct Header {
    #[prost(enumeration = "Kind", tag = "1")]
    pub kind: i32,
    #[prost(uint32, tag = "2")]
    pub len: u32,
    #[prost(bytes = "vec", tag = "3")]
    pub data: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum Kind {
    None = 0,
    Register = 1,
    Deregister = 2,
    Status = 3,
    MrouteAdd = 4,
    MrouteDel = 5,
    Dump = 6,
    MrouteAddBulk = 7,
    MrouteDelBulk = 8,
    PimCfgDump = 10,
    Vxlan = 11,
    PeerFrr = 12,
}

#[derive(Clone, PartialEq, Message)]
pub struct Status {
    #[prost(string, tag = "1")]
    pub peerlink: String,
    /// 1: primary, 2: secondary
    #[prost(int32, tag = "2")]
    pub role: i32,
    /// 1: the other router is there
    #[prost(int32, tag = "3")]
    pub peer: i32,
}

#[derive(Clone, PartialEq, Message)]
pub struct Vxlan {
    #[prost(uint32, tag = "1")]
    pub anycast: u32,
    #[prost(uint32, tag = "2")]
    pub local: u32,
}

#[derive(Clone, PartialEq, Message)]
pub struct PeerFrr {
    /// 1: down, 2: up
    #[prost(int32, tag = "1")]
    pub state: i32,
}

#[derive(Clone, PartialEq, Message)]
pub struct MrouteAdd {
    #[prost(string, tag = "1")]
    pub vrf: String,
    #[prost(uint32, tag = "2")]
    pub source: u32,
    #[prost(uint32, tag = "3")]
    pub group: u32,
    #[prost(uint32, tag = "4")]
    pub cost: u32,
    /// 1: a shared link, 2: a VXLAN tunnel. FRR always says 2.
    #[prost(uint32, tag = "5")]
    pub owner: u32,
    #[prost(bool, tag = "6")]
    pub dr: bool,
    /// Forwarder, in spite of its name in FRR.
    #[prost(bool, tag = "7")]
    pub df: bool,
    #[prost(uint32, tag = "8")]
    pub vrf_id: u32,
    #[prost(string, tag = "9")]
    pub interface: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct MrouteDel {
    #[prost(string, tag = "1")]
    pub vrf: String,
    #[prost(uint32, tag = "2")]
    pub source: u32,
    #[prost(uint32, tag = "3")]
    pub group: u32,
    #[prost(uint32, tag = "4")]
    pub owner: u32,
    #[prost(uint32, tag = "5")]
    pub vrf_id: u32,
    #[prost(string, tag = "6")]
    pub interface: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct AddBulk {
    #[prost(message, repeated, tag = "1")]
    pub list: Vec<MrouteAdd>,
}
#[derive(Clone, PartialEq, Message)]
pub struct DelBulk {
    #[prost(message, repeated, tag = "1")]
    pub list: Vec<MrouteDel>,
}

const VXLAN_OWNER: u32 = 2;

/// Messages with their length, as they go through the socket.
pub fn frame(kind: Kind, data: Vec<u8>) -> Vec<u8> {
    let h = Header { kind: kind as i32, len: 0, data }.encode_to_vec();
    [&(h.len() as u32).to_be_bytes(), &h[..]].concat()
}

/// Take the first message off. `Ok(None)`: it is not complete.
pub fn unframe(b: &mut Vec<u8>) -> Result<Option<Header>, String> {
    let Some(n) = b.first_chunk::<4>().map(|n| u32::from_be_bytes(*n) as usize) else { return Ok(None) };
    if n > MAX {
        return Err(format!("a message of {n} bytes"));
    }
    let Some(m) = b.get(4..4 + n) else { return Ok(None) };
    let h = Header::decode(m).map_err(|e| e.to_string())?;
    b.drain(..4 + n);
    Ok(Some(h))
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub conn_downs: u32,
    pub peer_downs: u32,
    pub peer_frr_downs: u32,
    pub add_rx: u32,
    pub add_tx: u32,
    pub del_rx: u32,
    pub del_tx: u32,
    pub status: u32,
    pub peer_frr: u32,
    pub vxlan: u32,
}

/// VRF, source (unspecified for all) and group.
pub type EntryKey = (String, IpAddr, IpAddr);

struct Conn {
    token: u64,
    sock: UnixStream,
    input: Vec<u8>,
    unsent: Vec<u8>,
}

/// The connection, and what has come through it.
pub struct Daemon {
    path: PathBuf,
    conn: Option<Conn>,
    /// Somebody has a use for it.
    wanted: bool,
    retry_at: Option<Instant>,
    pub peer_frr: bool,
    /// None until the daemon has sent its status.
    status: Option<Status>,
    pub vxlan: Vxlan,
    pub peers: BTreeMap<EntryKey, u32>,
    pub stats: Stats,
    /// Entries of the other router that are new, others or gone.
    changed: Vec<(EntryKey, Option<u32>)>,
}

fn ip(a: u32) -> IpAddr {
    Ipv4Addr::from(a).into()
}
fn number(a: IpAddr) -> u32 {
    match a {
        IpAddr::V4(a) => a.into(),
        IpAddr::V6(_) => 0,
    }
}

impl Daemon {
    pub fn new(path: PathBuf) -> Daemon {
        Daemon {
            path, conn: None, wanted: false, retry_at: None, peer_frr: false, status: None, vxlan: Vxlan::default(),
            peers: BTreeMap::new(), stats: Stats::default(), changed: vec![],
        }
    }

    pub fn connected(&self) -> bool {
        self.conn.is_some()
    }
    /// What the engines need to know. None without a daemon that has told its status.
    pub fn pair(&self) -> Option<Pair> {
        let s = self.status.as_ref()?;
        Some(Pair {
            role: self.role(),
            peer: s.peer == 1,
            peer_frr: self.peer_frr,
            peerlink: s.peerlink.clone(),
            local: Some(ip(self.vxlan.local)).filter(|a| !a.is_unspecified()),
        })
    }
    pub fn role(&self) -> Role {
        match self.status.as_ref().map(|s| s.role) {
            Some(1) => Role::Primary,
            Some(2) => Role::Secondary,
            _ => Role::None,
        }
    }
    pub fn anycast(&self) -> IpAddr {
        ip(self.vxlan.anycast)
    }

    /// Whether somebody has a use for the daemon. True if there is a connection now, or
    /// none any more.
    pub fn want(&mut self, on: bool, token: impl FnOnce() -> u64, now: Instant) -> bool {
        if on == self.wanted {
            return false;
        }
        self.wanted = on;
        if on {
            return self.connect(token, now);
        }
        self.retry_at = None;
        self.write(frame(Kind::Deregister, vec![]));
        self.flush();
        self.close(None)
    }

    fn connect(&mut self, token: impl FnOnce() -> u64, now: Instant) -> bool {
        if module_api::context::is_dry_run() {
            return false;
        }
        let s = UnixStream::connect(&self.path).and_then(|s| s.set_nonblocking(true).map(|_| s));
        let Ok(sock) = s else {
            self.retry_at = Some(now + RETRY);
            return false;
        };
        self.retry_at = None;
        self.conn = Some(Conn { token: token(), sock, input: vec![], unsent: vec![] });
        self.write(frame(Kind::Register, vec![]));
        true
    }

    /// Forget all that the daemon has said. True if there was a connection.
    fn close(&mut self, retry: Option<Instant>) -> bool {
        self.retry_at = retry;
        if self.conn.take().is_none() {
            return false;
        }
        self.stats.conn_downs += u32::from(retry.is_some());
        self.stats.peer_downs += u32::from(self.status.as_ref().is_some_and(|s| s.peer == 1));
        self.stats.peer_frr_downs += u32::from(self.peer_frr);
        (self.status, self.vxlan, self.peer_frr) = (None, Vxlan::default(), false);
        let gone = std::mem::take(&mut self.peers);
        self.changed.extend(gone.into_keys().map(|k| (k, None)));
        true
    }

    pub fn deadline(&self) -> Option<Instant> {
        self.retry_at
    }
    /// True if there is a connection now.
    pub fn tick(&mut self, token: impl FnOnce() -> u64, now: Instant) -> bool {
        self.retry_at.is_some_and(|t| t <= now) && self.connect(token, now)
    }

    /// Descriptor, token, and whether there is something to write.
    pub fn watch(&self) -> Option<(i32, u64, bool)> {
        self.conn.as_ref().map(|c| (c.sock.as_raw_fd(), c.token, !c.unsent.is_empty()))
    }

    fn write(&mut self, b: Vec<u8>) {
        if let Some(c) = &mut self.conn {
            c.unsent.extend(b);
        }
    }
    /// Errors show when reading.
    fn flush(&mut self) {
        while let Some(c) = self.conn.as_mut().filter(|c| !c.unsent.is_empty()) {
            match c.sock.write(&c.unsent) {
                Ok(n) if n > 0 => drop(c.unsent.drain(..n)),
                _ => return,
            }
        }
    }

    /// The socket has something for us, or takes more. `Err`: the connection is lost.
    pub fn ready(&mut self, now: Instant) -> Result<(), String> {
        self.flush();
        let r = self.receive();
        if r.is_err() {
            self.close(Some(now + RETRY));
        }
        r
    }

    fn receive(&mut self) -> Result<(), String> {
        let mut buf = [0; 16384];
        loop {
            let Some(c) = &mut self.conn else { return Ok(()) };
            if c.unsent.len() > MAX_UNSENT {
                return Err("it does not read".into());
            }
            match c.sock.read(&mut buf) {
                Ok(0) => return Err("it has closed the connection".into()),
                Ok(n) => c.input.extend_from_slice(&buf[..n]),
                Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(()),
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.to_string()),
            }
            while let Some(c) = &mut self.conn {
                let Some(h) = unframe(&mut c.input)? else { break };
                self.message(h).map_err(|e| e.to_string())?;
            }
        }
    }

    fn message(&mut self, h: Header) -> Result<(), prost::DecodeError> {
        let d = &h.data[..];
        match h.kind() {
            Kind::Status => {
                let new = Status::decode(d)?;
                self.stats.status += 1;
                let was = self.status.as_ref().is_some_and(|s| s.peer == 1);
                self.stats.peer_downs += u32::from(was && new.peer != 1);
                self.status = Some(new);
            }
            Kind::PeerFrr => {
                let up = PeerFrr::decode(d)?.state == 2;
                self.stats.peer_frr += 1;
                self.stats.peer_frr_downs += u32::from(self.peer_frr && !up);
                self.peer_frr = up;
            }
            Kind::Vxlan => {
                self.vxlan = Vxlan::decode(d)?;
                self.stats.vxlan += 1;
            }
            Kind::MrouteAdd => self.add(MrouteAdd::decode(d)?),
            Kind::MrouteDel => self.del(MrouteDel::decode(d)?),
            Kind::MrouteAddBulk => AddBulk::decode(d)?.list.into_iter().for_each(|m| self.add(m)),
            Kind::MrouteDelBulk => DelBulk::decode(d)?.list.into_iter().for_each(|m| self.del(m)),
            Kind::None | Kind::Register | Kind::Deregister | Kind::Dump | Kind::PimCfgDump => {}
        }
        Ok(())
    }
    fn add(&mut self, m: MrouteAdd) {
        self.stats.add_rx += 1;
        let k = (m.vrf, ip(m.source), ip(m.group));
        if self.peers.insert(k.clone(), m.cost) != Some(m.cost) {
            self.changed.push((k, Some(m.cost)));
        }
    }
    fn del(&mut self, m: MrouteDel) {
        self.stats.del_rx += 1;
        let k = (m.vrf, ip(m.source), ip(m.group));
        if self.peers.remove(&k).is_some() {
            self.changed.push((k, None));
        }
    }
    /// Entries of the other router that are others than the last time.
    pub fn news(&mut self) -> Vec<(EntryKey, Option<u32>)> {
        std::mem::take(&mut self.changed)
    }

    /// Tell the other router about an entry of ours: cost, and whether we forward.
    pub fn send(&mut self, vrf: &str, vrf_id: u32, source: IpAddr, group: IpAddr, entry: Option<(u32, bool)>) {
        if self.conn.is_none() {
            return;
        }
        let (vrf, source, group, owner) = (vrf.to_string(), number(source), number(group), VXLAN_OWNER);
        let b = match entry {
            Some((cost, df)) => {
                self.stats.add_tx += 1;
                frame(Kind::MrouteAdd, MrouteAdd { vrf, source, group, cost, owner, dr: false, df, vrf_id, interface: String::new() }.encode_to_vec())
            }
            None => {
                self.stats.del_tx += 1;
                frame(Kind::MrouteDel, MrouteDel { vrf, source, group, owner, vrf_id, interface: String::new() }.encode_to_vec())
            }
        };
        self.write(b);
    }
    /// Send what has collected.
    pub fn send_all(&mut self) {
        self.flush();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    /// The bytes that FRR's zebra writes, by hand from `mlag.proto`.
    #[test]
    fn on_the_wire() {
        assert_eq!(frame(Kind::Register, vec![]), [0, 0, 0, 2, 8, 1]);
        let m = MrouteAdd { vrf: "default".into(), source: 0, group: 0xef010101, cost: 20, owner: 2, dr: false, df: true, vrf_id: 0, interface: String::new() };
        let mut body = vec![10, 7];
        body.extend(b"default");
        body.extend([24, 0x81, 0x82, 0x84, 0xf8, 0x0e, 32, 20, 40, 2, 56, 1]);
        assert_eq!(m.encode_to_vec(), body);
        let mut all = vec![0, 0, 0, 25, 8, 4, 26, 21];
        all.extend(body);
        assert_eq!(frame(Kind::MrouteAdd, m.encode_to_vec()), all);
        // In pieces, and one after the other.
        let mut b = all[..10].to_vec();
        assert_eq!(unframe(&mut b), Ok(None));
        b.extend(&all[10..]);
        b.extend(&all);
        for left in [all.len(), 0] {
            let h = unframe(&mut b).unwrap().unwrap();
            assert_eq!((h.kind(), MrouteAdd::decode(&h.data[..]).unwrap(), b.len()), (Kind::MrouteAdd, m.clone(), left));
        }
        assert!(unframe(&mut vec![0xff, 0, 0, 0]).is_err() && unframe(&mut vec![0, 0, 0, 1, 0xff]).is_err());
    }

    #[test]
    fn a_daemon_comes_and_goes() {
        let dir = std::env::temp_dir().join(format!("frr-mlag-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("s");
        let _ = std::fs::remove_file(&path);
        let mut d = Daemon::new(path.clone());
        let t = Instant::now();
        // Not there yet: tried again.
        assert!(!d.want(true, || 7, t) && !d.connected() && d.deadline() == Some(t + RETRY));
        let l = UnixListener::bind(&path).unwrap();
        assert!(!d.tick(|| 7, t) && d.tick(|| 7, t + RETRY) && d.watch().unwrap().1 == 7);
        let (mut s, _) = l.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut input = vec![];
        let mut hear = |d: &mut Daemon| {
            d.ready(t).unwrap();
            loop {
                if let Some(h) = unframe(&mut input).unwrap() {
                    return h;
                }
                let mut b = [0; 100];
                let n = s.read(&mut b).unwrap();
                input.extend(&b[..n]);
            }
        };
        assert_eq!(hear(&mut d).kind(), Kind::Register);
        assert_eq!(d.pair(), None);
        let (src, g) = (ip(0), ip(0xef010101));
        d.send("red", 5, src, g, Some((9, false)));
        let h = hear(&mut d);
        assert_eq!(MrouteAdd::decode(&h.data[..]).unwrap(), MrouteAdd { vrf: "red".into(), group: 0xef010101, cost: 9, owner: 2, vrf_id: 5, ..Default::default() });
        d.send("red", 5, src, g, None);
        assert_eq!(hear(&mut d).kind(), Kind::MrouteDel);
        // It tells about the pair and passes on what the other router has.
        let add = |group, cost| MrouteAdd { vrf: "red".into(), group, cost, ..Default::default() };
        let mut say = vec![
            frame(Kind::PeerFrr, PeerFrr { state: 2 }.encode_to_vec()),
            frame(Kind::Vxlan, Vxlan { anycast: 0x24000009, local: 0x1b000007 }.encode_to_vec()),
            frame(Kind::Status, Status { peerlink: "peerlink-3.4094".into(), role: 2, peer: 1 }.encode_to_vec()),
            frame(Kind::MrouteAddBulk, AddBulk { list: vec![add(0xef010101, 5), add(0xef010102, 6)] }.encode_to_vec()),
            frame(Kind::MrouteDel, MrouteDel { vrf: "red".into(), group: 0xef010102, ..Default::default() }.encode_to_vec()),
        ];
        s.write_all(&say.concat()).unwrap();
        d.ready(t).unwrap();
        assert_eq!(d.pair(), Some(Pair { role: Role::Secondary, peer: true, peer_frr: true, peerlink: "peerlink-3.4094".into(), local: Some("27.0.0.7".parse().unwrap()) }));
        let k = |n: u32| ("red".to_string(), src, ip(0xef010100 + n));
        assert_eq!(d.news(), [(k(1), Some(5)), (k(2), Some(6)), (k(2), None)]);
        // It ends: nothing that it said counts any more.
        say.truncate(1);
        drop(s);
        assert!(d.ready(t).is_err() && !d.connected() && d.pair().is_none() && d.deadline() == Some(t + RETRY));
        assert_eq!(d.news(), [(k(1), None)]);
        assert_eq!((d.stats.conn_downs, d.stats.peer_downs, d.stats.peer_frr_downs, d.stats.add_rx, d.stats.del_rx), (1, 1, 1, 2, 1));
        // Nobody has a use for it.
        assert!(d.tick(|| 8, t + RETRY));
        let (mut s, _) = l.accept().unwrap();
        assert!(d.want(false, || 9, t) && d.deadline().is_none() && d.watch().is_none());
        let mut b = vec![];
        s.read_to_end(&mut b).unwrap();
        assert_eq!((unframe(&mut b).unwrap().unwrap().kind(), unframe(&mut b).unwrap().unwrap().kind()), (Kind::Register, Kind::Deregister));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
