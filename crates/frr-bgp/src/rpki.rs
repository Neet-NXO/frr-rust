//! RPKI origin validation: VRP storage (RFC 6811) and an RTR client
//! (RFC 8210, falling back to RFC 6810) over TCP or SSH.

use crate::columns::Column;
use crate::wire::nlri::Prefix;
use crate::wire::Rd;
use module_api::handover;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::process::Stdio;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// The caches of one VRF.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rpki {
    pub vrf: Option<String>,
    pub caches: Vec<Cache>,
    /// Seconds.
    pub polling: u32,
    pub expire: u32,
    pub retry: u32,
}

impl Rpki {
    pub fn new(vrf: Option<String>) -> Rpki {
        Rpki { vrf, caches: vec![], polling: 3600, expire: 7200, retry: 600 }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cache {
    pub host: String,
    pub port: u16,
    pub ssh: Option<Ssh>,
    pub source: Option<IpAddr>,
    /// The lowest one that works is used.
    pub preference: u8,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ssh {
    pub user: String,
    pub key: String,
    pub known_hosts: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Vrp {
    pub prefix: Prefix,
    pub max_len: u8,
    pub asn: u32,
}

/// News from one cache server.
#[derive(Default)]
pub struct Update {
    pub vrf: Option<String>,
    /// Which start of the clients this belongs to.
    pub run: u32,
    pub server: usize,
    pub what: What,
}

#[derive(Default)]
pub enum What {
    /// `until`: when it runs out if there is nothing new.
    Data { reset: bool, add: Vec<Vrp>, del: Vec<Vrp>, until: Option<Instant> },
    /// The connection ended; the data stays valid for a while.
    #[default]
    Lost,
    Expired,
}

#[derive(Default)]
struct Server {
    preference: u8,
    connected: bool,
    data: Option<HashSet<Vrp>>,
    until: Option<Instant>,
}

/// What came from one cache server, for another process: PDUs of the protocol.
#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerState {
    connected: bool,
    #[serde(with = "handover::maybe_time")]
    until: Option<Instant>,
    /// `None`: there is no data.
    pdus: Option<Column>,
}

/// Whether there are data from before already, until when, and from a server that still answered.
pub type Before = Option<(Instant, bool)>;

/// Validated ROA payloads of one VRF.
#[derive(Default)]
pub struct Vrps {
    servers: Vec<Server>,
    /// Preference of the servers in use.
    group: Option<u8>,
    map: HashMap<Prefix, Vec<(u8, u32)>>,
}

pub const NOT_CHECKED: u8 = 0;
pub const VALID: u8 = 1;
pub const NOT_FOUND: u8 = 2;
pub const INVALID: u8 = 3;

impl Vrps {
    pub fn new(c: &Rpki) -> Vrps {
        let servers = c.caches.iter().map(|c| Server { preference: c.preference, ..Default::default() }).collect();
        Vrps { servers, ..Default::default() }
    }

    /// Returns true if the effective set changed.
    pub fn apply(&mut self, server: usize, w: What) -> bool {
        let Some(s) = self.servers.get_mut(server) else { return false };
        let mut changed = false;
        match w {
            What::Data { reset, add, del, until } => {
                s.connected = true;
                s.until = until;
                let new = s.data.is_none();
                let d = s.data.get_or_insert_with(Default::default);
                if reset {
                    let add: HashSet<Vrp> = add.into_iter().collect();
                    changed = new || *d != add;
                    *d = add;
                } else {
                    for x in &del {
                        changed |= d.remove(x);
                    }
                    for x in add {
                        changed |= d.insert(x);
                    }
                }
            }
            What::Lost => s.connected = false,
            What::Expired => s.data = None,
        }
        self.choose(server, changed)
    }

    /// Use the best servers. `changed`: the data of this one have.
    fn choose(&mut self, server: usize, changed: bool) -> bool {
        // Connected ones first, then by preference.
        let rank = |s: &Server| (!s.connected, s.preference);
        let best = self.servers.iter().filter(|s| s.data.is_some()).map(rank).min();
        let was = std::mem::replace(&mut self.group, best.map(|b| b.1));
        if was == self.group && !(changed && self.servers[server].preference == self.group.unwrap_or(0)) {
            return false;
        }
        self.map = HashMap::new();
        let used: Vec<_> = self.servers.iter().filter(|s| Some(s.preference) == self.group).filter_map(|s| s.data.as_ref()).collect();
        for d in &used {
            for v in d.iter() {
                let l = self.map.entry(v.prefix).or_default();
                if used.len() == 1 || !l.contains(&(v.max_len, v.asn)) {
                    l.push((v.max_len, v.asn));
                }
            }
        }
        true
    }

    pub fn export(&self) -> Vec<ServerState> {
        let pdus = |d: &HashSet<Vrp>| {
            let mut d: Vec<&Vrp> = d.iter().collect();
            d.sort_unstable();
            let mut o = Column::default();
            for v in d {
                match v.prefix.addr {
                    IpAddr::V4(a) => {
                        o.put([1, 4, 0, 0, 0, 0, 0, 20, 1, v.prefix.len, v.max_len, 0]);
                        o.put(a.octets());
                    }
                    IpAddr::V6(a) => {
                        o.put([1, 6, 0, 0, 0, 0, 0, 32, 1, v.prefix.len, v.max_len, 0]);
                        o.put(a.octets());
                    }
                }
                o.put(v.asn.to_be_bytes());
            }
            o
        };
        self.servers.iter().map(|s| ServerState { connected: s.connected, until: s.until, pdus: s.data.as_ref().map(pdus) }).collect()
    }

    /// Take over what `export` has written, for the same servers. Returns what their clients
    /// have to know.
    pub fn restore(&mut self, all: Vec<ServerState>) -> Vec<Before> {
        for (s, x) in self.servers.iter_mut().zip(all) {
            (s.connected, s.until) = (x.connected, x.until);
            s.data = x.pdus.map(|Column(b)| {
                let mut r = Rd(&b);
                let mut d = HashSet::new();
                while let Some(v) = vrp(&mut r) {
                    d.insert(v);
                }
                d
            });
        }
        for i in 0..self.servers.len() {
            self.choose(i, true);
        }
        self.servers.iter().map(|s| s.data.as_ref().and(s.until).map(|t| (t, s.connected))).collect()
    }

    /// Is there data of any server?
    pub fn connected(&self) -> bool {
        self.group.is_some()
    }
    pub fn group(&self) -> Option<u8> {
        self.group
    }
    pub fn is_connected(&self, server: usize) -> bool {
        self.servers.get(server).is_some_and(|s| s.connected)
    }

    /// All payloads in use, in order.
    pub fn list(&self) -> Vec<Vrp> {
        let mut v: Vec<Vrp> =
            self.map.iter().flat_map(|(p, l)| l.iter().map(|(m, a)| Vrp { prefix: *p, max_len: *m, asn: *a })).collect();
        v.sort_unstable();
        v
    }

    /// Payloads for a prefix and those around it.
    pub fn covering(&self, p: &Prefix) -> Vec<Vrp> {
        let mut v = vec![];
        for l in 0..=p.len {
            let Some(q) = Prefix::new(p.addr, l) else { continue };
            v.extend(self.map.get(&q).into_iter().flatten().map(|(m, a)| Vrp { prefix: q, max_len: *m, asn: *a }));
        }
        v
    }

    pub fn validate(&self, p: &Prefix, origin: Option<u32>) -> u8 {
        if self.group.is_none() {
            return NOT_CHECKED;
        }
        let mut covered = false;
        for l in 0..=p.len {
            let Some(v) = Prefix::new(p.addr, l).and_then(|q| self.map.get(&q)) else { continue };
            covered = true;
            if v.iter().any(|(m, a)| p.len <= *m && *a != 0 && Some(*a) == origin) {
                return VALID;
            }
        }
        if covered { INVALID } else { NOT_FOUND }
    }
}

/// A prefix PDU that `export` has written.
fn vrp(r: &mut Rd<'_>) -> Option<Vrp> {
    let head = r.take(12)?;
    let addr = match head[1] {
        4 => IpAddr::from(<[u8; 4]>::try_from(r.take(4)?).ok()?),
        6 => IpAddr::from(<[u8; 16]>::try_from(r.take(16)?).ok()?),
        _ => return None,
    };
    Some(Vrp { prefix: Prefix::new(addr, head[9])?, max_len: head[10], asn: r.u32()? })
}

/// Keep the data of one cache server up to date until `emit` returns false.
pub async fn client(conf: Rpki, server: usize, before: Before, mut emit: impl FnMut(What) -> bool) {
    let c = &conf.caches[server];
    let mut version = 1u8;
    // Try again soon, then less often.
    let mut pause = 5;
    let mut expire = before.map(|b| tokio::time::Instant::from_std(b.0));
    let mut answered = before.is_some_and(|b| b.1);
    loop {
        let had = expire;
        match session(&conf, c, &mut version, &mut expire, &mut emit).await {
            Ok(()) => return,
            Err(e) => module_api::warn!("rpki: {}:{}: {e}", c.host, c.port),
        }
        if expire != had || std::mem::take(&mut answered) {
            pause = 5;
            if !emit(What::Lost) {
                return;
            }
        }
        pause = (pause * 2).min(conf.retry.max(1));
        let retry = tokio::time::Instant::now() + Duration::from_secs(pause as u64);
        // Data lives on for a while.
        if let Some(at) = expire.filter(|at| *at <= retry) {
            tokio::time::sleep_until(at).await;
            expire = None;
            if !emit(What::Expired) {
                return;
            }
        }
        tokio::time::sleep_until(retry).await;
    }
}

trait Stream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Stream for T {}

/// A connection, and the `ssh` that carries it. It ends with this.
struct Link {
    s: Box<dyn Stream>,
    _ssh: Option<tokio::process::Child>,
}

async fn connect(conf: &Rpki, c: &Cache) -> std::io::Result<Link> {
    if let Some(ssh) = &c.ssh {
        let mut cmd = match &conf.vrf {
            None => tokio::process::Command::new("ssh"),
            // It cannot bind to a device. So a shell enters the VRF's control group first.
            Some(v) => {
                let mut c = tokio::process::Command::new("sh");
                c.args(["-c", "echo 0 > \"$0\" && exec ssh \"$@\""]).arg(vrf_group(v));
                c
            }
        };
        cmd.args(["-T", "-oBatchMode=yes", "-oStrictHostKeyChecking=yes", "-oConnectTimeout=20"]);
        cmd.args(["-i", &ssh.key, "-p", &c.port.to_string(), "-l", &ssh.user]);
        if let Some(k) = &ssh.known_hosts {
            cmd.arg(format!("-oUserKnownHostsFile={k}"));
        }
        if let Some(a) = &c.source {
            cmd.args(["-b", &a.to_string()]);
        }
        cmd.args(["-s", "--", &c.host, "rpki-rtr"]);
        cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).kill_on_drop(true);
        let mut child = cmd.spawn()?;
        let (i, o) = (child.stdin.take().expect("piped"), child.stdout.take().expect("piped"));
        return Ok(Link { s: Box::new(tokio::io::join(o, i)), _ssh: Some(child) });
    }
    let mut last = std::io::Error::other("unknown host");
    for a in tokio::net::lookup_host((c.host.as_str(), c.port)).await? {
        if c.source.is_some_and(|s| s.is_ipv4() != a.is_ipv4()) {
            continue;
        }
        let r = async {
            let s = if a.is_ipv4() { tokio::net::TcpSocket::new_v4()? } else { tokio::net::TcpSocket::new_v6()? };
            if let Some(v) = &conf.vrf {
                socket2::SockRef::from(&s).bind_device(Some(v.as_bytes()))?;
            }
            if let Some(b) = c.source {
                s.bind(SocketAddr::new(b, 0))?;
            }
            tokio::time::timeout(Duration::from_secs(20), s.connect(a)).await?
        };
        match r.await {
            Ok(s) => return Ok(Link { s: Box::new(s), _ssh: None }),
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// Who writes his number into this file, or 0, is in the VRF from then on.
fn vrf_group(vrf: &str) -> std::path::PathBuf {
    let base = std::path::Path::new("/sys/fs/cgroup");
    let root = if base.join("unified").is_dir() { base.join("unified") } else { base.to_path_buf() };
    root.join("vrf").join(vrf).join("cgroup.procs")
}

/// Runs until an error. `expire`: when the data received so far runs out.
async fn session(
    conf: &Rpki,
    c: &Cache,
    version: &mut u8,
    expire: &mut Option<tokio::time::Instant>,
    emit: &mut impl FnMut(What) -> bool,
) -> std::io::Result<()> {
    let bad = |m: &str| std::io::Error::other(m.to_string());
    let mut l = connect(conf, c).await?;
    let s = &mut l.s;
    s.write_all(&[*version, 2, 0, 0, 0, 0, 0, 8]).await?; // Reset Query
    s.flush().await?;
    let (mut reset, mut add, mut del) = (true, vec![], vec![]);
    let mut refresh = Duration::from_secs(conf.polling.max(1) as u64);
    let mut limit = Duration::from_secs(conf.expire.max(1) as u64);
    let mut sess = 0u16;
    let mut serial = 0u32;
    // After a query, the answer must come soon.
    let mut asked = true;
    loop {
        let mut h = [0u8; 8];
        let wait = if asked { Duration::from_secs(60) } else { refresh };
        match tokio::time::timeout(wait, s.read_exact(&mut h)).await {
            Ok(r) => {
                r?;
            }
            Err(_) if asked => return Err(bad("no answer")),
            Err(_) => {
                query(s, *version, sess, serial).await?;
                asked = true;
                continue;
            }
        }
        let len = u32::from_be_bytes(h[4..8].try_into().unwrap()) as usize;
        if !(8..=65536).contains(&len) {
            return Err(bad("bad PDU length"));
        }
        let mut b = vec![0; len - 8];
        s.read_exact(&mut b).await?;
        let mut push = |flags: u8, a: IpAddr, len: u8, max_len: u8, asn: &[u8]| {
            let Some(prefix) = Prefix::new(a, len) else { return };
            let v = Vrp { prefix, max_len, asn: u32::from_be_bytes(asn.try_into().unwrap()) };
            if flags & 1 == 1 { add.push(v) } else { del.push(v) }
        };
        match h[1] {
            0 if !asked => {
                query(s, *version, sess, serial).await?; // Serial Notify
                asked = true;
            }
            3 => sess = u16::from_be_bytes([h[2], h[3]]),
            4 if b.len() == 12 => {
                let a: [u8; 4] = b[4..8].try_into().unwrap();
                push(b[0], IpAddr::V4(a.into()), b[1], b[2], &b[8..]);
            }
            6 if b.len() == 24 => {
                let a: [u8; 16] = b[4..20].try_into().unwrap();
                push(b[0], IpAddr::V6(a.into()), b[1], b[2], &b[20..]);
            }
            7 if b.len() >= 4 => {
                asked = false;
                serial = u32::from_be_bytes(b[..4].try_into().unwrap());
                if b.len() >= 16 {
                    // The cache's own timers (RFC 8210 6), within its limits.
                    let t = |i: usize, max| Duration::from_secs(u32::from_be_bytes(b[i..i + 4].try_into().unwrap()).clamp(1, max) as u64);
                    refresh = t(4, 86400);
                    limit = t(12, 172800);
                }
                let until = tokio::time::Instant::now() + limit;
                *expire = Some(until);
                let w = What::Data { reset, add: std::mem::take(&mut add), del: std::mem::take(&mut del), until: Some(until.into_std()) };
                reset = false;
                if !emit(w) {
                    return Ok(());
                }
            }
            8 => {
                // Cache Reset: start over.
                reset = true;
                (add, del) = (vec![], vec![]);
                s.write_all(&[*version, 2, 0, 0, 0, 0, 0, 8]).await?;
                s.flush().await?;
                asked = true;
            }
            10 => {
                if u16::from_be_bytes([h[2], h[3]]) == 4 && *version == 1 {
                    *version = 0;
                }
                return Err(bad("error report from cache"));
            }
            _ => {}
        }
    }
}

async fn query(s: &mut Box<dyn Stream>, v: u8, sess: u16, serial: u32) -> std::io::Result<()> {
    let mut m = vec![v, 1];
    m.extend_from_slice(&sess.to_be_bytes());
    m.extend_from_slice(&12u32.to_be_bytes());
    m.extend_from_slice(&serial.to_be_bytes());
    s.write_all(&m).await?;
    s.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;
    fn vrp(p: &str, m: u8, a: u32) -> Vrp {
        Vrp { prefix: p.parse().unwrap(), max_len: m, asn: a }
    }

    fn data(reset: bool, add: Vec<Vrp>, del: Vec<Vrp>) -> What {
        What::Data { reset, add, del, until: None }
    }
    fn cache(host: &str, port: u16, preference: u8) -> Cache {
        Cache { host: host.into(), port, ssh: None, source: None, preference }
    }

    #[test]
    fn rfc6811() {
        let mut c = Rpki::new(None);
        c.caches.push(cache("a", 1, 1));
        let mut v = Vrps::new(&c);
        let p = |s: &str| s.parse::<Prefix>().unwrap();
        assert_eq!(v.validate(&p("10.0.0.0/8"), Some(1)), NOT_CHECKED);
        assert!(v.apply(0, data(true, vec![vrp("10.0.0.0/8", 16, 1), vrp("11.0.0.0/8", 8, 0)], vec![])));
        assert_eq!(v.validate(&p("10.1.0.0/16"), Some(1)), VALID);
        assert_eq!(v.validate(&p("10.1.0.0/24"), Some(1)), INVALID);
        assert_eq!(v.validate(&p("10.1.0.0/16"), Some(2)), INVALID);
        assert_eq!(v.validate(&p("10.1.0.0/16"), None), INVALID);
        assert_eq!(v.validate(&p("11.0.0.0/8"), Some(0)), INVALID);
        assert_eq!(v.validate(&p("12.0.0.0/8"), Some(1)), NOT_FOUND);
        assert!(!v.apply(0, data(false, vec![vrp("10.0.0.0/8", 16, 1)], vec![])));
        assert!(!v.apply(0, data(true, vec![vrp("10.0.0.0/8", 16, 1), vrp("11.0.0.0/8", 8, 0)], vec![])));
        assert!(v.apply(0, data(false, vec![], vec![vrp("10.0.0.0/8", 16, 1)])));
        assert_eq!(v.validate(&p("10.1.0.0/16"), Some(1)), NOT_FOUND);
    }

    #[test]
    fn preferred_server() {
        let mut c = Rpki::new(None);
        c.caches = vec![cache("a", 1, 1), cache("b", 1, 2), cache("c", 1, 2)];
        let mut v = Vrps::new(&c);
        assert!(v.apply(1, data(true, vec![vrp("10.0.0.0/8", 8, 2)], vec![])));
        assert!(v.apply(2, data(true, vec![vrp("10.0.0.0/8", 8, 2), vrp("10.0.0.0/8", 8, 3)], vec![])));
        assert_eq!((v.group(), v.list().len()), (Some(2), 2));
        assert!(v.apply(0, data(true, vec![vrp("10.0.0.0/8", 8, 1)], vec![])));
        assert_eq!((v.group(), v.list()), (Some(1), vec![vrp("10.0.0.0/8", 8, 1)]));
        assert!(!v.apply(1, data(false, vec![vrp("11.0.0.0/8", 8, 2)], vec![])), "not in use");
        // Another one that works is better than old data.
        assert!(v.apply(0, What::Lost));
        assert_eq!((v.group(), v.list().len()), (Some(2), 3));
        v.apply(1, What::Lost);
        v.apply(2, What::Lost);
        assert_eq!(v.group(), Some(1));
        v.apply(0, What::Expired);
        assert_eq!(v.group(), Some(2));
        v.apply(1, What::Expired);
        assert!(v.apply(2, What::Expired));
        assert!(!v.connected() && v.list().is_empty());
    }

    #[test]
    fn another_process() {
        let mut c = Rpki::new(None);
        c.caches = vec![cache("a", 1, 1), cache("b", 1, 2), cache("c", 1, 3)];
        let mut v = Vrps::new(&c);
        let until = Some(Instant::now() + Duration::from_secs(9));
        v.apply(0, What::Data { reset: true, add: vec![vrp("10.0.0.0/8", 16, 1), vrp("2001:db8::/32", 48, 70000)], del: vec![], until });
        v.apply(1, data(true, vec![vrp("11.0.0.0/8", 8, 2)], vec![]));
        v.apply(1, What::Lost);
        let mut w = Vrps::new(&c);
        assert_eq!(w.restore(v.export()), [until.map(|t| (t, true)), None, None]);
        assert_eq!((w.list(), w.group(), w.is_connected(1)), (v.list(), v.group(), false));
        // It would be the same data again.
        assert!(!w.apply(0, What::Data { reset: true, add: v.list(), del: vec![], until }));
        assert!(w.apply(0, What::Expired));
        assert_eq!(w.list(), [vrp("11.0.0.0/8", 8, 2)]);
    }

    #[tokio::test]
    async fn rtr_session() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut s, from) = l.accept().await.unwrap();
            assert_eq!(from.ip().to_string(), "127.0.0.9");
            let mut q = [0u8; 8];
            s.read_exact(&mut q).await.unwrap();
            assert_eq!(q[..2], [1, 2]);
            let mut m = vec![1, 3, 0, 9, 0, 0, 0, 8];
            m.extend_from_slice(&[1, 4, 0, 0, 0, 0, 0, 20, 1, 8, 16, 0, 10, 0, 0, 0, 0, 0, 0, 7]);
            m.extend_from_slice(&[1, 7, 0, 9, 0, 0, 0, 24, 0, 0, 0, 5, 0, 0, 0, 60, 0, 0, 0, 60, 0, 0, 0, 2]);
            s.write_all(&m).await.unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
        });
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let mut conf = Rpki::new(None);
        conf.caches.push(Cache { source: Some("127.0.0.9".parse().unwrap()), ..cache("localhost", port, 1) });
        tokio::spawn(client(conf, 0, None, move |u| tx.send(u).is_ok()));
        let Some(What::Data { reset: true, add, .. }) = rx.recv().await else { panic!() };
        assert_eq!(add, vec![vrp("10.0.0.0/8", 16, 7)]);
        assert!(matches!(rx.recv().await, Some(What::Lost)));
        assert!(matches!(rx.recv().await, Some(What::Expired)));
    }
}
