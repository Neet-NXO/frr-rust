//! RPKI origin validation: VRP storage (RFC 6811) and an RTR client
//! (RFC 8210, falling back to RFC 6810).

use crate::wire::nlri::Prefix;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Vrp {
    pub prefix: Prefix,
    pub max_len: u8,
    pub asn: u32,
}

/// Changes from one cache server.
pub struct Update {
    pub server: usize,
    pub reset: bool,
    pub add: Vec<Vrp>,
    pub del: Vec<Vrp>,
}

#[derive(Default)]
pub struct Vrps {
    by_server: HashMap<usize, HashSet<Vrp>>,
    map: HashMap<Prefix, Vec<(u8, u32)>>,
    connected: HashSet<usize>,
}

pub const NOT_CHECKED: u8 = 0;
pub const VALID: u8 = 1;
pub const NOT_FOUND: u8 = 2;
pub const INVALID: u8 = 3;

impl Vrps {
    /// Returns true if the effective set changed.
    pub fn apply(&mut self, u: Update) -> bool {
        let s = self.by_server.entry(u.server).or_default();
        let before = s.clone();
        if u.reset {
            s.clear();
        }
        for d in &u.del {
            s.remove(d);
        }
        s.extend(u.add);
        if *s == before {
            return false;
        }
        self.map.clear();
        for v in self.by_server.values().flatten().collect::<HashSet<_>>() {
            self.map.entry(v.prefix).or_default().push((v.max_len, v.asn));
        }
        true
    }

    /// A server delivered its data. Returns true for the first one.
    pub fn connect(&mut self, server: usize) -> bool {
        self.connected.insert(server) && self.connected.len() == 1
    }
    pub fn connected(&self) -> bool {
        !self.connected.is_empty()
    }

    pub fn len(&self) -> usize {
        self.map.values().map(|v| v.len()).sum()
    }
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    pub fn validate(&self, p: &Prefix, origin: Option<u32>) -> u8 {
        if self.map.is_empty() {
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

/// Keep one cache server's data up to date; runs until the receiver goes away.
pub async fn client(server: usize, host: String, port: u16, mut emit: impl FnMut(Update) -> bool) {
    let mut version = 1u8;
    loop {
        match session(server, &host, port, &mut version, &mut emit).await {
            Ok(false) => return,
            Ok(true) => {}
            Err(e) => module_api::warn!("rpki: {host}:{port}: {e}"),
        }
        tokio::time::sleep(Duration::from_secs(10)).await;
    }
}

async fn session(server: usize, host: &str, port: u16, version: &mut u8, emit: &mut impl FnMut(Update) -> bool) -> std::io::Result<bool> {
    let bad = |m: &str| std::io::Error::other(m.to_string());
    let mut s = tokio::net::TcpStream::connect((host, port)).await?;
    s.write_all(&[*version, 2, 0, 0, 0, 0, 0, 8]).await?; // Reset Query
    let mut u = Update { server, reset: true, add: vec![], del: vec![] };
    let mut refresh = Duration::from_secs(3600);
    let mut sess = 0u16;
    let mut serial = 0u32;
    loop {
        let mut h = [0u8; 8];
        match tokio::time::timeout(refresh, s.read_exact(&mut h)).await {
            Ok(r) => {
                r?;
            }
            Err(_) => {
                query(&mut s, *version, sess, serial).await?;
                continue;
            }
        }
        let len = u32::from_be_bytes(h[4..8].try_into().unwrap()) as usize;
        if !(8..=65536).contains(&len) {
            return Err(bad("bad PDU length"));
        }
        let mut b = vec![0; len - 8];
        s.read_exact(&mut b).await?;
        match h[1] {
            0 => query(&mut s, *version, sess, serial).await?, // Serial Notify
            3 => sess = u16::from_be_bytes([h[2], h[3]]),
            4 if b.len() == 12 => {
                let a: [u8; 4] = b[4..8].try_into().unwrap();
                push(&mut u, b[0], IpAddr::V4(a.into()), b[1], b[2], &b[8..]);
            }
            6 if b.len() == 24 => {
                let a: [u8; 16] = b[4..20].try_into().unwrap();
                push(&mut u, b[0], IpAddr::V6(a.into()), b[1], b[2], &b[20..]);
            }
            7 if b.len() >= 4 => {
                serial = u32::from_be_bytes(b[..4].try_into().unwrap());
                if b.len() >= 16 {
                    refresh = Duration::from_secs(u32::from_be_bytes(b[4..8].try_into().unwrap()).clamp(1, 86400) as u64);
                }
                if !emit(std::mem::replace(&mut u, Update { server, reset: false, add: vec![], del: vec![] })) {
                    return Ok(false);
                }
            }
            8 => {
                // Cache Reset: start over.
                u.reset = true;
                s.write_all(&[*version, 2, 0, 0, 0, 0, 0, 8]).await?;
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

async fn query(s: &mut tokio::net::TcpStream, v: u8, sess: u16, serial: u32) -> std::io::Result<()> {
    let mut m = vec![v, 1];
    m.extend_from_slice(&sess.to_be_bytes());
    m.extend_from_slice(&12u32.to_be_bytes());
    m.extend_from_slice(&serial.to_be_bytes());
    s.write_all(&m).await
}

fn push(u: &mut Update, flags: u8, a: IpAddr, len: u8, max: u8, asn: &[u8]) {
    let Some(prefix) = Prefix::new(a, len) else { return };
    let v = Vrp { prefix, max_len: max, asn: u32::from_be_bytes(asn.try_into().unwrap()) };
    if flags & 1 == 1 { u.add.push(v) } else { u.del.push(v) }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn vrp(p: &str, m: u8, a: u32) -> Vrp {
        Vrp { prefix: p.parse().unwrap(), max_len: m, asn: a }
    }

    #[test]
    fn rfc6811() {
        let mut v = Vrps::default();
        let p = |s: &str| s.parse::<Prefix>().unwrap();
        assert_eq!(v.validate(&p("10.0.0.0/8"), Some(1)), NOT_CHECKED);
        assert!(v.apply(Update { server: 0, reset: true, add: vec![vrp("10.0.0.0/8", 16, 1), vrp("11.0.0.0/8", 8, 0)], del: vec![] }));
        assert_eq!(v.validate(&p("10.1.0.0/16"), Some(1)), VALID);
        assert_eq!(v.validate(&p("10.1.0.0/24"), Some(1)), INVALID);
        assert_eq!(v.validate(&p("10.1.0.0/16"), Some(2)), INVALID);
        assert_eq!(v.validate(&p("10.1.0.0/16"), None), INVALID);
        assert_eq!(v.validate(&p("11.0.0.0/8"), Some(0)), INVALID);
        assert_eq!(v.validate(&p("12.0.0.0/8"), Some(1)), NOT_FOUND);
        assert!(!v.apply(Update { server: 0, reset: false, add: vec![vrp("10.0.0.0/8", 16, 1)], del: vec![] }));
        assert!(v.apply(Update { server: 0, reset: false, add: vec![], del: vec![vrp("10.0.0.0/8", 16, 1)] }));
        assert_eq!(v.validate(&p("10.1.0.0/16"), Some(1)), NOT_FOUND);
    }

    #[tokio::test]
    async fn rtr_session() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut q = [0u8; 8];
            s.read_exact(&mut q).await.unwrap();
            assert_eq!(q[..2], [1, 2]);
            let mut m = vec![1, 3, 0, 9, 0, 0, 0, 8];
            m.extend_from_slice(&[1, 4, 0, 0, 0, 0, 0, 20, 1, 8, 16, 0, 10, 0, 0, 0, 0, 0, 0, 7]);
            m.extend_from_slice(&[1, 7, 0, 9, 0, 0, 0, 24, 0, 0, 0, 5, 0, 0, 0, 60, 0, 0, 0, 60, 0, 0, 0, 60]);
            s.write_all(&m).await.unwrap();
            tokio::time::sleep(Duration::from_secs(5)).await;
        });
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(client(3, "127.0.0.1".into(), port, move |u| tx.send(u).is_ok()));
        let u = rx.recv().await.unwrap();
        assert!(u.reset && u.server == 3);
        assert_eq!(u.add, vec![vrp("10.0.0.0/8", 16, 7)]);
    }
}
