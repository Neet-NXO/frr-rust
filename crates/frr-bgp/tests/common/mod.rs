//! Neighbours of a daemon under test, on loopback addresses.
#![allow(dead_code)]

use frr_bgp::wire::{self, nlri::Family, open::Open};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::time::{Duration, Instant};

/// A free TCP port on all loopback addresses used here.
pub fn port() -> u16 {
    static NEXT: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(20000);
    loop {
        let p = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if TcpListener::bind(("0.0.0.0", p)).is_ok() {
            return p;
        }
    }
}

pub const BASE: &str = " no bgp ebgp-requires-policy\n bgp allow-martian-nexthop\n timers bgp 1 3\n";

pub fn side(me: u8, other: u8, port: u16, asn: u32, more: &str) -> String {
    format!("router bgp {asn}\n bgp router-id 127.0.0.{me}\n{BASE} neighbor 127.0.0.{other} remote-as {}\n neighbor 127.0.0.{other} port {port}\n neighbor 127.0.0.{other} update-source 127.0.0.{me}\n neighbor 127.0.0.{other} timers connect 1\n{more}",
        if asn == 65001 { 65002 } else { 65001 })
}

/// A neighbour driven by the test; the daemon under test is passive.
pub struct Manual {
    pub s: TcpStream,
}

impl Manual {
    pub fn connect(from: u8, to: u8, port: u16) -> Manual {
        let t = Instant::now();
        loop {
            let s = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap();
            s.set_reuse_address(true).unwrap();
            s.bind(&SocketAddr::from(([127, 0, 0, from], 0)).into()).unwrap();
            if s.connect(&SocketAddr::from(([127, 0, 0, to], port)).into()).is_ok() {
                let s: TcpStream = s.into();
                s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
                return Manual { s };
            }
            assert!(t.elapsed() < Duration::from_secs(10), "cannot connect");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    pub fn msg(&mut self) -> Option<Vec<u8>> {
        let mut h = vec![0; 19];
        self.s.read_exact(&mut h).ok()?;
        h.resize(u16::from_be_bytes([h[16], h[17]]) as usize, 0);
        self.s.read_exact(&mut h[19..]).ok()?;
        Some(h)
    }
    /// Next NOTIFICATION as (code, subcode).
    pub fn notification(&mut self) -> Option<(u8, u8)> {
        while let Some(m) = self.msg() {
            if m[18] == wire::MSG_NOTIFICATION {
                return Some((m[19], m[20]));
            }
        }
        None
    }
    pub fn open(from: u8) -> Open {
        Open { asn: 65001, hold: 3, router_id: [127, 0, 0, from], as4: true, refresh: true, families: vec![Family::V4Unicast], ..Default::default() }
    }
    pub fn establish(&mut self, o: &Open) {
        self.s.write_all(&o.encode()).unwrap();
        assert_eq!(self.msg().unwrap()[18], wire::MSG_OPEN);
        self.s.write_all(&wire::keepalive()).unwrap();
        assert_eq!(self.msg().unwrap()[18], wire::MSG_KEEPALIVE);
    }
}
