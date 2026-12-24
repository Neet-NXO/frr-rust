//! Two routers that share a host by one bond each (MLAG), and streams of numbered frames to
//! see whether everything arrives exactly once.

use crate::*;
use proto_rt::Sock;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

pub const SYSTEM: &str = "44:38:39:ff:00:01";
pub const BROADCAST: [u8; 6] = [0xff; 6];
/// Local experimental.
pub const TYPE: u16 = 0x88b5;

pub fn supported() -> bool {
    let probe = "ip link add br9 type bridge && ip link add bond9 type bond mode 802.3ad && ip link add ve8 type veth peer name ve9 && nft add table bridge x";
    let can = || !zebra::probe::missing().contains(&module_api::kernel::Feature::Mlag);
    available() && have("bridge, bonding and nftables", Ns::new("probe").try_sh(probe).is_ok()) && have("MLAG in the kernel", can())
}

/// ```text
///         host (bond0: la, lb)
///         /                 \
///  e1 (bond1)           e1 (bond1)
///     a peer0 ------- peer0 b       peer0.4094: the two talk there
///   one0 bk0 --------- bk0 one0     bk0: the backup
///     |                     |
///    oa                    ob       hosts with one port
/// ```
pub struct Net {
    pub host: Ns,
    pub r: [Ns; 2],
    pub o: [Ns; 2],
}

pub fn net(vlan: bool) -> Net {
    let host = Ns::new("host");
    let r = [Ns::new("a"), Ns::new("b")];
    let o = [Ns::new("oa"), Ns::new("ob")];
    link((&r[0], "peer0", ""), (&r[1], "peer0", ""));
    link((&r[0], "bk0", "192.0.2.1/24"), (&r[1], "bk0", "192.0.2.2/24"));
    host.sh("ip link add bond0 type bond mode 802.3ad miimon 50 lacp_rate fast xmit_hash_policy layer3+4");
    for (i, n) in r.iter().enumerate() {
        let port = ["la", "lb"][i];
        link((n, "e1", ""), (&host, port, ""));
        link((n, "one0", ""), (&o[i], "eth0", &format!("10.0.0.1{i}/24")));
        host.sh(&format!("ip link set {port} down; ip link set {port} master bond0; ip link set {port} up"));
        n.sh(&format!("ip link add br0 type bridge vlan_filtering {} vlan_default_pvid {}; ip link set br0 up", vlan as u8, if vlan { 10 } else { 1 }));
        n.sh("ip link add bond1 type bond mode 802.3ad miimon 50 lacp_rate fast; ip link set e1 down; ip link set e1 master bond1; ip link set bond1 master br0; ip link set bond1 up; ip link set e1 up");
        n.sh("ip link set peer0 master br0; ip link set one0 master br0; ip link add link peer0 name peer0.4094 type vlan id 4094; ip link set peer0.4094 up");
        if vlan {
            n.sh("bridge vlan add dev br0 vid 10 self; bridge vlan add dev br0 vid 20 self; bridge vlan add dev peer0 vid 20; bridge vlan add dev bond1 vid 20; ip link add link br0 name br0.10 type vlan id 10; ip link set br0.10 up");
        }
        let svi = if vlan { "br0.10" } else { "br0" };
        n.sh(&format!("ip addr add 10.0.0.{}/24 dev {svi}; ip addr add 169.254.9.{}/30 dev peer0.4094", i + 1, i + 1));
        if has_ipv6() {
            n.sh(&format!("ip addr add 2001:db8::{}/64 dev {svi} nodad", i + 1));
        }
    }
    host.sh("ip link set bond0 up; ip addr add 10.0.0.9/24 dev bond0");
    if has_ipv6() {
        host.sh("ip addr add 2001:db8::9/64 dev bond0 nodad");
    }
    Net { host, r, o }
}

impl Net {
    /// Ports of the host's bond that are in use.
    pub fn ports(&self) -> usize {
        // Those whose other end belongs to the active aggregator, and is ready.
        let t = self.host.sh("cat /proc/net/bonding/bond0");
        let n = t.lines().find_map(|l| l.trim().strip_prefix("Number of ports: ")).map_or(0, |n| n.parse().unwrap());
        let up = t.lines().skip_while(|l| !l.starts_with("Slave Interface")).filter(|l| *l == "MII Status: up").count();
        if t.contains(&format!("Partner Mac Address: {SYSTEM}")) { up.min(n) } else { 0 }
    }
    /// The bond of a router can be used.
    pub fn up(&self, i: usize) -> bool {
        self.r[i].ip("link show bond1").contains("LOWER_UP")
    }
    pub fn nft(&self, i: usize) -> String {
        self.r[i].sh("nft list ruleset")
    }
    /// Frames from the other router do not go out through the bond.
    pub fn closed(&self, i: usize) -> bool {
        self.nft(i).lines().any(|l| l.contains("iifname \"peer0\"") && l.contains("bond1") && l.contains("drop"))
    }
    /// Nor flooded ones of this one, for a moment.
    pub fn quiet(&self, i: usize) -> bool {
        self.nft(i).contains("ether daddr")
    }
    pub fn fdb(&self, i: usize, mac: &str) -> String {
        self.r[i].sh("bridge fdb show br br0").lines().filter(|l| l.starts_with(mac)).map(|l| format!("{l}\n")).collect()
    }
}

/// Sends numbered frames until dropped.
pub struct Sender {
    pub n: Arc<AtomicU32>,
    pub stop: Arc<AtomicBool>,
    pub t: Option<JoinHandle<()>>,
}
/// Counts them by number.
pub struct Receiver {
    pub got: Arc<Mutex<BTreeMap<u32, u32>>>,
    pub stop: Arc<AtomicBool>,
    pub t: Option<JoinHandle<()>>,
}

pub fn sock(ns: &Ns, ifname: &str) -> Sock {
    let i = ns.ifindex(ifname);
    ns.run(move || Sock::packet(TYPE, i).unwrap())
}

/// `every`: milliseconds. `kind` tells streams apart.
pub fn send(ns: &Ns, ifname: &str, kind: u8, src: [u8; 6], dst: [u8; 6], every: u64) -> Sender {
    let s = sock(ns, ifname);
    let (n, stop) = (Arc::new(AtomicU32::new(0)), Arc::new(AtomicBool::new(false)));
    let (count, end) = (n.clone(), stop.clone());
    let t = std::thread::spawn(move || {
        while !end.load(Ordering::Relaxed) {
            let x = count.fetch_add(1, Ordering::Relaxed);
            let f = [&dst[..], &src, &TYPE.to_be_bytes(), &[kind], &x.to_be_bytes(), &[0; 45]].concat();
            let _ = s.write(&f);
            std::thread::sleep(Duration::from_millis(every));
        }
    });
    Sender { n, stop, t: Some(t) }
}

pub fn receive(ns: &Ns, ifname: &str, kind: u8) -> Receiver {
    let s = sock(ns, ifname);
    let (got, stop) = (Arc::new(Mutex::new(BTreeMap::new())), Arc::new(AtomicBool::new(false)));
    let (all, end) = (got.clone(), stop.clone());
    let t = std::thread::spawn(move || {
        let mut b = [0; 2000];
        while !end.load(Ordering::Relaxed) {
            match s.read(&mut b) {
                Ok(Some(n)) if n >= 19 && b[14] == kind => *all.lock().unwrap().entry(u32::from_be_bytes(b[15..19].try_into().unwrap())).or_insert(0) += 1,
                Ok(Some(_)) => {}
                _ => std::thread::sleep(Duration::from_millis(1)),
            }
        }
    });
    Receiver { got, stop, t: Some(t) }
}

impl Drop for Sender {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = self.t.take().unwrap().join();
    }
}
impl Drop for Receiver {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = self.t.take().unwrap().join();
    }
}

impl Receiver {
    /// Numbers that came more than once.
    pub fn twice(&self) -> usize {
        self.got.lock().unwrap().values().filter(|n| **n > 1).count()
    }
    pub fn count(&self) -> usize {
        self.got.lock().unwrap().len()
    }
}

/// While `f` runs, all frames of the sender arrive exactly once; `lost`: except for so many.
#[track_caller]
pub fn once(what: &str, s: &Sender, r: &Receiver, lost: usize, f: impl FnOnce()) {
    let (n, got, twice) = (s.n.load(Ordering::Relaxed) as usize, r.count(), r.twice());
    f();
    let sent = s.n.load(Ordering::Relaxed) as usize - n;
    std::thread::sleep(Duration::from_millis(300));
    let got = r.count() - got;
    assert_eq!(r.twice(), twice, "{what}: some came twice");
    assert!(got + lost + 2 >= sent, "{what}: {} of {sent} got lost", sent - got);
    eprintln!("{what}: {} of {sent} lost", sent.saturating_sub(got));
}

pub fn wait(ms: u64) {
    std::thread::sleep(Duration::from_millis(ms));
}

/// Frames, one every 5 ms, that may get lost while something changes. On an emulated machine
/// `nft` alone takes a fraction of a second.
pub const SLOW: usize = 400;
pub const HOST: [u8; 6] = [2, 9, 9, 9, 9, 9];
pub const HOST_MAC: &str = "02:09:09:09:09:09";
