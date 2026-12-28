//! IPv6 router advertisements (RFC 4861, 4191, 6275, 8106, 8781), and the
//! discovery of other routers by theirs.
//!
//! The RIB thread composes the packets; a thread of its own sends them on time
//! and listens.

use super::*;
use proto_rt::sock::setopt;
use sys::Wake;
use proto_rt::{SendOpt, Sock};
use std::fmt::Write;
use std::net::{IpAddr, Ipv6Addr, SocketAddrV6};

/// If enabled by a protocol and not set by configuration.
const FAST_INTERVAL: u32 = 10_000;
const DEFAULT_INTERVAL: u32 = 600_000;
/// So many packets at short intervals when starting.
const INITIAL: u32 = 4;
const INITIAL_DELAY: Duration = Duration::from_secs(1);

// Another process can get it as it is: see `server::handover`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Advert {
    ifindex: u32,
    name: String,
    packet: Vec<u8>,
    interval: Duration,
    fast: bool,
}

enum Order {
    Advertise(Vec<Advert>),
    /// Say goodbye.
    Stop,
    /// Somebody else goes on from there, or a process that is started anew. Nobody hears of it.
    Leave,
}

/// What the listening thread has found out.
pub(super) struct Heard {
    ifindex: u32,
    addr: Ipv6Addr,
    /// `None`: gone.
    mac: Option<Option<Mac>>,
}

#[derive(Default)]
pub(super) struct Ra {
    tx: Option<(Sender<Order>, Arc<Wake>)>,
    thread: Option<std::thread::JoinHandle<Vec<Port>>>,
    /// While there is no thread.
    ports: Vec<Port>,
    sent: Vec<Advert>,
    pub routers: BTreeMap<(u32, Ipv6Addr), Option<Mac>>,
    counts: Counts,
}

/// By interface; the thread counts.
type Counts = Arc<std::sync::Mutex<HashMap<u32, Count>>>;

fn locked(c: &Counts) -> std::sync::MutexGuard<'_, HashMap<u32, Count>> {
    c.lock().unwrap_or_else(|e| e.into_inner())
}

/// Packets since we have advertised on an interface.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Count {
    pub sent: u32,
    pub received: u32,
    pub solicited: u32,
}

impl Ra {
    /// How often advertisements are sent on this interface, and the packets so far.
    pub fn on(&self, ifindex: u32) -> Option<(Duration, Count)> {
        let a = self.sent.iter().find(|a| a.ifindex == ifindex)?;
        Some((a.interval, locked(&self.counts).get(&ifindex).copied().unwrap_or_default()))
    }
    pub fn is_running(&self) -> bool {
        self.thread.is_some()
    }
    /// (interface, its name, interval)
    pub fn sending(&self) -> impl Iterator<Item = (u32, &str, Duration)> {
        self.sent.iter().map(|a| (a.ifindex, a.name.as_str(), a.interval))
    }
}

fn option(b: &mut Vec<u8>, ty: u8, body: &[u8]) {
    let len = (body.len() + 2).div_ceil(8);
    b.extend([ty, len as u8]);
    b.extend_from_slice(body);
    b.resize(b.len() + len * 8 - body.len() - 2, 0);
}

/// `prefixes`: of the interface's addresses. The kernel fills in the checksum.
fn compose(c: &RaConf, interval: u32, mac: &[u8], prefixes: &[(Prefix, Ipv6Addr)]) -> Vec<u8> {
    // Three times as long, in seconds.
    let long = (interval as u64 * 3 / 1000).max(1) as u32;
    let lifetime = c.lifetime.unwrap_or(long.min(9000) as u16);
    let pref = match c.preference.filter(|_| lifetime != 0) {
        Some(Preference::High) => 1 << 3,
        Some(Preference::Low) => 3 << 3,
        _ => 0,
    };
    let flags = (c.managed as u8) << 7 | (c.other as u8) << 6 | (c.home_agent as u8) << 5 | pref;
    let mut b = vec![134, 0, 0, 0, c.hop_limit.unwrap_or(64), flags];
    b.extend(lifetime.to_be_bytes());
    b.extend(c.reachable.to_be_bytes());
    b.extend(c.retransmit.to_be_bytes());
    if mac.len() == 6 {
        option(&mut b, 1, mac);
    }
    if let Some(m) = c.mtu {
        option(&mut b, 5, &[&[0, 0][..], &(m as u32).to_be_bytes()].concat());
    }
    if c.interval_option {
        option(&mut b, 7, &[&[0, 0][..], &interval.to_be_bytes()].concat());
    }
    if c.home_agent && (c.home_agent_preference != 0 || c.home_agent_lifetime.is_some()) {
        let life = c.home_agent_lifetime.unwrap_or(lifetime);
        option(&mut b, 8, &[&[0, 0][..], &c.home_agent_preference.to_be_bytes(), &life.to_be_bytes()].concat());
    }
    let mut all: BTreeMap<Prefix, (RaPrefix, Option<Ipv6Addr>)> = prefixes.iter().map(|(p, a)| (*p, (RaPrefix::default(), Some(*a)))).collect();
    for (p, r) in &c.prefixes {
        let own = all.get(p).and_then(|o| o.1);
        all.insert(*p, (r.clone(), own));
    }
    for (p, (r, own)) in all {
        // With the R flag the option carries a complete address of ours.
        let IpAddr::V6(net) = p.addr() else { continue };
        let addr = own.filter(|_| r.router_address).unwrap_or(net);
        let mut o = vec![p.len(), (!r.off_link as u8) << 7 | (!r.no_autoconfig as u8) << 6 | (r.router_address as u8) << 5];
        o.extend(r.valid.to_be_bytes());
        o.extend(r.preferred.min(r.valid).to_be_bytes());
        o.extend([0; 4]);
        o.extend(addr.octets());
        option(&mut b, 3, &o);
    }
    let dns_life = |l: &Option<u32>| l.unwrap_or(long).to_be_bytes();
    for (a, l) in &c.rdnss {
        option(&mut b, 25, &[&[0, 0][..], &dns_life(l), &a.octets()].concat());
    }
    for (d, l) in &c.dnssl {
        let mut o = [&[0, 0][..], &dns_life(l)].concat();
        for label in d.trim_end_matches('.').split('.') {
            o.push(label.len() as u8);
            o.extend(label.as_bytes());
        }
        o.push(0);
        option(&mut b, 31, &o);
    }
    for (p, l) in &c.nat64 {
        let code = [96, 64, 56, 48, 40, 32].iter().position(|l| *l == p.len()).unwrap_or(0) as u16;
        let life = l.unwrap_or(long.min(65535) as u16).div_ceil(8).min(8191);
        let IpAddr::V6(a) = p.addr() else { continue };
        option(&mut b, 38, &[&(life << 3 | code).to_be_bytes()[..], &a.octets()[..12]].concat());
    }
    b
}

impl Server {
    /// Interfaces that send advertisements.
    fn advertising(&self) -> Vec<Advert> {
        let mut v = vec![];
        for l in self.net.links.values().filter(|l| l.usable() && !l.loopback()) {
            let c = self.conf.ifs.get(&l.name).map(|c| c.nd.clone()).unwrap_or_default();
            let wanted = self.own.adv.get(&l.index).is_some();
            if c.suppress == Some(true) || c.suppress.is_none() && !wanted {
                continue;
            }
            // Without this address there is nothing to send from.
            let addrs = self.net.addrs(l.index);
            if !addrs.iter().any(|a| a.cidr.is_link_local6()) {
                continue;
            }
            let interval = c.interval.unwrap_or(if wanted { FAST_INTERVAL } else { DEFAULT_INTERVAL });
            let prefixes: Vec<(Prefix, Ipv6Addr)> = addrs.iter().filter(|a| !a.cidr.is_link_local6() && a.cidr.len < 128).filter_map(|a| match a.cidr.addr {
                IpAddr::V6(x) => Some((a.connected()?, x)),
                IpAddr::V4(_) => None,
            }).collect();
            v.push(Advert {
                ifindex: l.index, name: l.name.clone(), packet: compose(&c, interval, &l.mac, &prefixes),
                interval: Duration::from_millis(interval as u64), fast: !c.no_fast,
            });
        }
        v
    }

    pub(super) fn sync_ra(&mut self) {
        let new = self.advertising();
        if new == self.ra.sent {
            return;
        }
        let on = |i: u32| new.iter().any(|a| a.ifindex == i);
        let gone: Vec<(u32, Ipv6Addr)> = self.ra.routers.keys().filter(|k| !on(k.0)).copied().collect();
        for (ifindex, addr) in gone {
            self.on_router(Heard { ifindex, addr, mac: None });
        }
        if self.ra.tx.is_none() {
            if let Err(e) = self.start_ra() {
                return crate::log!("router advertisements: {e}");
            }
        }
        if let Some((tx, w)) = &self.ra.tx {
            let _ = tx.send(Order::Advertise(new.clone()));
            w.wake();
        }
        self.ra.sent = new;
    }

    fn start_ra(&mut self) -> io::Result<()> {
        let waker = Arc::new(Wake::new()?);
        let (tx, rx) = channel();
        let (w, h) = (waker.clone(), self.handle.clone());
        let start = self.opt.on_thread_start.clone();
        let ports = std::mem::take(&mut self.ra.ports);
        let counts = self.ra.counts.clone();
        self.ra.thread = Some(std::thread::Builder::new().name("ipv6-ra".into()).spawn(move || {
            (start.0)();
            run(ports, rx, w, &counts, |r| h.send(Cmd::Router(r)).is_ok())
        })?);
        self.ra.tx = Some((tx, waker));
        Ok(())
    }

    /// `goodbye`: other routers and hosts get to know.
    pub(super) fn stop_ra(&mut self, goodbye: bool) {
        self.halt_ra(if goodbye { Order::Stop } else { Order::Leave });
        self.ra.ports.clear();
    }

    /// Leave everything as it is, until [`Server::resume_ra`].
    pub(super) fn freeze_ra(&mut self) {
        self.halt_ra(Order::Leave);
    }

    fn halt_ra(&mut self, o: Order) {
        if let Some((tx, w)) = self.ra.tx.take() {
            let _ = tx.send(o);
            w.wake();
        }
        if let Some(t) = self.ra.thread.take() {
            // It may be waiting for room in our queue.
            while !t.is_finished() {
                if let Ok(c) = self.rx.recv_timeout(Duration::from_millis(1)) {
                    self.handle(c);
                }
            }
            self.ra.ports = t.join().unwrap_or_default();
        }
    }

    pub(super) fn resume_ra(&mut self) {
        if !self.ra.ports.is_empty() && self.ra.tx.is_none() {
            if let Err(e) = self.start_ra() {
                crate::log!("router advertisements: {e}");
            }
        }
    }

    pub(super) fn on_router(&mut self, h: Heard) {
        let k = (h.ifindex, h.addr);
        let up = h.mac.is_some();
        let mac = match h.mac {
            Some(m) => {
                // Too late, if advertising has ended in the meantime.
                if !self.ra.sent.iter().any(|a| a.ifindex == h.ifindex) || self.ra.routers.insert(k, m) == Some(m) {
                    return;
                }
                m
            }
            None => match self.ra.routers.remove(&k) {
                Some(m) => m,
                None => return,
            },
        };
        // Segments may be waiting for it.
        self.net_dirty |= !self.conf.sids.is_empty();
        for p in self.own.adv.owners(&h.ifindex) {
            self.tell(p, RibEvent::RouterNeighbor { ifindex: h.ifindex, addr: h.addr, mac, up });
        }
    }

    /// A protocol wants to know about the routers on this link.
    pub(super) fn tell_routers(&mut self, proto: Proto, i: u32) {
        let known: Vec<(Ipv6Addr, Option<Mac>)> = self.ra.routers.iter().filter(|r| r.0 .0 == i).map(|r| (r.0 .1, *r.1)).collect();
        for (addr, mac) in known {
            self.tell(proto, RibEvent::RouterNeighbor { ifindex: i, addr, mac, up: true });
        }
    }

    pub(super) fn show_ra(&self, inside: &dyn Fn(&str) -> bool) -> String {
        let mut s = String::new();
        for a in self.ra.sent.iter().filter(|a| inside(&a.name)) {
            let _ = writeln!(s, "{} every {:?}", a.name, a.interval);
            for ((_, addr), mac) in self.ra.routers.iter().filter(|r| r.0 .0 == a.ifindex) {
                let _ = writeln!(s, "  router {addr} {}", mac.map_or(String::new(), |m| fmt_mac(&m)));
            }
        }
        s
    }
}

/// An interface on which we advertise.
struct Port {
    a: Advert,
    sock: Sock,
    count: u32,
    next: Instant,
    last: Option<Instant>,
    /// When the routers' advertisements expire; `None`: never.
    routers: HashMap<Ipv6Addr, (Option<Mac>, Option<Instant>)>,
}

fn open(a: &Advert) -> io::Result<Sock> {
    let sock = Sock::raw(true, libc::IPPROTO_ICMPV6 as u8)?.device(&a.name)?.multicast_loop(false)?;
    sock.socket().set_multicast_hops_v6(255)?;
    sock.socket().set_multicast_if_v6(a.ifindex)?;
    // Let only solicitations and advertisements through; a set bit blocks.
    let mut filter = [u32::MAX; 8];
    for t in [133usize, 134] {
        filter[t / 32] &= !(1 << (t % 32));
    }
    setopt(sock.socket(), libc::IPPROTO_ICMPV6, 1, &filter)?;
    // All routers. Solicitations go there.
    sock.join(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 2).into(), a.ifindex)?;
    Ok(sock)
}

impl Port {
    /// Whether it has left.
    fn send(&mut self, packet: &[u8]) -> bool {
        let t = now();
        let to = SocketAddrV6::new(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1), 0, 0, self.a.ifindex);
        if self.sock.send(packet, to.into(), SendOpt::default()).is_err() {
            // The address may still be tentative.
            self.next = t + INITIAL_DELAY;
            return false;
        }
        self.count = self.count.saturating_add(1);
        self.last = Some(t);
        let fast = self.a.fast && self.count < INITIAL && self.a.interval > INITIAL_DELAY;
        self.next = t + if fast { INITIAL_DELAY } else { self.a.interval };
        true
    }

    /// Our advertisement with a router lifetime of zero.
    fn send_last(&mut self) {
        let mut p = self.a.packet.clone();
        p[5] &= !0x18;
        p[6..8].fill(0);
        self.send(&p);
    }

    /// One packet. `None`: no more; `Some(None)`: not a valid one.
    #[allow(clippy::type_complexity)]
    fn receive(&self, buf: &mut [u8]) -> Option<Option<(Ipv6Addr, usize)>> {
        let m = self.sock.recv(buf).ok()??;
        let IpAddr::V6(from) = m.src.ip() else { return Some(None) };
        // Anything else has come through a router.
        Some((m.ttl == Some(255) && m.len >= 8 && buf[1] == 0).then_some((from, m.len)))
    }

    /// The numbers of solicitations and advertisements.
    fn read(&mut self, buf: &mut [u8], found: &mut Vec<Heard>) -> (u32, u32) {
        let (mut solicited, mut received) = (0, 0);
        while let Some(p) = self.receive(buf) {
            let Some((from, n)) = p else { continue };
            let t = now();
            if buf[0] == 133 {
                solicited += 1;
                // Not more often than each second, whoever asks.
                self.next = self.next.min(self.last.map_or(t, |l| t.max(l + INITIAL_DELAY)));
                continue;
            }
            if buf[0] != 134 || n < 16 || from.segments()[0] & 0xffc0 != 0xfe80 {
                continue;
            }
            received += 1;
            let lifetime = u16::from_be_bytes([buf[6], buf[7]]);
            let mac = parse_mac_option(&buf[16..n]);
            let old = self.routers.get(&from);
            if lifetime == 0 && old.is_some_and(|o| o.1.is_some()) {
                // It has been a default router and says that it is leaving.
                self.routers.remove(&from);
                found.push(Heard { ifindex: self.a.ifindex, addr: from, mac: None });
                continue;
            }
            if old.map(|o| o.0) != Some(mac) {
                found.push(Heard { ifindex: self.a.ifindex, addr: from, mac: Some(mac) });
            }
            self.routers.insert(from, (mac, (lifetime != 0).then(|| t + Duration::from_secs(lifetime as u64))));
        }
        (solicited, received)
    }
}

/// The source link-layer address option.
fn parse_mac_option(mut o: &[u8]) -> Option<Mac> {
    while o.len() >= 8 && o[1] != 0 {
        if o[0] == 1 {
            return o[2..8].try_into().ok();
        }
        o = o.get(o[1] as usize * 8..)?;
    }
    None
}

/// Until told to stop, or `found` returns false.
fn run(mut ports: Vec<Port>, rx: Receiver<Order>, waker: Arc<Wake>, counts: &Counts, found: impl Fn(Heard) -> bool) -> Vec<Port> {
    let mut buf = vec![0u8; 2048];
    loop {
        let mut fds = vec![sys::watch(&*waker, false)];
        fds.extend(ports.iter().map(|p| sys::watch(p.sock.socket(), false)));
        let t = now();
        let wake = ports.iter().flat_map(|p| p.routers.values().filter_map(|r| r.1).chain([p.next])).min();
        // A little later rather than a little too early.
        let wait = wake.map(|w| w.saturating_duration_since(t).min(Duration::from_secs(3600)) + Duration::from_millis(1));
        sys::poll(&mut fds, wait);
        let mut news = vec![];
        for (p, f) in ports.iter_mut().zip(&fds[1..]) {
            if f.revents != 0 {
                let (solicited, received) = p.read(&mut buf, &mut news);
                let mut c = locked(counts);
                let c = c.entry(p.a.ifindex).or_default();
                (c.solicited, c.received) = (c.solicited.saturating_add(solicited), c.received.saturating_add(received));
            }
        }
        if fds[0].revents != 0 {
            waker.clear();
        }
        loop {
            match rx.try_recv() {
                Ok(Order::Advertise(v)) => {
                    let (keep, drop): (Vec<Port>, Vec<Port>) = ports.into_iter().partition(|p| v.iter().any(|a| (a.ifindex, &a.name) == (p.a.ifindex, &p.a.name)));
                    drop.into_iter().for_each(|mut p| p.send_last());
                    ports = keep;
                    locked(counts).retain(|i, _| ports.iter().any(|p| p.a.ifindex == *i));
                    for a in v {
                        if let Some(p) = ports.iter_mut().find(|p| p.a.ifindex == a.ifindex) {
                            if p.a != a {
                                (p.a, p.count, p.next) = (a, 0, now());
                            }
                            continue;
                        }
                        match open(&a) {
                            Ok(sock) => ports.push(Port { a, sock, count: 0, next: now(), last: None, routers: HashMap::new() }),
                            Err(e) => crate::log!("router advertisements on {}: {e}", a.name),
                        }
                    }
                }
                Ok(Order::Stop) => {
                    ports.iter_mut().for_each(|p| p.send_last());
                    return vec![];
                }
                Ok(Order::Leave) | Err(TryRecvError::Disconnected) => {
                    // They are among the routers of the port already.
                    let _ = news.into_iter().all(&found);
                    return ports;
                }
                Err(TryRecvError::Empty) => break,
            }
        }
        let t = now();
        for p in &mut ports {
            if p.next <= t {
                let packet = p.a.packet.clone();
                if p.send(&packet) {
                    let mut c = locked(counts);
                    let c = c.entry(p.a.ifindex).or_default();
                    c.sent = c.sent.saturating_add(1);
                }
            }
            let i = p.a.ifindex;
            p.routers.retain(|a, r| {
                let expired = r.1.is_some_and(|e| e <= t);
                if expired {
                    news.push(Heard { ifindex: i, addr: *a, mac: None });
                }
                !expired
            });
        }
        if !news.into_iter().all(&found) {
            return ports;
        }
    }
}

// ---- for another process ----

/// Without the ports, which have a socket each.
#[derive(Serialize, Deserialize)]
struct RaRecord {
    sent: Vec<Advert>,
    routers: BTreeMap<(u32, Ipv6Addr), Option<Mac>>,
    #[serde(default)]
    counts: HashMap<u32, Count>,
}

#[derive(Serialize, Deserialize)]
struct PortRecord {
    advert: Advert,
    count: u32,
    #[serde(with = "time")]
    next: Instant,
    #[serde(default, with = "maybe_time")]
    last: Option<Instant>,
    routers: Vec<RouterRecord>,
}

#[derive(Serialize, Deserialize)]
struct RouterRecord {
    addr: Ipv6Addr,
    mac: Option<Mac>,
    #[serde(default, with = "maybe_time")]
    until: Option<Instant>,
}

impl Ra {
    pub fn export(&self, out: &mut Out) -> io::Result<()> {
        out.put("router advertisements", &RaRecord { sent: self.sent.clone(), routers: self.routers.clone(), counts: locked(&self.counts).clone() })?;
        self.ports.iter().try_for_each(|p| {
            let routers = p.routers.iter().map(|(addr, (mac, until))| RouterRecord { addr: *addr, mac: *mac, until: *until }).collect();
            let r = PortRecord { advert: p.a.clone(), count: p.count, next: p.next, last: p.last, routers };
            out.put_with("advertising port", &r, &[p.sock.socket().as_fd()])
        })
    }

    pub fn adopt(&mut self, r: &mut Record) -> io::Result<bool> {
        match r.kind() {
            "router advertisements" => {
                let r: RaRecord = r.get()?;
                (self.sent, self.routers) = (r.sent, r.routers);
                *locked(&self.counts) = r.counts;
            }
            "advertising port" => {
                let p: PortRecord = r.get()?;
                let sock = Sock::from_fd(r.fd()?, true, p.advert.ifindex);
                let routers = p.routers.into_iter().map(|r| (r.addr, (r.mac, r.until))).collect();
                self.ports.push(Port { a: p.advert, sock, count: p.count, next: p.next, last: p.last, routers });
            }
            _ => return Ok(false),
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packet() {
        let c = RaConf {
            managed: true, preference: Some(Preference::High), mtu: Some(1400), lifetime: Some(1800),
            rdnss: vec![("2001:db8::53".parse().unwrap(), Some(60))], dnssl: vec![("example.com".into(), None)],
            nat64: [("64:ff9b::/96".parse().unwrap(), None)].into(),
            ..Default::default()
        };
        let own = ("2001:db8:1::/64".parse().unwrap(), "2001:db8:1::1".parse().unwrap());
        let b = compose(&c, 600_000, &[2, 0, 0, 0, 0, 9], &[own]);
        assert_eq!(b[..16], [134, 0, 0, 0, 64, 0x88, 7, 8, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(b.len() % 8, 0);
        let mut o = &b[16..];
        let mut types = vec![];
        while !o.is_empty() {
            types.push((o[0], o[1]));
            o = &o[o[1] as usize * 8..];
        }
        // 13 bytes of name after 8 of header: 24 in all.
        assert_eq!(types, [(1, 1), (5, 1), (3, 4), (25, 3), (31, 3), (38, 2)]);
        assert_eq!(parse_mac_option(&b[16..]), Some([2, 0, 0, 0, 0, 9]));
        assert_eq!(b[32..36], [3, 4, 64, 0xc0]);
        assert_eq!(b[b.len() - 14..b.len() - 8], [7, 0x08, 0, 0x64, 0xff, 0x9b]);
    }
}
