//! The RIB for protocols in other processes, over a Unix socket.
//!
//! [`connect`] gives a [`RibClient`] that behaves like one in the RIB's own
//! process, with these additions:
//!
//! - If the RIB goes away, the sink gets [`RibEvent::Closed`] as its last event,
//!   and all calls fail from then on. Connect again and submit everything.
//! - If a protocol crashes, that is, its connection ends without the client having
//!   been dropped, its routes are held for [`CRASH_HOLD`] as after
//!   [`RibClient::hold_routes`]. The next client should call [`RibClient::sweep`]
//!   once it has submitted all its routes.
//! - [`RibClient::submit`] blocks while the RIB is busy, as it does without a
//!   socket between. Events never block the RIB: they are queued for a slow
//!   client, and one that is hopelessly behind is disconnected.

use crate::wire::{dial, get_number, lock, put_message, put_number, read_message, wrong_data, Acceptor, Reader, ThreadStart, Wire, USE};
use crate::*;
use crate::{wire_enum, wire_struct};
use std::io::{self, BufReader, Write};
use std::net::Shutdown;
use std::os::fd::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

pub const CRASH_HOLD: Duration = Duration::from_secs(300);

/// So many events, or routes in them, may wait for a client.
const MAX_WAITING: usize = 20_000_000;

// ---- encoding ----

impl Wire for Proto {
    fn put(&self, out: &mut Vec<u8>) {
        out.push(*self as u8)
    }
    fn get(r: &mut Reader) -> Option<Proto> {
        let n = r.byte()?;
        Proto::ALL.into_iter().find(|p| *p as u8 == n)
    }
}

impl Wire for VrfId {
    fn put(&self, out: &mut Vec<u8>) {
        self.0.put(out)
    }
    fn get(r: &mut Reader) -> Option<VrfId> {
        u32::get(r).map(VrfId)
    }
}

impl Wire for Labels {
    fn put(&self, out: &mut Vec<u8>) {
        out.push(self.len);
        self.as_slice().iter().for_each(|l| l.put(out));
    }
    fn get(r: &mut Reader) -> Option<Labels> {
        Vec::get(r).and_then(|v: Vec<u32>| Labels::new(&v))
    }
}

impl Wire for Segments {
    fn put(&self, out: &mut Vec<u8>) {
        out.push(self.reduced as u8);
        out.push(self.len);
        self.as_slice().iter().for_each(|s| s.put(out));
    }
    fn get(r: &mut Reader) -> Option<Segments> {
        let reduced = u8::get(r)? != 0;
        Vec::get(r).and_then(|v: Vec<Ipv6Addr>| Segments::new(&v)).map(|s| s.reduced(reduced))
    }
}

/// Routes are what there is most of, so they take few bytes:
/// flags, prefix length, the significant bytes of the prefix, and the number of
/// the attributes unless they are those of the route before.
const V6: u8 = 1;
const WITHDRAW: u8 = 2;
const SAME: u8 = 4;

impl Wire for RouteBatch {
    fn put(&self, out: &mut Vec<u8>) {
        self.vrf.put(out);
        self.attrs.put(out);
        put_number(self.ops.len() as u64, out);
        out.reserve(self.ops.len() * 6);
        let mut last = None;
        for o in &self.ops {
            let how = match o.attrs {
                None => WITHDRAW,
                Some(a) if last == Some(a) => SAME,
                Some(_) => 0,
            };
            out.extend_from_slice(&[how | if o.prefix.is_ipv6() { V6 } else { 0 }, o.prefix.len()]);
            wire::put_address(&o.prefix, out);
            if let (Some(a), 0) = (o.attrs, how) {
                a.0.put(out);
                last = o.attrs;
            }
        }
    }
    fn get(r: &mut Reader) -> Option<RouteBatch> {
        let vrf = Wire::get(r)?;
        let attrs: Vec<RouteAttrs> = Wire::get(r)?;
        let n = get_number(r)? as usize;
        // At least two bytes each.
        let mut ops = Vec::with_capacity(n.min(r.0.len() / 2));
        let mut last = None;
        for _ in 0..n {
            let how = r.byte()?;
            let len = r.byte()?;
            let prefix = wire::get_address(how & V6 != 0, len, r)?;
            let a = match how & !V6 {
                WITHDRAW => None,
                SAME => Some(last?),
                0 => {
                    let a = AttrsRef(u32::get(r)?);
                    last = Some(a).filter(|a| a.index() < attrs.len());
                    Some(last?)
                }
                _ => return None,
            };
            ops.push(RouteOp { prefix, attrs: a });
        }
        Some(RouteBatch { vrf, attrs, ops })
    }
}

wire_struct! {
    NextHop { gateway, ifindex, vrf, weight, onlink, blackhole, reject, encap, backup, color }
    NextHopGroup { nexthops, recursive }
    RouteAttrs { group, distance, metric, tag, src, mtu }
    InterfaceInfo { ifindex, name, vrf, mtu, mac, admin_up, oper_up, kind, parent, speed, loopback, broadcast, pointopoint, multicast, addrs }
    InterfaceAddr { addr, len, peer }
    VrfInfo { id, name, table, router_id }
    NextHopStatus { vrf, addr, color, reachable, connected, metric, ifindexes, labels, nexthops, distance, prefix }
    FecLabel { gateway, ifindex, label }
    VniInfo { vni, l3, up, vrf, local_vtep, svi, router_mac }
    MacFlags { sticky, gateway, router }
    LocalMac { vni, mac, ip, flags, seq, esi }
    RemoteMac { dest, flags, seq }
    SegmentInfo { esi, ifindex, up, df_preference, vnis }
    Locator { name, prefix, block_len, node_len, func_len, usid, psp }
    FlowActions { rate_bytes, rate_packets, redirect_vrf, redirect_to, set_dscp, continue_ }
    FlowRule { ipv6, matches, actions, interfaces }
    RedistributedRoute { prefix, proto, route }
    StaticSid { sid, action, locator }
    Subscription { interfaces, vrfs, redistribute, fib_results, evpn, locators, static_sids, vxlan_groups }
}

wire_enum! {
    Encap { 0 => None, 1 => Mpls(l), 2 => Srv6(s), 3 => Vxlan { vni, router_mac } }
    LabelAction { 0 => PopToVrf(v), 1 => Forward(g) }
    MacDest { 0 => Vtep(a), 1 => Segment(e) }
    SidAction { 0 => End, 1 => EndX { gateway, ifindex }, 2 => EndDt4(v), 3 => EndDt6(v), 4 => EndDt46(v) }
    FlowMatch {
        0 => Destination(p), 1 => Source(p), 2 => Protocol(r), 3 => Port(r), 4 => DestinationPort(r), 5 => SourcePort(r),
        6 => IcmpType(r), 7 => IcmpCode(r), 8 => TcpFlags(f), 9 => Length(r), 10 => Dscp(r), 11 => Fragment(f),
        12 => DestinationBits { mask, value }, 13 => SourceBits { mask, value }, 14 => FlowLabel(l),
    }
    FragmentKind { 0 => DontFragment, 1 => IsFragment, 2 => First, 3 => Last, 4 => NotFragment }
    RibEvent {
        0 => Interface(i), 1 => InterfaceGone { ifindex, name }, 2 => Vrf(v), 3 => VrfGone { id, name }, 4 => NextHop(n),
        5 => Redistribute { vrf, routes }, 6 => FibResult { vrf, installed, failed }, 7 => Labels { start, size },
        8 => LabelFailed { label, error }, 9 => SidFailed { sid, error }, 10 => Vni(v), 11 => VniGone { vni },
        12 => LocalMac(m), 13 => LocalMacGone { vni, mac, ip }, 14 => Segment(s), 15 => SegmentGone { esi },
        16 => Locator(l), 17 => LocatorGone { name }, 18 => RouterNeighbor { ifindex, addr, mac, up }, 19 => Closed,
        20 => VxlanGroups(l), 21 => Policy { color, endpoint, up },
        22 => StaticSid(s), 23 => StaticSidGone { sid },
    }
    Request {
        0 => Bye, 1 => Hello(p), 2 => Submit(b), 3 => Subscribe(s), 4 => Track(v, a, c), 5 => Untrack(v, a, c), 6 => Flush(v),
        7 => AllocateLabels(n), 8 => ReserveLabels(s, n), 9 => ReleaseLabels(s, n), 10 => SetLabels(l), 11 => SetFec(p, l),
        12 => SetPolicy(c, e, p), 13 => HoldRoutes(t), 14 => Sweep, 15 => SetProtodown(i, d), 16 => SetFlood(n, a, o),
        17 => SetRemoteMac(n, m, i, r), 18 => SetEsVteps(e, v), 19 => SetEsDf(e, d), 20 => SetSid(s, a), 21 => SetFlows(v, r),
        22 => SetAdvertise(i, o),
    }
}

#[derive(Debug, PartialEq)]
enum Request {
    /// The client was dropped, rather than lost.
    Bye,
    /// Always the first.
    Hello(Proto),
    Submit(RouteBatch),
    Subscribe(Subscription),
    Track(VrfId, IpAddr, u32),
    Untrack(VrfId, IpAddr, u32),
    Flush(Option<VrfId>),
    AllocateLabels(u32),
    ReserveLabels(u32, u32),
    ReleaseLabels(u32, u32),
    SetLabels(Vec<(u32, Option<LabelAction>)>),
    SetFec(Prefix, Vec<FecLabel>),
    SetPolicy(u32, IpAddr, Option<NextHopGroup>),
    HoldRoutes(Duration),
    Sweep,
    SetProtodown(u32, bool),
    SetFlood(u32, IpAddr, bool),
    SetRemoteMac(u32, Mac, Option<IpAddr>, Option<RemoteMac>),
    SetEsVteps(Esi, Vec<IpAddr>),
    SetEsDf(Esi, bool),
    SetSid(Ipv6Addr, Option<SidAction>),
    SetFlows(VrfId, Vec<FlowRule>),
    SetAdvertise(u32, bool),
}

// ---- the protocol's end ----

struct Remote {
    /// The socket, and space to encode in.
    out: Mutex<(UnixStream, Vec<u8>)>,
    /// Dropped: no more events.
    done: Arc<AtomicBool>,
}

/// Connect to the RIB at `path`, and return once it has answered. If there is a
/// socket but nobody serves it at the moment, this waits.
pub fn connect(path: &Path, proto: Proto, mut sink: EventSink) -> io::Result<Box<dyn RibClient>> {
    let s = dial(path, USE)?;
    let input = s.try_clone()?;
    let done = Arc::new(AtomicBool::new(false));
    let c = Remote { out: Mutex::new((s, vec![])), done: done.clone() };
    c.send(Request::Hello(proto)).map_err(|_| io::ErrorKind::ConnectionReset)?;
    std::thread::Builder::new().name("rib-events".into()).spawn(move || {
        let mut input = BufReader::with_capacity(1 << 16, input);
        let mut buf = vec![];
        loop {
            let e = read_message(&mut input, &mut buf);
            if done.load(Relaxed) {
                return;
            }
            match e {
                Ok(Some(RibEvent::Closed)) | Ok(None) => break,
                Ok(Some(e)) => sink(e),
                Err(e) => {
                    eprintln!("connection to the RIB: {e}");
                    break;
                }
            }
        }
        // Calls must fail from now on.
        let _ = input.get_ref().shutdown(Shutdown::Both);
        sink(RibEvent::Closed);
    })?;
    Ok(Box::new(c))
}

impl Remote {
    fn send(&self, r: Request) -> Result<(), RibClosed> {
        let mut g = lock(&self.out);
        let (s, buf) = &mut *g;
        buf.clear();
        put_message(&r, buf);
        let sent = s.write_all(buf);
        if buf.capacity() > 1 << 20 {
            *buf = vec![];
        }
        sent.map_err(|_| RibClosed)
    }
}

impl Drop for Remote {
    fn drop(&mut self) {
        self.done.store(true, Relaxed);
        let _ = self.send(Request::Bye);
        // What has been sent still arrives.
        let _ = lock(&self.out).0.shutdown(Shutdown::Both);
    }
}

impl RibClient for Remote {
    fn submit(&self, b: RouteBatch) -> Result<(), RibClosed> {
        self.send(Request::Submit(b))
    }
    fn subscribe(&self, s: Subscription) -> Result<(), RibClosed> {
        self.send(Request::Subscribe(s))
    }
    fn track_nexthop(&self, vrf: VrfId, a: IpAddr) -> Result<(), RibClosed> {
        self.send(Request::Track(vrf, a, 0))
    }
    fn untrack_nexthop(&self, vrf: VrfId, a: IpAddr) -> Result<(), RibClosed> {
        self.send(Request::Untrack(vrf, a, 0))
    }
    fn flush(&self, vrf: Option<VrfId>) -> Result<(), RibClosed> {
        self.send(Request::Flush(vrf))
    }
    fn allocate_labels(&self, size: u32) -> Result<(), RibClosed> {
        self.send(Request::AllocateLabels(size))
    }
    fn reserve_labels(&self, start: u32, size: u32) -> Result<(), RibClosed> {
        self.send(Request::ReserveLabels(start, size))
    }
    fn release_labels(&self, start: u32, size: u32) -> Result<(), RibClosed> {
        self.send(Request::ReleaseLabels(start, size))
    }
    fn set_labels(&self, l: Vec<(u32, Option<LabelAction>)>) -> Result<(), RibClosed> {
        self.send(Request::SetLabels(l))
    }
    fn set_fec(&self, p: Prefix, l: Vec<FecLabel>) -> Result<(), RibClosed> {
        self.send(Request::SetFec(p, l))
    }
    fn set_policy(&self, color: u32, end: IpAddr, path: Option<NextHopGroup>) -> Result<(), RibClosed> {
        self.send(Request::SetPolicy(color, end, path))
    }
    fn track_colored(&self, vrf: VrfId, a: IpAddr, color: u32) -> Result<(), RibClosed> {
        self.send(Request::Track(vrf, a, color))
    }
    fn untrack_colored(&self, vrf: VrfId, a: IpAddr, color: u32) -> Result<(), RibClosed> {
        self.send(Request::Untrack(vrf, a, color))
    }
    fn hold_routes(&self, time: Duration) -> Result<(), RibClosed> {
        self.send(Request::HoldRoutes(time))
    }
    fn sweep(&self) -> Result<(), RibClosed> {
        self.send(Request::Sweep)
    }
    fn set_protodown(&self, ifindex: u32, down: bool) -> Result<(), RibClosed> {
        self.send(Request::SetProtodown(ifindex, down))
    }
    fn set_flood(&self, vni: u32, vtep: IpAddr, on: bool) -> Result<(), RibClosed> {
        self.send(Request::SetFlood(vni, vtep, on))
    }
    fn set_remote_mac(&self, vni: u32, mac: Mac, ip: Option<IpAddr>, r: Option<RemoteMac>) -> Result<(), RibClosed> {
        self.send(Request::SetRemoteMac(vni, mac, ip, r))
    }
    fn set_es_vteps(&self, esi: Esi, v: Vec<IpAddr>) -> Result<(), RibClosed> {
        self.send(Request::SetEsVteps(esi, v))
    }
    fn set_es_df(&self, esi: Esi, df: bool) -> Result<(), RibClosed> {
        self.send(Request::SetEsDf(esi, df))
    }
    fn set_sid(&self, sid: Ipv6Addr, a: Option<SidAction>) -> Result<(), RibClosed> {
        self.send(Request::SetSid(sid, a))
    }
    fn set_flows(&self, vrf: VrfId, r: Vec<FlowRule>) -> Result<(), RibClosed> {
        self.send(Request::SetFlows(vrf, r))
    }
    fn set_advertise(&self, ifindex: u32, on: bool) -> Result<(), RibClosed> {
        self.send(Request::SetAdvertise(ifindex, on))
    }
}

// ---- the RIB's end ----

/// Connections by protocol, for [`Known::enter`].
#[derive(Default)]
struct Known {
    all: Mutex<Vec<(Proto, u64, UnixStream)>>,
    left: Condvar,
}

impl Known {
    /// A protocol that has crashed may be back before everything it had sent is
    /// processed. Wait for that, or its new routes would be held as old ones.
    fn enter(&self, proto: Proto, id: u64, s: UnixStream) {
        let mut all = lock(&self.all);
        let dead: Vec<u64> = all.iter().filter(|c| c.0 == proto && hung_up(&c.2)).map(|c| c.1).collect();
        all.push((proto, id, s));
        while all.iter().any(|c| dead.contains(&c.1)) {
            all = self.left.wait(all).unwrap_or_else(|e| e.into_inner());
        }
    }
    fn leave(&self, id: u64) {
        lock(&self.all).retain(|c| c.1 != id);
        self.left.notify_all();
    }
}

fn hung_up(s: &UnixStream) -> bool {
    let mut p = libc::pollfd { fd: s.as_raw_fd(), events: 0, revents: 0 };
    unsafe { libc::poll(&mut p, 1, 0) > 0 && p.revents & libc::POLLHUP != 0 }
}

/// Serve the RIB on `listener` until the result is dropped.
pub fn serve(listener: UnixListener, rib: Arc<dyn RibService>, start: ThreadStart) -> io::Result<Acceptor> {
    let known = Known::default();
    let next = AtomicUsize::new(0);
    let begin = start.clone();
    Acceptor::start("rib-client", listener, start, move |s| {
        let id = next.fetch_add(1, Relaxed) as u64;
        if let Err(e) = session(s, id, &*rib, &known, &begin) {
            eprintln!("client of the RIB: {e}");
        }
        known.leave(id);
    })
}

fn session(s: UnixStream, id: u64, rib: &dyn RibService, known: &Known, start: &ThreadStart) -> io::Result<()> {
    let mut input = BufReader::with_capacity(1 << 16, s.try_clone()?);
    let mut buf = vec![];
    let proto = match read_message(&mut input, &mut buf)? {
        Some(Request::Hello(p)) => p,
        None => return Ok(()),
        _ => return Err(wrong_data()),
    };
    known.enter(proto, id, s.try_clone()?);

    let (tx, rx) = channel::<RibEvent>();
    let waiting = Arc::new(AtomicUsize::new(0));
    let (w, out, begin) = (waiting.clone(), s.try_clone()?, start.clone());
    let writer = std::thread::Builder::new().name("rib-events".into()).spawn(move || {
        begin();
        let _ = write_events(&out, &rx, &w);
        // The RIB is gone, or the client.
        let _ = out.shutdown(Shutdown::Both);
    })?;
    let rib = rib.connect(proto, sink(tx, waiting, s.try_clone()?));
    let mut held = false;
    let mut end = Err(RibClosed);
    if let Ok(rib) = rib {
        end = Ok(());
        loop {
            let r = match read_message(&mut input, &mut buf) {
                Ok(Some(Request::Bye)) => break,
                Ok(Some(r)) => r,
                e => {
                    if !held {
                        let _ = rib.hold_routes(CRASH_HOLD);
                    }
                    if let Err(e) = e {
                        eprintln!("client of the RIB ({}): {e}", proto.name());
                    }
                    break;
                }
            };
            held |= matches!(r, Request::HoldRoutes(_));
            end = carry_out(&*rib, r);
            if end.is_err() {
                break;
            }
        }
        // The RIB drops the sink with it, which ends the writer.
        drop(rib);
    }
    let _ = end;
    let _ = s.shutdown(Shutdown::Both);
    let _ = writer.join();
    Ok(())
}

fn carry_out(rib: &dyn RibClient, r: Request) -> Result<(), RibClosed> {
    match r {
        // Not in the middle.
        Request::Bye | Request::Hello(_) => Ok(()),
        Request::Submit(b) => rib.submit(b),
        Request::Subscribe(s) => rib.subscribe(s),
        Request::Track(v, a, 0) => rib.track_nexthop(v, a),
        Request::Track(v, a, c) => rib.track_colored(v, a, c),
        Request::Untrack(v, a, 0) => rib.untrack_nexthop(v, a),
        Request::Untrack(v, a, c) => rib.untrack_colored(v, a, c),
        Request::Flush(v) => rib.flush(v),
        Request::AllocateLabels(n) => rib.allocate_labels(n),
        Request::ReserveLabels(s, n) => rib.reserve_labels(s, n),
        Request::ReleaseLabels(s, n) => rib.release_labels(s, n),
        Request::SetLabels(l) => rib.set_labels(l),
        Request::SetFec(p, l) => rib.set_fec(p, l),
        Request::SetPolicy(c, e, p) => rib.set_policy(c, e, p),
        Request::HoldRoutes(t) => rib.hold_routes(t),
        Request::Sweep => rib.sweep(),
        Request::SetProtodown(i, d) => rib.set_protodown(i, d),
        Request::SetFlood(n, a, on) => rib.set_flood(n, a, on),
        Request::SetRemoteMac(n, m, i, r) => rib.set_remote_mac(n, m, i, r),
        Request::SetEsVteps(e, v) => rib.set_es_vteps(e, v),
        Request::SetEsDf(e, d) => rib.set_es_df(e, d),
        Request::SetSid(s, a) => rib.set_sid(s, a),
        Request::SetFlows(v, r) => rib.set_flows(v, r),
        Request::SetAdvertise(i, on) => rib.set_advertise(i, on),
    }
}

fn weight(e: &RibEvent) -> usize {
    1 + match e {
        RibEvent::Redistribute { routes, .. } => routes.len(),
        RibEvent::FibResult { installed, failed, .. } => installed.len() + failed.len(),
        _ => 0,
    }
}

fn sink(tx: Sender<RibEvent>, waiting: Arc<AtomicUsize>, s: UnixStream) -> EventSink {
    Box::new(move |e| {
        if waiting.fetch_add(weight(&e), Relaxed) > MAX_WAITING {
            let _ = s.shutdown(Shutdown::Both);
            return;
        }
        let _ = tx.send(e);
    })
}

fn write_events(mut out: &UnixStream, rx: &Receiver<RibEvent>, waiting: &AtomicUsize) -> io::Result<()> {
    let mut buf = vec![];
    while let Ok(e) = rx.recv() {
        buf.clear();
        let mut next = Some(e);
        while let Some(e) = next {
            waiting.fetch_sub(weight(&e), Relaxed);
            put_message(&e, &mut buf);
            next = if buf.len() < 1 << 16 { rx.try_recv().ok() } else { None };
        }
        out.write_all(&buf)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::RecvTimeoutError;

    fn a(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn batch() -> RouteBatch {
        let mut b = RouteBatch::new(VrfId(7));
        let hops = vec![
            NextHop { weight: 200, color: 9, backup: true, ..NextHop::gateway(a("10.0.0.1")).with_encap(Encap::Mpls(Labels::new(&[16, 1_000_000]).unwrap())) },
            NextHop { vrf: Some(VrfId(3)), onlink: true, ..NextHop::interface(4).with_encap(Encap::Srv6(Segments::new(&["fc00::1".parse().unwrap()]).unwrap().reduced(true))) },
            NextHop::blackhole().with_encap(Encap::Vxlan { vni: 100, router_mac: [1, 2, 3, 4, 5, 6] }),
        ];
        let x = b.attrs(RouteAttrs { tag: 5, src: Some(a("::1")), ..RouteAttrs::new(NextHopGroup::new(hops, false), 200).metric(u32::MAX).mtu(1400) });
        let y = b.attrs(RouteAttrs::new(NextHopGroup::gateway(a("2001:db8::1")), 20));
        for (p, k) in [("0.0.0.0/0", x), ("10.128.0.0/9", x), ("1.2.3.4/32", y), ("2001:db8::/33", y), ("::/0", x), ("::1/128", x)] {
            b.add(p.parse().unwrap(), k);
        }
        b.withdraw("10.0.0.0/8".parse().unwrap());
        b.add("11.0.0.0/8".parse().unwrap(), x);
        b
    }

    fn requests() -> Vec<Request> {
        let flows = vec![FlowRule {
            ipv6: true,
            matches: vec![
                FlowMatch::Destination("fc00::/7".parse().unwrap()), FlowMatch::Protocol(vec![(6, 6), (17, 20)]), FlowMatch::TcpFlags(vec![(2, 2)]),
                FlowMatch::Fragment(vec![FragmentKind::First, FragmentKind::NotFragment]),
                FlowMatch::SourceBits { mask: "0:ff::".parse().unwrap(), value: "0:12::".parse().unwrap() }, FlowMatch::FlowLabel(vec![(1, 0xfffff)]),
            ],
            actions: FlowActions { rate_bytes: Some(u64::MAX), set_dscp: Some(46), continue_: true, ..Default::default() },
            interfaces: vec!["eth0".into()],
        }];
        let fec = FecLabel { gateway: a("10.0.0.1"), ifindex: 3, label: 17 };
        vec![
            Request::Hello(Proto::SrTe), Request::Submit(batch()), Request::Submit(RouteBatch::default()),
            Request::Subscribe(Subscription { interfaces: true, redistribute: vec![Proto::Ospf, Proto::Static], locators: true, ..Default::default() }),
            Request::Track(VrfId(1), a("1.1.1.1"), 0), Request::Untrack(VrfId(1), a("::1"), 5), Request::Flush(None), Request::Flush(Some(VrfId(2))),
            Request::AllocateLabels(10), Request::ReserveLabels(16000, 8000), Request::ReleaseLabels(16, 1),
            Request::SetLabels(vec![(100, None), (101, Some(LabelAction::PopToVrf(VrfId(9)))), (102, Some(LabelAction::Forward(NextHopGroup::gateway(a("1.1.1.1")))))]),
            Request::SetFec("1.1.1.1/32".parse().unwrap(), vec![fec]), Request::SetPolicy(1, a("1.1.1.1"), None), Request::HoldRoutes(Duration::from_millis(1500)), Request::Sweep,
            Request::SetProtodown(1, true), Request::SetFlood(10, a("1.1.1.1"), false),
            Request::SetRemoteMac(1, [9; 6], Some(a("1.1.1.1")), Some(RemoteMac { dest: MacDest::Segment([7; 10]), flags: MacFlags { sticky: true, ..Default::default() }, seq: 4 })),
            Request::SetEsVteps([1; 10], vec![a("1.1.1.1"), a("::1")]), Request::SetEsDf([1; 10], false),
            Request::SetSid("fc00::1".parse().unwrap(), Some(SidAction::EndX { gateway: a("fe80::1"), ifindex: 2 })), Request::SetFlows(VrfId(0), flows),
            Request::SetAdvertise(300, true), Request::Bye,
        ]
    }

    fn events() -> Vec<RibEvent> {
        let addr = InterfaceAddr { addr: a("10.0.0.1"), len: 31, peer: Some(a("10.0.0.0")) };
        let p: Prefix = "10.0.0.0/8".parse().unwrap();
        vec![
            RibEvent::Interface(InterfaceInfo {
                ifindex: 1000, name: "eth0.7".into(), vrf: VrfId(4), mtu: 9000, mac: vec![1, 2, 3, 4, 5, 6], admin_up: true, oper_up: false, kind: "vlan".into(),
                parent: 2, speed: Some(400_000), loopback: false, broadcast: true, pointopoint: false, multicast: true, addrs: vec![addr],
            }),
            RibEvent::InterfaceGone { ifindex: 1, name: "\u{fc}".into() },
            RibEvent::Vrf(VrfInfo { id: VrfId(2), name: "RED".into(), table: 1001, router_id: Some("1.1.1.1".parse().unwrap()) }),
            RibEvent::VrfGone { id: VrfId(2), name: String::new() },
            RibEvent::NextHop(NextHopStatus {
                vrf: VrfId(0), addr: a("1.1.1.1"), color: 1, reachable: true, connected: false, metric: 20, ifindexes: vec![1, 2], labels: Labels::new(&[3]).unwrap(),
                nexthops: vec![NextHop::gateway(a("10.0.0.2"))], distance: 110, prefix: Some(p),
            }),
            RibEvent::Redistribute { vrf: VrfId(0), routes: vec![RedistributedRoute { prefix: p, proto: Proto::Kernel, route: None }] },
            RibEvent::FibResult { vrf: VrfId(0), installed: vec![p, "::/0".parse().unwrap()], failed: vec![] },
            RibEvent::Labels { start: 24000, size: 100 }, RibEvent::LabelFailed { label: 1, error: "no".into() },
            RibEvent::SidFailed { sid: "::1".parse().unwrap(), error: "no".into() },
            RibEvent::Vni(VniInfo { vni: 100, l3: true, up: true, vrf: VrfId(2), local_vtep: None, svi: 7, router_mac: Some([1; 6]) }), RibEvent::VniGone { vni: 1 },
            RibEvent::LocalMac(LocalMac { vni: 1, mac: [1; 6], ip: None, flags: MacFlags::default(), seq: 0, esi: Some([3; 10]) }),
            RibEvent::LocalMacGone { vni: 1, mac: [1; 6], ip: Some(a("::1")) },
            RibEvent::Segment(SegmentInfo { esi: [1; 10], ifindex: 1, up: true, df_preference: 32767, vnis: vec![1, 2] }), RibEvent::SegmentGone { esi: [1; 10] },
            RibEvent::Locator(Locator { name: "L".into(), prefix: "fc00:1::/32".parse().unwrap(), block_len: 24, node_len: 8, func_len: 16, usid: true, psp: true }),
            RibEvent::StaticSid(StaticSid { sid: "fc00::1".parse().unwrap(), action: SidAction::End, locator: None }), RibEvent::StaticSidGone { sid: "fc00::1".parse().unwrap() },
            RibEvent::LocatorGone { name: "L".into() }, RibEvent::RouterNeighbor { ifindex: 1, addr: "fe80::1".parse().unwrap(), mac: None, up: true }, RibEvent::Closed,
            RibEvent::Policy { color: 7, endpoint: a("::1"), up: true },
            RibEvent::VxlanGroups(vec![(a("10.0.0.1"), a("239.1.1.1"))]),
        ]
    }

    /// Everything survives, and nothing that is cut or changed leads to a panic.
    fn check<T: Wire + PartialEq + std::fmt::Debug>(v: &T) {
        let mut b = vec![];
        v.put(&mut b);
        let mut r = Reader(&b);
        assert_eq!(T::get(&mut r).as_ref(), Some(v));
        assert!(r.0.is_empty());
        for n in 0..b.len() {
            assert_eq!(T::get(&mut Reader(&b[..n])), None, "{v:?} cut to {n} bytes");
            for x in [0, 1, 0x7f, 0xff] {
                let mut c = b.clone();
                c[n] = x;
                T::get(&mut Reader(&c));
            }
        }
    }

    #[test]
    fn encoding() {
        requests().iter().for_each(check);
        events().iter().for_each(check);
        let mut b = RouteBatch::new(VrfId::DEFAULT);
        let k = b.attrs(RouteAttrs::new(NextHopGroup::gateway(a("1.1.1.1")), 20));
        (0..1000).for_each(|i| b.add(Prefix::v4(i << 8, 24), k));
        let mut out = vec![];
        b.put(&mut out);
        assert!(out.len() < 5100, "{}", out.len());
    }

    /// Notes what it is asked to do, and answers each nexthop request.
    struct Mock {
        log: Sender<String>,
        sink: Mutex<EventSink>,
    }
    impl Drop for Mock {
        fn drop(&mut self) {
            let _ = self.log.send("drop".into());
        }
    }
    impl RibClient for Mock {
        fn submit(&self, b: RouteBatch) -> Result<(), RibClosed> {
            let _ = self.log.send(format!("{} routes", b.len()));
            Ok(())
        }
        fn subscribe(&self, _: Subscription) -> Result<(), RibClosed> {
            events().into_iter().filter(|e| *e != RibEvent::Closed).for_each(|e| (lock(&self.sink))(e));
            Ok(())
        }
        fn track_nexthop(&self, _: VrfId, _: IpAddr) -> Result<(), RibClosed> {
            Err(RibClosed)
        }
        fn untrack_nexthop(&self, _: VrfId, _: IpAddr) -> Result<(), RibClosed> {
            Ok(())
        }
        fn flush(&self, _: Option<VrfId>) -> Result<(), RibClosed> {
            Ok(())
        }
        fn hold_routes(&self, t: Duration) -> Result<(), RibClosed> {
            let _ = self.log.send(format!("hold {}", t.as_secs()));
            Ok(())
        }
    }
    struct Service(Mutex<Sender<String>>);
    impl RibService for Service {
        fn connect(&self, _: Proto, sink: EventSink) -> Result<Box<dyn RibClient>, RibClosed> {
            Ok(Box::new(Mock { log: lock(&self.0).clone(), sink: Mutex::new(sink) }))
        }
    }

    #[test]
    fn connections() {
        let path = std::env::temp_dir().join(format!("rib-api-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        let (tx, log) = channel();
        let again = listener.try_clone().unwrap();
        let service = Arc::new(Service(Mutex::new(tx)));
        let server = serve(listener, service.clone(), Arc::new(|| {})).unwrap();
        let next = |r: &Receiver<String>| r.recv_timeout(Duration::from_secs(5)).unwrap();
        let client = || {
            let (tx, rx) = channel();
            (connect(&path, Proto::Bgp, Box::new(move |e| drop(tx.send(e)))).unwrap(), rx)
        };

        let (c, e) = client();
        c.submit(batch()).unwrap();
        assert_eq!(next(&log), "8 routes");
        c.subscribe(Subscription::default()).unwrap();
        for want in events().into_iter().filter(|e| *e != RibEvent::Closed) {
            assert_eq!(e.recv_timeout(Duration::from_secs(5)).unwrap(), want);
        }
        // A regular end, right after more work: nothing gets lost.
        c.submit(batch()).unwrap();
        drop(c);
        assert_eq!((next(&log), next(&log)), ("8 routes".into(), "drop".into()));
        assert_eq!(e.recv_timeout(Duration::from_secs(5)), Err(RecvTimeoutError::Disconnected));

        // Lost, and nonsense.
        for bad in [&[][..], &[3, 0, 0, 0, 99, 1, 2], &[0xff; 9]] {
            let mut s = dial(&path, USE).unwrap();
            let mut hello = vec![];
            put_message(&Request::Hello(Proto::Bgp), &mut hello);
            s.write_all(&hello).unwrap();
            s.write_all(bad).unwrap();
            if bad.is_empty() {
                drop(s);
            }
            assert_eq!((next(&log), next(&log)), ("hold 300".into(), "drop".into()));
        }

        // The RIB has ended by itself.
        let (c, e) = client();
        c.track_nexthop(VrfId::DEFAULT, a("1.1.1.1")).unwrap();
        assert_eq!(e.recv_timeout(Duration::from_secs(5)), Ok(RibEvent::Closed));
        assert_eq!(c.sweep(), Err(RibClosed));
        assert_eq!(next(&log), "drop");

        // The process ends; the next one gets those who have come meanwhile.
        let (_c, e) = client();
        drop(server);
        assert_eq!(e.recv_timeout(Duration::from_secs(5)), Ok(RibEvent::Closed));
        assert!(matches!(next(&log).as_str(), "hold 300" | "drop"));
        let p = path.clone();
        let early = std::thread::spawn(move || connect(&p, Proto::Bgp, Box::new(|_| {})).map(drop));
        std::thread::sleep(Duration::from_millis(50));
        assert!(!early.is_finished());
        let _server = serve(again, service, Arc::new(|| {})).unwrap();
        early.join().unwrap().unwrap();
        let _ = std::fs::remove_file(&path);
    }
}
