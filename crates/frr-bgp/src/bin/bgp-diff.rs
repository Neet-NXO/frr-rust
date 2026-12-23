//! Drives simulated neighbours from a script and prints what the device under
//! test advertises to each of them. Running the same script against FRR and
//! frr-bgpd and comparing the output shows differences in behaviour; see
//! tests/interop/run.sh.
//!
//!   peer N [as=ASN] [af=v4,vpn4,...] [addpath] [noas4] [gr] [role=NAME] [orf] [oad]
//!   send N ITEM [attributes]      withdraw N ITEM      eor N [family]
//!   refresh N                     close N              notify N CODE SUB
//!   collector N PORT             accept BMP connections
//!   conf LINE; LINE; ...          sleep SECONDS        dump [LABEL]
//!
//! ITEM and attributes: see `frr_bgp::testing`.

use frr_bgp::testing::{attrs, evpn_text, item, text, Collector};
use frr_bgp::wire::aspath;
use frr_bgp::wire::attr::{EncodeCtx, ParseCtx};
use frr_bgp::wire::nlri::{self, Family, Key, Nlri};
use frr_bgp::wire::open::{negotiate, GrCap, Negotiated, Open, Role};
use frr_bgp::wire::update::{self, Batch, Run};
use frr_bgp::wire::{self, Notification};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Default)]
struct State {
    adj: BTreeMap<String, String>,
    events: Vec<String>,
}

struct Peer {
    s: TcpStream,
    neg: Negotiated,
    ebgp: bool,
    /// Sends LOCAL_PREF although its AS differs.
    oad: bool,
    st: Arc<Mutex<State>>,
}

type Shared = Arc<Mutex<Instant>>;

fn fam(s: &str) -> Family {
    match s {
        "v4" => Family::V4Unicast,
        "v6" => Family::V6Unicast,
        "v4m" => Family::V4Multicast,
        "lab4" => Family::V4Labeled,
        "vpn4" => Family::V4Vpn,
        "vpn6" => Family::V6Vpn,
        "evpn" => Family::Evpn,
        "flow4" => Family::V4Flowspec,
        _ => panic!("family {s}"),
    }
}

fn read_msg(s: &mut TcpStream) -> Option<Vec<u8>> {
    let mut h = vec![0; 19];
    s.read_exact(&mut h).ok()?;
    h.resize(u16::from_be_bytes([h[16], h[17]]) as usize, 0);
    s.read_exact(&mut h[19..]).ok()?;
    Some(h)
}

fn connect(n: u8, dut: SocketAddr, mine: &Open) -> Result<(TcpStream, Negotiated), String> {
    use socket2::*;
    let t = Instant::now();
    loop {
        let r = (|| {
            let s = Socket::new(Domain::IPV4, Type::STREAM, None).map_err(|e| e.to_string())?;
            s.bind(&SocketAddr::from((Ipv4Addr::new(10, 0, 0, n), 0)).into()).map_err(|e| e.to_string())?;
            s.connect(&dut.into()).map_err(|e| e.to_string())?;
            let mut s: TcpStream = s.into();
            s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            s.write_all(&mine.encode()).map_err(|e| e.to_string())?;
            let m = read_msg(&mut s).ok_or("closed")?;
            if m[18] != wire::MSG_OPEN {
                return Err(format!("notification {}/{}", m[19], m[20]));
            }
            let theirs = Open::decode(&m).map_err(|e| e.to_string())?;
            s.write_all(&wire::keepalive()).map_err(|e| e.to_string())?;
            let m = read_msg(&mut s).ok_or("closed")?;
            if m[18] != wire::MSG_KEEPALIVE {
                return Err(format!("notification {}/{}", m[19], m[20]));
            }
            s.set_read_timeout(None).unwrap();
            Ok((s, negotiate(&theirs, mine)))
        })();
        match r {
            Err(e) if t.elapsed() > Duration::from_secs(12) => return Err(e),
            Err(e) if e.starts_with("notification 2/") => return Err(e),
            Err(_) => std::thread::sleep(Duration::from_millis(300)),
            Ok(x) => return Ok(x),
        }
    }
}

/// `me`: AS number and router id of the simulated neighbour.
fn reader(mut s: TcpStream, me: (u32, [u8; 4]), neg: Negotiated, st: Arc<Mutex<State>>, last: Shared) {
    let ctx = ParseCtx { as4: neg.as4, confed: true, aigp: true, ..Default::default() };
    while let Some(m) = read_msg(&mut s) {
        let mut st = st.lock().unwrap();
        match m[18] {
            wire::MSG_KEEPALIVE => continue,
            wire::MSG_NOTIFICATION => st.events.push(format!("notification {}/{}", m[19], m[20])),
            wire::MSG_ROUTE_REFRESH if m[21] == 0 => st.events.push(format!("refresh request, {} octets", m.len())),
            wire::MSG_ROUTE_REFRESH => {}
            _ => {
                let mut b = Batch::default();
                if let Err(e) = update::parse(&m, &ctx, &neg.families, &neg.addpath_tx, |_| 0, &mut b) {
                    st.events.push(format!("bad UPDATE: {e}"));
                }
                if b.errors > 0 {
                    st.events.push(format!("bad UPDATE: {:?}", b.last_error));
                }
                for r in b.runs {
                    // Path ids are chosen freely by the sender, so only the
                    // set of paths of a prefix is compared.
                    let name = |f: Family, x: &Nlri| (format!("{} {}", f.name(), x.key.as_ref().display(f)), x.path_id);
                    match r {
                        Run::Announce(f, a, _, r) => {
                            for x in &b.nlri[r.start as usize..r.end as usize] {
                                let mut a = (*a).clone();
                                a.label = x.label;
                                let (k, id) = name(f, x);
                                // FRR may send routes back to where they came
                                // from; the neighbour drops them as loops.
                                if aspath::count(&a.as_path, me.0) > 0 && me.0 != 65000 || a.x().originator == Some(me.1)
                                    || a.nexthop == IpAddr::from(me.1)
                                {
                                    st.adj.remove(&format!("{k}#{id}"));
                                    continue;
                                }
                                let more = if let Key::Raw(r) = &x.key { evpn_text(r) } else { String::new() };
                                st.adj.insert(format!("{k}#{id}"), text(&a) + &more);
                            }
                        }
                        Run::Withdraw(f, r) => {
                            for x in &b.nlri[r.start as usize..r.end as usize] {
                                let (k, id) = name(f, x);
                                st.adj.remove(&format!("{k}#{id}"));
                            }
                        }
                        Run::EndOfRib(f) => st.events.push(format!("end of rib {}", f.name())),
                        Run::Refresh(..) => {}
                    }
                }
            }
        }
        *last.lock().unwrap() = Instant::now();
    }
    st.lock().unwrap().events.push("closed".into());
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let script = std::fs::read_to_string(&a[1]).expect("script");
    // Command that applies configuration lines from its standard input.
    let conf_cmd = a.get(2).cloned().unwrap_or_default();
    let dut: SocketAddr = "10.0.0.1:179".parse().unwrap();
    let mut peers: BTreeMap<u8, Peer> = BTreeMap::new();
    let last: Shared = Arc::new(Mutex::new(Instant::now()));
    let mut collectors: BTreeMap<u8, Arc<Mutex<Collector>>> = BTreeMap::new();
    let settle = || {
        // Quiet for longer than FRR's coalesce timer.
        *last.lock().unwrap() = Instant::now();
        while last.lock().unwrap().elapsed() < Duration::from_millis(2200) {
            std::thread::sleep(Duration::from_millis(50));
        }
    };
    for line in script.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
        let (cmd, rest) = line.split_once(' ').unwrap_or((line, ""));
        let mut w = rest.split_whitespace();
        match cmd {
            "peer" => {
                let n: u8 = w.next().unwrap().parse().unwrap();
                let mut o = Open {
                    asn: if n < 10 { 65000 } else { 65000 + n as u32 },
                    hold: 180,
                    router_id: [10, 0, 0, n],
                    as4: true,
                    refresh: true,
                    enhanced_refresh: true,
                    families: vec![Family::V4Unicast],
                    ..Default::default()
                };
                let mut late: Vec<&str> = vec![];
                let mut oad = false;
                for x in w {
                    match x.split_once('=') {
                        Some(("as", v)) => o.asn = v.parse().unwrap(),
                        Some(("af", v)) => o.families = v.split(',').map(fam).collect(),
                        Some(("role", v)) => o.role = Role::parse(v),
                        _ => late.push(x),
                    }
                }
                for x in late {
                    match x {
                        "addpath" => o.addpath = o.families.iter().map(|f| (*f, true, true)).collect(),
                        "noas4" => o.as4 = false,
                        "gr" => o.gr = Some(GrCap { restarting: false, notification: true, time: 60, families: o.families.iter().map(|f| (*f, true)).collect() }),
                        "llgr" => o.llgr = o.families.iter().map(|f| (*f, true, 100)).collect(),
                        "orf" => o.orf = o.families.iter().map(|f| (*f, true, true)).collect(),
                        "ext" => o.ext_msg = true,
                        "oad" => oad = true,
                        _ => panic!("{x}"),
                    }
                }
                match connect(n, dut, &o) {
                    Err(e) => println!("peer {n}: no session: {e}"),
                    Ok((s, neg)) => {
                        let st = peers.get(&n).map_or_else(Default::default, |p| p.st.clone());
                        st.lock().unwrap().adj.clear();
                        let (r, g, t, l) = (s.try_clone().unwrap(), neg.clone(), st.clone(), last.clone());
                        let me = (o.asn, o.router_id);
                        std::thread::spawn(move || reader(r, me, g, t, l));
                        // The DUT's AS as seen in its OPEN is not kept; 65000 is internal.
                        peers.insert(n, Peer { s, ebgp: o.asn != 65000, oad, neg, st });
                    }
                }
            }
            "send" | "withdraw" => {
                let n: u8 = w.next().unwrap().parse().unwrap();
                let (f, i) = item(w.next().unwrap()).expect("item");
                let p = peers.get_mut(&n).expect("peer");
                let ap = p.neg.addpath_rx.contains(&f);
                let mut pk = update::Packed::default();
                let wr = |x: &Nlri, o: &mut Vec<u8>| {
                    let raw = if let (Key::Raw(b), true) = (&x.key, f == Family::Evpn) { Some(&b[..]) } else { None };
                    nlri::encode(f, x.key.as_ref(), ap.then_some(x.path_id), x.label, raw, o)
                };
                if cmd == "send" {
                    let a = attrs(n, p.ebgp, &w.collect::<Vec<_>>().join(" "));
                    update::build_announce(&a, f, EncodeCtx { as4: p.neg.as4, ibgp: !p.ebgp || p.oad }, 4096, false, &[i], wr, &mut pk);
                } else {
                    update::build_withdraw(f, 4096, &[i], wr, &mut pk);
                }
                let _ = p.s.write_all(&pk.data);
            }
            "eor" | "refresh" => {
                let n: u8 = w.next().unwrap().parse().unwrap();
                let f = w.next().map_or(Family::V4Unicast, fam);
                let m = if cmd == "eor" { update::end_of_rib(f) } else { wire::route_refresh(f, 0) };
                let _ = peers.get_mut(&n).unwrap().s.write_all(&m);
            }
            "raw" => {
                // Any message body: "raw N TYPE HEX".
                let n: u8 = w.next().unwrap().parse().unwrap();
                let mut m = wire::begin(w.next().unwrap().parse().unwrap());
                let h = w.next().unwrap_or("");
                m.extend((0..h.len() / 2).map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap()));
                wire::finish(&mut m, 0);
                let _ = peers.get_mut(&n).unwrap().s.write_all(&m);
            }
            "close" => {
                let n: u8 = w.next().unwrap().parse().unwrap();
                let _ = peers[&n].s.shutdown(std::net::Shutdown::Both);
            }
            "notify" => {
                let v: Vec<u8> = w.map(|x| x.parse().unwrap()).collect();
                let p = peers.get_mut(&v[0]).unwrap();
                let _ = p.s.write_all(&Notification::new(v[1], v[2]).encode());
                std::thread::sleep(Duration::from_millis(100));
                let _ = p.s.shutdown(std::net::Shutdown::Both);
            }
            "conf" => {
                settle();
                let mut c = std::process::Command::new("sh").args(["-c", &conf_cmd]).stdin(std::process::Stdio::piped()).spawn().unwrap();
                c.stdin.take().unwrap().write_all((rest.split(';').map(str::trim).collect::<Vec<_>>().join("\n") + "\n").as_bytes()).unwrap();
                c.wait().unwrap();
            }
            "collector" => {
                let n: u8 = w.next().unwrap().parse().unwrap();
                let l = std::net::TcpListener::bind((Ipv4Addr::new(10, 0, 0, n), w.next().unwrap().parse().unwrap())).unwrap();
                let c: Arc<Mutex<Collector>> = Default::default();
                collectors.insert(n, c.clone());
                let last = last.clone();
                std::thread::spawn(move || {
                    for mut s in l.incoming().flatten() {
                        *c.lock().unwrap() = Collector::default();
                        let mut b = [0; 65536];
                        while let Some(n) = s.read(&mut b).ok().filter(|n| *n > 0) {
                            c.lock().unwrap().feed(&b[..n]);
                            *last.lock().unwrap() = Instant::now();
                        }
                        c.lock().unwrap().events.push("closed".into());
                    }
                });
            }
            "sleep" => std::thread::sleep(Duration::from_secs_f64(rest.parse().unwrap())),
            "settle" => settle(),
            "dump" => {
                settle();
                println!("== {rest}");
                for (n, p) in &peers {
                    let mut st = p.st.lock().unwrap();
                    let mut e = std::mem::take(&mut st.events);
                    // The order between address families does not matter.
                    if e.iter().all(|x| x.starts_with("end of rib")) {
                        e.sort();
                    }
                    println!("peer {n}: {}", e.join("; "));
                    let mut v: Vec<String> = st.adj.iter().map(|(k, a)| format!("  {} {a}", k.split('#').next().unwrap())).collect();
                    v.sort();
                    v.iter().for_each(|l| println!("{l}"));
                }
                for (n, c) in &collectors {
                    let mut c = c.lock().unwrap();
                    let mut e = std::mem::take(&mut c.events);
                    e.sort();
                    e.dedup();
                    println!("collector {n}:");
                    e.iter().for_each(|e| println!("  {e}"));
                    c.routes.iter().for_each(|(k, a)| println!("  {k} {a}"));
                }
            }
            _ => panic!("unknown command {cmd}"),
        }
    }
}
