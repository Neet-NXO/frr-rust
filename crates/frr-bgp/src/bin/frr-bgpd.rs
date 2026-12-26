//! BGP alone in a process, for benchmarks and interoperability tests. Normally
//! BGP runs inside the main program, see `frr_bgp::daemon`.
//!
//!   frr-bgpd -f bgpd.conf [--socket PATH] [--port N] [--listen ADDR]...
//!           [--locator NAME,PREFIX,BLOCK,NODE,FUNCTION[,usid]]...
//!           [--vni VNI,ADDRESS[,VRF[,l3]]]... [--host VNI,MAC[,IP]]...
//!   frr-bgpd --socket PATH -c "show bgp summary"      send a command
//!   frr-bgpd -f bgpd.conf --after PATH [...]          go on in the place of the one with this
//!                                                     socket, and say how long it took

use frr_bgp::daemon::{self, Bgp};
use frr_bgp::session::Options;
use module_api::handover::{self, In, Out};
use rib_api::RibEvent;
use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[global_allocator]
static ALLOC: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn main() {
    if let Err(e) = run() {
        eprintln!("frr-bgpd: {e}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let mut file = None;
    let mut socket = "/run/frr-bgpd.sock".to_string();
    let mut opt = Options::default();
    let mut after = None;
    let mut cmds: Vec<String> = vec![];
    let mut listen = vec![];
    let mut events = vec![];
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        let mut v = || it.next().ok_or(format!("{a} needs a value"));
        match a.as_str() {
            "-f" => file = Some(v()?),
            "--socket" => socket = v()?,
            "--after" => after = Some(v()?),
            "--port" | "-p" => opt.port = v()?.parse().map_err(|_| "bad port")?,
            "--listen" | "-l" => listen.push(v()?.parse().map_err(|_| "bad address")?),
            "--locator" => events.push(locator(&v()?).ok_or("bad locator")?),
            "--vni" => vni(&v()?, &mut events).ok_or("bad VNI")?,
            "--host" => events.extend(host(&v()?).ok_or("bad host")?),
            "-c" => cmds.push(v()?),
            _ => return Err(format!("unknown option {a}")),
        }
    }
    if !cmds.is_empty() {
        for c in cmds {
            let mut s = UnixStream::connect(&socket).map_err(|e| format!("{socket}: {e}"))?;
            s.write_all(c.as_bytes()).map_err(|e| e.to_string())?;
            s.shutdown(std::net::Shutdown::Write).map_err(|e| e.to_string())?;
            let mut o = String::new();
            s.read_to_string(&mut o).map_err(|e| e.to_string())?;
            print!("{o}");
        }
        return Ok(());
    }
    if !listen.is_empty() {
        opt.listen = listen;
    }
    let config = match &file {
        Some(f) => std::fs::read_to_string(f).map_err(|e| format!("{f}: {e}"))?,
        None => String::new(),
    };
    let (bgp, warn) = Bgp::start(daemon::Options { config, sessions: opt, events, takes_over: after.is_some(), ..Default::default() })?;
    for w in warn {
        eprintln!("not supported, ignored: {w}");
    }
    if let Some(old) = after {
        take_over(&bgp, &old)?;
    }
    let bgp = Arc::new(bgp);
    let next = format!("{socket}.next");
    let _ = std::fs::remove_file(&next);
    let l = UnixListener::bind(&next).map_err(|e| format!("{next}: {e}"))?;
    let old = bgp.clone();
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            match hand_over(&old, s) {
                Ok(()) => std::process::exit(0),
                Err(e) => eprintln!("hand-over: {e}"),
            }
            old.resume();
        }
    });
    let stop = bgp.stopper();
    ctrlc(stop);
    let _ = std::fs::remove_file(&socket);
    let l = UnixListener::bind(&socket).map_err(|e| format!("{socket}: {e}"))?;
    let _ = std::fs::set_permissions(&socket, std::os::unix::fs::PermissionsExt::from_mode(0o660));
    let send = bgp.commander();
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            let send = send.clone();
            std::thread::spawn(move || {
                let mut s = s;
                let mut line = String::new();
                if s.read_to_string(&mut line).is_ok() {
                    if let Err(e) = send.run(&line, &mut s) {
                        let _ = writeln!(s, "% {e}");
                    }
                }
            });
        }
    });
    let r = bgp.wait();
    let _ = std::fs::remove_file(&socket);
    r
}

/// Give everything to the one that has connected.
fn hand_over(bgp: &Bgp, to: UnixStream) -> Result<(), String> {
    let start = Instant::now();
    let mut out = Out::new(to, 1).map_err(|e| e.to_string())?;
    if let Err(e) = bgp.export(&mut out) {
        out.give_up(&e);
        return Err(e);
    }
    let mut s = out.finish().map_err(|e| e.to_string())?;
    let written = start.elapsed();
    match handover::answer(&mut s, Duration::from_secs(60)) {
        Ok(Some(b'r')) => {}
        _ => return Err("the other one has failed".into()),
    }
    let ready = Instant::now();
    bgp.release();
    let _ = s.write_all(b"g");
    eprintln!("old: written after {written:.1?}, read after {:.1?}, released after {:.1?}; {}", ready - start, ready.elapsed(), memory());
    Ok(())
}

fn take_over(bgp: &Bgp, socket: &str) -> Result<(), String> {
    let e = |e: std::io::Error| e.to_string();
    let start = Instant::now();
    let mut from = In::new(UnixStream::connect(format!("{socket}.next")).map_err(e)?).map_err(e)?;
    bgp.adopt(None, &mut from)?;
    let mut s = from.finish().map_err(e)?;
    let adopted = start.elapsed();
    s.write_all(b"r").map_err(e)?;
    if handover::answer(&mut s, Duration::from_secs(60)).map_err(e)? != Some(b'g') {
        return Err("the other one goes on".into());
    }
    bgp.go();
    eprintln!("new: adopted after {adopted:.1?}, goes on after {:.1?}; {}", start.elapsed(), memory());
    Ok(())
}

/// Now and at most.
fn memory() -> String {
    let s = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    s.lines().filter(|l| l.starts_with("VmRSS") || l.starts_with("VmHWM")).map(|l| l.split_whitespace().collect::<Vec<_>>().join(" ")).collect::<Vec<_>>().join(", ")
}

/// NAME,PREFIX, then the lengths of block, node and function, and `usid`.
fn locator(s: &str) -> Option<RibEvent> {
    let f: Vec<&str> = s.split(',').collect();
    let n = |i: usize| f.get(i)?.parse().ok();
    Some(RibEvent::Locator(rib_api::Locator {
        name: f.first()?.to_string(),
        prefix: f.get(1)?.parse().ok()?,
        block_len: n(2)?,
        node_len: n(3)?,
        func_len: n(4)?,
        usid: f.get(5) == Some(&"usid"),
        psp: false,
    }))
}

/// The network's MAC address is 02:00:00:00:02:VNI.
fn vni(s: &str, events: &mut Vec<RibEvent>) -> Option<()> {
    let f: Vec<&str> = s.split(',').collect();
    let vni: u32 = f.first()?.parse().ok()?;
    let mut vrf = rib_api::VrfId::DEFAULT;
    if let Some(name) = f.get(2) {
        let known = events.iter().find_map(|e| if let RibEvent::Vrf(v) = e { (v.name == *name).then_some(v.id) } else { None });
        vrf = known.unwrap_or_else(|| {
            let id = rib_api::VrfId(1000 + events.len() as u32);
            events.push(RibEvent::Vrf(rib_api::VrfInfo { id, name: name.to_string(), table: id.0, router_id: None }));
            id
        });
    }
    let (l3, local_vtep) = (f.get(3) == Some(&"l3"), Some(f.get(1)?.parse().ok()?));
    events.push(RibEvent::Vni(rib_api::VniInfo { vni, l3, up: true, vrf, local_vtep, svi: 0, router_mac: Some([2, 0, 0, 0, 2, vni as u8]), prefixes_only: false }));
    Some(())
}

/// A host's MAC address, and then with its IP address.
fn host(s: &str) -> Option<Vec<RibEvent>> {
    let f: Vec<&str> = s.split(',').collect();
    let (vni, mac) = (f.first()?.parse().ok()?, frr_bgp::config::parse_octets(f.get(1)?)?);
    let mut ips = vec![None];
    if let Some(a) = f.get(2) {
        ips.push(Some(a.parse().ok()?));
    }
    let event = |ip| RibEvent::LocalMac(rib_api::LocalMac { vni, mac, ip, flags: Default::default(), seq: 0, esi: None });
    Some(ips.into_iter().map(event).collect())
}

/// Run `f` once on SIGINT or SIGTERM.
fn ctrlc(f: impl Fn() + Send + 'static) {
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("runtime");
        rt.block_on(async {
            use tokio::signal::unix::{signal, SignalKind};
            let (Ok(mut t), Ok(mut i)) = (signal(SignalKind::terminate()), signal(SignalKind::interrupt())) else { return };
            tokio::select! { _ = t.recv() => {}, _ = i.recv() => {} }
            f();
        });
    });
}
