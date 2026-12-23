//! Shows how to use the OSPF API: prints what happens in the database, and originates,
//! changes and withdraws an opaque LSA. Takes the arguments of FRR's program of this name.

use ospf::api::net::{Client, News};
use ospf::lsa::{type_name, Hdr};
use std::error::Error;
use std::net::{Ipv4Addr, SocketAddr, ToSocketAddrs};
use std::time::{Duration, Instant};

const USAGE: &str = "\
Usage: ospfclient HOST LSATYPE OPAQUETYPE OPAQUEID IFADDR AREAID
       ospfclient HOST
Originates an opaque LSA after 5 seconds, changes it after 10 and withdraws it after
30; with HOST alone it only watches. The router needs `frr -M ospfapi`.

  HOST        router, with `:PORT` if that is not 2607
  LSATYPE     9, 10 or 11: flooded on a link, in an area or everywhere
  OPAQUETYPE  0-255; those from 128 on are for experiments
  OPAQUEID    a number below 2^24
  IFADDR      address of the interface, for type 9
  AREAID      area as an address, for type 10";

struct Mine {
    kind: u8,
    opaque: u8,
    id: u32,
    addr: Ipv4Addr,
    area: Ipv4Addr,
}

fn parse(a: &[String]) -> Option<Mine> {
    let [kind, opaque, id, addr, area] = a else { return None };
    Some(Mine { kind: kind.parse().ok().filter(|k| (9..=11).contains(k))?, opaque: opaque.parse().ok()?, id: id.parse().ok()?, addr: addr.parse().ok()?, area: area.parse().ok()? })
}

fn print(n: &News) {
    match n {
        News::Lsa { gone, addr, area, own, data } => {
            let (h, k) = (Hdr(data), Hdr(data).key(false));
            println!(
                "{} {}{} from {} seq {:08x} age {} length {} area {area}{}",
                if *gone { "gone:" } else { "LSA: " }, type_name(false, k.kind), format_args!(" {}", Ipv4Addr::from(k.id)), Ipv4Addr::from(k.adv), h.seq(), h.age(), h.len(),
                match (k.kind, own) {
                    (9, _) => format!(" interface {addr}"),
                    (_, true) => " (its own)".into(),
                    _ => String::new(),
                }
            );
        }
        n => println!("{n:?}"),
    }
}

fn run(host: &str, mine: Option<Mine>) -> Result<(), Box<dyn Error>> {
    let all = if host.contains(':') { host.to_socket_addrs() } else { (host, ospf::api::PORT).to_socket_addrs() }?;
    let to = all.filter_map(|a| if let SocketAddr::V4(a) = a { Some(a) } else { None }).next().ok_or("the host has no IPv4 address")?;
    let mut c = Client::connect(to, None).map_err(|e| format!("connecting to {to}: {e}"))?;
    if let Some(m) = &mine {
        c.register(m.kind, m.opaque)?;
    }
    c.watch(u16::MAX)?;
    c.sync_state()?;
    c.sync_lsdb(u16::MAX)?;
    let start = Instant::now();
    let mut steps = vec![(30, 0u32), (10, 2), (5, 1)];
    loop {
        if let (Some(m), Some((_, n))) = (&mine, steps.last().copied().filter(|(s, _)| start.elapsed().as_secs() >= *s)) {
            steps.pop();
            if n == 0 {
                c.delete(if m.kind == 9 { m.addr } else { m.area }, m.kind, m.opaque, m.id)?;
                println!("withdrawn");
            } else {
                c.originate(m.addr, m.area, m.kind, m.opaque, m.id, &n.to_be_bytes())?;
                println!("originated with {n}");
            }
        }
        if let Some(n) = c.news(Duration::from_millis(500))? {
            print(&n);
        }
    }
}

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let mine = a.get(1..).and_then(parse);
    if a.first().is_none_or(|x| x.starts_with('-')) || a.len() > 1 && mine.is_none() {
        eprintln!("{USAGE}");
        std::process::exit(2);
    }
    if let Err(e) = run(&a[0], mine) {
        eprintln!("ospfclient: {e}");
        std::process::exit(1);
    }
}
