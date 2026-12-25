//! `show ip rip` and `show ipv6 ripng`, laid out as in FRR.

use crate::config::{versions_text, Dir, DISTANCE};
use crate::engine::{Engine, Kind, Path};
use crate::packet::INFINITY;
use proto_rt::cli::uptime;
use proto_rt::{put, putln};
use rib_api::{Prefix, Proto};
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv6Addr};
use std::time::Instant;

fn code(p: Proto) -> char {
    match p {
        Proto::Kernel => 'K',
        Proto::Connected => 'C',
        Proto::Static => 'S',
        Proto::Rip | Proto::Ripng => 'R',
        Proto::Ospf | Proto::Ospf6 => 'O',
        Proto::Isis => 'I',
        Proto::OpenFabric => 'f',
        Proto::Bgp => 'B',
        Proto::Eigrp => 'E',
        Proto::Nhrp => 'N',
        Proto::Babel => 'A',
        Proto::Ldp => 'L',
        Proto::SrTe => 't',
        Proto::Table | Proto::Vrrp | Proto::Bfd | Proto::Mlag | Proto::Pim | Proto::Pim6 => '?',
    }
}

fn sub_code(k: Kind) -> char {
    match k {
        Kind::Learned => 'n',
        Kind::Static => 's',
        Kind::Default => 'd',
        Kind::Redistributed => 'r',
        Kind::Interface => 'i',
    }
}

impl Engine {
    fn left(&self, p: &Prefix, a: &Path, now: Instant) -> String {
        let s = self
            .time_of(p, a)
            .map_or(0, |t| t.saturating_duration_since(now).as_secs());
        format!("{:02}:{:02}", s / 60 % 60, s % 60)
    }

    pub fn show_routes(&self, now: Instant) -> String {
        if self.v6 {
            self.show_v6(now)
        } else {
            self.show_v4(now)
        }
    }

    fn show_v4(&self, now: Instant) -> String {
        let mut o = String::from(
            "Codes: K - kernel route, C - connected, L - local, S - static,
       R - RIP, O - OSPF, I - IS-IS, B - BGP, E - EIGRP, N - NHRP,
       T - Table, v - VNC, V - VNC-Direct, A - Babel, F - PBR,
       f - OpenFabric, t - Table-Direct
Sub-codes:
      (n) - normal, (s) - static, (d) - default, (r) - redistribute,
      (i) - interface

     Network            Next Hop         Metric From            Tag Time
",
        );
        for (p, e) in &self.table {
            for a in e.active() {
                let head = format!("{}({}) {p}", code(a.proto), sub_code(a.kind));
                let hop = match a.nexthop {
                    _ if a.blackhole => "blackhole".into(),
                    Some(h) => h.to_string(),
                    None => "0.0.0.0".into(),
                };
                put!(o, "{head:<24}{hop:<20} {:2} ", a.metric);
                match a.from.filter(|_| a.kind == Kind::Learned) {
                    Some(f) => putln!(
                        o,
                        "{:<15} {:3} {}",
                        f.to_string(),
                        a.tag,
                        self.left(p, a, now)
                    ),
                    None if a.metric >= INFINITY => {
                        putln!(o, "{:<16}{:3} {}", "self", a.tag, self.left(p, a, now))
                    }
                    None => {
                        let s = if a.external != 0 {
                            format!("self ({}:{})", a.proto.name(), a.external)
                        } else {
                            "self".into()
                        };
                        putln!(o, "{s:<16}{:3}", a.tag);
                    }
                }
            }
        }
        o
    }

    fn show_v6(&self, now: Instant) -> String {
        let mut o = String::from(
            "Codes: K - kernel route, C - connected, L - local, S - static,
       R - RIPng, O - OSPF, I - IS-IS, B - BGP, E - EIGRP, N - NHRP,
       T - Table, v - VNC, V - VNC-Direct, A - Babel, F - PBR,
       f - OpenFabric, t - Table-Direct
Sub-codes:
      (n) - normal, (s) - static, (d) - default, (r) - redistribute,
      (i) - interface, (a/S) - aggregated/Suppressed

   Network      Next Hop                      Via     Metric Tag Time
",
        );
        let all: BTreeSet<&Prefix> = self.table.keys().chain(self.aggregates.keys()).collect();
        for p in all {
            if self.aggregates.contains_key(p) {
                putln!(o, "R(a) {p} \n{:46}self      {:2}  {:3}", "", 1, 0);
            }
            let suppressed = self
                .aggregates
                .keys()
                .any(|a| a.len() <= p.len() && a.contains(p.addr()));
            for a in self.table.get(p).map(|e| e.active()).unwrap_or_default() {
                let hop = a
                    .nexthop
                    .unwrap_or(Ipv6Addr::UNSPECIFIED.into())
                    .to_string();
                let learned = a.kind == Kind::Learned;
                let via = if learned {
                    self.links.get(&a.ifindex).map_or("?", |l| &l.info.name)
                } else if a.metric >= INFINITY {
                    "kill"
                } else {
                    "self"
                };
                putln!(
                    o,
                    "{}({}{}) {p} ",
                    code(a.proto),
                    if suppressed { "S" } else { "" },
                    sub_code(a.kind)
                );
                let time = if learned || a.metric >= INFINITY {
                    self.left(p, a, now)
                } else {
                    String::new()
                };
                putln!(
                    o,
                    "{:18}{hop:<28}{via:<9} {:2}  {:3}  {time}",
                    "",
                    a.metric,
                    a.tag
                );
            }
        }
        o
    }

    fn show_filters(&self, o: &mut String, d: Dir) {
        let list = |scope: Option<&String>| {
            let get = |is_prefix| self.conf.distribute.get(&(scope.cloned(), d, is_prefix));
            let l = get(false)
                .map(|n| format!(" {n}"))
                .into_iter()
                .chain(get(true).map(|n| format!(" (prefix-list) {n}")));
            l.collect::<Vec<_>>().join(",")
        };
        let way = if d == Dir::Out {
            "Outgoing"
        } else {
            "Incoming"
        };
        let all = list(None);
        putln!(
            o,
            "  {way} update filter list for all interface is{}",
            if all.is_empty() { " not set" } else { &all }
        );
        let ifs: BTreeSet<&String> = self
            .conf
            .distribute
            .keys()
            .filter_map(|k| k.0.as_ref())
            .collect();
        for i in ifs {
            let l = list(Some(i));
            putln!(
                o,
                "    {i} filtered by{}",
                if l.is_empty() { " nothing" } else { &l }
            );
        }
    }

    pub fn show_status(&self, now: Instant) -> String {
        let (c, v6) = (&self.conf, self.v6);
        let mut o = String::new();
        let due = self
            .next_update()
            .map_or(0, |t| t.saturating_duration_since(now).as_secs());
        putln!(
            o,
            "Routing Protocol is \"{}\"",
            if v6 { "RIPng" } else { "rip" }
        );
        putln!(
            o,
            "  Sending updates every {} seconds with +/-50%, next due in {due} seconds",
            c.times.update
        );
        putln!(
            o,
            "  Timeout after {} seconds, garbage collect after {} seconds",
            c.times.timeout,
            c.times.garbage
        );
        self.show_filters(&mut o, Dir::Out);
        self.show_filters(&mut o, Dir::In);
        putln!(
            o,
            "  Default redistribution metric is {}",
            c.default_metric.unwrap_or(1)
        );
        o += "  Redistributing:";
        c.redistribute
            .keys()
            .for_each(|p| put!(o, "{}{}", if v6 { "    " } else { " " }, p.name()));
        o += "\n";
        let running = self.links.values().filter(|l| l.running);
        if v6 {
            o += "  Default version control: send version 1, receive version 1 \n    Interface        Send  Recv\n";
            running.for_each(|l| putln!(o, "    {:<17}{:<3}   {:<3}", l.info.name, 1, 1));
        } else {
            let (send, recv) = (
                c.version.unwrap_or(2),
                c.version
                    .map_or("any version".into(), |v| format!("version {v}")),
            );
            putln!(
                o,
                "  Default version control: send version {send}, receive {recv} "
            );
            o += "    Interface        Send  Recv   Key-chain\n";
            for l in running {
                let (s, r) = l.conf.versions(c);
                let chain = l.conf.key_chain.as_deref().unwrap_or("");
                putln!(
                    o,
                    "    {:<17}{:<3}   {:<3}    {chain}",
                    l.info.name,
                    versions_text(s),
                    versions_text(r)
                );
            }
        }
        o += "  Routing for Networks:\n";
        c.networks.iter().for_each(|n| putln!(o, "    {n}"));
        c.interfaces.iter().for_each(|n| putln!(o, "    {n}"));
        c.neighbors.iter().for_each(|n| putln!(o, "    {n}"));
        let passive: Vec<_> = self
            .links
            .values()
            .filter(|l| l.enabled && l.passive && !v6)
            .collect();
        if !passive.is_empty() {
            o += "  Passive Interface(s):\n";
            passive
                .iter()
                .for_each(|l| putln!(o, "    {}", l.info.name));
        }
        o += "  Routing Information Sources:\n    Gateway          BadPackets BadRoutes  Distance Last Update\n";
        for ((a, _), p) in &self.peers {
            let up = uptime(now.saturating_duration_since(p.seen));
            match a {
                IpAddr::V4(a) => {
                    putln!(
                        o,
                        "    {:<17} {:9} {:9} {:9} {up:>11}",
                        a.to_string(),
                        p.bad_packets,
                        p.bad_routes,
                        DISTANCE
                    )
                }
                IpAddr::V6(a) => {
                    putln!(
                        o,
                        "    {a} \n{:14} {:10} {:10} {:10}      {up}",
                        "",
                        p.bad_packets,
                        p.bad_routes,
                        DISTANCE
                    )
                }
            }
        }
        if !v6 {
            putln!(
                o,
                "  Distance: (default is {})",
                c.distance.unwrap_or(DISTANCE)
            );
            if !c.distances.is_empty() {
                o += "    Address           Distance  List\n";
            }
            for (n, (d, a)) in &c.distances {
                putln!(
                    o,
                    "    {:<20}  {d:4}  {}",
                    n.to_string(),
                    a.as_deref().unwrap_or("")
                );
            }
        }
        o
    }
}
