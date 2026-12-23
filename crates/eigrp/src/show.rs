//! `show ip eigrp`, laid out as in FRR.

use crate::dual::{Dest, From};
use crate::engine::{Engine, Link};
use crate::packet::AuthMode;
use proto_rt::cli::uptime;
use proto_rt::{put, putln};
use rib_api::Prefix;
use std::net::Ipv4Addr;
use std::time::Instant;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Which {
    /// What can be used without asking anybody.
    Usable,
    AllLinks,
    /// The longest match.
    Address(Ipv4Addr),
    Exactly(Prefix),
}

impl Engine {
    pub fn show_topology(&self, w: Which) -> String {
        let mut o = String::new();
        let found: Vec<(&Prefix, &Dest)> = match w {
            Which::Usable | Which::AllLinks => self.table.iter().collect(),
            Which::Exactly(p) => self.table.get_key_value(&p).into_iter().collect(),
            Which::Address(a) => self.table.iter().filter(|(p, _)| p.contains(a.into())).max_by_key(|(p, _)| p.len()).into_iter().collect(),
        };
        if found.is_empty() && !matches!(w, Which::Usable | Which::AllLinks) {
            return "% Network not in table\n".into();
        }
        putln!(o, "\nEIGRP Topology Table for AS({})/ID({})\n", self.asn, self.id);
        o += "Codes: P - Passive, A - Active, U - Update, Q - Query, R - Reply\n       r - reply Status, s - sia Status\n\n";
        for (p, d) in found {
            let state = if d.active.is_some() { 'A' } else { 'P' };
            putln!(o, "{state:<3}{p}, {} successors, FD is {}, serno: {} ", d.successors.len(), d.feasible, d.serial);
            for (f, x) in d.paths.iter().filter(|(_, x)| w != Which::Usable || x.reported < d.feasible) {
                let what = match f {
                    From::Connected(i) => format!("via Connected, {}", self.name(*i)),
                    From::Redistributed(p) => format!("via Redistributed ({}/0), {}", x.distance, p.name()),
                    From::Summary => format!("via Summary ({}/0), Null0", x.distance),
                    From::Neighbor(n) => format!("via {} ({}/{}), {}", n.1, x.distance, x.reported, self.name(n.0)),
                };
                putln!(o, "{:<7}{what}", "");
                if matches!(w, Which::Address(_) | Which::Exactly(_)) {
                    let m = &x.total;
                    putln!(o, "{:<9}Minimum bandwidth is {} Kbit, total delay is {} microseconds", "", 2_560_000_000 / m.bandwidth.max(1) as u64, m.delay as u64 * 10 / 256);
                    putln!(o, "{:<9}Reliability is {}/255, load is {}/255, minimum MTU is {}, hop count is {}", "", m.reliability, m.load, m.mtu, m.hops);
                    if let Some(e) = x.route.external {
                        putln!(o, "{:<9}External: originating router is {}, AS number {}, protocol {}, metric {}, tag {}", "", e.router, e.asn, e.proto, e.metric, e.tag);
                    }
                }
            }
            if let Some(a) = &d.active {
                let who: Vec<String> = a.waiting.iter().map(|n| format!("{} ({})", n.1, self.name(n.0))).collect();
                putln!(o, "{:<7}{} replies are missing: {}", "", who.len(), who.join(", "));
            }
        }
        o
    }

    pub fn show_interfaces(&self, name: Option<&str>, detail: bool) -> String {
        let mut o = String::new();
        putln!(o, "\nEIGRP interfaces for AS({})\n", self.asn);
        let two = |o: &mut String, w: &[(&str, usize)]| {
            w.iter().for_each(|(t, n)| put!(o, "{t:<n$} "));
            o.pop();
            o.push('\n');
        };
        two(&mut o, &[("Interface", 16), ("Bandwidth", 10), ("Delay", 10), ("Peers", 6), ("Xmit Queue", 12), ("Mean", 7), ("Pacing Time", 14), ("Multicast", 12), ("Pending", 8), ("Hello", 8), ("Holdtime", 8)]);
        two(&mut o, &[("", 45), ("Un/Reliable", 12), ("SRTT", 7), ("Un/Reliable", 14), ("Flow Timer", 12), ("Routes", 8)]);
        for (i, l) in self.links.iter().filter(|(_, l)| l.running && name.is_none_or(|n| n == l.info.name)) {
            let peers = || self.neighbors.iter().filter(|n| n.0 .0 == *i).map(|n| n.1);
            let queued: usize = peers().map(|n| n.queued()).sum();
            let measured: Vec<u128> = peers().filter_map(|n| n.srtt).map(|t| t.as_millis()).collect();
            let srtt = measured.iter().sum::<u128>() / measured.len().max(1) as u128;
            put!(o, "{:<16} {:<11}{:<11}{:<7}0 / {queued:<10}", l.info.name, l.conf.bandwidth, l.conf.delay, peers().count());
            putln!(o, "{srtt:<7} {:<14} {:<12} {:<8}{:<8} {:<8} ", 0, 0, 0, l.conf.hello, l.conf.hold);
            if detail {
                self.detail(&mut o, l, peers().map(|n| n.retransmits).sum());
            }
        }
        o
    }

    fn detail(&self, o: &mut String, l: &Link, again: u64) {
        putln!(o, "   Hello interval is {} sec, hold time is {} sec", l.conf.hello, l.conf.hold);
        putln!(o, "   Retransmissions sent: {again}");
        let mode = match l.mode {
            AuthMode::None => "not set",
            AuthMode::Md5 => "md5",
            AuthMode::Sha256 => "hmac-sha-256",
        };
        putln!(o, "   Authentication mode is {mode}");
        if l.passive {
            putln!(o, "   Passive");
        }
        for s in &l.summaries {
            putln!(o, "   Summary: {s}");
        }
    }

    pub fn show_neighbors(&self, name: Option<&str>, detail: bool, now: Instant) -> String {
        let mut o = String::new();
        putln!(o, "\nEIGRP neighbors for AS({})\n", self.asn);
        putln!(o, "{:<3} {:<17} {:<20} {:<6} {:<8} {:<6} {:<5} {:<5} {:<5}", "H", "Address", "Interface", "Hold", "Uptime", "SRTT", "RTO", "Q", "Seq");
        putln!(o, " {:<41} {:<6} {:<8} {:<6} {:<4} {:<6} {:<5} ", "", "(sec)", "", "(ms)", "", "Cnt", "Num");
        let shown = self.neighbors.iter().filter(|(k, _)| name.is_none_or(|n| n == self.name(k.0)));
        for (h, (k, n)) in shown.enumerate() {
            let up = if n.is_up() { uptime(now.saturating_duration_since(n.since)) } else { "-".into() };
            put!(o, "{h:<3} {:<17} {:<20} {:<6} {up:<8} ", k.1.to_string(), self.name(k.0), self.hold_left(*k, now).as_secs());
            let last = n.last.map_or(0, |l| l.0);
            putln!(o, "{:<6} {:<5}{:<7}{last}", n.srtt.map_or(0, |t| t.as_millis()), n.rto().as_millis(), n.queued());
            if detail {
                let [a, b, c, d] = n.version;
                let state = if n.is_up() { "Up" } else { "Pending" };
                putln!(o, "    Version {a}.{b}/{c}.{d}, Retrans: {}, Retries: {}, {state}", n.retransmits, n.retries());
            }
        }
        o
    }
}
