//! `show babel`, laid out as in FRR.

use crate::config::Channel;
use crate::engine::{Dest, Engine, Nbr, Route};
use crate::packet::{GROUP, PORT};
use proto_rt::{put, putln, Ifaces};
use rib_api::Prefix;
use std::net::IpAddr;
use std::time::Instant;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Which {
    All,
    /// The longest match.
    Address(IpAddr),
    Exactly(Prefix),
}

pub fn interfaces(e: Option<&Engine>, all: &Ifaces, vrf: rib_api::VrfId, name: Option<&str>) -> String {
    let mut o = String::new();
    let shown: Vec<_> = all.ifs.values().filter(|i| i.vrf == vrf && name.is_none_or(|n| n == i.name)).collect();
    if shown.is_empty() && name.is_some() {
        return "No such interface name\n".into();
    }
    for i in shown {
        putln!(o, "{} is {}", i.name, if i.admin_up { "up" } else { "down" });
        let flags = [(i.admin_up, "UP"), (i.oper_up, "LOWER_UP"), (i.loopback, "LOOPBACK"), (i.broadcast, "BROADCAST"), (i.pointopoint, "POINTOPOINT"), (i.oper_up, "RUNNING"), (i.multicast, "MULTICAST")];
        let flags: Vec<&str> = flags.iter().filter(|f| f.0).map(|f| f.1).collect();
        putln!(o, "  ifindex {}, MTU {} bytes <{}>", i.ifindex, i.mtu, flags.join(","));
        let link = e.and_then(|e| e.links.get(&i.ifindex)).filter(|l| l.enabled);
        let Some(l) = link else {
            o += "  Babel protocol is not enabled on this interface\n";
            continue;
        };
        if !l.running {
            o += "  Babel protocol is enabled, but not running on this interface\n";
            continue;
        }
        let c = &l.conf;
        o += "  Babel protocol is running on this interface\n";
        putln!(o, "  Operating mode is \"{}\"", if c.wired { "wired" } else { "wireless" });
        putln!(o, "  Split horizon mode is {}", if c.splits() { "On" } else { "Off" });
        putln!(o, "  Hello interval is {} ms", c.hello);
        putln!(o, "  Update interval is {} ms", c.update);
        putln!(o, "  Rxcost multiplier is {}", c.cost());
    }
    o
}

impl Engine {
    pub fn show_neighbors(&self, name: Option<&str>, now: Instant) -> String {
        let mut o = String::new();
        for (k, n) in self.neighbors.iter().filter(|(k, _)| name.is_none_or(|n| n == self.name(k.0))) {
            let penalty = self.links.get(&k.0).map_or(0, |l| self.rtt_cost(n, l, now));
            put!(o, "Neighbour {} dev {} reach {:04x} rxcost {} txcost {}", k.1, self.name(k.0), Engine::reach(n), self.rxcost(k), n.txcost);
            let up = self.links.get(&k.0).is_some_and(|l| l.running);
            putln!(o, " rtt {}.{:03} rttcost {penalty}{}.", n.rtt / 1000, n.rtt % 1000, if up { "" } else { " (down)" });
        }
        o
    }

    pub fn show_routes(&self, w: Which, now: Instant) -> String {
        let mut o = String::new();
        let shown: Vec<(&Prefix, &Dest)> = match w {
            Which::All => self.table.iter().collect(),
            Which::Exactly(p) => self.table.get_key_value(&p).into_iter().collect(),
            Which::Address(a) => self.table.iter().filter(|(p, _)| p.contains(a)).max_by_key(|(p, _)| p.len()).into_iter().collect(),
        };
        for (p, d) in shown {
            if let Some(m) = d.local {
                putln!(o, "{p} metric {m} (exported)");
            }
            for (k, r) in d.routes.iter() {
                self.show_route(&mut o, p, d, k, r, now);
            }
        }
        o
    }

    fn show_route(&self, o: &mut String, p: &Prefix, d: &Dest, k: &Nbr, r: &Route, now: Instant) {
        let chan: Vec<String> = r.channels.iter().take_while(|c| **c != 0).map(|c| c.to_string()).collect();
        let chan = if chan.is_empty() { String::new() } else { format!(" chan ({})", chan.join(",")) };
        let age = now.saturating_duration_since(r.time).as_secs();
        put!(o, "{p} metric {} refmetric {} id {} seqno {}{chan} age {age}", self.metric(k, r), r.refmetric, r.id, r.seqno);
        put!(o, " via {} neigh {}", self.name(k.0), k.1);
        if r.nexthop != IpAddr::from(k.1) {
            put!(o, " nexthop {}", r.nexthop);
        }
        o.push_str(match d.selected {
            Some(s) if s == *k => " (installed)\n",
            _ if self.route_is_feasible(*p, r) => " (feasible)\n",
            _ => "\n",
        });
    }

    pub fn show_parameters(&self) -> String {
        let mut o = String::from("    -- Babel running configuration --\n");
        putln!(o, "protocol information:\n  multicast address     = {GROUP}\n  port                  = {PORT}");
        putln!(o, "id                      = {}", self.id);
        putln!(o, "resend delay            = {} ms", self.conf.resend);
        putln!(o, "smoothing half-life     = {} s", self.conf.half_life);
        putln!(o, "diversity               = {}", if self.conf.diversity { format!("factor {}/256", self.conf.factor) } else { "off".into() });
        for l in self.links.values().filter(|l| l.running) {
            let radio = match l.conf.radio() {
                Channel::Number(n) => n.to_string(),
                Channel::Interfering => "interfering".into(),
                Channel::Noninterfering => "noninterfering".into(),
            };
            putln!(o, "channel of {:<12} = {radio}", l.info.name);
        }
        o += "    -- distribution lists --\n";
        self.conf.show_lists(&mut o);
        o
    }
}
