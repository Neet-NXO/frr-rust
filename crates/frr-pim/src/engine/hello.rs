//! Neighbors and the designated router (RFC 7761, 4.3).

use super::*;
use crate::wire::pim::Hello;

/// Protects against an attacker who makes up neighbors.
const MAX_NEIGHBORS: usize = 4096;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Neighbor {
    pub hello: Hello,
    pub since: Ms,
    /// 0: never.
    pub expires: Ms,
}

impl Neighbor {
    pub fn holdtime(&self) -> u16 {
        self.hello.holdtime.unwrap_or(105)
    }
}

impl Engine {
    pub(super) fn send_hello(&mut self, v: u8, holdtime: Option<u16>) {
        let Some(x) = self.vif(v) else { return };
        if !x.conf.pim || x.conf.passive || x.link.loopback {
            return;
        }
        let secondary = |a: &IpAddr| *a != x.addr && (a.is_ipv6() == self.v6 || !self.v6 && self.conf.v6_secondary) && !(self.v6 && is_link_local(a)) && !a.is_loopback();
        let h = Hello {
            holdtime: Some(holdtime.unwrap_or(x.conf.holdtime())),
            lan_delay: Some((x.conf.propagation_delay, x.conf.override_interval, false)),
            dr_priority: Some(x.conf.dr_priority),
            gen_id: Some(x.gen_id),
            state_refresh: None,
            addresses: x.link.addrs.iter().map(|a| a.0).filter(secondary).collect(),
        };
        self.send_pim(v, pim::HELLO, |b| h.encode(b));
        self.vif_mut(v).expect("exists").stats.hello_tx += 1;
    }

    pub(super) fn hello_now(&mut self, v: u8) {
        self.send_hello(v, None);
        let now = self.now;
        if let Some(x) = self.vif_mut(v).filter(|x| x.conf.pim) {
            x.hello_at = now + x.conf.hello as Ms * 1000;
            let t = x.hello_at;
            self.at(t, Key::Hello(v));
        }
    }

    pub(super) fn hello_timer(&mut self, v: u8) {
        if self.vif(v).is_some_and(|x| x.hello_at != 0 && x.hello_at <= self.now) {
            self.hello_now(v);
        }
    }

    pub(super) fn hello_received(&mut self, v: u8, src: IpAddr, body: &[u8]) {
        let now = self.now;
        let allowed = {
            let x = self.vif(v).expect("exists");
            x.conf.allowed_neighbors.as_ref().is_none_or(|l| self.permits(l, src))
        };
        let x = self.vif_mut(v).expect("exists");
        let Some(h) = Hello::decode(body).filter(|_| allowed) else {
            x.stats.hello_errors += 1;
            return;
        };
        x.stats.hello_rx += 1;
        let hold = h.holdtime.unwrap_or(105);
        if hold == 0 {
            if x.neighbors.contains_key(&src) {
                self.neighbor_gone(v, src);
            }
            return;
        }
        let expires = if hold == 0xffff { 0 } else { now + hold as Ms * 1000 };
        let known = x.neighbors.get(&src);
        // Another generation: it has restarted and lost all state.
        let restarted = known.is_some_and(|n| n.hello.gen_id != h.gen_id);
        let new = known.is_none();
        if new && x.neighbors.len() >= MAX_NEIGHBORS {
            x.stats.hello_errors += 1;
            return;
        }
        let changed = known.is_none_or(|n| n.hello.dr_priority != h.dr_priority || n.hello.addresses != h.addresses);
        let since = known.filter(|_| !restarted).map_or(now, |n| n.since);
        x.neighbors.insert(src, Neighbor { hello: h, since, expires });
        if expires != 0 && (new || restarted) {
            self.at(expires, Key::Neighbors(v));
        }
        if new || restarted {
            // It needs to know us before it accepts our Joins. RFC 7761 wants a
            // random delay for the Hello, and the Hello before any other message.
            self.hello_now(v);
            self.bfd_one(v, src);
            self.bsm_to_neighbor(v, src);
            self.dense_neighbor(v);
            if restarted {
                self.neighbor_restarted(v, src);
            }
        }
        if changed || restarted {
            self.elect_dr(v);
            self.all_changed = true;
        }
        self.settle();
    }

    pub(super) fn neighbor_timer(&mut self, v: u8) {
        let now = self.now;
        let Some(x) = self.vif(v) else { return };
        let gone: Vec<IpAddr> = x.neighbors.iter().filter(|n| n.1.expires != 0 && n.1.expires <= now).map(|n| *n.0).collect();
        gone.into_iter().for_each(|a| self.neighbor_gone(v, a));
        if let Some(t) = self.vif(v).and_then(|x| x.neighbors.values().map(|n| n.expires).filter(|t| *t != 0).min()) {
            self.at(t, Key::Neighbors(v));
        }
    }

    pub(super) fn neighbor_gone(&mut self, v: u8, a: IpAddr) {
        let Some(x) = self.vif_mut(v) else { return };
        if x.neighbors.remove(&a).is_none() {
            return;
        }
        let (i, local) = (x.link.ifindex, x.addr);
        if x.conf.bfd.is_some() {
            self.io.bfd(i, local, a, None);
        }
        self.assert_winner_gone(v, a);
        self.elect_dr(v);
        self.all_changed = true;
        self.settle();
    }

    /// BFD found that a neighbor cannot be reached.
    pub fn bfd_down(&mut self, ifindex: u32, peer: IpAddr) {
        if let Some(v) = self.vif_by_index(ifindex).filter(|v| v.conf.bfd.is_some()).map(|v| v.vif) {
            self.neighbor_gone(v, peer);
        }
    }

    fn bfd_one(&mut self, v: u8, peer: IpAddr) {
        let x = self.vifs[v as usize].as_ref().expect("exists");
        if let Some(b) = &x.conf.bfd {
            self.io.bfd(x.link.ifindex, x.addr, peer, Some(b));
        }
    }
    pub(super) fn bfd_all(&mut self, v: u8) {
        let x = self.vifs[v as usize].as_ref().expect("exists");
        for n in x.neighbors.keys() {
            self.io.bfd(x.link.ifindex, x.addr, *n, x.conf.bfd.as_ref());
        }
    }
    pub(super) fn bfd_off(&mut self, v: u8) {
        let x = self.vifs[v as usize].as_ref().expect("exists");
        if x.conf.bfd.is_some() {
            x.neighbors.keys().for_each(|n| self.io.bfd(x.link.ifindex, x.addr, *n, None));
        }
    }

    pub(super) fn elect_dr(&mut self, v: u8) {
        let now = self.now;
        let Some(x) = self.vif_mut(v) else { return };
        // The priority counts only if everybody has one.
        let prio = x.neighbors.values().all(|n| n.hello.dr_priority.is_some());
        let mine = (if prio { x.conf.dr_priority } else { 0 }, x.addr);
        let theirs = x.neighbors.iter().map(|(a, n)| (if prio { n.hello.dr_priority.unwrap_or(0) } else { 0 }, *a));
        let dr = theirs.chain([mine]).max().expect("not empty").1;
        if x.dr != dr {
            x.dr = dr;
            x.dr_since = now;
            x.dr_changes += 1;
            let me = x.is_dr();
            if me {
                self.dr_set |= bit(v);
            } else {
                self.dr_set &= !bit(v);
            }
            self.all_changed = true;
        }
    }

    /// The neighbor that has this address, its first or another.
    pub fn neighbor_with(&self, v: u8, a: IpAddr) -> Option<IpAddr> {
        let x = self.vif(v)?;
        if x.neighbors.contains_key(&a) {
            return Some(a);
        }
        x.neighbors.iter().find(|n| n.1.hello.addresses.contains(&a)).map(|n| *n.0)
    }

    /// Propagation delay and override interval in use on the link.
    pub fn lan_delay(&self, v: u8) -> (Ms, Ms) {
        let Some(x) = self.vif(v) else { return (500, 2500) };
        let mut d = (x.conf.propagation_delay, x.conf.override_interval);
        for n in x.neighbors.values() {
            let Some((p, o, _)) = n.hello.lan_delay else { return (500, 2500) };
            d = (d.0.max(p), d.1.max(o));
        }
        (d.0 as Ms, d.1 as Ms)
    }
    /// How long to wait for objections to a Prune.
    pub(super) fn override_interval(&self, v: u8) -> Ms {
        let d = self.lan_delay(v);
        d.0 + d.1
    }
    /// When to object, or 0 if what we have just read could have waited for us.
    pub(super) fn t_override(&mut self, v: u8) -> Ms {
        if self.hold {
            return 0;
        }
        let o = self.lan_delay(v).1;
        self.random(o + 1)
    }
}
