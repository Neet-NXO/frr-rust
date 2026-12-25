//! Registers: how packets get from the source's router to the RP
//! (RFC 7761, 4.4).

use super::*;
use rib_api::Prefix;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};

const BORDER: u32 = 1 << 31;
const NULL: u32 = 1 << 30;
/// More than can be on their way to the RP and back.
const REMEMBERED: usize = 1024;

impl Engine {
    /// A routable address of ours for unicast messages, best on this interface.
    pub(super) fn unicast_src(&self, v: Option<u8>) -> Option<IpAddr> {
        let of = |x: &Vif| if self.v6 { x.link.addrs.iter().map(|a| a.0).find(|a| a.is_ipv6() && !is_link_local(a) && !a.is_loopback()) } else { Some(x.addr) };
        v.and_then(|v| self.vif(v)).and_then(of).or_else(|| self.active().find_map(of))
    }

    fn register(&mut self, s: IpAddr, g: IpAddr, flags: u32, packet: &[u8]) {
        let Some(rp) = self.groups.get(&g).and_then(|e| e.rp) else { return };
        let v = self.find(s, g).and_then(|x| x.rpf.vif);
        // Not from an address that another router has, too.
        let own = if self.mlag_origin(s, g).is_some() { self.anycast().and_then(|a| a.1) } else { self.unicast_src(v) };
        let Some(src) = own else { return };
        let m = pim::message(pim::REGISTER, 0, src, rp, |b| {
            wire::put32(b, flags);
            b.extend_from_slice(packet);
        });
        self.io.send(SendTo { ifindex: 0, src, dst: rp, proto: pim::PROTO, ttl: 64 }, &m);
        if let Some(x) = v.and_then(|v| self.vif_mut(v)) {
            x.stats.register_tx += 1;
        }
    }

    pub(super) fn send_register(&mut self, s: IpAddr, g: IpAddr, packet: &[u8]) {
        if !self.comes_back(packet) {
            self.register(s, g, 0, packet);
        }
    }
    /// The RP can send what we register back to the link of the source, if a router there does not
    /// know yet that the source is on it, or makes a pause. Not once more, or each packet goes round
    /// until its TTL is used up.
    fn comes_back(&mut self, packet: &[u8]) -> bool {
        // With the TTL the checksum changes.
        let (ttl, rest) = if packet[0] >> 4 == 6 { (7, 8) } else { (8, 12) };
        let mut h = DefaultHasher::new();
        (&packet[..ttl], &packet[rest..]).hash(&mut h);
        let (id, ttl) = (h.finish(), packet[ttl]);
        let back = self.registered.iter().any(|x| x.0 == id && x.1 > ttl);
        if !back {
            self.registered.truncate(REMEMBERED - 1);
            self.registered.push_front((id, ttl));
        }
        back
    }
    pub(super) fn send_null_register(&mut self, s: IpAddr, g: IpAddr) {
        self.register(s, g, NULL, &pim::null_packet(s, g));
    }

    fn send_register_stop(&mut self, v: u8, src: IpAddr, dst: IpAddr, s: IpAddr, g: IpAddr) {
        let m = pim::message(pim::REGISTER_STOP, 0, src, dst, |b| {
            pim::put_group(b, Prefix::host(g), 0);
            pim::put_ucast(b, s);
        });
        self.io.send(SendTo { ifindex: 0, src, dst, proto: pim::PROTO, ttl: 64 }, &m);
        if let Some(x) = self.vif_mut(v) {
            x.stats.register_stop_tx += 1;
        }
    }

    pub(super) fn register_received(&mut self, v: u8, src: IpAddr, dst: IpAddr, body: &[u8]) {
        let x = self.vif_mut(v).expect("exists");
        if x.conf.passive || !x.conf.pim {
            return;
        }
        x.stats.register_rx += 1;
        let Some((flags, inner)) = body.split_first_chunk::<4>().map(|(f, i)| (u32::from_be_bytes(*f), i)) else { return };
        let Some((s, g)) = pim::inner_header(inner) else { return };
        if !self.is_me(dst) || !self.routable(s, g) {
            return;
        }
        if flags & NULL != 0 && self.v6 && (inner.len() < 44 || wire::checksum_ph(s, g, pim::PROTO, 4, &inner[40..44]) != 0) {
            return;
        }
        let kind = self.kind_of(g);
        let Some(rp) = self.rp_for(g) else { return };
        let accepted = self.conf.register_accept.as_ref().is_none_or(|l| self.permits(l, s));
        if kind != Kind::Asm || rp != dst || !accepted {
            self.send_register_stop(v, dst, src, s, g);
            return;
        }
        if flags & BORDER != 0 {
            return;
        }
        let (life, rp_life) = (self.conf.keep_alive as Ms * 1000, self.conf.rp_keep_alive() as Ms * 1000);
        // Computes the outgoing interfaces, and joins towards the source if there are any.
        self.keep_alive(s, g, 1);
        if !self.msdp.peers.is_empty() {
            // As long as the source's router keeps on asking.
            let t = self.now + self.conf.register_suppress as Ms * 4500;
            let x = self.sg(s, g);
            if std::mem::replace(&mut x.registered, t) == 0 {
                self.touch(s, g);
            }
        }
        if flags & NULL == 0 {
            // Until packets come from the source itself, stay with the Registers.
            self.sg(s, g).tunneled = true;
        }
        self.settle();
        let Some(x) = self.find(s, g) else { return };
        let stop = x.spt || x.olist == 0;
        self.keep_alive(s, g, if stop { rp_life } else { life });
        self.sg(s, g).tunneled = !stop && flags & NULL == 0;
        if stop {
            self.send_register_stop(v, dst, src, s, g);
        }
        // The kernel has decapsulated and forwarded the packet itself.
        self.settle();
    }

    pub(super) fn register_stop_received(&mut self, v: u8, _src: IpAddr, body: &[u8]) {
        self.vif_mut(v).expect("exists").stats.register_stop_rx += 1;
        let mut r = wire::Reader(body);
        let (Some((g, _)), Some(s)) = (r.group(), r.ucast()) else { return };
        let g = g.addr();
        if s.is_unspecified() {
            let all: Vec<IpAddr> = self.groups.get(&g).into_iter().flat_map(|e| e.sources.keys().copied()).collect();
            all.into_iter().for_each(|s| self.stop_registering(s, g));
        } else {
            self.stop_registering(s, g);
        }
        self.settle();
    }

    fn stop_registering(&mut self, s: IpAddr, g: IpAddr) {
        let suppress = self.conf.register_suppress as Ms * 1000;
        let probe = self.conf.register_probe as Ms * 1000;
        // 0.5 to 1.5 times the configured time, less the time for the probe.
        let t = (suppress / 2 + self.random(suppress + 1)).saturating_sub(probe).max(1000);
        let now = self.now;
        if let Some(x) = self.find_mut(s, g) {
            if matches!(x.reg, Reg::Join | Reg::JoinPending) {
                x.reg = Reg::Prune;
                x.reg_at = now + t;
                self.touch(s, g);
            }
        }
    }

    pub(super) fn register_timer(&mut self, s: IpAddr, g: IpAddr) {
        let (now, probe) = (self.now, self.conf.register_probe as Ms * 1000);
        let Some(x) = self.find_mut(s, g) else { return };
        if x.reg_at == 0 || x.reg_at > now {
            return;
        }
        match x.reg {
            Reg::Prune => {
                x.reg = Reg::JoinPending;
                x.reg_at = now + probe;
                self.send_null_register(s, g);
            }
            _ => {
                x.reg_at = 0;
                if x.reg == Reg::JoinPending {
                    x.reg = Reg::Join;
                }
            }
        }
        self.touch(s, g);
    }
}
