//! Multicast traceroute (draft-ietf-idmr-traceroute-ipm): a query goes from the
//! last hop router to the source, every router on the way adds a block. IPv4 only.

use super::*;
use crate::wire::gm::{IGMP, IGMP_MTRACE_QUERY, IGMP_MTRACE_RESPONSE};
use crate::wire::{checksum, put32, put_ip, Reader};

const HEADER: usize = 24;
const BLOCK: usize = 32;
const MAX_HOPS: usize = 255;
const UNKNOWN: u32 = u32::MAX;
const PIM: u8 = 3;
/// Source masks: state for the group, or for this source.
const GROUP: u8 = 0x3f;
const SOURCE: u8 = 0x40 | 32;

/// Why the trace ends, or what is wrong.
mod code {
    pub const OK: u8 = 0;
    pub const WRONG_IF: u8 = 1;
    pub const NO_ROUTE: u8 = 5;
    pub const REACHED_RP: u8 = 8;
    pub const NO_MULTICAST: u8 = 0xa;
    pub const NO_SPACE: u8 = 0x81;
}

struct Header {
    hops: u8,
    group: IpAddr,
    source: IpAddr,
    dest: IpAddr,
    to: IpAddr,
    ttl: u8,
    id: u32,
}

fn header(b: &[u8]) -> Option<Header> {
    let mut r = Reader(b);
    let (_, hops, _) = (r.u8()?, r.u8()?, r.u16()?);
    let (group, source, dest, to) = (r.v4()?, r.v4()?, r.v4()?, r.v4()?);
    let last = r.u32()?;
    Some(Header { hops, group, source, dest, to, ttl: (last >> 24) as u8, id: last & 0xff_ffff })
}

fn seal(b: &mut [u8]) {
    b[2..4].fill(0);
    let c = checksum(b);
    b[2..4].copy_from_slice(&c.to_be_bytes());
}

impl Engine {
    pub(super) fn mtrace_packet(&mut self, v: u8, src: IpAddr, dst: IpAddr, b: &[u8]) {
        if b[0] == IGMP_MTRACE_RESPONSE {
            // Not for us: we ask nothing. Those for others were passed on already.
            return;
        }
        let Some(h) = header(b).filter(|_| checksum(b) == 0 && (b.len() - HEADER) % BLOCK == 0) else { return };
        let done = (b.len() - HEADER) / BLOCK;
        if done > MAX_HOPS || dst.is_multicast() && !is_link_scope(&dst) {
            return;
        }
        let x = self.vif(v).expect("exists");
        if done > 0 && x.is_mine(src) {
            // Passed on by us.
            return;
        }
        let mut why = code::OK;
        if done == 0 {
            if !x.on_link(h.dest) {
                if dst.is_multicast() {
                    return;
                }
                why = code::WRONG_IF;
            }
            // Queries are often repeated.
            if self.mtrace_last == Some((src, h.id)) {
                return;
            }
            self.mtrace_last = Some((src, h.id));
        }
        let mut b = b.to_vec();
        if done == MAX_HOPS {
            *b.last_mut().expect("not empty") = code::NO_SPACE;
            return self.mtrace_answer(&h, b);
        }

        let out = self.vif(v).expect("exists").addr;
        let known = if h.group.is_unspecified() {
            Some((self.rpf(h.source, h.group, &Rpf::default()), 0, UNKNOWN))
        } else {
            self.find(h.source, h.group).map(|x| (x.rpf, SOURCE, Some(h.source)))
                .or_else(|| self.groups.get(&h.group).filter(|e| e.star.is_some()).map(|e| (e.rpf, GROUP, None)))
                .map(|(r, m, s)| (r, m, self.io.mfc_count(s.unwrap_or(self.any()), h.group).map_or(UNKNOWN, |c| c.packets as u32)))
        };
        let known = known.and_then(|(r, m, n)| Some((r, r.vif?, m, n)));
        let mut block = |incoming: IpAddr, prev: IpAddr, total: u32, proto: u8, mask: u8, why: u8| {
            let now = self.io.ntp_time();
            put32(&mut b, now);
            [incoming, out, prev].into_iter().for_each(|a| put_ip(&mut b, a));
            [UNKNOWN, UNKNOWN, total].into_iter().for_each(|n| put32(&mut b, n));
            b.extend_from_slice(&[proto, 1, mask, why]);
        };
        let or = |c: u8| if why == code::OK { c } else { why };
        let any = IpAddr::from(Ipv4Addr::UNSPECIFIED);
        let Some((rpf, iif, mask, total)) = known else {
            block(any, any, UNKNOWN, 0, 0, or(code::NO_ROUTE));
            return self.mtrace_answer(&h, b);
        };
        let i = self.vifs[iif as usize].as_deref().expect("found by RPF");
        let here = rpf.connected || i.on_link(h.source);
        let prev = if here { h.source } else { rpf.gateway.or(rpf.neighbor).unwrap_or(any) };
        let (incoming, ifindex, pim) = (i.addr, i.link.ifindex, i.conf.pim);
        let rp = !h.group.is_unspecified() && self.groups.get(&h.group).is_some_and(|e| e.rp_is_me);
        let why = or(if !pim { code::NO_MULTICAST } else if rp { code::REACHED_RP } else { code::OK });
        block(incoming, prev, total, PIM, mask, why);
        if why == code::NO_MULTICAST || rp && mask == GROUP || h.hops as usize <= done + 1 || here {
            return self.mtrace_answer(&h, b);
        }
        seal(&mut b);
        let next = if prev.is_unspecified() { Ipv4Addr::new(224, 0, 0, 2).into() } else { prev };
        self.io.send(SendTo { ifindex, src: incoming, dst: next, proto: IGMP, ttl: if next.is_multicast() { 1 } else { 64 } }, &b);
    }

    fn mtrace_answer(&mut self, h: &Header, mut b: Vec<u8>) {
        b[0] = IGMP_MTRACE_RESPONSE;
        seal(&mut b);
        let Some(src) = self.unicast_src(None) else { return };
        let to = SendTo { ifindex: 0, src, dst: h.to, proto: IGMP, ttl: 64 };
        if !h.to.is_multicast() {
            return self.io.send(to, &b);
        }
        // Down the tree of the group, or to the RP if that is elsewhere.
        let (rp, out) = match self.groups.get(&h.to) {
            Some(e) if e.rp_is_me => (None, e.star.as_ref().map_or(0, |s| s.olist)),
            e => (e.and_then(|e| e.rp).or_else(|| self.rp_for(h.to)), 0),
        };
        let toward = rp.and_then(|rp| self.rpf(rp, h.to, &Rpf::default()).vif);
        for v in vifs(out | toward.map_or(0, bit)) {
            if let Some(x) = self.vif(v) {
                let to = SendTo { ifindex: x.link.ifindex, src: x.addr, ttl: h.ttl, ..to };
                self.io.send(to, &b);
            }
        }
    }
}

/// Is this a message of traceroute?
pub(super) fn is_mtrace(b: &[u8]) -> bool {
    matches!(b.first(), Some(&(IGMP_MTRACE_QUERY | IGMP_MTRACE_RESPONSE)))
}
