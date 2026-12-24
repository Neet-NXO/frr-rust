//! The export for receivers that do not know everything the kernel does: routes with their
//! next hops in them (`no fpm use-next-hop-groups`), and changes of routes as removal and
//! addition (`no fpm use-route-replace`).

use super::Without;
use crate::nl::{self, Attrs, MsgBuf, NLA_F_NESTED};
use std::collections::{BTreeSet, HashMap};

/// Family, table, metric, prefix, source: what tells routes apart.
type RouteKey = Vec<u8>;

/// Turns messages for the kernel into those for the receiver.
#[derive(Default)]
pub struct Translator {
    without: Without,
    /// Flags and attributes of single next hops, as a route has them; `None`: blackhole.
    hops: HashMap<u32, Option<(u8, Vec<u8>)>>,
    groups: HashMap<u32, Vec<(u32, u8)>>,
    /// Routes by next hop group: the message without the group.
    routes: HashMap<u32, HashMap<RouteKey, Vec<u8>>>,
    group_of: HashMap<RouteKey, u32>,
}

fn attr(b: &[u8], fixed: usize, what: u16) -> Option<&[u8]> {
    Attrs::after(b, fixed).find(|a| a.0 == what).map(|a| a.1)
}

fn key(body: &[u8]) -> RouteKey {
    let mut k = vec![body[0], body[1], body[2]];
    let table = attr(body, 12, libc::RTA_TABLE).map_or(body[4] as u32, |d| nl::rd32(d, 0));
    let metric = attr(body, 12, libc::RTA_PRIORITY).map_or(0, |d| nl::rd32(d, 0));
    k.extend(table.to_ne_bytes());
    k.extend(metric.to_ne_bytes());
    for a in [libc::RTA_DST, libc::RTA_SRC] {
        k.extend(attr(body, 12, a).unwrap_or(&[]));
    }
    k
}

fn message(ty: u16, flags: u16, body: &[u8]) -> Vec<u8> {
    let mut m = MsgBuf::new();
    m.begin(ty, flags, 0, body);
    m.end();
    m.buf
}

impl Translator {
    pub fn new(without: Without) -> Translator {
        Translator { without, ..Default::default() }
    }

    /// What to send for a message with this type and content.
    pub fn translate(&mut self, ty: u16, body: &[u8], whole: &[u8]) -> Vec<Vec<u8>> {
        let route = matches!(ty, libc::RTM_NEWROUTE | libc::RTM_DELROUTE) && body.len() >= 12;
        if self.without.groups {
            match ty {
                nl::RTM_NEWNEXTHOP | nl::RTM_DELNEXTHOP if body.len() >= 8 => return self.next_hop(ty == nl::RTM_NEWNEXTHOP, body, whole),
                _ if route => return self.route(ty == libc::RTM_NEWROUTE, body, whole),
                _ => {}
            }
        } else if route && ty == libc::RTM_NEWROUTE {
            return self.replace(body, whole.to_vec());
        }
        vec![whole.to_vec()]
    }

    /// A route as it is to be sent, after its removal if the receiver wants that.
    fn replace(&self, body: &[u8], mut new: Vec<u8>) -> Vec<Vec<u8>> {
        // Labels have routes as well; there is nothing special about these.
        if !self.without.replace || body[0] == nl::AF_MPLS {
            return vec![new];
        }
        let flags = u16::from_ne_bytes([new[6], new[7]]) & !nl::NLM_F_REPLACE;
        new[6..8].copy_from_slice(&flags.to_ne_bytes());
        vec![removal(body), new]
    }

    fn next_hop(&mut self, new: bool, body: &[u8], whole: &[u8]) -> Vec<Vec<u8>> {
        let Some(id) = attr(body, 8, nl::NHA_ID).map(|d| nl::rd32(d, 0)) else { return vec![] };
        // Those for bridges belong to MAC addresses, not to routes.
        if attr(body, 8, nl::NHA_FDB).is_some() {
            return vec![whole.to_vec()];
        }
        if !new {
            self.hops.remove(&id);
            self.groups.remove(&id);
            // The kernel removes the routes along with their group, without a message.
            let gone = self.routes.remove(&id).unwrap_or_default();
            self.group_of.retain(|k, _| !gone.contains_key(k));
            return gone.values().map(|m| removal(m)).collect();
        }
        let hit: BTreeSet<u32> = if let Some(g) = attr(body, 8, nl::NHA_GROUP) {
            let g: Vec<(u32, u8)> = g.chunks(8).filter(|c| c.len() == 8).map(|c| (nl::rd32(c, 0), c[4])).collect();
            let same = self.groups.insert(id, g.clone()).is_some_and(|o| o == g);
            if same { [].into() } else { [id].into() }
        } else {
            let mut m = MsgBuf::new();
            let mut hop = attr(body, 8, nl::NHA_BLACKHOLE).is_none().then_some(());
            for (t, d) in Attrs::after(body, 8) {
                match t & !NLA_F_NESTED {
                    nl::NHA_OIF => m.attr(libc::RTA_OIF, d),
                    // An IPv4 route can have an IPv6 gateway: that needs the family.
                    nl::NHA_GATEWAY => m.attr(if d.len() == 16 { VIA6 } else { libc::RTA_GATEWAY }, d),
                    nl::NHA_ENCAP_TYPE => m.attr(nl::RTA_ENCAP_TYPE, d),
                    nl::NHA_ENCAP => m.attr(nl::RTA_ENCAP | NLA_F_NESTED, d),
                    nl::NHA_BLACKHOLE => hop = None,
                    _ => {}
                }
            }
            let hop = hop.map(|_| (body[4], m.buf));
            if self.hops.insert(id, hop.clone()).is_some_and(|o| o == hop) {
                [].into()
            } else {
                self.groups.iter().filter(|g| g.1.iter().any(|m| m.0 == id)).map(|g| *g.0).collect()
            }
        };
        let changed: Vec<(u32, Vec<u8>)> = hit.iter().flat_map(|g| self.routes.get(g).into_iter().flatten().map(|r| (*g, r.1.clone()))).collect();
        changed.into_iter().flat_map(|(g, body)| self.with_hops(&body, g)).collect()
    }

    fn route(&mut self, new: bool, body: &[u8], whole: &[u8]) -> Vec<Vec<u8>> {
        let k = key(body);
        if let Some(g) = self.group_of.remove(&k) {
            self.routes.get_mut(&g).into_iter().for_each(|r| drop(r.remove(&k)));
        }
        let group = attr(body, 12, nl::RTA_NH_ID).map(|d| nl::rd32(d, 0));
        match group {
            Some(g) if new => {
                let mut m = MsgBuf::new();
                m.buf.extend(&body[..12]);
                // When asked, the kernel says what is in the group as well.
                let hops = [nl::RTA_NH_ID, libc::RTA_OIF, libc::RTA_GATEWAY, nl::RTA_VIA, libc::RTA_MULTIPATH, nl::RTA_ENCAP_TYPE, nl::RTA_ENCAP];
                Attrs::after(body, 12).filter(|a| !hops.contains(&a.0)).for_each(|(t, d)| m.attr(t, d));
                self.routes.entry(g).or_default().insert(k.clone(), m.buf.clone());
                self.group_of.insert(k, g);
                self.with_hops(&m.buf, g)
            }
            _ if new => self.replace(body, whole.to_vec()),
            _ => vec![whole.to_vec()],
        }
    }

    /// The message for a route that uses a group.
    fn with_hops(&self, body: &[u8], group: u32) -> Vec<Vec<u8>> {
        let hops: Vec<(u8, &Option<(u8, Vec<u8>)>)> = self.groups.get(&group).into_iter().flatten().filter_map(|(id, w)| Some((*w, self.hops.get(id)?))).collect();
        if hops.is_empty() {
            return vec![];
        }
        let mut b = MsgBuf::new();
        b.buf.extend(body);
        let v4 = body[0] == libc::AF_INET as u8;
        let one = |m: &mut MsgBuf, hop: &[u8]| {
            for (t, d) in Attrs::new(hop) {
                match t {
                    VIA6 if v4 => m.attr(nl::RTA_VIA, &[&(libc::AF_INET6 as u16).to_ne_bytes()[..], d].concat()),
                    VIA6 => m.attr(libc::RTA_GATEWAY, d),
                    nl::RTA_ENCAP => m.attr(t | NLA_F_NESTED, d),
                    t => m.attr(t, d),
                }
            }
        };
        match hops.as_slice() {
            h if h.iter().any(|h| h.1.is_none()) => b.buf[7] = libc::RTN_BLACKHOLE,
            [(_, Some((flags, h)))] => {
                b.buf[8] |= flags;
                one(&mut b, h);
            }
            _ => b.nest(libc::RTA_MULTIPATH, |m| {
                for (w, (flags, h)) in hops.iter().filter_map(|(w, h)| Some((*w, h.as_ref()?))) {
                    // struct rtnexthop { u16 len; u8 flags; u8 weight - 1; int ifindex }
                    let at = m.buf.len();
                    m.buf.extend([0, 0, *flags, w]);
                    let dev = Attrs::new(h).find(|a| a.0 == libc::RTA_OIF).map_or(0, |a| nl::rd32(a.1, 0));
                    m.buf.extend(dev.to_ne_bytes());
                    let mut rest = MsgBuf::new();
                    Attrs::new(h).filter(|a| a.0 != libc::RTA_OIF).for_each(|(t, d)| rest.attr(t, d));
                    one(m, &rest.buf);
                    let len = (m.buf.len() - at) as u16;
                    m.buf[at..at + 2].copy_from_slice(&len.to_ne_bytes());
                }
            }),
        }
        self.replace(body, message(libc::RTM_NEWROUTE, nl::NLM_F_CREATE | nl::NLM_F_REPLACE, &b.buf))
    }
}

/// Stands for an IPv6 gateway until the family of the route is known.
const VIA6: u16 = 0x3ff0;

fn removal(body: &[u8]) -> Vec<u8> {
    let mut m = MsgBuf::new();
    m.buf.extend(&body[..12]);
    let keep = [libc::RTA_DST, libc::RTA_SRC, libc::RTA_TABLE, libc::RTA_PRIORITY];
    Attrs::after(body, 12).filter(|a| keep.contains(&a.0)).for_each(|(t, d)| m.attr(t, d));
    message(libc::RTM_DELROUTE, 0, &m.buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nl::Msgs;
    use std::net::IpAddr;

    fn build(f: impl FnOnce(&mut MsgBuf)) -> Vec<u8> {
        let mut m = MsgBuf::new();
        f(&mut m);
        m.end();
        m.buf
    }
    fn hop(id: u32, gw: &str, dev: u32) -> Vec<u8> {
        build(|m| {
            m.begin(nl::RTM_NEWNEXTHOP, nl::NLM_F_CREATE, 0, &nl::nhmsg(2, 11, 0));
            m.u32(nl::NHA_ID, id);
            m.u32(nl::NHA_OIF, dev);
            m.ip(nl::NHA_GATEWAY, gw.parse::<IpAddr>().unwrap());
        })
    }
    fn group(id: u32, of: &[u32]) -> Vec<u8> {
        build(|m| {
            m.begin(nl::RTM_NEWNEXTHOP, nl::NLM_F_CREATE, 0, &nl::nhmsg(0, 11, 0));
            m.u32(nl::NHA_ID, id);
            m.attr(nl::NHA_GROUP, &of.iter().flat_map(|i| [i.to_ne_bytes(), [0; 4]].concat()).collect::<Vec<_>>());
        })
    }
    fn route(on: bool, p: &str, id: u32) -> Vec<u8> {
        build(|m| {
            m.begin(if on { libc::RTM_NEWROUTE } else { libc::RTM_DELROUTE }, if on { nl::NLM_F_REPLACE } else { 0 }, 0, &nl::rtmsg(false, 24, 254, 186, 0, 1, 0));
            m.ip(libc::RTA_DST, p.parse::<IpAddr>().unwrap());
            m.u32(libc::RTA_PRIORITY, 20);
            if on {
                m.u32(nl::RTA_NH_ID, id);
            }
        })
    }
    /// As text: `+` or `-`, prefix, next hops; other messages by type.
    fn say(t: &mut Translator, m: &[u8]) -> Vec<String> {
        let one = Msgs(m).next().unwrap();
        t.translate(one.ty, one.body, m).iter().map(|m| {
            let m = Msgs(m).next().unwrap();
            if !matches!(m.ty, libc::RTM_NEWROUTE | libc::RTM_DELROUTE) {
                return format!("type {}", m.ty);
            }
            let r = crate::net::parse_route(m.body).unwrap();
            let h: Vec<String> = r.nhs.iter().map(|n| n.gateway.map_or("-".into(), |g| format!("{g}%{}", n.ifindex))).collect();
            format!("{}{}{} {}{}", if m.ty == libc::RTM_NEWROUTE { '+' } else { '-' }, r.prefix, if m.flags & nl::NLM_F_REPLACE != 0 { "!" } else { "" }, h.join(" "), if r.nhid != 0 { "nhid" } else { "" })
        }).collect()
    }

    #[test]
    fn next_hops_in_routes() {
        let mut t = Translator::new(Without { groups: true, replace: false });
        assert!(say(&mut t, &hop(1, "10.0.0.1", 5)).is_empty());
        assert!(say(&mut t, &hop(2, "fe80::2", 6)).is_empty());
        assert!(say(&mut t, &group(9, &[1])).is_empty());
        assert_eq!(say(&mut t, &route(true, "1.0.0.0", 9)), ["+1.0.0.0/24! 10.0.0.1%5"]);
        assert_eq!(say(&mut t, &route(true, "2.0.0.0", 9)), ["+2.0.0.0/24! 10.0.0.1%5"]);
        // Routes follow their group.
        let mut l = say(&mut t, &group(9, &[1, 2]));
        l.sort();
        assert_eq!(l, ["+1.0.0.0/24! 10.0.0.1%5 fe80::2%6", "+2.0.0.0/24! 10.0.0.1%5 fe80::2%6"]);
        assert!(say(&mut t, &group(9, &[1, 2])).is_empty());
        assert_eq!(say(&mut t, &route(false, "1.0.0.0", 0)), ["-1.0.0.0/24 "]);
        let gone = build(|m| {
            m.begin(nl::RTM_DELNEXTHOP, 0, 0, &nl::nhmsg(0, 0, 0));
            m.u32(nl::NHA_ID, 9);
        });
        assert_eq!(say(&mut t, &gone), ["-2.0.0.0/24 "]);
        assert!(t.group_of.is_empty() && t.routes.is_empty());
    }

    #[test]
    fn removal_first() {
        let mut t = Translator::new(Without { groups: false, replace: true });
        assert_eq!(say(&mut t, &group(9, &[1])), ["type 104"]);
        assert_eq!(say(&mut t, &route(true, "1.0.0.0", 9)), ["-1.0.0.0/24 ", "+1.0.0.0/24 nhid"]);
        assert_eq!(say(&mut t, &route(false, "1.0.0.0", 9)), ["-1.0.0.0/24 "]);
        let mut t = Translator::new(Without { groups: true, replace: true });
        say(&mut t, &hop(1, "10.0.0.1", 5));
        say(&mut t, &group(9, &[1]));
        assert_eq!(say(&mut t, &route(true, "1.0.0.0", 9)), ["-1.0.0.0/24 ", "+1.0.0.0/24 10.0.0.1%5"]);
    }
}
