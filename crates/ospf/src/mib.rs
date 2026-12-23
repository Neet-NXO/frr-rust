//! What SNMP shows: OSPF-MIB (RFC 4750) and OSPFV3-MIB (RFC 5643), and their
//! notifications. As in FRR there is only the first instance of the default VRF.

use crate::codec::{R_B, R_E};
use crate::conf::{AreaKind, AuthKind, NetType};
use crate::engine::*;
use crate::lsa::{v2, v3, Db, Lsa};
use igp::mib::*;
use igp::timer::Ms;
use module_api::snmp::{Trap, Value};
use std::collections::BTreeSet;
use std::net::IpAddr;

const V2: [u32; 8] = [1, 3, 6, 1, 2, 1, 14, 0];
const V3: [u32; 8] = [1, 3, 6, 1, 2, 1, 191, 0];

/// `pick` finds the engine to show.
pub fn mib<P: 'static>(is_v3: bool, pick: impl Fn(&mut P) -> Option<&Engine> + Copy + Send + Sync + 'static) -> Mib<P> {
    let on = move |f: fn(&Engine, Ms) -> Rows| move |p: &mut P, now: Ms| pick(p).map(|e| f(e, now)).unwrap_or_default();
    if is_v3 {
        return Mib::new(&V3[..7])
            .part(&[1, 1], 1..=14, on(general3))
            .part(&[1, 2, 1], [2, 3, 4, 5, 6, 7, 8, 9], on(areas3))
            .part(&[1, 3, 1], 4..=8, on(as_lsas3))
            .part(&[1, 4, 1], 5..=9, on(area_lsas3))
            .part(&[1, 5, 1], 6..=10, on(link_lsas3))
            .part(&[1, 7, 1], [3, 4, 5, 6, 7, 8, 9, 10, 12, 13, 14, 15, 16, 17, 18, 19, 20], on(ifs3))
            .part(&[1, 9, 1], 4..=12, on(nbrs3));
    }
    Mib::new(&V2[..7])
        .part(&[1], 1..=14, on(general))
        .part(&[2, 1], 1..=10, on(areas))
        .part(&[3, 1], 1..=5, on(stubs))
        .part(&[4, 1], 1..=8, on(lsas))
        .part(&[5, 1], 1..=5, on(ranges))
        .part(&[6, 1], 1..=5, on(hosts))
        .part(&[7, 1], 1..=20, on(ifs))
        .part(&[8, 1], 1..=5, on(metrics))
        .part(&[9, 1], 1..=11, on(virtual_ifs))
        .part(&[10, 1], 1..=11, on(nbrs))
        .part(&[11, 1], 1..=8, on(virtual_nbrs))
        .part(&[12, 1], 1..=7, on(external))
        .part(&[14, 1], 1..=6, on(aggregates))
}

fn auth(a: Option<&AuthKind>) -> Value {
    int(match a {
        None | Some(AuthKind::Null) => 0,
        Some(AuthKind::Simple) => 1,
        // Key chains are for digests too.
        Some(_) => 2,
    })
}

fn if_state(s: IfState) -> Value {
    int(match s {
        IfState::Down => 1,
        IfState::Loopback => 2,
        IfState::Waiting => 3,
        IfState::P2p => 4,
        IfState::Dr => 5,
        IfState::Backup => 6,
        IfState::DrOther => 7,
    })
}

fn nbr_state(s: NbrState) -> Value {
    int(s as i32 + 1)
}

fn if_type(k: NetType) -> i32 {
    match k {
        NetType::Broadcast | NetType::Loopback => 1,
        NetType::Nbma => 2,
        NetType::P2p | NetType::Virtual => 3,
        NetType::P2mp => 5,
    }
}

fn v4(a: IpAddr) -> u32 {
    match a {
        IpAddr::V4(a) => a.into(),
        IpAddr::V6(_) => 0,
    }
}

/// With its present age.
fn packet(l: &Lsa, now: Ms) -> Value {
    let mut b = l.data.to_vec();
    b[..2].copy_from_slice(&l.age(now).to_be_bytes());
    Value::OctetString(b)
}

/// Sequence number, age, checksum and all of it.
fn lsa(l: &Lsa, now: Ms) -> [Value; 4] {
    [Value::Integer(l.hdr().seq()), int(l.age(now)), int(l.hdr().cksum()), packet(l, now)]
}

/// Those that connect to an area directly, with the numbers of their address.
fn real(e: &Engine) -> impl Iterator<Item = (&Iface, [u32; 5])> {
    let mut seen = BTreeSet::new();
    e.ifs.values().filter(|f| f.vlink.is_none()).map(move |f| {
        let a = v4(f.addr);
        // Several links with one address are told apart by their number.
        let [a1, a2, a3, a4] = octets(a);
        (f, [a1, a2, a3, a4, if seen.insert(a) { 0 } else { f.ifindex }])
    })
}

fn virt(e: &Engine) -> impl Iterator<Item = (&Iface, u32, u32)> {
    e.ifs.values().filter_map(|f| f.vlink.map(|(area, rid)| (f, area, rid)))
}

fn index(parts: &[&[u32]]) -> Vec<u32> {
    parts.concat()
}

// ---- version 2 ----

fn general(e: &Engine, _: Ms) -> Rows {
    scalars([
        ip(e.rid), int(1), int(2), e.abr.into(), e.asbr.into(), gauge(e.as_db.of(v2::EXTERNAL).count()), int(0), false.into(),
        counter(e.stats.originated), counter(e.stats.received), int(-1), int(0), int(0), false.into(),
    ])
}

fn areas(e: &Engine, _: Ms) -> Rows {
    let row = |(id, a): (&u32, &Area)| {
        let routers = |bit| a.spf.routers.values().filter(|r| r.flags & bit != 0).count();
        let import = match a.conf.kind {
            AreaKind::Normal => 1,
            AreaKind::Stub => 2,
            AreaKind::Nssa => 3,
        };
        let row = [
            ip(*id), auth(a.conf.auth.as_ref()), int(import), counter(a.spf_runs), gauge(routers(R_B)), gauge(routers(R_E)), gauge(a.db.len()),
            int(0), int(if a.conf.no_summary { 1 } else { 2 }), int(1),
        ];
        (octets(*id).to_vec(), numbered(1, row))
    };
    e.areas.iter().map(row).collect()
}

fn stubs(e: &Engine, _: Ms) -> Rows {
    let stub = e.areas.iter().filter(|(_, a)| a.conf.kind != AreaKind::Normal);
    stub.map(|(id, a)| (index(&[&octets(*id), &[0]]), numbered(1, [ip(*id), int(0), int(a.conf.default_cost.unwrap_or(1)), int(1), int(1)]))).collect()
}

fn lsas(e: &Engine, now: Ms) -> Rows {
    let all = e.areas.iter().flat_map(|(id, a)| a.db.0.iter().map(move |(k, l)| (id, k, l)));
    all.map(|(id, k, l)| {
        let row = [ip(*id), int(k.kind), ip(k.id), ip(k.adv)].into_iter().chain(lsa(l, now));
        (index(&[&octets(*id), &[k.kind as u32], &octets(k.id), &octets(k.adv)]), numbered(1, row))
    })
    .collect()
}

/// Area, subnet, mask and whether it is advertised.
fn summaries(e: &Engine) -> impl Iterator<Item = (u32, u32, u32, Value)> + '_ {
    e.areas.iter().flat_map(|(id, a)| {
        a.conf.ranges.iter().map(|(p, r)| {
            let mask = u32::MAX.checked_shl(32 - p.len() as u32).unwrap_or(0);
            (*id, v4(p.addr()), mask, int(if r.not_advertise { 2 } else { 1 }))
        })
    })
}

fn ranges(e: &Engine, _: Ms) -> Rows {
    summaries(e).map(|(id, net, mask, effect)| (index(&[&octets(id), &octets(net)]), numbered(1, [ip(id), ip(net), ip(mask), int(1), effect]))).collect()
}

fn aggregates(e: &Engine, _: Ms) -> Rows {
    // Of summary LSAs.
    let row = |(id, net, mask, effect)| (index(&[&octets(id), &[3], &octets(net), &octets(mask)]), numbered(1, [ip(id), int(3), ip(net), ip(mask), int(1), effect]));
    summaries(e).map(row).collect()
}

fn hosts(e: &Engine, _: Ms) -> Rows {
    let nbma = e.ifs.values().filter(|f| f.kind == NetType::Nbma);
    nbma.flat_map(|f| f.nbrs.values().filter(|n| n.conf.is_some()).map(move |n| (f, v4(n.addr))))
        .map(|(f, a)| (index(&[&octets(a), &[0]]), numbered(1, [ip(a), int(0), int(f.cost), int(1), ip(f.area)])))
        .collect()
}

fn ifs(e: &Engine, _: Ms) -> Rows {
    real(e)
        .map(|(f, i)| {
            let kind = f.params.auth.as_ref().or(e.areas.get(&f.area).and_then(|a| a.conf.auth.as_ref()));
            let row = [
                ip(v4(f.addr)), int(i[4]), ip(f.area), int(if_type(f.kind)), int(1), int(f.prio()), int(f.delay()), int(f.retransmit() / 1000),
                int(f.hello().div_ceil(1000)), int(f.dead().div_ceil(1000)), int(60), if_state(f.state), ip(f.dr), ip(f.bdr), counter(f.changes),
                // Keys are not shown.
                bytes(b""), int(1), int(1), false.into(), auth(kind),
            ];
            (i.to_vec(), numbered(1, row))
        })
        .collect()
}

fn metrics(e: &Engine, _: Ms) -> Rows {
    real(e).map(|(f, i)| (index(&[&i, &[0]]), numbered(1, [ip(v4(f.addr)), int(i[4]), int(0), int(f.metric()), int(1)]))).collect()
}

fn virtual_ifs(e: &Engine, _: Ms) -> Rows {
    virt(e)
        .map(|(f, area, rid)| {
            let kind = f.params.auth.as_ref().or(e.areas.get(&0).and_then(|a| a.conf.auth.as_ref()));
            let row = [
                ip(area), ip(rid), int(f.delay()), int(f.retransmit() / 1000), int(f.hello().div_ceil(1000)), int(f.dead().div_ceil(1000)),
                if_state(f.state), counter(f.changes), bytes(b""), int(1), auth(kind),
            ];
            (index(&[&octets(area), &octets(rid)]), numbered(1, row))
        })
        .collect()
}

fn nbrs(e: &Engine, _: Ms) -> Rows {
    let mut out = Rows::new();
    for f in e.ifs.values().filter(|f| f.vlink.is_none()) {
        for n in f.nbrs.values() {
            let i = nbr_index(e, f, n);
            let row = [
                ip(v4(n.addr)), int(i[4]), ip(n.rid), int(n.options), int(n.prio), nbr_state(n.state), counter(n.changes), gauge(n.rxmt.len()), int(1),
                int(2), false.into(),
            ];
            out.insert(i, numbered(1, row));
        }
    }
    out
}

/// With the number of the interface if the address is not enough.
fn nbr_index(e: &Engine, f: &Iface, n: &Nbr) -> Vec<u32> {
    let same = |g: &&Iface| g.vlink.is_none() && g.nbrs.values().any(|m| m.addr == n.addr);
    let first = e.ifs.values().find(same).is_none_or(|g| std::ptr::eq(g, f));
    index(&[&octets(v4(n.addr)), &[if first { 0 } else { f.ifindex }]])
}

fn virtual_nbrs(e: &Engine, _: Ms) -> Rows {
    virt(e)
        .flat_map(|(f, area, rid)| f.nbrs.values().map(move |n| (area, rid, n)))
        .map(|(area, rid, n)| {
            let row = [ip(area), ip(rid), ip(v4(n.addr)), int(n.options), nbr_state(n.state), counter(n.changes), gauge(n.rxmt.len()), false.into()];
            (index(&[&octets(area), &octets(rid)]), numbered(1, row))
        })
        .collect()
}

fn external(e: &Engine, now: Ms) -> Rows {
    let row = |(k, l): (&crate::lsa::LsaKey, &Lsa)| {
        let row = [int(k.kind), ip(k.id), ip(k.adv)].into_iter().chain(lsa(l, now));
        (index(&[&[k.kind as u32], &octets(k.id), &octets(k.adv)]), numbered(1, row))
    };
    e.as_db.of(v2::EXTERNAL).map(row).collect()
}

// ---- version 3 ----

fn general3(e: &Engine, _: Ms) -> Rows {
    scalars([
        gauge(e.rid), int(1), int(3), e.abr.into(), e.asbr.into(), gauge(e.as_db.len()), gauge(e.as_db.cksum(None).1), counter(e.stats.originated),
        counter(e.stats.received), gauge(e.as_db.of(v3::EXTERNAL).count()), int(-1), gauge(0u32), false.into(), gauge(e.conf.ref_bw),
    ])
}

fn areas3(e: &Engine, _: Ms) -> Rows {
    let row = |(id, a): (&u32, &Area)| {
        // Including ourselves, unlike in version 2.
        let routers = |bit, me| a.spf.routers.values().filter(|r| r.flags & bit != 0).count() + me as usize;
        let import = match a.conf.kind {
            AreaKind::Normal => 1,
            AreaKind::Stub => 2,
            AreaKind::Nssa => 3,
        };
        let row = [
            int(import), counter(a.spf_runs), gauge(routers(R_B, e.abr)), gauge(routers(R_E, e.asbr && a.conf.kind != AreaKind::Stub)), gauge(a.db.len()), gauge(a.db.cksum(None).1),
            int(if a.conf.no_summary { 1 } else { 2 }), int(1),
        ];
        (vec![*id], numbered(2, row))
    };
    e.areas.iter().map(row).collect()
}

fn lsas3<'a>(db: &'a Db, first: u32, prefix: &'a [u32], now: Ms) -> impl Iterator<Item = (Vec<u32>, Vec<(u32, Value)>)> + 'a {
    db.0.iter().map(move |(k, l)| {
        let [seq, _, cksum, all] = lsa(l, now);
        let row = [seq, gauge(l.age(now)), cksum, all, known(k.kind).into()];
        (index(&[prefix, &[k.kind as u32, k.adv, k.id]]), numbered(first, row))
    })
}

/// We know what to make of LSAs of this type.
fn known(kind: u16) -> bool {
    matches!(
        kind,
        v3::ROUTER | v3::NETWORK | v3::INTER_PREFIX | v3::INTER_ROUTER | v3::EXTERNAL | v3::NSSA | v3::LINK | v3::INTRA_PREFIX | v3::GRACE
    )
}

fn as_lsas3(e: &Engine, now: Ms) -> Rows {
    lsas3(&e.as_db, 4, &[], now).collect()
}
fn area_lsas3(e: &Engine, now: Ms) -> Rows {
    let mut out = Rows::new();
    for (id, a) in &e.areas {
        out.extend(lsas3(&a.db, 5, &[*id], now));
    }
    out
}
fn link_lsas3(e: &Engine, now: Ms) -> Rows {
    let mut out = Rows::new();
    for f in e.ifs.values().filter(|f| f.vlink.is_none()) {
        out.extend(lsas3(&f.db, 6, &link(f), now));
    }
    out
}

/// Interface and instance.
fn link(f: &Iface) -> [u32; 2] {
    [f.ifindex, f.params.instance_id.unwrap_or(0) as u32]
}

fn ifs3(e: &Engine, _: Ms) -> Rows {
    e.ifs
        .values()
        .filter(|f| f.vlink.is_none())
        .map(|f| {
            let mut row = numbered(
                3,
                [
                    gauge(f.area), int(if_type(f.kind)), int(1), int(f.prio()), gauge(f.delay()), gauge(f.retransmit() / 1000), int(f.hello().div_ceil(1000)),
                    gauge(f.dead().div_ceil(1000)),
                ],
            );
            row.extend(numbered(
                12,
                [
                    if_state(f.state), gauge(f.dr), gauge(f.bdr), counter(f.changes), int(1), false.into(), int(f.metric()), gauge(f.db.len()),
                    gauge(f.db.cksum(None).1),
                ],
            ));
            (link(f).to_vec(), row)
        })
        .collect()
}

fn nbrs3(e: &Engine, _: Ms) -> Rows {
    let all = e.ifs.values().filter(|f| f.vlink.is_none()).flat_map(|f| f.nbrs.values().map(move |n| (f, n)));
    all.map(|(f, n)| {
        let row = [
            int(2), address(n.addr), int(n.options & 0xff), int(n.prio), nbr_state(n.state), counter(n.changes), gauge(n.rxmt.len()), false.into(),
            int(n.iface_id),
        ];
        (index(&[&link(f), &[n.rid]]), numbered(4, row))
    })
    .collect()
}

fn address(a: IpAddr) -> Value {
    match a {
        IpAddr::V4(a) => bytes(&a.octets()),
        IpAddr::V6(a) => bytes(&a.octets()),
    }
}

// ---- notifications ----

impl Engine {
    /// Only what the tables show has notifications.
    fn trap(&mut self, number: u32, index: &[u32], objects: &[(&[u32], Value)]) {
        let (root, rid) = if self.v3 { (&V3[..7], gauge(self.rid)) } else { (&V2[..7], ip(self.rid)) };
        let at = |c: &[u32], i: &[u32]| [root, c, i].concat();
        let rid = if self.v3 { (at(&[1, 1, 1], &[0]), rid) } else { (at(&[1, 1], &[0]), rid) };
        let oid = if self.v3 { at(&[0, number], &[]) } else { at(&[16, 2, number], &[]) };
        let objects = [rid].into_iter().chain(objects.iter().map(|(c, v)| (at(c, index), v.clone()))).collect();
        self.out.push(Out::Trap(Trap { oid, objects }));
    }

    fn watched(&self) -> bool {
        self.vrf == rib_api::VrfId::DEFAULT && self.conf.instance == 0
    }

    pub(crate) fn if_changed(&mut self, id: IfId, old: IfState) {
        if self.ifs.get(&id).is_some_and(|f| f.state != old) {
            self.api_if(id);
        }
        let Some(f) = self.ifs.get(&id).filter(|f| f.state != old && self.watched()) else { return };
        // Steps on the way up are of no interest.
        if f.state < IfState::P2p && f.state > old {
            return;
        }
        let state = if_state(f.state);
        if self.v3 {
            if f.vlink.is_none() {
                let (i, area) = (link(f), f.area);
                self.trap(10, &i, &[(&[1, 7, 1, 12], state), (&[1, 7, 1, 5], int(1)), (&[1, 7, 1, 3], gauge(area))]);
            }
        } else if let Some((area, rid)) = f.vlink {
            let i = index(&[&octets(area), &octets(rid)]);
            self.trap(1, &i, &[(&[9, 1, 1], ip(area)), (&[9, 1, 2], ip(rid)), (&[9, 1, 7], state)]);
        } else {
            let a = f.addr;
            let i = real(self).find(|(g, _)| std::ptr::eq(*g, f)).map_or([0; 5], |x| x.1);
            self.trap(16, &i, &[(&[7, 1, 1], ip(v4(a))), (&[7, 1, 2], int(i[4])), (&[7, 1, 12], state)]);
        }
    }

    pub(crate) fn nbr_changed(&mut self, id: IfId, n: NbrId, old: NbrState) {
        self.api_nbr(id, n);
        let Some(f) = self.ifs.get(&id).filter(|_| self.watched()) else { return };
        let Some(x) = f.nbrs.get(&n) else { return };
        if x.state > old && !matches!(x.state, NbrState::Full | NbrState::TwoWay) {
            return;
        }
        // Without a designated router the adjacency follows at once.
        if x.state == NbrState::TwoWay && old < x.state && !f.multi_access() {
            return;
        }
        let (rid, a) = (x.rid, x.addr);
        let state = nbr_state(x.state);
        if self.v3 {
            if f.vlink.is_none() {
                let i = index(&[&link(f), &[rid]]);
                self.trap(2, &i, &[(&[1, 9, 1, 4], int(2)), (&[1, 9, 1, 5], address(a)), (&[1, 9, 1, 8], state)]);
            }
            return;
        }
        // One report for each adjacency of a network is enough.
        if (x.state == NbrState::Full || old == NbrState::Full) && f.multi_access() && f.state != IfState::Dr {
            return;
        }
        if let Some((area, rid)) = f.vlink {
            let i = index(&[&octets(area), &octets(rid)]);
            self.trap(3, &i, &[(&[11, 1, 1], ip(area)), (&[11, 1, 2], ip(rid)), (&[11, 1, 5], state)]);
        } else {
            let i = nbr_index(self, f, x);
            self.trap(2, &i, &[(&[10, 1, 1], ip(v4(a))), (&[10, 1, 3], ip(rid)), (&[10, 1, 6], state)]);
        }
    }
}
