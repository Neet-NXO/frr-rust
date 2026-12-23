//! Messages of PCEP.

use proto_rt::wire::{Malformed, Parse, Rd, Wr};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const OPEN: u8 = 1;
pub const KEEPALIVE: u8 = 2;
pub const REQUEST: u8 = 3;
pub const REPLY: u8 = 4;
pub const NOTIFICATION: u8 = 5;
pub const ERROR: u8 = 6;
pub const CLOSE: u8 = 7;
pub const REPORT: u8 = 10;
pub const UPDATE: u8 = 11;
pub const INITIATE: u8 = 12;

/// Of the stateful capability.
pub const CAN_UPDATE: u32 = 1;
pub const CAN_INITIATE: u32 = 4;

/// Paths of segments.
const SETUP_SR: u8 = 1;

const TLV_FUNCTIONS: u16 = 4;
const TLV_STATEFUL: u16 = 16;
const TLV_NAME: u16 = 17;
const TLV_LSP_IPV4: u16 = 18;
const TLV_LSP_IPV6: u16 = 19;
const TLV_SR: u16 = 26;
const TLV_SETUP: u16 = 28;
const TLV_SETUP_CAPABILITY: u16 = 34;
/// Binding SID (RFC 9604), and what Cisco used before.
const TLV_BINDING: u16 = 55;
const TLV_BINDING_CISCO: u16 = 65505;

const CISCO: u32 = 9;
const CISCO_COLOR: u32 = 65540;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Capabilities {
    /// Flags, such as [`CAN_UPDATE`]. `None`: not stateful at all.
    pub stateful: Option<u32>,
    /// Flags and the largest number of labels.
    pub segments: Option<(u8, u8)>,
    /// `segments` is told directly, as before RFC 8408.
    pub draft07: bool,
    /// Objective functions, if told.
    pub functions: Option<Vec<u16>>,
}

/// The node or adjacency that a segment stands for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Nai {
    None,
    Node(IpAddr),
    Adjacency(IpAddr, IpAddr),
    /// Router and interface, on both sides.
    Unnumbered(Ipv4Addr, u32, Ipv4Addr, u32),
    LinkLocal(Ipv6Addr, u32, Ipv6Addr, u32),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hop {
    pub loose: bool,
    pub label: Option<u32>,
    /// Traffic class, bottom of stack and TTL, if they are to be set.
    pub extra: Option<u16>,
    pub nai: Nai,
}

impl Hop {
    pub fn label(label: u32) -> Hop {
        Hop { loose: false, label: Some(label), extra: None, nai: Nai::None }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum Status {
    #[default]
    Down = 0,
    Up = 1,
    /// Up, and carries traffic.
    Active = 2,
    GoingDown = 3,
    GoingUp = 4,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Lsp {
    /// Given by the PCC, for the session.
    pub id: u32,
    pub delegated: bool,
    /// Part of the first synchronization.
    pub sync: bool,
    pub removed: bool,
    pub active: bool,
    /// By the PCE.
    pub created: bool,
    pub status: u8,
    pub name: Option<String>,
    /// From and to.
    pub ends: Option<(IpAddr, IpAddr)>,
    pub binding_sid: Option<u32>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Body {
    Open { keepalive: u8, dead: u8, session: u8, can: Capabilities },
    /// What a request, or a reply to one, is about.
    Request { id: u32 },
    NoPath,
    Ends(IpAddr, IpAddr),
    Bandwidth(f32),
    Metric { kind: u8, bound: bool, computed: bool, value: f32 },
    Route(Vec<Hop>),
    /// With the value of the error of type 10.
    BadRoute(u8),
    /// Exclude any, include any, include all.
    Affinity([u32; 3]),
    Function(u16),
    Notification(u8, u8),
    Error(u8, u8),
    Close(u8),
    /// What the PCE's update or creation, or the report about it, is about.
    Change { id: u32, remove: bool },
    Lsp(Lsp),
    /// Cisco's way to tell the color.
    Color(u32),
    Unknown { class: u8, kind: u8 },
}

#[derive(Clone, Debug, PartialEq)]
pub struct Object {
    /// Has to be understood and taken into account.
    pub required: bool,
    pub body: Body,
}

impl Body {
    pub fn required(self, required: bool) -> Object {
        Object { required, body: self }
    }
}
impl From<Body> for Object {
    fn from(body: Body) -> Object {
        body.required(false)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Message {
    pub kind: u8,
    pub objects: Vec<Object>,
}

/// The length of the first message in `b`, if there is all of it.
pub fn frame(b: &[u8]) -> Parse<Option<usize>> {
    let [v, _, a, c, ..] = *b else { return Ok(None) };
    let len = u16::from_be_bytes([a, c]) as usize;
    if v >> 5 != 1 || len < 4 || !len.is_multiple_of(4) {
        return Err(Malformed);
    }
    Ok((b.len() >= len).then_some(len))
}

/// Pad `b` to a multiple of four, counted from `start`.
fn pad(b: &mut Vec<u8>, start: usize) {
    while !(b.len() - start).is_multiple_of(4) {
        b.push(0);
    }
}

fn tlv(b: &mut Vec<u8>, kind: u16, value: &[u8]) {
    let start = b.len();
    b.p16(kind).p16(value.len() as u16).bytes(value);
    pad(b, start);
}

fn next_tlv<'a>(r: &mut Rd<'a>) -> Parse<Option<(u16, &'a [u8])>> {
    // The padding of the last one may be missing.
    if r.len() < 4 {
        return Ok(None);
    }
    let (kind, len) = (r.u16()?, r.u16()? as usize);
    let v = r.take(len)?;
    let _ = r.take((4 - len % 4) % 4);
    Ok(Some((kind, v)))
}

fn setup(b: &mut Vec<u8>) {
    tlv(b, TLV_SETUP, &[0, 0, 0, SETUP_SR]);
}

impl Capabilities {
    fn write(&self, b: &mut Vec<u8>) {
        if let Some(f) = self.stateful {
            tlv(b, TLV_STATEFUL, &f.to_be_bytes());
        }
        if let Some((flags, depth)) = self.segments {
            let sr = [0, 0, flags, depth];
            if self.draft07 {
                tlv(b, TLV_SR, &sr);
            } else {
                let mut v = vec![0, 0, 0, 1, SETUP_SR, 0, 0, 0];
                tlv(&mut v, TLV_SR, &sr);
                tlv(b, TLV_SETUP_CAPABILITY, &v);
            }
        }
        if let Some(f) = &self.functions {
            tlv(b, TLV_FUNCTIONS, &f.iter().flat_map(|f| f.to_be_bytes()).collect::<Vec<u8>>());
        }
    }

    fn read(mut r: Rd) -> Parse<Capabilities> {
        let mut c = Capabilities::default();
        while let Some((kind, v)) = next_tlv(&mut r)? {
            let mut v = Rd(v);
            match kind {
                TLV_STATEFUL => c.stateful = Some(v.u32()?),
                TLV_FUNCTIONS => {
                    let f = v.rest().chunks_exact(2).map(|f| u16::from_be_bytes([f[0], f[1]]));
                    c.functions = Some(f.collect());
                }
                TLV_SR => {
                    v.u16()?;
                    (c.segments, c.draft07) = (Some((v.u8()?, v.u8()?)), true);
                }
                TLV_SETUP_CAPABILITY => {
                    v.take(3)?;
                    let n = v.u8()? as usize;
                    let kinds = v.take(n)?;
                    v.take((4 - n % 4) % 4)?;
                    // Without details, this is all that is known.
                    if kinds.contains(&SETUP_SR) {
                        (c.segments, c.draft07) = (Some((0, 0)), false);
                    }
                    while let Some((kind, v)) = next_tlv(&mut v)? {
                        if kind == TLV_SR {
                            let mut v = Rd(v);
                            v.u16()?;
                            (c.segments, c.draft07) = (Some((v.u8()?, v.u8()?)), false);
                        }
                    }
                }
                _ => {}
            }
        }
        Ok(c)
    }
}

impl Hop {
    fn write(&self, b: &mut Vec<u8>) {
        let start = b.len();
        let kind = match self.nai {
            Nai::None => 0,
            Nai::Node(IpAddr::V4(_)) => 1,
            Nai::Node(IpAddr::V6(_)) => 2,
            Nai::Adjacency(IpAddr::V4(_), _) => 3,
            Nai::Adjacency(IpAddr::V6(_), _) => 4,
            Nai::Unnumbered(..) => 5,
            Nai::LinkLocal(..) => 6,
        };
        let mut flags = if self.nai == Nai::None { 8 } else { 0 };
        flags |= match (self.label, self.extra) {
            (None, _) => 4,
            (_, None) => 1,
            (_, Some(_)) => 3,
        };
        b.p8((self.loose as u8) << 7 | 36).p8(0).p8(kind << 4).p8(flags);
        if let Some(l) = self.label {
            b.p32(l << 12 | (self.extra.unwrap_or(0) & 0xfff) as u32);
        }
        match self.nai {
            Nai::None => &mut *b,
            Nai::Node(a) => b.addr(a),
            Nai::Adjacency(x, y) => b.addr(x).addr(y),
            Nai::Unnumbered(a, i, c, j) => b.p32(a.into()).p32(i).p32(c.into()).p32(j),
            Nai::LinkLocal(a, i, c, j) => b.addr(a.into()).p32(i).addr(c.into()).p32(j),
        };
        b[start + 1] = (b.len() - start) as u8;
    }

    /// The error is the value for the error type 10 (RFC 8664).
    fn read(loose: bool, mut r: Rd) -> Result<Hop, u8> {
        let short = |_| 4u8;
        let (kind, flags) = (r.u8().map_err(short)? >> 4, r.u8().map_err(short)?);
        let sid = if flags & 4 == 0 { Some(r.u32().map_err(short)?) } else { None };
        let nai = if flags & 8 != 0 { Ok(Nai::None) } else { Nai::read(kind, &mut r).ok_or(13) }?;
        if sid.is_none() && nai == Nai::None {
            return Err(6);
        }
        // An index into a range of labels, and nobody says which.
        if sid.is_some() && flags & 1 == 0 {
            return Err(14);
        }
        let label = sid.map(|s| s >> 12);
        if label.is_some_and(|l| l < 16) {
            return Err(2);
        }
        Ok(Hop { loose, label, extra: sid.filter(|_| flags & 2 != 0).map(|s| s as u16 & 0xfff), nai })
    }
}

impl Nai {
    fn read(kind: u8, r: &mut Rd) -> Option<Nai> {
        let v4 = |r: &mut Rd| r.ipv4().ok();
        let v6 = |r: &mut Rd| r.ipv6().ok();
        Some(match kind {
            0 => Nai::None,
            1 => Nai::Node(v4(r)?.into()),
            2 => Nai::Node(v6(r)?.into()),
            3 => Nai::Adjacency(v4(r)?.into(), v4(r)?.into()),
            4 => Nai::Adjacency(v6(r)?.into(), v6(r)?.into()),
            5 => Nai::Unnumbered(v4(r)?, r.u32().ok()?, v4(r)?, r.u32().ok()?),
            6 => Nai::LinkLocal(v6(r)?, r.u32().ok()?, v6(r)?, r.u32().ok()?),
            _ => return None,
        })
    }
}

fn route(mut r: Rd) -> Parse<Body> {
    let (mut hops, mut bad) = (vec![], None);
    while !r.is_empty() {
        let (kind, len) = (r.u8()?, r.u8()? as usize);
        let body = r.sub(len.checked_sub(2).ok_or(Malformed)?)?;
        let hop = if kind & 127 == 36 { Hop::read(kind & 128 != 0, body) } else { Err(5) };
        match hop {
            Ok(h) => hops.push(h),
            Err(e) => bad = bad.or(Some(e)),
        }
    }
    Ok(bad.map_or(Body::Route(hops), Body::BadRoute))
}

impl Lsp {
    fn write(&self, b: &mut Vec<u8>) {
        let flags = [(self.delegated, 1), (self.sync, 2), (self.removed, 4), (self.active, 8), (self.created, 128)];
        let flags: u32 = flags.iter().filter(|f| f.0).map(|f| f.1).sum();
        b.p32(self.id << 12 | flags | ((self.status & 7) as u32) << 4);
        // Neither a number of the tunnel nor of the path: those are of RSVP.
        let mut v = vec![];
        match self.ends {
            Some((IpAddr::V6(a), IpAddr::V6(z))) => {
                v.addr(a.into()).p32(0).addr(a.into()).addr(z.into());
                tlv(b, TLV_LSP_IPV6, &v);
            }
            Some((a, z)) => {
                v.addr(a).p32(0).addr(a).addr(z);
                tlv(b, TLV_LSP_IPV4, &v);
            }
            None => {}
        }
        if let Some(n) = &self.name {
            tlv(b, TLV_NAME, n.as_bytes());
        }
        if let Some(l) = self.binding_sid {
            let l = (l << 12).to_be_bytes();
            // FRR and older Cisco routers do not fill it up.
            tlv(b, TLV_BINDING_CISCO, &[0, 0, l[0], l[1], l[2], l[3]]);
        }
    }

    fn read(mut r: Rd) -> Parse<Lsp> {
        let v = r.u32()?;
        let mut l = Lsp {
            id: v >> 12,
            delegated: v & 1 != 0,
            sync: v & 2 != 0,
            removed: v & 4 != 0,
            active: v & 8 != 0,
            created: v & 128 != 0,
            status: (v >> 4 & 7) as u8,
            ..Lsp::default()
        };
        while let Some((kind, v)) = next_tlv(&mut r)? {
            let mut v = Rd(v);
            match kind {
                TLV_NAME => l.name = Some(String::from_utf8_lossy(v.0).into_owned()),
                TLV_LSP_IPV4 => {
                    let a = v.ipv4()?;
                    v.u64()?;
                    l.ends = Some((a.into(), v.ipv4()?.into()));
                }
                TLV_LSP_IPV6 => {
                    let a = v.ipv6()?;
                    v.take(20)?;
                    l.ends = Some((a.into(), v.ipv6()?.into()));
                }
                TLV_BINDING_CISCO => {
                    v.u16()?;
                    l.binding_sid = Some(v.u32()? >> 12);
                }
                // Types 0 and 1 are labels, without and with the other fields.
                TLV_BINDING => {
                    let kind = v.u32()? >> 24;
                    if kind < 2 && !v.is_empty() {
                        l.binding_sid = Some(v.u32()? >> 12);
                    }
                }
                _ => {}
            }
        }
        Ok(l)
    }
}

impl Object {
    fn write(&self, b: &mut Vec<u8>) {
        let start = b.len();
        let (class, kind) = match &self.body {
            Body::Open { .. } => (1, 1),
            Body::Request { .. } => (2, 1),
            Body::NoPath => (3, 1),
            Body::Ends(IpAddr::V4(_), _) => (4, 1),
            Body::Ends(IpAddr::V6(_), _) => (4, 2),
            Body::Bandwidth(_) => (5, 1),
            Body::Metric { .. } => (6, 1),
            Body::Route(_) | Body::BadRoute(_) => (7, 1),
            Body::Affinity(_) => (9, 1),
            Body::Notification(..) => (12, 1),
            Body::Error(..) => (13, 1),
            Body::Close(_) => (15, 1),
            Body::Function(_) => (21, 1),
            Body::Lsp(_) => (32, 1),
            Body::Change { .. } => (33, 1),
            Body::Color(_) => (34, 1),
            Body::Unknown { class, kind } => (*class, *kind),
        };
        b.p8(class).p8(kind << 4 | (self.required as u8) << 1).p16(0);
        match &self.body {
            Body::Open { keepalive, dead, session, can } => {
                b.p8(1 << 5).p8(*keepalive).p8(*dead).p8(*session);
                can.write(b);
            }
            Body::Request { id } => {
                b.p32(0).p32(*id);
                setup(b);
            }
            Body::NoPath | Body::Unknown { .. } => drop(b.p32(0)),
            Body::Ends(a, z) => drop(b.addr(*a).addr(*z)),
            Body::Bandwidth(v) => drop(b.p32(v.to_bits())),
            Body::Metric { kind, bound, computed, value } => {
                b.p16(0).p8((*computed as u8) << 1 | *bound as u8).p8(*kind).p32(value.to_bits());
            }
            Body::Route(hops) => hops.iter().for_each(|h| h.write(b)),
            Body::BadRoute(_) => {}
            // No priorities, and no protection.
            Body::Affinity(a) => drop(a.iter().fold(&mut *b, |b, a| b.p32(*a)).p32(0)),
            Body::Function(f) => drop(b.p16(*f).p16(0)),
            Body::Notification(t, v) | Body::Error(t, v) => drop(b.p16(0).p8(*t).p8(*v)),
            Body::Close(why) => drop(b.p32(*why as u32)),
            Body::Change { id, remove } => {
                b.p32(*remove as u32).p32(*id);
                setup(b);
            }
            Body::Lsp(l) => l.write(b),
            Body::Color(c) => drop(b.p32(CISCO).p32(CISCO_COLOR).p32(*c)),
        }
        let len = (b.len() - start) as u16;
        b.set16(start + 2, len);
    }

    fn read(r: &mut Rd) -> Parse<Object> {
        let (class, flags, len) = (r.u8()?, r.u8()?, r.u16()? as usize);
        let mut r = r.sub(len.checked_sub(4).ok_or(Malformed)?)?;
        let kind = flags >> 4;
        let body = match (class, kind) {
            (1, 1) => {
                let (_, keepalive, dead, session) = (r.u8()?, r.u8()?, r.u8()?, r.u8()?);
                Body::Open { keepalive, dead, session, can: Capabilities::read(r)? }
            }
            (2, 1) => {
                r.u32()?;
                Body::Request { id: r.u32()? }
            }
            (3, 1) => Body::NoPath,
            (4, 1) => Body::Ends(r.ipv4()?.into(), r.ipv4()?.into()),
            (4, 2) => Body::Ends(r.ipv6()?.into(), r.ipv6()?.into()),
            // The other kinds are of existing paths, and Cisco's.
            (5, 1 | 2 | 5) => Body::Bandwidth(f32::from_bits(r.u32()?)),
            (6, 1) => {
                r.u16()?;
                let (flags, kind) = (r.u8()?, r.u8()?);
                Body::Metric { kind, bound: flags & 1 != 0, computed: flags & 2 != 0, value: f32::from_bits(r.u32()?) }
            }
            (7, 1) => route(r)?,
            (9, 1) => Body::Affinity([r.u32()?, r.u32()?, r.u32()?]),
            (12, 1) => {
                r.u16()?;
                Body::Notification(r.u8()?, r.u8()?)
            }
            (13, 1) => {
                r.u16()?;
                Body::Error(r.u8()?, r.u8()?)
            }
            (15, 1) => Body::Close(r.u32()? as u8),
            (21, 1) => Body::Function(r.u16()?),
            (32, 1) => Body::Lsp(Lsp::read(r)?),
            (33, 1) => {
                let flags = r.u32()?;
                Body::Change { id: r.u32()?, remove: flags & 1 != 0 }
            }
            (34, 1) if r.len() >= 12 && r.clone().u64()? == (CISCO as u64) << 32 | CISCO_COLOR as u64 => {
                r.u64()?;
                Body::Color(r.u32()?)
            }
            _ => Body::Unknown { class, kind },
        };
        Ok(Object { required: flags & 2 != 0, body })
    }
}

impl Message {
    pub fn new(kind: u8, objects: impl IntoIterator<Item = Object>) -> Message {
        Message { kind, objects: objects.into_iter().collect() }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut b = vec![1 << 5, self.kind, 0, 0];
        self.objects.iter().for_each(|o| o.write(&mut b));
        let len = b.len() as u16;
        b.set16(2, len);
        b
    }

    /// One whole message, as [`frame`] found it.
    pub fn decode(b: &[u8]) -> Parse<Message> {
        let mut r = Rd(b);
        let kind = r.u32()? >> 16 & 255;
        let mut objects = vec![];
        while !r.is_empty() {
            objects.push(Object::read(&mut r)?);
        }
        Ok(Message { kind: kind as u8, objects })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn all() -> Vec<Message> {
        let v4 = |a: u8| Ipv4Addr::new(10, 0, 0, a);
        let v6 = |a: u16| Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, a);
        let hop = |nai| Hop { nai, ..Hop::label(16001) };
        let can = Capabilities { stateful: Some(CAN_UPDATE | CAN_INITIATE), segments: Some((1, 8)), draft07: false, functions: Some(vec![1, 7, 17]) };
        let lsp = Lsp {
            id: 0xfffff,
            delegated: true,
            sync: true,
            removed: true,
            active: true,
            created: true,
            status: Status::GoingUp as u8,
            name: Some("policy-path".into()),
            ends: Some((ip("10.0.0.1"), ip("10.0.0.2"))),
            binding_sid: Some(1111),
        };
        vec![
            Message::new(OPEN, [Body::Open { keepalive: 30, dead: 120, session: 3, can: can.clone() }.into()]),
            Message::new(OPEN, [Body::Open { keepalive: 30, dead: 120, session: 3, can: Capabilities { draft07: true, functions: None, ..can } }.into()]),
            Message::new(KEEPALIVE, []),
            Message::new(
                REQUEST,
                [
                    Body::Request { id: 7 }.required(true),
                    Body::Ends(ip("10.0.0.1"), ip("10.0.0.2")).required(true),
                    Body::Affinity([1, 2, 3]).required(true),
                    Body::Bandwidth(1000.5).into(),
                    Body::Metric { kind: 11, bound: true, computed: true, value: 16.0 }.required(true),
                    Body::Function(1).into(),
                ],
            ),
            Message::new(REPLY, [Body::Request { id: 7 }.into(), Body::NoPath.into(), Body::Ends(ip("::1"), ip("::2")).into()]),
            Message::new(
                REPORT,
                [
                    Body::Change { id: 9, remove: true }.required(true),
                    Body::Lsp(lsp.clone()).required(true),
                    Body::Route(vec![
                        Hop { loose: true, label: Some(16001), extra: Some(0x7ff), nai: Nai::None },
                        hop(Nai::Node(ip("10.0.0.1"))),
                        hop(Nai::Node(ip("2001:db8::1"))),
                        hop(Nai::Adjacency(ip("10.0.0.1"), ip("10.0.0.2"))),
                        hop(Nai::Adjacency(ip("2001:db8::1"), ip("2001:db8::2"))),
                        hop(Nai::Unnumbered(v4(1), 5, v4(2), 6)),
                        hop(Nai::LinkLocal(v6(1), 5, v6(2), 6)),
                        Hop { label: None, ..hop(Nai::Node(ip("10.0.0.1"))) },
                    ])
                    .required(true),
                ],
            ),
            Message::new(UPDATE, [Body::Lsp(Lsp { ends: Some((ip("::1"), ip("::2"))), name: Some("x".into()), ..Lsp::default() }).into(), Body::Color(7).into()]),
            Message::new(INITIATE, [Body::Lsp(Lsp::default()).into(), Body::Route(vec![]).into(), Body::Unknown { class: 40, kind: 1 }.required(true)]),
            Message::new(NOTIFICATION, [Body::Request { id: 7 }.into(), Body::Notification(1, 1).into()]),
            Message::new(ERROR, [Body::Error(19, 3).into()]),
            Message::new(CLOSE, [Body::Close(2).into()]),
        ]
    }

    #[test]
    fn there_and_back() {
        for m in all() {
            let b = m.encode();
            assert_eq!(b.len() % 4, 0, "{m:?}");
            assert_eq!(frame(&b), Ok(Some(b.len())));
            assert_eq!(frame(&b[..b.len() - 1]), Ok(None));
            assert_eq!(Message::decode(&b), Ok(m));
        }
        assert_eq!(frame(&[0x20, 2, 0]), Ok(None));
        for bad in [[0x40, 2, 0, 4], [0x20, 2, 0, 3], [0x20, 2, 0, 6]] {
            assert_eq!(frame(&bad), Err(Malformed));
        }
    }

    /// Byte by byte from the RFCs.
    #[test]
    fn on_the_wire() {
        let can = Capabilities { stateful: Some(5), segments: Some((0, 4)), ..Default::default() };
        let open = Message::new(OPEN, [Body::Open { keepalive: 30, dead: 120, session: 1, can }.into()]).encode();
        #[rustfmt::skip]
        assert_eq!(open, [
            0x20, 1, 0, 40, 1, 0x10, 0, 36, 0x20, 30, 120, 1,
            0, 16, 0, 4, 0, 0, 0, 5,
            0, 34, 0, 16, 0, 0, 0, 1, 1, 0, 0, 0, 0, 26, 0, 4, 0, 0, 0, 4,
        ]);
        let route = Message::new(UPDATE, [Body::Route(vec![Hop { nai: Nai::Node(ip("1.2.3.4")), ..Hop::label(16001) }]).required(true)]).encode();
        assert_eq!(route[4..], [7, 0x12, 0, 16, 36, 12, 0x10, 1, 0x03, 0xe8, 0x10, 0, 1, 2, 3, 4]);
    }

    #[test]
    fn unusable_routes() {
        let read = |b: &[u8]| route(Rd(b)).unwrap();
        assert_eq!(read(&[36, 4, 0, 12]), Body::BadRoute(6), "neither label nor address");
        assert_eq!(read(&[36, 8, 0, 8, 0, 0, 0, 1]), Body::BadRoute(14), "an index");
        assert_eq!(read(&[36, 8, 0, 9, 0, 0, 0x30, 0]), Body::BadRoute(2), "a reserved label");
        assert_eq!(read(&[36, 8, 0x90, 1, 3, 0xe8, 0x10, 0]), Body::BadRoute(13), "an unknown kind of address");
        assert_eq!(read(&[1, 8, 1, 2, 3, 4, 32, 0]), Body::BadRoute(5), "not a segment");
        assert_eq!(route(Rd(&[36, 1])), Err(Malformed));
    }

    #[test]
    fn a_binding_sid_in_both_ways() {
        let lsp = |t: &[u8]| Lsp::read(Rd(&[&[0, 0, 0x10, 0], t].concat())).unwrap().binding_sid;
        assert_eq!(lsp(&[0, 55, 0, 8, 0, 0, 0, 0, 0, 0x45, 0x70, 0]), Some(1111));
        assert_eq!(lsp(&[0, 55, 0, 4, 0, 0, 0, 0]), None, "the PCC is to choose");
        assert_eq!(lsp(&[0xff, 0xe1, 0, 6, 0, 0, 0, 0x45, 0x70, 0, 0, 0]), Some(1111));
    }

    #[test]
    fn garbage_does_no_harm() {
        let mut rng = proto_rt::Rng::new(1);
        for m in all() {
            let good = m.encode();
            for _ in 0..3000 {
                let mut b = good.clone();
                for _ in 0..rng.range(1, 3) {
                    let i = rng.range(0, b.len() as u64 - 1) as usize;
                    b[i] = rng.range(0, 255) as u8;
                }
                b.truncate(rng.range(4, b.len() as u64) as usize);
                if let Ok(m) = Message::decode(&b) {
                    let _ = m.encode();
                }
            }
        }
    }
}
