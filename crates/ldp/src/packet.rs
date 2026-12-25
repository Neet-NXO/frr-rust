//! LDP messages: RFC 5036, 4447 (pseudowires), 5561 (capabilities), 5918 (typed
//! wildcards), 5919 (end of LIB), 6720 (GTSM) and 7552 (IPv6).

use proto_rt::wire::{Malformed, Parse, Rd, Wr};
use rib_api::Prefix;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const PORT: u16 = 646;
/// Of a PDU, unless something else was negotiated. The length field counts from
/// the LSR id on, so 4 bytes less than this.
pub const MAX_PDU: usize = 4096;
/// Version, length, LSR id and label space.
pub const PDU_HEADER: usize = 10;

pub mod status {
    pub const FATAL: u32 = 0x8000_0000;
    pub const BAD_LDP_ID: u32 = FATAL | 1;
    pub const BAD_VERSION: u32 = FATAL | 2;
    pub const BAD_PDU_LENGTH: u32 = FATAL | 3;
    pub const UNKNOWN_MESSAGE: u32 = 4;
    pub const BAD_MESSAGE_LENGTH: u32 = FATAL | 5;
    pub const UNKNOWN_TLV: u32 = 6;
    pub const BAD_TLV_LENGTH: u32 = FATAL | 7;
    pub const MALFORMED_TLV: u32 = FATAL | 8;
    pub const HOLD_TIMER: u32 = FATAL | 9;
    pub const SHUTDOWN: u32 = FATAL | 0xa;
    pub const LOOP_DETECTED: u32 = 0xb;
    pub const UNKNOWN_FEC: u32 = 0xc;
    pub const NO_ROUTE: u32 = 0xd;
    pub const NO_LABELS: u32 = 0xe;
    pub const NO_HELLO: u32 = FATAL | 0x10;
    pub const BAD_ADVERTISEMENT_MODE: u32 = FATAL | 0x11;
    pub const BAD_MAX_PDU: u32 = FATAL | 0x12;
    pub const KEEPALIVE_TIMER: u32 = FATAL | 0x14;
    pub const REQUEST_ABORTED: u32 = 0x15;
    pub const MISSING_PARAMETER: u32 = 0x16;
    pub const UNSUPPORTED_FAMILY: u32 = 0x17;
    pub const BAD_KEEPALIVE: u32 = FATAL | 0x18;
    pub const ILLEGAL_CBIT: u32 = 0x24;
    pub const WRONG_CBIT: u32 = 0x25;
    pub const PW_STATUS: u32 = 0x28;
    pub const UNSUPPORTED_CAPABILITY: u32 = 0x2e;
    pub const END_OF_LIB: u32 = 0x2f;
    pub const TRANSPORT_MISMATCH: u32 = FATAL | 0x32;
    pub const DUAL_STACK_NONCOMPLIANCE: u32 = FATAL | 0x33;

    pub fn text(s: u32) -> &'static str {
        match s {
            0 => "Success",
            BAD_LDP_ID => "Bad LDP Identifier",
            BAD_VERSION => "Bad Protocol Version",
            BAD_PDU_LENGTH => "Bad PDU Length",
            UNKNOWN_MESSAGE => "Unknown Message Type",
            BAD_MESSAGE_LENGTH => "Bad Message Length",
            UNKNOWN_TLV => "Unknown TLV",
            BAD_TLV_LENGTH => "Bad TLV Length",
            MALFORMED_TLV => "Malformed TLV Value",
            HOLD_TIMER => "Hold Timer Expired",
            SHUTDOWN => "Shutdown",
            LOOP_DETECTED => "Loop Detected",
            UNKNOWN_FEC => "Unknown FEC",
            NO_ROUTE => "No Route",
            NO_LABELS => "No Label Resources",
            NO_HELLO => "Session Rejected/No Hello",
            BAD_ADVERTISEMENT_MODE => "Session Rejected/Parameters Advertisement Mode",
            BAD_MAX_PDU => "Session Rejected/Parameters Max PDU Length",
            KEEPALIVE_TIMER => "KeepAlive Timer Expired",
            REQUEST_ABORTED => "Label Request Aborted",
            MISSING_PARAMETER => "Missing Message Parameters",
            UNSUPPORTED_FAMILY => "Unsupported Address Family",
            BAD_KEEPALIVE => "Session Rejected/Bad KeepAlive Time",
            ILLEGAL_CBIT => "Illegal C-Bit",
            WRONG_CBIT => "Wrong C-Bit",
            PW_STATUS => "PW Status",
            UNSUPPORTED_CAPABILITY => "Unsupported Capability",
            END_OF_LIB => "End-of-LIB",
            TRANSPORT_MISMATCH => "Transport Connection Mismatch",
            DUAL_STACK_NONCOMPLIANCE => "Dual-Stack Noncompliance",
            _ => "Unknown Status",
        }
    }
}

mod tlv {
    /// "Ignore if unknown".
    pub const U: u16 = 0x8000;
    pub const TYPE: u16 = 0x3fff;
    pub const FEC: u16 = 0x0100;
    pub const ADDRESSES: u16 = 0x0101;
    pub const HOP_COUNT: u16 = 0x0103;
    pub const PATH_VECTOR: u16 = 0x0104;
    pub const LABEL: u16 = 0x0200;
    pub const STATUS: u16 = 0x0300;
    pub const EXTENDED_STATUS: u16 = 0x0301;
    pub const RETURNED_PDU: u16 = 0x0302;
    pub const RETURNED_MESSAGE: u16 = 0x0303;
    pub const RETURNED_TLVS: u16 = 0x0304;
    pub const HELLO: u16 = 0x0400;
    pub const TRANSPORT4: u16 = 0x0401;
    pub const CONFIG_SEQUENCE: u16 = 0x0402;
    pub const TRANSPORT6: u16 = 0x0403;
    pub const SESSION: u16 = 0x0500;
    pub const DYNAMIC: u16 = 0x0506;
    pub const TYPED_WILDCARD: u16 = 0x050b;
    pub const REQUEST_ID: u16 = 0x0600;
    pub const UNRECOGNIZED_NOTIFICATION: u16 = 0x0603;
    pub const DUAL_STACK: u16 = 0x0701;
    pub const PW_STATUS: u16 = 0x096a;
    pub const PW_GROUP: u16 = 0x096c;
}

/// Pseudowire types.
pub const PW_ETHERNET_TAGGED: u16 = 4;
pub const PW_ETHERNET: u16 = 5;

/// What a message could not be accepted for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fault {
    pub status: u32,
    pub msg_id: u32,
    pub msg_type: u16,
}

impl Fault {
    pub fn fatal(&self) -> bool {
        self.status & status::FATAL != 0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Hello {
    pub hold: u16,
    pub targeted: bool,
    /// Please send targeted hellos back.
    pub request: bool,
    pub gtsm: bool,
    pub transport4: Option<Ipv4Addr>,
    pub transport6: Option<Ipv6Addr>,
    pub sequence: Option<u32>,
    /// Dual-stack capability: the preferred family, 4 or 6. 0 is anything else.
    pub dual_stack: Option<u8>,
    /// Write it the way older Cisco routers do. Not set when reading.
    pub cisco: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Capabilities {
    pub dynamic: bool,
    pub typed_wildcard: bool,
    pub unrecognized_notification: bool,
}

impl Capabilities {
    pub const OURS: Capabilities = Capabilities {
        dynamic: true,
        typed_wildcard: true,
        unrecognized_notification: true,
    };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Init {
    pub keepalive: u16,
    pub on_demand: bool,
    pub loop_detection: bool,
    pub path_vector_limit: u8,
    pub max_pdu: u16,
    pub receiver: Ipv4Addr,
    pub receiver_space: u16,
    pub caps: Capabilities,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct PwFec {
    pub ty: u16,
    pub control_word: bool,
    pub group: u32,
    /// `None`: all pseudowires of the group.
    pub id: Option<u32>,
    pub mtu: Option<u16>,
}

/// The things labels are bound to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Fec {
    Wildcard,
    Prefix(Prefix),
    Pw(PwFec),
    /// All prefixes of a family.
    AllPrefixes {
        ipv6: bool,
    },
    /// All pseudowires of a type.
    AllPws(u16),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LabelOp {
    Mapping,
    Request,
    Withdraw,
    Release,
    Abort,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LabelMsg {
    pub op: LabelOp,
    pub fecs: Vec<Fec>,
    pub label: Option<u32>,
    /// The request being answered or aborted.
    pub request: Option<u32>,
    pub status: Option<u32>,
    pub pw_status: Option<u32>,
}

impl LabelMsg {
    pub fn new(op: LabelOp, fec: Fec, label: Option<u32>) -> LabelMsg {
        LabelMsg {
            op,
            fecs: vec![fec],
            label,
            request: None,
            status: None,
            pw_status: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Notification {
    pub status: u32,
    /// The message this is about.
    pub msg_id: u32,
    pub msg_type: u16,
    pub pw_status: Option<u32>,
    pub fecs: Vec<Fec>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Body {
    Notification(Notification),
    Hello(Hello),
    Init(Init),
    KeepAlive,
    /// Capability TLV types and whether they are turned on.
    Capability(Vec<(u16, bool)>),
    Address {
        withdraw: bool,
        addrs: Vec<IpAddr>,
    },
    Label(LabelMsg),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    pub id: u32,
    pub body: Body,
}

impl Body {
    pub fn code(&self) -> u16 {
        match self {
            Body::Notification(_) => 0x0001,
            Body::Hello(_) => 0x0100,
            Body::Init(_) => 0x0200,
            Body::KeepAlive => 0x0201,
            Body::Capability(_) => 0x0202,
            Body::Address { withdraw, .. } => 0x0300 + *withdraw as u16,
            Body::Label(l) => match l.op {
                LabelOp::Mapping => 0x0400,
                LabelOp::Request => 0x0401,
                LabelOp::Withdraw => 0x0402,
                LabelOp::Release => 0x0403,
                LabelOp::Abort => 0x0404,
            },
        }
    }
}

/// Start a TLV; the result goes to [`close`].
fn open(b: &mut Vec<u8>, ty: u16) -> usize {
    b.p16(ty).p16(0);
    b.len()
}
fn close(b: &mut Vec<u8>, at: usize) {
    let n = (b.len() - at) as u16;
    b.set16(at - 2, n);
}

fn put_fec(b: &mut Vec<u8>, f: &Fec, request: bool) {
    match f {
        Fec::Wildcard => {
            b.p8(1);
        }
        Fec::Prefix(p) => {
            let n = (p.len() as usize).div_ceil(8);
            b.p8(2).p16(if p.is_ipv6() { 2 } else { 1 }).p8(p.len());
            match p.addr() {
                IpAddr::V4(a) => b.bytes(&a.octets()[..n]),
                IpAddr::V6(a) => b.bytes(&a.octets()[..n]),
            };
        }
        Fec::Pw(p) => {
            b.p8(0x80).p16(p.ty | (p.control_word as u16) << 15);
            let at = b.len();
            b.p8(0).p32(p.group);
            if let Some(id) = p.id {
                b.p32(id);
                if let Some(m) = p.mtu.filter(|_| !request) {
                    b.p8(1).p8(4).p16(m);
                }
                b[at] = (b.len() - at - 5) as u8;
            }
        }
        Fec::AllPrefixes { ipv6 } => {
            b.p8(5).p8(2).p8(2).p16(if *ipv6 { 2 } else { 1 });
        }
        Fec::AllPws(ty) => {
            b.p8(5).p8(0x80).p8(2).p16(*ty);
        }
    }
}

fn put_fecs(b: &mut Vec<u8>, fecs: &[Fec]) {
    let t = open(b, tlv::FEC);
    fecs.iter().for_each(|f| put_fec(b, f, false));
    close(b, t);
}

fn put_status(b: &mut Vec<u8>, status: u32, id: u32, ty: u16) {
    b.p16(tlv::STATUS).p16(10).p32(status).p32(id).p16(ty);
}

impl Message {
    pub fn write(&self, b: &mut Vec<u8>) {
        let m = open(b, self.body.code());
        b.p32(self.id);
        match &self.body {
            Body::KeepAlive => {}
            Body::Notification(n) => {
                put_status(b, n.status, n.msg_id, n.msg_type);
                if let Some(s) = n.pw_status {
                    b.p16(tlv::PW_STATUS | tlv::U).p16(4).p32(s);
                }
                if !n.fecs.is_empty() {
                    put_fecs(b, &n.fecs);
                }
            }
            Body::Hello(h) => {
                b.p16(tlv::HELLO).p16(4).p16(h.hold).p16(
                    (h.targeted as u16) << 15 | (h.request as u16) << 14 | (h.gtsm as u16) << 13,
                );
                if let Some(a) = h.transport4 {
                    b.p16(tlv::TRANSPORT4).p16(4).addr(a.into());
                }
                if let Some(a) = h.transport6 {
                    b.p16(tlv::TRANSPORT6).p16(16).addr(a.into());
                }
                if let Some(s) = h.sequence {
                    b.p16(tlv::CONFIG_SEQUENCE).p16(4).p32(s);
                }
                if let Some(d) = h.dual_stack {
                    b.p16(tlv::DUAL_STACK | tlv::U)
                        .p16(4)
                        .p32((d as u32) << if h.cisco { 0 } else { 28 });
                }
            }
            Body::Init(i) => {
                b.p16(tlv::SESSION).p16(14).p16(1).p16(i.keepalive);
                b.p8((i.on_demand as u8) << 7 | (i.loop_detection as u8) << 6);
                b.p8(i.path_vector_limit).p16(i.max_pdu);
                b.addr(i.receiver.into()).p16(i.receiver_space);
                for (on, ty) in [
                    (i.caps.dynamic, tlv::DYNAMIC),
                    (i.caps.typed_wildcard, tlv::TYPED_WILDCARD),
                    (
                        i.caps.unrecognized_notification,
                        tlv::UNRECOGNIZED_NOTIFICATION,
                    ),
                ] {
                    if on {
                        b.p16(ty | tlv::U).p16(1).p8(0x80);
                    }
                }
            }
            Body::Capability(c) => {
                for (ty, on) in c {
                    b.p16(ty | tlv::U).p16(1).p8((*on as u8) << 7);
                }
            }
            Body::Address { addrs, .. } => {
                let t = open(b, tlv::ADDRESSES);
                b.p16(if addrs.first().is_some_and(|a| a.is_ipv6()) {
                    2
                } else {
                    1
                });
                for a in addrs {
                    b.addr(*a);
                }
                close(b, t);
            }
            Body::Label(l) => {
                let t = open(b, tlv::FEC);
                let request = l.op == LabelOp::Request;
                l.fecs.iter().for_each(|f| put_fec(b, f, request));
                close(b, t);
                if let Some(l) = l.label {
                    b.p16(tlv::LABEL).p16(4).p32(l);
                }
                if let Some(r) = l.request {
                    b.p16(tlv::REQUEST_ID).p16(4).p32(r);
                }
                if let Some(s) = l.pw_status {
                    b.p16(tlv::PW_STATUS | tlv::U).p16(4).p32(s);
                }
                if let Some(s) = l.status {
                    put_status(b, s, 0, 0);
                }
            }
        }
        close(b, m);
    }
}

/// Start a PDU; messages follow, then [`finish_pdu`].
pub fn start_pdu(b: &mut Vec<u8>, id: Ipv4Addr) {
    b.p16(1).p16(0).addr(id.into()).p16(0);
}
pub fn finish_pdu(b: &mut [u8]) {
    let n = (b.len() - 4) as u16;
    b[2..4].copy_from_slice(&n.to_be_bytes());
}

fn fec(r: &mut Rd) -> Result<Fec, u32> {
    let bad = |_: Malformed| status::MALFORMED_TLV;
    Ok(match r.u8().map_err(bad)? {
        1 => Fec::Wildcard,
        2 => {
            let af = r.u16().map_err(bad)?;
            let len = r.u8().map_err(bad)?;
            let b = r.take((len as usize).div_ceil(8)).map_err(bad)?;
            match af {
                1 if len <= 32 => {
                    let mut a = [0; 4];
                    a[..b.len()].copy_from_slice(b);
                    Fec::Prefix(Prefix::v4(u32::from_be_bytes(a), len))
                }
                2 if len <= 128 => {
                    let mut a = [0; 16];
                    a[..b.len()].copy_from_slice(b);
                    Fec::Prefix(Prefix::v6(u128::from_be_bytes(a), len))
                }
                1 | 2 => return Err(status::MALFORMED_TLV),
                _ => return Err(status::UNSUPPORTED_FAMILY),
            }
        }
        5 => {
            let ty = r.u8().map_err(bad)?;
            let n = r.u8().map_err(bad)? as usize;
            let mut d = r.sub(n).map_err(bad)?;
            match (ty, d.u16()) {
                (2, Ok(1)) => Fec::AllPrefixes { ipv6: false },
                (2, Ok(2)) => Fec::AllPrefixes { ipv6: true },
                (2, Ok(_)) => return Err(status::UNSUPPORTED_FAMILY),
                (0x80, Ok(t)) => Fec::AllPws(t & 0x7fff),
                (_, Err(_)) => return Err(status::MALFORMED_TLV),
                _ => return Err(status::UNKNOWN_FEC),
            }
        }
        0x80 => {
            let t = r.u16().map_err(bad)?;
            let n = r.u8().map_err(bad)? as usize;
            let mut p = PwFec {
                ty: t & 0x7fff,
                control_word: t & 0x8000 != 0,
                group: r.u32().map_err(bad)?,
                id: None,
                mtu: None,
            };
            let mut d = r.sub(n).map_err(bad)?;
            if n > 0 {
                p.id = Some(d.u32().map_err(bad)?);
                while !d.is_empty() {
                    let (ty, n) = (d.u8().map_err(bad)?, d.u8().map_err(bad)?);
                    let v = d.take(n.checked_sub(2).ok_or(status::MALFORMED_TLV)? as usize);
                    let v = v.map_err(bad)?;
                    if ty == 1 {
                        let v = v.try_into().map_err(|_| status::MALFORMED_TLV)?;
                        p.mtu = Some(u16::from_be_bytes(v));
                    }
                }
            }
            Fec::Pw(p)
        }
        _ => return Err(status::UNKNOWN_FEC),
    })
}

fn fecs(mut v: Rd) -> Result<Vec<Fec>, u32> {
    let mut out = vec![];
    while !v.is_empty() {
        out.push(fec(&mut v)?);
    }
    if out.is_empty() || (out.len() > 1 && out.contains(&Fec::Wildcard)) {
        return Err(status::MALFORMED_TLV);
    }
    Ok(out)
}

/// The TLVs of a message, with the "ignore if unknown" bit split off.
fn next_tlv<'a>(r: &mut Rd<'a>) -> Result<(u16, bool, Rd<'a>), u32> {
    let bad = |_: Malformed| status::BAD_TLV_LENGTH;
    let t = r.u16().map_err(bad)?;
    let n = r.u16().map_err(bad)? as usize;
    Ok((t & tlv::TYPE, t & tlv::U != 0, r.sub(n).map_err(bad)?))
}

fn whole<T>(v: Parse<T>, r: &Rd) -> Result<T, u32> {
    v.ok()
        .filter(|_| r.is_empty())
        .ok_or(status::BAD_TLV_LENGTH)
}
fn word(mut r: Rd) -> Result<u32, u32> {
    let v = r.u32();
    whole(v, &r)
}
fn capability(ty: u16, v: Rd, c: &mut Capabilities) -> Result<bool, u32> {
    let on = v.0.first().ok_or(status::BAD_TLV_LENGTH)? & 0x80 != 0;
    match ty {
        tlv::DYNAMIC => c.dynamic = on,
        tlv::TYPED_WILDCARD => c.typed_wildcard = on,
        tlv::UNRECOGNIZED_NOTIFICATION => c.unrecognized_notification = on,
        _ => return Ok(false),
    }
    Ok(true)
}

/// `first`: the type of the mandatory first TLV.
fn expect<'a>(r: &mut Rd<'a>, first: u16) -> Result<Rd<'a>, u32> {
    if r.is_empty() {
        return Err(status::MISSING_PARAMETER);
    }
    let (t, _, v) = next_tlv(r)?;
    if t == first {
        Ok(v)
    } else {
        Err(status::MISSING_PARAMETER)
    }
}

/// An unknown TLV: an error unless marked as ignorable.
fn unknown(ignore: bool) -> Result<(), u32> {
    if ignore {
        Ok(())
    } else {
        Err(status::UNKNOWN_TLV)
    }
}

fn body(ty: u16, mut r: Rd) -> Result<Body, u32> {
    Ok(match ty {
        0x0001 => {
            let mut v = expect(&mut r, tlv::STATUS)?;
            let s = (v.u32(), v.u32(), v.u16());
            let (Ok(status), Ok(msg_id), Ok(msg_type)) = s else {
                return Err(status::BAD_TLV_LENGTH);
            };
            let mut n = Notification {
                // The F bit says whether to pass it on.
                status: status & !0x4000_0000,
                msg_id,
                msg_type,
                ..Default::default()
            };
            while !r.is_empty() {
                let (t, u, v) = next_tlv(&mut r)?;
                match t {
                    tlv::PW_STATUS => n.pw_status = Some(word(v)?),
                    tlv::FEC => n.fecs = fecs(v)?,
                    tlv::EXTENDED_STATUS
                    | tlv::RETURNED_PDU
                    | tlv::RETURNED_MESSAGE
                    | tlv::RETURNED_TLVS => {}
                    _ => unknown(u)?,
                }
            }
            Body::Notification(n)
        }
        0x0100 => {
            let mut v = expect(&mut r, tlv::HELLO)?;
            let (Ok(hold), Ok(f)) = (v.u16(), v.u16()) else {
                return Err(status::BAD_TLV_LENGTH);
            };
            let mut h = Hello {
                hold,
                targeted: f & 0x8000 != 0,
                request: f & 0x4000 != 0,
                gtsm: f & 0x2000 != 0,
                ..Default::default()
            };
            while !r.is_empty() {
                let (t, u, mut v) = next_tlv(&mut r)?;
                match t {
                    tlv::TRANSPORT4 => {
                        let a = v.ipv4();
                        h.transport4 = h.transport4.or(Some(whole(a, &v)?));
                    }
                    tlv::TRANSPORT6 => {
                        let a = v.ipv6();
                        h.transport6 = h.transport6.or(Some(whole(a, &v)?));
                    }
                    tlv::CONFIG_SEQUENCE => h.sequence = Some(word(v)?),
                    tlv::DUAL_STACK => {
                        // Older Cisco routers put the value at the other end.
                        h.dual_stack = Some(match word(v)? {
                            4 => 4,
                            6 => 6,
                            v => match v >> 28 {
                                4 => 4,
                                6 => 6,
                                _ => 0,
                            },
                        });
                    }
                    _ => unknown(u)?,
                }
            }
            Body::Hello(h)
        }
        0x0200 => {
            let mut v = expect(&mut r, tlv::SESSION)?;
            let parse = |v: &mut Rd| -> Parse<(u16, Init)> {
                let (version, keepalive) = (v.u16()?, v.u16()?);
                let f = v.u8()?;
                Ok((
                    version,
                    Init {
                        keepalive,
                        on_demand: f & 0x80 != 0,
                        loop_detection: f & 0x40 != 0,
                        path_vector_limit: v.u8()?,
                        max_pdu: v.u16()?,
                        receiver: v.ipv4()?,
                        receiver_space: v.u16()?,
                        caps: Capabilities::default(),
                    },
                ))
            };
            let p = parse(&mut v);
            let (version, mut i) = whole(p, &v)?;
            if version != 1 {
                return Err(status::BAD_VERSION);
            }
            while !r.is_empty() {
                let (t, u, v) = next_tlv(&mut r)?;
                // 0x0501 and 0x0502 are for ATM and frame relay.
                if !matches!(t, 0x0501 | 0x0502) && !capability(t, v, &mut i.caps)? {
                    unknown(u)?;
                }
            }
            Body::Init(i)
        }
        0x0201 => Body::KeepAlive,
        0x0202 => {
            let mut c = vec![];
            while !r.is_empty() {
                let (t, _, v) = next_tlv(&mut r)?;
                c.push((t, v.0.first().ok_or(status::BAD_TLV_LENGTH)? & 0x80 != 0));
            }
            Body::Capability(c)
        }
        0x0300 | 0x0301 => {
            let mut v = expect(&mut r, tlv::ADDRESSES)?;
            let af = v.u16().map_err(|_| status::BAD_TLV_LENGTH)?;
            let mut addrs = vec![];
            while !v.is_empty() {
                let a = match af {
                    1 => v.ipv4().map(IpAddr::V4),
                    2 => v.ipv6().map(IpAddr::V6),
                    _ => return Err(status::UNSUPPORTED_FAMILY),
                };
                addrs.push(a.map_err(|_| status::BAD_TLV_LENGTH)?);
            }
            Body::Address {
                withdraw: ty & 1 != 0,
                addrs,
            }
        }
        0x0400..=0x0404 => {
            let op = [
                LabelOp::Mapping,
                LabelOp::Request,
                LabelOp::Withdraw,
                LabelOp::Release,
                LabelOp::Abort,
            ][(ty & 7) as usize];
            let mut l = LabelMsg {
                op,
                fecs: fecs(expect(&mut r, tlv::FEC)?)?,
                label: None,
                request: None,
                status: None,
                pw_status: None,
            };
            while !r.is_empty() {
                let (t, u, mut v) = next_tlv(&mut r)?;
                match t {
                    tlv::LABEL => {
                        let v = word(v)?;
                        // Reserved values other than the null labels.
                        if v > 0xf_ffff || matches!(v, 1 | 4..=15) {
                            return Err(status::MALFORMED_TLV);
                        }
                        l.label = Some(v);
                    }
                    tlv::REQUEST_ID => l.request = Some(word(v)?),
                    tlv::STATUS => l.status = v.u32().ok(),
                    tlv::PW_STATUS => l.pw_status = Some(word(v)?),
                    // Only for loop detection, which nobody needs with IGPs.
                    tlv::HOP_COUNT | tlv::PATH_VECTOR | tlv::PW_GROUP => {}
                    _ => unknown(u)?,
                }
            }
            if (op == LabelOp::Mapping && l.label.is_none())
                || (op == LabelOp::Abort && l.request.is_none())
            {
                return Err(status::MISSING_PARAMETER);
            }
            if op == LabelOp::Mapping
                && l.fecs
                    .iter()
                    .any(|f| !matches!(f, Fec::Prefix(_) | Fec::Pw(_)))
            {
                return Err(status::UNKNOWN_FEC);
            }
            Body::Label(l)
        }
        _ => return Err(status::UNKNOWN_MESSAGE),
    })
}

/// The next message of a PDU. `Ok(None)`: one that is to be ignored. A fault
/// that is not fatal concerns only this message.
pub fn message(r: &mut Rd) -> Result<Option<Message>, Fault> {
    let fault = |status, msg_id, msg_type| Fault {
        status,
        msg_id,
        msg_type,
    };
    let bad = fault(status::BAD_MESSAGE_LENGTH, 0, 0);
    let t = r.u16().map_err(|_| bad)?;
    let n = r.u16().map_err(|_| bad)? as usize;
    let mut m = r.sub(n).map_err(|_| Fault { msg_type: t, ..bad })?;
    let id = m.u32().map_err(|_| Fault { msg_type: t, ..bad })?;
    match body(t & 0x7fff, m) {
        Ok(body) => Ok(Some(Message { id, body })),
        Err(status::UNKNOWN_MESSAGE) if t & 0x8000 != 0 => Ok(None),
        Err(s) => Err(fault(s, id, t)),
    }
}

/// The header of a PDU: length of the whole and who it is from.
pub fn header(b: &[u8], max: usize) -> Result<Option<(usize, Ipv4Addr)>, u32> {
    let mut r = Rd(b);
    let (Ok(version), Ok(len), Ok(id), Ok(space)) = (r.u16(), r.u16(), r.ipv4(), r.u16()) else {
        return Ok(None);
    };
    let len = len as usize + 4;
    if version != 1 {
        Err(status::BAD_VERSION)
    } else if len < PDU_HEADER + 8 || len > max {
        Err(status::BAD_PDU_LENGTH)
    } else if id.is_unspecified() || space != 0 {
        Err(status::BAD_LDP_ID)
    } else {
        Ok(Some((len, id)))
    }
}

/// A hello from a UDP packet.
pub fn parse_hello(b: &[u8]) -> Option<(Ipv4Addr, u32, Hello)> {
    let (len, id) = header(b, MAX_PDU).ok()??;
    match message(&mut Rd(b.get(PDU_HEADER..len)?)) {
        Ok(Some(Message {
            id: msg,
            body: Body::Hello(h),
        })) => Some((id, msg, h)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all() -> Vec<Body> {
        let p = |s: &str| Fec::Prefix(s.parse().unwrap());
        let pw = PwFec {
            ty: 5,
            control_word: true,
            group: 7,
            id: Some(100),
            mtu: Some(1500),
        };
        vec![
            Body::Notification(Notification {
                status: status::PW_STATUS,
                msg_id: 5,
                msg_type: 0x400,
                pw_status: Some(1),
                fecs: vec![Fec::Pw(PwFec { mtu: None, ..pw })],
            }),
            Body::Hello(Hello {
                hold: 15,
                targeted: true,
                request: true,
                gtsm: true,
                transport4: Some([1, 2, 3, 4].into()),
                transport6: Some("2001:db8::1".parse().unwrap()),
                sequence: Some(9),
                dual_stack: Some(6),
                cisco: false,
            }),
            Body::Init(Init {
                keepalive: 180,
                on_demand: false,
                loop_detection: true,
                path_vector_limit: 3,
                max_pdu: 4096,
                receiver: [9, 9, 9, 9].into(),
                receiver_space: 0,
                caps: Capabilities::OURS,
            }),
            Body::KeepAlive,
            Body::Capability(vec![(0x50b, true), (0x603, false)]),
            Body::Address {
                withdraw: true,
                addrs: vec!["2001:db8::2".parse().unwrap()],
            },
            Body::Label(LabelMsg {
                op: LabelOp::Mapping,
                fecs: vec![
                    p("10.128.0.0/9"),
                    p("0.0.0.0/0"),
                    p("2001:db8::/33"),
                    Fec::Pw(pw),
                ],
                label: Some(1000),
                request: Some(3),
                status: None,
                pw_status: Some(0),
            }),
            Body::Label(LabelMsg::new(LabelOp::Withdraw, Fec::Wildcard, None)),
            Body::Label(LabelMsg::new(
                LabelOp::Release,
                Fec::AllPrefixes { ipv6: true },
                None,
            )),
            Body::Label(LabelMsg::new(LabelOp::Request, Fec::AllPws(5), None)),
        ]
    }

    #[test]
    fn round_trip() {
        for body in all() {
            let m = Message { id: 77, body };
            let mut b = vec![];
            m.write(&mut b);
            let mut r = Rd(&b);
            assert_eq!(message(&mut r), Ok(Some(m)));
            assert!(r.is_empty());
        }
    }

    /// Nothing that arrives may make us panic.
    #[test]
    fn damaged() {
        for body in all() {
            let mut b = vec![];
            Message { id: 1, body }.write(&mut b);
            for i in 0..b.len() {
                let _ = message(&mut Rd(&b[..i]));
                for v in [0, 1, 0x7f, 0x80, 0xff] {
                    let mut c = b.clone();
                    c[i] = v;
                    let _ = message(&mut Rd(&c));
                }
            }
        }
    }

    /// Byte by byte from RFC 5036, sections 3.1, 3.4.1 and 3.5.7.
    #[test]
    fn on_the_wire() {
        let mut b = vec![];
        start_pdu(&mut b, [1, 1, 1, 1].into());
        let f = Fec::Prefix("10.1.0.0/16".parse().unwrap());
        Message {
            id: 2,
            body: Body::Label(LabelMsg::new(LabelOp::Mapping, f, Some(3))),
        }
        .write(&mut b);
        finish_pdu(&mut b);
        assert_eq!(
            b,
            [
                0, 1, 0, 32, 1, 1, 1, 1, 0, 0, // PDU
                4, 0, 0, 22, 0, 0, 0, 2, // message
                1, 0, 0, 6, 2, 0, 1, 16, 10, 1, // FEC
                2, 0, 0, 4, 0, 0, 0, 3 // label
            ]
        );
        assert_eq!(header(&b, MAX_PDU), Ok(Some((36, [1, 1, 1, 1].into()))));
        assert_eq!(header(&b[..5], MAX_PDU), Ok(None));
    }

    #[test]
    fn faults() {
        let e = |b: &[u8]| message(&mut Rd(b)).map_err(|f| f.status);
        // Unknown messages, with and without the bit that says to ignore them.
        assert_eq!(
            e(&[0x0f, 0, 0, 4, 0, 0, 0, 1]),
            Err(status::UNKNOWN_MESSAGE)
        );
        assert_eq!(e(&[0x8f, 0, 0, 4, 0, 0, 0, 1]), Ok(None));
        assert_eq!(e(&[4, 0, 0, 4, 0, 0, 0, 1]), Err(status::MISSING_PARAMETER));
        assert_eq!(
            e(&[4, 0, 0, 40, 0, 0, 0, 1]),
            Err(status::BAD_MESSAGE_LENGTH)
        );
        // Prefix length 33.
        let b = [
            4, 0, 0, 17, 0, 0, 0, 1, 1, 0, 0, 9, 2, 0, 1, 33, 1, 2, 3, 4, 5,
        ];
        assert_eq!(e(&b), Err(status::MALFORMED_TLV));
    }
}
