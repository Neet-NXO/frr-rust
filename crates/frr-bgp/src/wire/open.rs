//! OPEN message and capability negotiation.

use super::{aspath::AS_TRANS, begin, finish, nlri::Family, Notification, Rd, HEADER_LEN, MSG_OPEN};
use serde::{Deserialize, Serialize};

pub const CAP_MP: u8 = 1;
pub const CAP_REFRESH: u8 = 2;
pub const CAP_ORF: u8 = 3;
pub const CAP_ENHE: u8 = 5;
pub const CAP_EXT_MSG: u8 = 6;
pub const CAP_ROLE: u8 = 9;
pub const CAP_GR: u8 = 64;
pub const CAP_AS4: u8 = 65;
pub const CAP_ADDPATH: u8 = 69;
pub const CAP_ENHANCED_RR: u8 = 70;
pub const CAP_LLGR: u8 = 71;
pub const CAP_FQDN: u8 = 73;
pub const CAP_DYNAMIC: u8 = 67;
pub const CAP_VERSION: u8 = 75;
pub const CAP_PATHS_LIMIT: u8 = 76;
pub const CAP_LINK_LOCAL: u8 = 77;

/// RFC 9234 roles, by wire value.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(try_from = "u8", into = "u8")]
#[repr(u8)]
pub enum Role {
    Provider = 0,
    RsServer = 1,
    RsClient = 2,
    Customer = 3,
    Peer = 4,
}

impl From<Role> for u8 {
    fn from(r: Role) -> u8 {
        r as u8
    }
}
impl TryFrom<u8> for Role {
    type Error = &'static str;
    fn try_from(v: u8) -> Result<Role, Self::Error> {
        Role::from_u8(v).ok_or("unknown role")
    }
}

impl Role {
    pub fn from_u8(v: u8) -> Option<Role> {
        [Role::Provider, Role::RsServer, Role::RsClient, Role::Customer, Role::Peer].get(v as usize).copied()
    }
    pub fn parse(s: &str) -> Option<Role> {
        Some(match s {
            "provider" => Role::Provider,
            "rs-server" => Role::RsServer,
            "rs-client" => Role::RsClient,
            "customer" => Role::Customer,
            "peer" => Role::Peer,
            _ => return None,
        })
    }
    pub fn compatible(self, remote: Role) -> bool {
        use Role::*;
        matches!(
            (self, remote),
            (Provider, Customer) | (Customer, Provider) | (RsServer, RsClient) | (RsClient, RsServer) | (Peer, Peer)
        )
    }
}

/// Its fields are a format, like those of [`Negotiated`].
#[derive(Clone, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct GrCap {
    pub restarting: bool,
    pub notification: bool,
    pub time: u16,
    /// (family, forwarding state preserved)
    pub families: Vec<(Family, bool)>,
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Open {
    pub asn: u32,
    pub hold: u16,
    pub router_id: [u8; 4],
    pub as4: bool,
    pub families: Vec<Family>,
    pub refresh: bool,
    pub enhanced_refresh: bool,
    pub ext_msg: bool,
    /// (family, can receive, can send)
    pub addpath: Vec<(Family, bool, bool)>,
    /// IPv4 families for which an IPv6 next hop is accepted.
    pub enhe: Vec<Family>,
    pub gr: Option<GrCap>,
    /// (family, forwarding preserved, stale time)
    pub llgr: Vec<(Family, bool, u32)>,
    pub role: Option<Role>,
    pub hostname: Option<String>,
    /// Sent along with `hostname`.
    pub domainname: String,
    /// (family, can receive ORF, can send ORF), prefix ORF type 64.
    pub orf: Vec<(Family, bool, bool)>,
    /// A link-local address alone is a complete next hop.
    pub link_local: bool,
    /// CAPABILITY messages are understood.
    pub dynamic: bool,
    /// Software version, and whether to use the older encoding.
    pub version: Option<(String, bool)>,
    /// Most paths per prefix we want to get.
    pub paths_limit: Vec<(Family, u16)>,
    /// Always use the long format for optional parameters (RFC 9072).
    pub ext_params: bool,
    /// Send no capabilities at all.
    pub bare: bool,
    /// Capability codes seen, for diagnostics.
    pub codes: Vec<u8>,
}

fn cap(out: &mut Vec<u8>, code: u8, v: &[u8]) {
    out.push(code);
    out.push(v.len() as u8);
    out.extend_from_slice(v);
}

fn push_fam(v: &mut Vec<u8>, f: Family) {
    let (a, s) = f.afi_safi();
    v.extend_from_slice(&a.to_be_bytes());
    v.push(s);
}

impl Open {
    /// Codes and values of the capabilities, in the order of the message.
    pub fn capabilities(&self) -> Vec<(u8, Vec<u8>)> {
        let mut c = Vec::new();
        for f in &self.families {
            let (a, s) = f.afi_safi();
            c.push((CAP_MP, vec![(a >> 8) as u8, a as u8, 0, s]));
        }
        if self.refresh {
            c.push((CAP_REFRESH, vec![]));
        }
        if self.enhanced_refresh {
            c.push((CAP_ENHANCED_RR, vec![]));
        }
        if self.as4 {
            c.push((CAP_AS4, self.asn.to_be_bytes().to_vec()));
        }
        if self.ext_msg {
            c.push((CAP_EXT_MSG, vec![]));
        }
        if !self.addpath.is_empty() {
            let mut v = vec![];
            for (f, r, s) in &self.addpath {
                push_fam(&mut v, *f);
                v.push(*r as u8 | (*s as u8) << 1);
            }
            c.push((CAP_ADDPATH, v));
        }
        if !self.enhe.is_empty() {
            let mut v = vec![];
            for f in &self.enhe {
                let (a, s) = f.afi_safi();
                for x in [a, s as u16, 2] {
                    v.extend_from_slice(&x.to_be_bytes());
                }
            }
            c.push((CAP_ENHE, v));
        }
        for (f, r, s) in &self.orf {
            let (a, sa) = f.afi_safi();
            c.push((CAP_ORF, vec![(a >> 8) as u8, a as u8, 0, sa, 1, 64, *r as u8 | (*s as u8) << 1]));
        }
        if let Some(r) = self.role {
            c.push((CAP_ROLE, vec![r as u8]));
        }
        if let Some(g) = &self.gr {
            let w = (g.restarting as u16) << 15 | (g.notification as u16) << 14 | g.time & 0xfff;
            let mut v = w.to_be_bytes().to_vec();
            for (f, fw) in &g.families {
                push_fam(&mut v, *f);
                v.push((*fw as u8) << 7);
            }
            c.push((CAP_GR, v));
        }
        if !self.llgr.is_empty() {
            let mut v = vec![];
            for (f, fw, t) in &self.llgr {
                push_fam(&mut v, *f);
                v.push((*fw as u8) << 7);
                v.extend_from_slice(&t.to_be_bytes()[1..]);
            }
            c.push((CAP_LLGR, v));
        }
        if let Some(h) = &self.hostname {
            let h = &h.as_bytes()[..h.len().min(64)];
            let mut v = vec![h.len() as u8];
            v.extend_from_slice(h);
            let d = &self.domainname.as_bytes()[..self.domainname.len().min(64)];
            v.push(d.len() as u8);
            v.extend_from_slice(d);
            c.push((CAP_FQDN, v));
        }
        if self.link_local {
            c.push((CAP_LINK_LOCAL, vec![]));
        }
        if self.dynamic {
            c.push((CAP_DYNAMIC, vec![]));
        }
        if let Some((s, old)) = &self.version {
            let s = &s.as_bytes()[..s.len().min(64)];
            let v = if *old { [&[s.len() as u8], s].concat() } else { s.to_vec() };
            c.push((CAP_VERSION, v));
        }
        if !self.paths_limit.is_empty() {
            let mut v = vec![];
            for (f, n) in &self.paths_limit {
                push_fam(&mut v, *f);
                v.extend_from_slice(&n.to_be_bytes());
            }
            c.push((CAP_PATHS_LIMIT, v));
        }
        c
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut c = Vec::new();
        for (code, v) in self.capabilities() {
            cap(&mut c, code, &v);
        }
        if self.bare {
            c.clear();
        }
        let mut m = begin(MSG_OPEN);
        m.push(4);
        m.extend_from_slice(&u16::try_from(self.asn).unwrap_or(AS_TRANS as u16).to_be_bytes());
        m.extend_from_slice(&self.hold.to_be_bytes());
        m.extend_from_slice(&self.router_id);
        if c.is_empty() {
            m.push(0);
        } else if c.len() + 2 <= 255 && !self.ext_params {
            m.extend_from_slice(&[c.len() as u8 + 2, 2, c.len() as u8]);
        } else {
            // RFC 9072 extended optional parameters.
            m.extend_from_slice(&[255, 255]);
            m.extend_from_slice(&(c.len() as u16 + 3).to_be_bytes());
            m.push(2);
            m.extend_from_slice(&(c.len() as u16).to_be_bytes());
        }
        m.extend_from_slice(&c);
        finish(&mut m, 0);
        m
    }

    /// Decode a complete OPEN message, header included.
    pub fn decode(msg: &[u8]) -> Result<Open, Notification> {
        let bad = || Notification::new(2, 0);
        let mut r = Rd(msg.get(HEADER_LEN..).ok_or_else(bad)?);
        let mut fixed = || Some((r.u8()?, r.u16()?, r.u16()?, r.take(4)?, r.u8()?));
        let (ver, asn, hold, id, optlen) = fixed().ok_or_else(bad)?;
        if ver != 4 {
            return Err(Notification::with(2, 1, &[0, 4]));
        }
        if hold == 1 || hold == 2 {
            return Err(Notification::new(2, 6));
        }
        if id == [0; 4] {
            return Err(Notification::new(2, 3));
        }
        let mut o = Open { asn: asn as u32, hold, router_id: id.try_into().unwrap(), ..Default::default() };
        let ext = optlen == 255 && r.0.first() == Some(&255);
        let total = if ext {
            r.u8();
            r.u16().ok_or_else(bad)? as usize
        } else {
            optlen as usize
        };
        if r.0.len() != total {
            return Err(bad());
        }
        while !r.is_empty() {
            let t = r.u8().ok_or_else(bad)?;
            let l = if ext { r.u16().map(usize::from) } else { r.u8().map(usize::from) }.ok_or_else(bad)?;
            let v = r.take(l).ok_or_else(bad)?;
            if t != 2 {
                return Err(Notification::new(2, 4));
            }
            let mut c = Rd(v);
            while !c.is_empty() {
                let code = c.u8().ok_or_else(bad)?;
                let l = c.u8().ok_or_else(bad)? as usize;
                let v = c.take(l).ok_or_else(bad)?;
                o.capability(code, v).ok_or_else(bad)?;
            }
        }
        if o.families.is_empty() && !o.codes.contains(&CAP_MP) {
            o.families.push(Family::V4Unicast);
        }
        if o.asn == 0 {
            return Err(Notification::new(2, 2));
        }
        Ok(o)
    }

    /// A neighbour changed a capability during the session: what it sets
    /// replaces what was there, for some of them by address family.
    /// `false`: this one cannot change.
    pub fn change(&mut self, set: bool, code: u8, v: &[u8]) -> bool {
        let mut n = Open::default();
        if n.capability(code, v).is_none() && set {
            return true;
        }
        match code {
            CAP_MP => {
                self.families.retain(|f| !n.families.contains(f));
                self.families.extend(n.families.iter().filter(|_| set));
            }
            CAP_ORF => {
                self.orf.retain(|x| !n.orf.iter().any(|y| y.0 == x.0));
                self.orf.extend(n.orf.iter().filter(|_| set));
            }
            CAP_PATHS_LIMIT => {
                self.paths_limit.retain(|x| set && !n.paths_limit.iter().any(|y| y.0 == x.0));
                self.paths_limit.extend(n.paths_limit.iter().filter(|_| set));
            }
            CAP_ENHE => self.enhe = if set { n.enhe } else { vec![] },
            CAP_GR => self.gr = n.gr.filter(|_| set),
            CAP_LLGR => self.llgr = if set { n.llgr } else { vec![] },
            CAP_ROLE => self.role = n.role.filter(|_| set),
            CAP_FQDN => self.hostname = n.hostname.filter(|_| set),
            CAP_VERSION => self.version = n.version.filter(|_| set),
            CAP_LINK_LOCAL => self.link_local = set,
            _ => return false,
        }
        true
    }

    pub fn capability(&mut self, code: u8, v: &[u8]) -> Option<()> {
        self.codes.push(code);
        let mut r = Rd(v);
        match code {
            CAP_MP => {
                let (a, _, s) = (r.u16()?, r.u8()?, r.u8()?);
                if let Some(f) = Family::from_afi_safi(a, s) {
                    if !self.families.contains(&f) {
                        self.families.push(f);
                    }
                }
            }
            CAP_REFRESH => self.refresh = true,
            CAP_ENHANCED_RR => self.enhanced_refresh = true,
            CAP_EXT_MSG => self.ext_msg = true,
            CAP_AS4 => {
                self.asn = r.u32()?;
                self.as4 = true;
            }
            CAP_ADDPATH => {
                while !r.is_empty() {
                    let (a, s, m) = (r.u16()?, r.u8()?, r.u8()?);
                    if let (Some(f), 1..=3) = (Family::from_afi_safi(a, s), m) {
                        self.addpath.push((f, m & 1 != 0, m & 2 != 0));
                    }
                }
            }
            CAP_ENHE => {
                while !r.is_empty() {
                    let (a, s, n) = (r.u16()?, r.u16()?, r.u16()?);
                    if let (Some(f), 2) = (Family::from_afi_safi(a, s as u8), n) {
                        self.enhe.push(f);
                    }
                }
            }
            CAP_ORF => {
                while !r.is_empty() {
                    let (a, _, s, n) = (r.u16()?, r.u8()?, r.u8()?, r.u8()?);
                    for _ in 0..n {
                        let (t, m) = (r.u8()?, r.u8()?);
                        if let (64, Some(f)) = (t, Family::from_afi_safi(a, s)) {
                            self.orf.push((f, m & 1 != 0, m & 2 != 0));
                        }
                    }
                }
            }
            CAP_ROLE => self.role = Role::from_u8(r.u8()?),
            CAP_GR => {
                let w = r.u16()?;
                let mut g = GrCap {
                    restarting: w & 0x8000 != 0,
                    notification: w & 0x4000 != 0,
                    time: w & 0xfff,
                    families: vec![],
                };
                while !r.is_empty() {
                    let (a, s, fl) = (r.u16()?, r.u8()?, r.u8()?);
                    if let Some(f) = Family::from_afi_safi(a, s) {
                        g.families.push((f, fl & 0x80 != 0));
                    }
                }
                self.gr = Some(g);
            }
            CAP_LLGR => {
                while !r.is_empty() {
                    let (a, s, fl) = (r.u16()?, r.u8()?, r.u8()?);
                    let t = r.take(3)?;
                    if let Some(f) = Family::from_afi_safi(a, s) {
                        self.llgr.push((f, fl & 0x80 != 0, u32::from_be_bytes([0, t[0], t[1], t[2]])));
                    }
                }
            }
            CAP_FQDN => {
                let n = r.u8()? as usize;
                self.hostname = Some(String::from_utf8_lossy(r.take(n)?).into_owned());
                let d = r.u8().map_or(0, usize::from);
                self.domainname = r.take(d).map_or(String::new(), |d| String::from_utf8_lossy(d).into_owned());
            }
            CAP_DYNAMIC => self.dynamic = true,
            CAP_LINK_LOCAL => self.link_local = true,
            CAP_VERSION => {
                let old = v.len() > 1 && v[0] as usize == v.len() - 1;
                self.version = Some((String::from_utf8_lossy(&v[old as usize..]).into_owned(), old));
            }
            CAP_PATHS_LIMIT => {
                while !r.is_empty() {
                    let (a, s, n) = (r.u16()?, r.u8()?, r.u16()?);
                    if let Some(f) = Family::from_afi_safi(a, s) {
                        self.paths_limit.push((f, n));
                    }
                }
            }
            _ => {}
        }
        Some(())
    }
}

/// Result of capability negotiation, from the local point of view. Its fields are a format:
/// see `engine::handover`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Negotiated {
    pub remote_as: u32,
    pub remote_id: [u8; 4],
    pub hold: u16,
    pub families: Vec<Family>,
    pub as4: bool,
    pub refresh: bool,
    pub enhanced_refresh: bool,
    pub ext_msg: bool,
    pub addpath_rx: Vec<Family>,
    pub addpath_tx: Vec<Family>,
    pub enhe: Vec<Family>,
    pub gr: Option<GrCap>,
    pub llgr: Vec<(Family, bool, u32)>,
    pub hostname: Option<String>,
    pub remote_role: Option<Role>,
    /// AS number in our OPEN message.
    pub local_as: u32,
    /// RFC 8538: both sides keep routes across NOTIFICATIONs.
    pub gr_notification: bool,
    pub link_local: bool,
    pub dynamic: bool,
    pub version: Option<String>,
    /// Most paths per prefix the neighbour wants (not 0).
    pub paths_limit: Vec<(Family, u16)>,
    /// Families we send and accept outbound route filters for.
    pub orf_tx: Vec<Family>,
    pub orf_rx: Vec<Family>,
    /// The OPEN messages, sent and received.
    #[serde(skip)]
    pub opens: std::sync::Arc<(Vec<u8>, Vec<u8>)>,
}

pub fn negotiate(l: &Open, r: &Open) -> Negotiated {
    let families: Vec<_> = l.families.iter().copied().filter(|f| r.families.contains(f)).collect();
    let dir = |a: &[(Family, bool, bool)], b: &[(Family, bool, bool)]| -> Vec<Family> {
        // `a` receives, `b` sends.
        a.iter()
            .filter(|x| x.1 && b.iter().any(|y| y.0 == x.0 && y.2) && families.contains(&x.0))
            .map(|x| x.0)
            .collect()
    };
    Negotiated {
        opens: Default::default(),
        remote_as: r.asn,
        remote_id: r.router_id,
        hold: l.hold.min(r.hold),
        as4: l.as4 && r.as4,
        refresh: l.refresh && r.refresh,
        enhanced_refresh: l.enhanced_refresh && r.enhanced_refresh,
        ext_msg: l.ext_msg && r.ext_msg,
        addpath_rx: dir(&l.addpath, &r.addpath),
        addpath_tx: dir(&r.addpath, &l.addpath),
        enhe: l.enhe.iter().copied().filter(|f| r.enhe.contains(f)).collect(),
        gr: r.gr.clone(),
        llgr: if l.llgr.is_empty() { vec![] } else { r.llgr.clone() },
        hostname: r.hostname.clone(),
        remote_role: r.role,
        local_as: l.asn,
        gr_notification: [l, r].iter().all(|x| x.gr.as_ref().is_some_and(|g| g.notification)),
        link_local: l.link_local && r.link_local,
        dynamic: l.dynamic && r.dynamic,
        version: r.version.as_ref().map(|v| v.0.clone()),
        paths_limit: r.paths_limit.iter().copied().filter(|x| x.1 > 0).collect(),
        orf_tx: dir(&r.orf, &l.orf),
        orf_rx: dir(&l.orf, &r.orf),
        families,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn full() -> Open {
        Open {
            asn: 4200000001,
            hold: 90,
            router_id: [1, 2, 3, 4],
            as4: true,
            families: vec![Family::V4Unicast, Family::V6Unicast, Family::Evpn],
            refresh: true,
            enhanced_refresh: true,
            ext_msg: true,
            addpath: vec![(Family::V4Unicast, true, true)],
            enhe: vec![Family::V4Unicast],
            gr: Some(GrCap { restarting: true, notification: true, time: 120, families: vec![(Family::V4Unicast, true)] }),
            llgr: vec![(Family::V4Unicast, false, 3600)],
            role: Some(Role::Customer),
            hostname: Some("r1".into()),
            domainname: "example.net".into(),
            orf: vec![(Family::V4Unicast, true, true)],
            link_local: true,
            dynamic: true,
            version: Some(("FRRouting/10".into(), false)),
            paths_limit: vec![(Family::V4Unicast, 3)],
            ext_params: false,
            bare: false,
            codes: vec![],
        }
    }
    #[test]
    fn roundtrip() {
        let o = full();
        let m = o.encode();
        let mut d = Open::decode(&m).unwrap();
        d.codes.clear();
        assert_eq!(d, o);
        // More than 255 octets of capabilities needs RFC 9072.
        let mut big = full();
        big.hostname = Some("h".repeat(64));
        big.addpath = super::super::nlri::FAMILIES.iter().map(|f| (*f, true, true)).collect();
        big.families = super::super::nlri::FAMILIES.to_vec();
        let m = big.encode();
        assert_eq!(m[28], 255);
        let mut d = Open::decode(&m).unwrap();
        d.codes.clear();
        assert_eq!(d, big);
    }
    #[test]
    fn formats() {
        let mut o = full();
        o.families.truncate(1);
        o.ext_params = true;
        o.version = Some(("FRRouting/10".into(), true));
        let m = o.encode();
        assert_eq!(m[28], 255);
        let mut d = Open::decode(&m).unwrap();
        d.codes.clear();
        d.ext_params = true;
        assert_eq!(d, o);
        o.bare = true;
        let m = o.encode();
        assert_eq!((m.len(), m[28]), (29, 0));
        assert_eq!(Open::decode(&m).unwrap().asn, AS_TRANS);
    }
    #[test]
    fn negotiation() {
        let l = full();
        let mut r = full();
        r.families = vec![Family::V4Unicast];
        r.addpath = vec![(Family::V4Unicast, true, false)];
        r.hold = 30;
        let n = negotiate(&l, &r);
        assert_eq!(n.families, vec![Family::V4Unicast]);
        assert_eq!((n.addpath_rx.len(), n.addpath_tx.len(), n.hold), (0, 1, 30));
    }
    #[test]
    fn errors() {
        let mut m = full().encode();
        m[19] = 3;
        assert_eq!(Open::decode(&m).unwrap_err().sub, 1);
        let mut o = full();
        o.hold = 2;
        assert_eq!(Open::decode(&o.encode()).unwrap_err().sub, 6);
    }
}
