//! BGP-4 wire format: messages, capabilities, path attributes and NLRI.

pub mod aspath;
pub mod attr;
pub mod ls;
pub mod nlri;
pub mod open;
pub mod update;

pub const HEADER_LEN: usize = 19;
pub const MAX_MSG: usize = 4096;
pub const MAX_EXT_MSG: usize = 65535;

pub const MSG_OPEN: u8 = 1;
pub const MSG_UPDATE: u8 = 2;
pub const MSG_NOTIFICATION: u8 = 3;
pub const MSG_KEEPALIVE: u8 = 4;
pub const MSG_ROUTE_REFRESH: u8 = 5;
pub const MSG_CAPABILITY: u8 = 6;

/// A NOTIFICATION, either received or to be sent. Its fields are a format: see
/// `engine::handover`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Notification {
    pub code: u8,
    pub sub: u8,
    pub data: Vec<u8>,
}

impl Notification {
    pub fn new(code: u8, sub: u8) -> Self {
        Notification { code, sub, data: Vec::new() }
    }
    pub fn with(code: u8, sub: u8, data: &[u8]) -> Self {
        Notification { code, sub, data: data.to_vec() }
    }
    /// Cease with an optional RFC 9003 shutdown message.
    pub fn cease(sub: u8, msg: &str) -> Self {
        let mut data = Vec::new();
        if !msg.is_empty() && (sub == 2 || sub == 4) {
            let mut end = msg.len().min(255);
            while !msg.is_char_boundary(end) {
                end -= 1;
            }
            data.push(end as u8);
            data.extend_from_slice(&msg.as_bytes()[..end]);
        }
        Notification { code: 6, sub, data }
    }
    /// Text sent with an administrative shutdown or reset.
    pub fn shutdown_text(&self) -> Option<String> {
        let data = match (self.code, self.sub, &self.data[..]) {
            (6, 9, [6, 2 | 4, d @ ..]) | (6, 2 | 4, d) => d,
            _ => return None,
        };
        let (n, text) = data.split_first()?;
        text.get(..*n as usize).filter(|t| !t.is_empty()).map(|t| String::from_utf8_lossy(t).into_owned())
    }
    pub fn encode(&self) -> Vec<u8> {
        let mut v = begin(MSG_NOTIFICATION);
        v.push(self.code);
        v.push(self.sub);
        v.extend_from_slice(&self.data[..self.data.len().min(MAX_MSG - HEADER_LEN - 2)]);
        finish(&mut v, 0);
        v
    }
}

impl std::fmt::Display for Notification {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // RFC 8538: the reason is inside.
        if let (6, 9, [code, sub, rest @ ..]) = (self.code, self.sub, &self.data[..]) {
            if (*code, *sub) != (6, 9) {
                return write!(f, "{} (Hard Reset)", Notification { code: *code, sub: *sub, data: rest.to_vec() });
            }
        }
        let c = match self.code {
            1 => "Message Header Error",
            2 => "OPEN Message Error",
            3 => "UPDATE Message Error",
            4 => "Hold Timer Expired",
            5 => "Finite State Machine Error",
            6 => "Cease",
            7 => "ROUTE-REFRESH Message Error",
            8 => "Send Hold Timer Expired",
            _ => "Unknown",
        };
        let s = match (self.code, self.sub) {
            (2, 2) => "/Bad Peer AS",
            (2, 3) => "/Bad BGP Identifier",
            (2, 6) => "/Unacceptable Hold Time",
            (2, 7) => "/Unsupported Capability",
            (2, 11) => "/Role Mismatch",
            (6, 1) => "/Maximum Number of Prefixes Reached",
            (6, 2) => "/Administrative Shutdown",
            (6, 3) => "/Peer De-configured",
            (6, 4) => "/Administrative Reset",
            (6, 5) => "/Connection Rejected",
            (6, 6) => "/Other Configuration Change",
            (6, 7) => "/Connection Collision Resolution",
            (6, 9) => "/Hard Reset",
            (6, 10) => "/BFD Down",
            _ => "",
        };
        write!(f, "{c}{s} ({}/{})", self.code, self.sub)
    }
}

/// Start a message: marker, length placeholder and type.
pub fn begin(typ: u8) -> Vec<u8> {
    let mut v = Vec::with_capacity(64);
    push_header(&mut v, typ);
    v
}

pub fn push_header(v: &mut Vec<u8>, typ: u8) {
    v.extend_from_slice(&[0xff; 16]);
    v.extend_from_slice(&[0, 0, typ]);
}

/// Patch the length of the message that starts at `start` and runs to the end.
pub fn finish(v: &mut [u8], start: usize) {
    let len = (v.len() - start) as u16;
    v[start + 16..start + 18].copy_from_slice(&len.to_be_bytes());
}

pub fn keepalive() -> Vec<u8> {
    let mut v = begin(MSG_KEEPALIVE);
    finish(&mut v, 0);
    v
}

/// When-to-refresh of a message with outbound route filters (RFC 5291).
pub const ORF_IMMEDIATE: u8 = 1;
pub const ORF_DEFER: u8 = 2;

/// ROUTE-REFRESH; `subtype` 0 = request, 1 = BoRR, 2 = EoRR (RFC 7313).
pub fn route_refresh(f: nlri::Family, subtype: u8) -> Vec<u8> {
    let mut v = begin(MSG_ROUTE_REFRESH);
    let (afi, safi) = f.afi_safi();
    v.extend_from_slice(&afi.to_be_bytes());
    v.push(subtype);
    v.push(safi);
    finish(&mut v, 0);
    v
}

/// Validate a header; returns (total length, type).
pub fn parse_header(h: &[u8], max: usize) -> Result<(usize, u8), Notification> {
    if h[..16] != [0xff; 16] {
        return Err(Notification::new(1, 1));
    }
    let len = u16::from_be_bytes([h[16], h[17]]) as usize;
    let typ = h[18];
    let min = match typ {
        MSG_OPEN => 29,
        MSG_UPDATE => 23,
        MSG_NOTIFICATION => 21,
        MSG_KEEPALIVE => 19,
        MSG_ROUTE_REFRESH => 23,
        MSG_CAPABILITY => 22,
        _ => return Err(Notification::with(1, 3, &[typ])),
    };
    // RFC 8654: OPEN and KEEPALIVE stay limited to 4096 octets.
    let max = if typ == MSG_OPEN || typ == MSG_KEEPALIVE { MAX_MSG } else { max };
    if len < min || len > max || (typ == MSG_KEEPALIVE && len != 19) {
        return Err(Notification::with(1, 2, &h[16..18]));
    }
    Ok((len, typ))
}

/// Bounds-checked big-endian reader.
#[derive(Clone, Copy)]
pub struct Rd<'a>(pub &'a [u8]);

impl<'a> Rd<'a> {
    #[inline]
    pub fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Some(a)
    }
    #[inline]
    pub fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }
    #[inline]
    pub fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|b| u16::from_be_bytes([b[0], b[1]]))
    }
    #[inline]
    pub fn u32(&mut self) -> Option<u32> {
        self.take(4).map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}
