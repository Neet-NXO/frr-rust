//! RIPv2-MIB (RFC 1724) of the default VRF.

use crate::engine::Engine;
use crate::packet::AuthMode;
use module_api::snmp::{index_of, Value};
use proto_rt::ifaces::ipv4_of;
use proto_rt::mib::Objects;

pub const ROOT: &[u32] = &[1, 3, 6, 1, 2, 1, 23];

/// RowStatus: active.
const VALID: i32 = 1;

impl Engine {
    /// rip2PeerLastUpdate is missing: it counts from the start of the agent,
    /// which we do not know. FRR does not have it either.
    pub fn mib(&self, o: &mut Objects) {
        o.scalar(&[1, 1], Value::Counter32(self.changes));
        o.scalar(&[1, 2], Value::Counter32(self.queries));
        let no_domain = Value::OctetString(vec![0, 0]);
        for (i, l) in self.links.iter().filter(|(_, l)| l.enabled) {
            let c = self.counters.get(i).copied().unwrap_or_default();
            let (send, receive) = l.conf.versions(&self.conf);
            for (a, _) in ipv4_of(&l.info) {
                let index = index_of(a.into());
                let stat = [
                    (1, a.into()),
                    (2, Value::Counter32(c.bad_packets)),
                    (3, Value::Counter32(c.bad_routes)),
                    (4, Value::Counter32(c.triggered)),
                    (5, VALID.into()),
                ];
                o.row(&[2, 1], &index, stat);
                let auth = match l.conf.auth {
                    AuthMode::None => 1,
                    AuthMode::Text => 2,
                    AuthMode::Md5 { .. } => 3,
                };
                // doNotSend, ripVersion1, ripVersion2
                let send = match send {
                    _ if !l.running || l.passive => 1,
                    v if v & 2 != 0 => 4,
                    1 => 2,
                    _ => 1,
                };
                // rip1, rip2, rip1OrRip2, doNotReceive
                let receive = match receive {
                    v @ 1..=3 if l.running => v as i32,
                    _ => 4,
                };
                let conf = [
                    (1, a.into()),
                    (2, no_domain.clone()),
                    (3, auth.into()),
                    // Never shown.
                    (4, "".into()),
                    (5, send.into()),
                    (6, receive.into()),
                    (7, (self.conf.originate_default as i32).into()),
                    (8, VALID.into()),
                    (9, a.into()),
                ];
                o.row(&[3, 1], &index, conf);
            }
        }
        for ((a, _), p) in &self.peers {
            let std::net::IpAddr::V4(v4) = *a else {
                continue;
            };
            let index = [index_of(*a), vec![0, 0]].concat();
            let peer = [
                (1, v4.into()),
                (2, no_domain.clone()),
                (4, (p.version as i32).into()),
                (5, Value::Counter32(p.bad_packets)),
                (6, Value::Counter32(p.bad_routes)),
            ];
            o.row(&[4, 1], &index, peer);
        }
    }
}
