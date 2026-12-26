//! MPLS-LDP-STD-MIB (RFC 3815), with one entity: this router.

use crate::config::{IfConf, KEEPALIVE};
use crate::engine::{Id, Ldp, Neighbor, Source, State, Timer};
use crate::packet::{status, MAX_PDU};
use module_api::snmp::{index_of, trap, Trap, Value};
use proto_rt::mib::Objects;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::time::Instant;

pub const ROOT: &[u32] = &[1, 3, 6, 1, 2, 1, 10, 166, 4];
const ENTITY: u32 = 1;
const PORT: u32 = 646;

/// The sessions' and the entity's troubles, by the columns of
/// mplsLdpEntityStatsTable.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize)]
pub struct Troubles([u32; 13]);

impl Troubles {
    fn add(&mut self, column: usize) {
        self.0[column - 1] = self.0[column - 1].wrapping_add(1);
    }
    /// A notification was sent or received.
    pub fn count(&mut self, s: u32, sent: bool, operational: bool) {
        let column = match s {
            status::NO_HELLO => 2,
            status::BAD_ADVERTISEMENT_MODE => 3,
            status::BAD_MAX_PDU => 4,
            status::BAD_LDP_ID => 6,
            status::BAD_PDU_LENGTH => 7,
            status::BAD_MESSAGE_LENGTH => 8,
            status::BAD_TLV_LENGTH => 9,
            status::MALFORMED_TLV => 10,
            status::KEEPALIVE_TIMER => 11,
            status::SHUTDOWN if sent => 13,
            status::SHUTDOWN => 12,
            _ => 0,
        };
        if column != 0 {
            self.add(column);
        }
        // An initialization that was refused, by us or by the neighbor.
        if s & status::FATAL != 0 && !operational {
            self.add(1);
        }
    }
}

fn gauge(n: impl Into<u32>) -> Value {
    Value::Gauge32(n.into())
}

/// MplsLdpIdentifier: the router and its label space.
fn ldp_id(id: Id) -> Value {
    Value::OctetString([&id.octets()[..], &[0, 0]].concat())
}

fn id_index(id: Id) -> Vec<u32> {
    [index_of(id.into()), vec![0, 0]].concat()
}

fn session_index(us: Id, them: Id) -> Vec<u32> {
    [id_index(us), vec![ENTITY], id_index(them)].concat()
}

fn bytes(a: IpAddr) -> Value {
    Value::OctetString(match a {
        IpAddr::V4(a) => a.octets().to_vec(),
        IpAddr::V6(a) => a.octets().to_vec(),
    })
}

/// InetAddressType
fn family(a: IpAddr) -> Value {
    Value::Integer(if a.is_ipv4() { 1 } else { 2 })
}

fn state(s: State) -> Value {
    Value::Integer(match s {
        State::Present => 1,
        State::Initialized => 2,
        State::OpenRec => 3,
        State::OpenSent => 4,
        State::Operational => 5,
    })
}

/// mplsLdpSessionUp and mplsLdpSessionDown.
pub fn session_changed(us: Id, them: Id, n: &Neighbor) {
    let index = session_index(us, them);
    let at = |o: &[u32]| [ROOT, &[1, 3], o, &index].concat();
    trap(Trap {
        oid: [ROOT, &[0, if n.operational() { 3 } else { 4 }]].concat(),
        objects: vec![
            (at(&[3, 1, 2]), state(n.state)),
            (at(&[3, 1, 8]), Value::TimeTicks(0)),
            (at(&[4, 1, 1]), Value::Counter32(n.unknown.0)),
            (at(&[4, 1, 2]), Value::Counter32(n.unknown.1)),
        ],
    });
}

impl Ldp {
    pub fn mib(&self, start: Instant, now: Instant, o: &mut Objects) {
        let Some(us) = self.id else { return };
        // The time on our clock, which starts with us.
        let ticks = |t: Instant| {
            Value::TimeTicks((t.saturating_duration_since(start).as_millis() / 10) as u32)
        };
        let left = |t: Option<Instant>| {
            let d = t.map_or(0, |t| t.saturating_duration_since(now).as_millis() / 10);
            Value::Integer(d as i32)
        };
        o.scalar(&[1, 1, 1], Value::OctetString(us.octets().to_vec()));
        // No loop detection.
        o.scalar(&[1, 1, 2], 1);
        o.scalar(&[1, 2, 1], self.changed.map_or(Value::TimeTicks(0), ticks));
        // Entities cannot be made here.
        o.scalar(&[1, 2, 2], gauge(0u32));

        let index = [id_index(us), vec![ENTITY]].concat();
        let v6 = self.conf.af[0].ifs.is_empty() && !self.conf.af[1].ifs.is_empty();
        let hold = self.conf.link_times(v6, &IfConf::default()).0;
        let entity = [
            (1, ldp_id(us)),
            (2, gauge(ENTITY)),
            (3, gauge(1u32)),
            // Enabled, and so it works.
            (4, 1.into()),
            (5, 2.into()),
            (6, gauge(PORT)),
            (7, gauge(PORT)),
            (8, gauge(MAX_PDU as u32)),
            (9, gauge(self.conf.af[v6 as usize].keepalive.unwrap_or(KEEPALIVE))),
            (10, gauge(hold)),
            // Attempts are not limited.
            (11, 0.into()),
            // Unsolicited, and liberal.
            (12, 2.into()),
            (13, 2.into()),
            (14, 0.into()),
            (15, 0.into()),
            // The transport address is not that of the interface.
            (16, 2.into()),
            // It is not for a targeted peer.
            (17, false.into()),
            (18, 0.into()),
            (19, "".into()),
            (20, 1.into()),
            (21, Value::TimeTicks(0)),
            (22, 3.into()),
            (23, 1.into()),
        ];
        o.row(&[1, 2, 3, 1], &index, entity);
        let stats = (1..).zip(self.troubles.0.map(Value::Counter32));
        o.row(&[1, 2, 4, 1], &index, stats);

        for (id, n) in &self.nbrs {
            let index = session_index(us, *id);
            let peer = [
                (1, ldp_id(*id)),
                (2, 2.into()),
                (3, 0.into()),
                (4, family(n.remote)),
                (5, bytes(n.remote)),
            ];
            o.row(&[1, 3, 2, 1], &index, peer);
            let session = [
                (1, ticks(n.since)),
                (2, state(n.state)),
                (3, if n.local > n.remote { 2 } else { 3 }.into()),
                (4, gauge(1u32)),
                (5, left(self.keepalive_expires(*id))),
                (6, gauge(n.keepalive)),
                (7, gauge(n.max_pdu as u32)),
                (8, Value::TimeTicks(0)),
            ];
            o.row(&[1, 3, 3, 1], &index, session);
            let unknown = [
                (1, Value::Counter32(n.unknown.0)),
                (2, Value::Counter32(n.unknown.1)),
            ];
            o.row(&[1, 3, 4, 1], &index, unknown);
            let adjs = self.adjs.iter().filter(|(k, _)| k.1 == *id);
            for (i, ((source, _), a)) in (1u32..).zip(adjs) {
                let index = [index.clone(), vec![i]].concat();
                let adj = [
                    (1, gauge(i)),
                    (2, left(a.expires)),
                    (3, gauge(a.hold)),
                    (4, matches!(source, Source::Link { .. }).into()),
                ];
                o.row(&[1, 3, 5, 1, 1], &index, adj);
            }
        }
    }

    fn keepalive_expires(&self, id: Id) -> Option<Instant> {
        self.timers.get(&Timer::KeepaliveExpire(id))
    }
}
