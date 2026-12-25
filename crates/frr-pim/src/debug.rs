//! `debug` commands and what they show.

use crate::wire::{gm, pim};
use std::fmt::Write;

/// A set of things to log.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Debug(pub u32);

macro_rules! flags {
    ($($name:ident = $bit:expr;)*) => { impl Debug { $(pub const $name: Debug = Debug(1 << $bit);)* } };
}
flags! {
    MSDP_EVENTS = 0;
    MSDP_PACKETS = 1;
    MSDP_INTERNAL = 2;
    GM_EVENTS = 3;
    GM_PACKETS = 4;
    GM_TRACE = 5;
    GM_TRACE_DETAIL = 6;
    MROUTE = 7;
    MROUTE_DETAIL = 8;
    MTRACE = 9;
    PIM_EVENTS = 10;
    PIM_PACKETS = 11;
    DUMP_SEND = 12;
    DUMP_RECEIVE = 13;
    PIM_TRACE = 14;
    PIM_TRACE_DETAIL = 15;
    ZEBRA = 16;
    MLAG = 17;
    BSM = 18;
    VXLAN = 19;
    SSMPINGD = 20;
    HELLO = 21;
    JOINS = 22;
    REGISTER = 23;
    STATIC = 24;
    NHT = 25;
    NHT_RP = 26;
    NHT_DETAIL = 27;
    AUTORP = 28;
    GRAFT = 29;
    STATE_REFRESH = 30;
}

/// In the order in which FRR writes them; `None` where the address family has
/// no such command. `%` is `pim` or `pimv6`, `@` is `igmp` or `mld`.
const NAMES: [(Debug, &str, bool); 30] = [
    (Debug::MSDP_EVENTS, "msdp events", false),
    (Debug::MSDP_PACKETS, "msdp packets", false),
    (Debug::GM_EVENTS, "@ events", true),
    (Debug::GM_PACKETS, "@ packets", true),
    (Debug::GM_TRACE, "@ trace", true),
    (Debug::GM_TRACE_DETAIL, "@ trace detail", true),
    (Debug::MROUTE, "mroute#", true),
    (Debug::MROUTE_DETAIL, "mroute# detail", true),
    (Debug::MTRACE, "mtrace", false),
    (Debug::PIM_EVENTS, "% events", true),
    (Debug::PIM_PACKETS, "% packets", true),
    (Debug::DUMP_SEND, "% packet-dump send", true),
    (Debug::DUMP_RECEIVE, "% packet-dump receive", true),
    (Debug::PIM_TRACE, "% trace", true),
    (Debug::PIM_TRACE_DETAIL, "% trace detail", true),
    (Debug::ZEBRA, "% zebra", true),
    (Debug::MLAG, "% mlag", true),
    (Debug::BSM, "% bsm", true),
    // Written for IPv6 as well, where it has no meaning.
    (Debug::VXLAN, "% vxlan", true),
    (Debug::SSMPINGD, "ssmpingd", true),
    (Debug::HELLO, "% packets hello", true),
    (Debug::JOINS, "% packets joins", true),
    (Debug::REGISTER, "% packets register", true),
    (Debug::STATIC, "pim static", false),
    (Debug::NHT, "% nht", true),
    (Debug::NHT_RP, "pim nht rp", false),
    (Debug::NHT_DETAIL, "% nht detail", true),
    (Debug::AUTORP, "pim autorp", false),
    (Debug::GRAFT, "pim graft", false),
    (Debug::STATE_REFRESH, "pim state-refresh", false),
];

impl Debug {
    /// Is any of these on?
    pub fn has(self, d: Debug) -> bool {
        self.0 & d.0 != 0
    }

    fn name(pattern: &str, v6: bool) -> String {
        let (p, g, m) = if v6 { ("pimv6", "mld", "6") } else { ("pim", "igmp", "") };
        pattern.replace('%', p).replace('@', g).replace('#', m)
    }

    /// `words`: what follows `debug`. False if there is no such command.
    pub fn configure(&mut self, v6: bool, no: bool, words: &str) -> bool {
        let one = NAMES.iter().find(|(_, n, both)| (*both || !v6) && Debug::name(n, v6) == words).map(|n| n.0);
        let all = |l: &[Debug]| Debug(l.iter().fold(0, |s, d| s | d.0));
        let set = match (one, words) {
            // Without detail there can be no detail.
            (Some(Debug::GM_TRACE), _) if no => all(&[Debug::GM_TRACE, Debug::GM_TRACE_DETAIL]),
            (Some(Debug::PIM_TRACE), _) if no => all(&[Debug::PIM_TRACE, Debug::PIM_TRACE_DETAIL]),
            (Some(Debug::MROUTE), _) if no => all(&[Debug::MROUTE, Debug::MROUTE_DETAIL]),
            (Some(Debug::GM_TRACE_DETAIL), _) if !no => all(&[Debug::GM_TRACE, Debug::GM_TRACE_DETAIL]),
            (Some(Debug::PIM_TRACE_DETAIL), _) if !no => all(&[Debug::PIM_TRACE, Debug::PIM_TRACE_DETAIL]),
            (Some(Debug::MROUTE_DETAIL), _) if !no => all(&[Debug::MROUTE, Debug::MROUTE_DETAIL]),
            (Some(d), _) => d,
            (None, "igmp") if !v6 => all(&[Debug::GM_EVENTS, Debug::GM_PACKETS, Debug::GM_TRACE]),
            (None, "mld") if v6 => all(&[Debug::GM_EVENTS, Debug::GM_PACKETS, Debug::GM_TRACE]),
            (None, "msdp") if !v6 => all(&[Debug::MSDP_EVENTS, Debug::MSDP_PACKETS]),
            (None, "pim") if !v6 => all(&[Debug::PIM_EVENTS, Debug::PIM_PACKETS, Debug::PIM_TRACE, Debug::MSDP_EVENTS, Debug::MSDP_PACKETS, Debug::BSM, Debug::VXLAN]),
            (None, "pimv6") if v6 => all(&[Debug::PIM_EVENTS, Debug::PIM_PACKETS, Debug::PIM_TRACE, Debug::BSM]),
            _ => return false,
        };
        self.0 = if no { self.0 & !set.0 } else { self.0 | set.0 };
        true
    }

    pub fn config(self, v6: bool) -> String {
        let l = NAMES.iter().filter(|n| self.has(n.0) && (n.2 || !v6));
        l.fold(String::new(), |mut s, n| {
            let _ = writeln!(s, "debug {}", Debug::name(n.1, v6));
            s
        })
    }

    /// What has to be on for a PIM message to be logged.
    pub fn pim_packet(data: &[u8]) -> Debug {
        let own = match data.first().map(|b| b & 15) {
            Some(pim::HELLO) => Debug::HELLO,
            Some(pim::JOIN_PRUNE) => Debug::JOINS,
            Some(pim::REGISTER | pim::REGISTER_STOP) => Debug::REGISTER,
            Some(pim::BOOTSTRAP | pim::CANDIDATE_RP) => Debug::BSM,
            Some(pim::GRAFT | pim::GRAFT_ACK) => Debug::GRAFT,
            Some(pim::STATE_REFRESH) => Debug::STATE_REFRESH,
            _ => Debug(0),
        };
        Debug(own.0 | Debug::PIM_PACKETS.0)
    }
}

pub fn packet_name(proto: u8, data: &[u8]) -> &'static str {
    const PIM: [&str; 14] = [
        "Hello", "Register", "Register-Stop", "Join/Prune", "Bootstrap", "Assert", "Graft", "Graft-Ack", "Candidate-RP",
        "State-Refresh", "DF election", "ECMP Redirect", "PFM", "message",
    ];
    let t = data.first().copied().unwrap_or(0);
    match proto {
        pim::PROTO => PIM[(t as usize & 15).min(13)],
        gm::IGMP => match t {
            0x11 => "IGMP query",
            0x12 => "IGMPv1 report",
            0x16 => "IGMPv2 report",
            0x17 => "IGMP leave",
            0x22 => "IGMPv3 report",
            0x1e | 0x1f => "mtrace message",
            _ => "IGMP message",
        },
        _ => match t {
            130 => "MLD query",
            131 => "MLDv1 report",
            132 => "MLD done",
            143 => "MLDv2 report",
            _ => "ICMPv6 message",
        },
    }
}

/// Sixteen bytes to a line.
pub fn dump(data: &[u8]) -> String {
    let mut s = String::new();
    for (i, l) in data.chunks(16).enumerate() {
        let _ = write!(s, "{}{:04x}:", if i > 0 { "\n" } else { "" }, i * 16);
        for b in l {
            let _ = write!(s, " {b:02x}");
        }
    }
    s
}

#[test]
fn debug_commands() {
    let mut d = Debug::default();
    assert!(d.configure(false, false, "igmp trace detail") && d.configure(false, false, "pim packets hello"));
    assert!(!d.configure(false, false, "mld events") && !d.configure(true, false, "msdp events"));
    assert_eq!(d.config(false), "debug igmp trace\ndebug igmp trace detail\ndebug pim packets hello\n");
    assert!(d.configure(false, true, "igmp trace"));
    assert_eq!(d.config(false), "debug pim packets hello\n");
}
