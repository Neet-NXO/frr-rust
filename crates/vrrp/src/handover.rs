//! A new process takes the place of this one: see [`module_api::handover`].
//!
//! The old one goes on sending until the new one does, as others wait for as little as 30 ms.
//! What they say meanwhile waits in the sockets. A backup does not take over in that time.
//!
//! Everything else is where it was: the shared interfaces and `protodown` in the kernel, the
//! router advertisements in the RIB, the memberships with the sockets.

use crate::engine::{Engine, GroupKey, State, Timer, Virtual};
use module_api::handover::{maybe_time, In, Out};
use proto_rt::{Sock, Timers};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io;
use std::os::fd::AsFd;
use std::time::Instant;

// The names of the fields of these, and of those in `Virtual`, are what the next version reads
// and what this one reads of the last. More can be added with `#[serde(default)]`.

/// Record "group".
#[derive(Serialize, Deserialize)]
struct Group {
    interface: String,
    vrid: u8,
    group: Virtual,
    /// When a master sends next, or a backup takes over. IPv4 and IPv6.
    timers: [At; 2],
}

#[derive(Serialize, Deserialize)]
struct At(#[serde(with = "maybe_time")] Option<Instant>);

/// Record "socket", with the socket.
#[derive(Serialize, Deserialize)]
struct Socket {
    v6: bool,
}

pub(crate) fn write(to: &mut Out, engine: &Engine, socks: &[Option<Sock>; 2]) -> io::Result<()> {
    for s in socks.iter().flatten() {
        to.put_with("socket", &Socket { v6: s.is_ipv6() }, &[s.as_fd()])?;
    }
    for ((interface, vrid), g) in &engine.groups {
        // There is only one that runs.
        let at = |v6: bool| {
            let k = (interface.clone(), *vrid, v6);
            At(engine.timers.get(&Timer::Advert(k.clone())).or_else(|| engine.timers.get(&Timer::MasterDown(k))))
        };
        to.put("group", &Group { interface: interface.clone(), vrid: *vrid, group: g.clone(), timers: [at(false), at(true)] })?;
    }
    Ok(())
}

pub(crate) fn read(from: &mut In, engine: &mut Engine, socks: &mut [Option<Sock>; 2]) -> io::Result<()> {
    let mut groups: BTreeMap<GroupKey, Virtual> = BTreeMap::new();
    let mut timers = Timers::default();
    while let Some(mut r) = from.next()? {
        match r.kind() {
            "group" => {
                let g: Group = r.get()?;
                for (v6, At(at)) in [false, true].into_iter().zip(g.timers) {
                    let k = (g.interface.clone(), g.vrid, v6);
                    match (g.group.routers[v6 as usize].state, at) {
                        (State::Initialize, _) => {}
                        (_, None) => return Err(io::Error::other(format!("{} {}: a timer is missing", k.0, k.1))),
                        (State::Backup, Some(at)) => timers.set(Timer::MasterDown(k), at),
                        (State::Master, Some(at)) => timers.set(Timer::Advert(k), at),
                    }
                }
                groups.insert((g.interface, g.vrid), g.group);
            }
            "socket" => {
                let v6 = r.get::<Socket>()?.v6;
                socks[v6 as usize] = Some(Sock::from_fd(r.fd()?, v6, 0));
            }
            _ => r.unknown()?,
        }
    }
    engine.adopt(groups, timers);
    Ok(())
}
