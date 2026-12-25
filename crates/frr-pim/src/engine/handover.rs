//! The state of an engine for the process that takes the place of this one
//! ([`module_api::handover`]).
//!
//! It is written as it is, so its structures are the format: a field that is new needs a
//! default, and none may get another name or meaning. Left out are the configuration, which
//! the other process has (so passwords stay where they are), the timer queue, and what has
//! been computed from the interfaces.

use super::*;
use module_api::handover::{Out, Record};
use std::io;

/// Until [`Engine::imported`].
pub(super) fn later() -> IfConfig {
    IfConfig::new(false)
}

/// Something that belongs to an address.
#[derive(Serialize, Deserialize)]
struct Of<T> {
    addr: IpAddr,
    value: T,
}

fn of<T>(x: (&IpAddr, T)) -> Of<T> {
    Of { addr: *x.0, value: x.1 }
}

impl Engine {
    /// Write everything, and let no timer run out any more: see [`Engine::hold`].
    pub fn export(&mut self, to: &mut Out) -> io::Result<()> {
        self.settle();
        self.hold = true;
        // A new field has to be named here. Does the next process need it?
        let Engine {
            now, ops, mtrace_last, links, vifs, routes, imported, fixed, paths, rps, bsr, autorp, msdp, vxlan, mlag, groups,
            // It has them, or finds them out from the rest.
            v6: _, io: _, conf: _, if_conf: _, filters: _, rng: _, dr_set: _, pim_set: _, dense_set: _, mrib_gateways: _,
            heap: _, heap_limit: _, hold: _,
            // Empty when all is settled.
            dirty: _, routes_changed: _, all_changed: _, rps_changed: _, out: _, proxy_dirty: _, last_error: _,
        } = self;
        to.put("now", now)?;
        to.put("ops", ops)?;
        to.put("traceroute", mtrace_last)?;
        to.put("links", links)?;
        vifs.iter().flatten().try_for_each(|x| to.put("interface", x))?;
        routes.iter().try_for_each(|x| to.put("route", &of(x)))?;
        imported.iter().try_for_each(|x| to.put("multicast route", &of(x)))?;
        to.put("static routes", fixed)?;
        to.put("gateways", paths)?;
        to.put("RPs", rps)?;
        to.put("BSR", bsr)?;
        to.put("Auto-RP", autorp)?;
        to.put("MSDP", msdp)?;
        to.put("VXLAN", vxlan)?;
        to.put("MLAG", mlag)?;
        groups.iter().try_for_each(|x| to.put("group", &of(x)))
    }

    /// Take in one record of [`Engine::export`]. `false`: it is none. For a new engine, which
    /// has its configuration (`conf` and `if_conf`) but has done nothing yet.
    pub fn import(&mut self, r: &Record) -> io::Result<bool> {
        match r.kind() {
            "now" => self.now = r.get()?,
            "ops" => self.ops = r.get()?,
            "traceroute" => self.mtrace_last = r.get()?,
            "links" => self.links = r.get()?,
            "interface" => {
                let x: Box<Vif> = r.get()?;
                let n = x.vif as usize;
                *self.vifs.get_mut(n).ok_or(io::ErrorKind::InvalidData)? = Some(x);
            }
            "route" => {
                let x: Of<_> = r.get()?;
                self.routes.insert(x.addr, x.value);
            }
            "multicast route" => {
                let x: Of<_> = r.get()?;
                self.imported.insert(x.addr, x.value);
            }
            "static routes" => self.fixed = r.get()?,
            "gateways" => self.paths = r.get()?,
            "RPs" => self.rps = r.get()?,
            "BSR" => self.bsr = r.get()?,
            "Auto-RP" => self.autorp = r.get()?,
            "MSDP" => self.msdp = r.get()?,
            "VXLAN" => self.vxlan = r.get()?,
            "MLAG" => self.mlag = r.get()?,
            "group" => {
                let x: Of<_> = r.get()?;
                self.groups.insert(x.addr, x.value);
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    /// That was all. Neighbors and the kernel hear nothing; the RIB and BFD learn what we
    /// follow. Timers wait for [`Engine::hold`] to end.
    pub fn imported(&mut self) {
        self.hold = true;
        for v in vifs(self.active().fold(0, |s, x| s | bit(x.vif))) {
            let name = &self.vif(v).expect("listed").link.name;
            // Of an interface that is about to go there may be none any more.
            let conf = self.if_conf.get(name).filter(|c| c.pim || c.gm).cloned().or_else(|| self.implied_conf(name));
            let x = self.vif_mut(v).expect("listed");
            x.conf = conf.unwrap_or_else(later);
            let (dr, pim) = (x.is_dr(), x.conf.pim);
            self.dr_set |= if dr { bit(v) } else { 0 };
            self.pim_set |= if pim { bit(v) } else { 0 };
            self.set_mode(v);
            self.vif_timers(v);
            if self.vif(v).is_some_and(|x| x.conf.bfd.is_some()) {
                self.bfd_all(v);
            }
        }
        self.mlag_vifs();
        self.mrib_gateways = self.gateways();
        for (p, s) in &self.paths {
            self.io.bfd_path(p, s.profile.as_deref(), true);
        }
        for a in self.routes.keys() {
            self.io.track(*a, true);
        }
        let mut want = self.msdp_wanted();
        for (a, p) in &mut self.msdp.peers {
            p.conf = want.remove(a).map(|w| w.0).unwrap_or_default();
        }

        let all: Vec<(IpAddr, Option<IpAddr>)> = self.groups.iter().flat_map(|(g, e)| [(*g, None)].into_iter().chain(e.sources.keys().map(|s| (*g, Some(*s))))).collect();
        all.into_iter().for_each(|(g, s)| self.arm(s, g));
        self.bsr_arm();
        self.autorp_arm();
        self.msdp_arm();
        self.paths_arm();
        self.vxlan_arm(0);
    }

    /// The timers of an interface.
    fn vif_timers(&mut self, v: u8) {
        let x = self.vif(v).expect("exists");
        let hello = Some(x.hello_at).filter(|t| *t != 0).map(|t| (t, Key::Hello(v)));
        let neighbors = x.neighbors.values().map(|n| n.expires).filter(|t| *t != 0).min().map(|t| (t, Key::Neighbors(v)));
        let gm = x.gm.as_ref().map(|m| (if m.querier.is_some() { m.other_until } else { m.query_at }, Key::GmIf(v)));
        let groups: Vec<IpAddr> = x.gm.iter().flat_map(|m| m.groups.keys().copied()).collect();
        hello.into_iter().chain(neighbors).chain(gm).for_each(|(t, k)| self.at(t, k));
        groups.into_iter().for_each(|g| self.gm_arm(v, g));
    }

    /// Interfaces, routes and the configuration may have changed since the other process
    /// stopped: compare all entries.
    pub fn recheck(&mut self) {
        self.all_changed = true;
        self.rps_changed = true;
        self.msdp_changed();
    }

    /// Send the Hellos that are due, while the next process prepares itself.
    pub fn hellos(&mut self, now: Ms) {
        self.now = self.now.max(now);
        for v in vifs(self.active().fold(0, |s, x| s | bit(x.vif))) {
            self.hello_timer(v);
        }
    }
    pub fn next_hello(&self) -> Option<Ms> {
        self.active().map(|x| x.hello_at).filter(|t| *t != 0).min()
    }
}
