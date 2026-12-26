//! Statements about when and how things reach the kernel and other programs, and labels
//! that the configuration gives to prefixes.

use super::*;
use ::filter::Filters;

#[derive(Default)]
pub(super) struct Tuning {
    /// Clients have to hear again about their next hops, once the changes are complete.
    pub(super) report: bool,
    /// Route maps as they are now, and when they take effect (`zebra route-map delay-timer`).
    next: Option<(Instant, Filters)>,
}

impl Tuning {
    pub fn next(&self) -> Option<Instant> {
        self.next.as_ref().map(|n| n.0)
    }
    pub fn take(&mut self) -> Option<(Instant, Filters)> {
        self.next.take()
    }
}

impl Server {
    /// Prefix lists and route maps have changed.
    pub(super) fn set_routing_filters(&mut self, f: Filters) {
        if let Some(f) = self.delay_filters(f) {
            self.use_routing_filters(f);
        }
    }

    /// Put them off, or return them if they are to be used now.
    pub(super) fn delay_filters(&mut self, f: Filters) -> Option<Filters> {
        let at = match (&self.tuning.next, self.conf.map_delay) {
            (_, None | Some(0)) => {
                self.tuning.next = None;
                return Some(f);
            }
            // The time runs since the first change.
            (Some((at, _)), _) => *at,
            (None, Some(d)) => now() + Duration::from_secs(d.into()),
        };
        self.tuning.next = Some((at, f));
        None
    }

    pub(super) fn tuning_timer(&mut self, t: Instant) {
        if let Some((_, f)) = self.tuning.next.take_if(|n| n.0 <= t) {
            self.use_routing_filters(f);
        }
    }

    pub(super) fn configure_tuning(&mut self, on: bool, w: &[&str]) -> Result<(), CmdError> {
        fn number(s: &str, min: u16, max: u16) -> Result<u16, CmdError> {
            Ok(s.parse().ok().filter(|n| (min..=max).contains(n)).ok_or(format!("the time must be from {min} to {max} seconds"))?)
        }
        match (on, w) {
            (true, ["zebra", "route-map", "delay-timer", n]) => self.conf.map_delay = Some(number(n, 0, 600)?),
            (false, ["zebra", "route-map", "delay-timer", ..]) => {
                self.conf.map_delay = None;
                if let Some((_, f)) = self.tuning.next.take() {
                    self.use_routing_filters(f);
                }
            }
            (true, ["zebra", "nexthop-group", "keep", n]) => self.conf.group_keep = Some(number(n, 1, 3600)?),
            (false, ["zebra", "nexthop-group", "keep", ..]) => self.conf.group_keep = None,
            (_, ["zebra", "nexthop", "kernel", "enable"]) => self.conf.no_objects = !on,
            (_, ["zebra", "nexthop", "proto", "only"]) => self.conf.proto_objects = on,
            (_, ["fpm", what @ ("use-next-hop-groups" | "use-route-replace")]) => {
                let to = &mut self.conf.fpm_without;
                *(if *what == "use-route-replace" { &mut to.replace } else { &mut to.groups }) = !on;
            }
            _ => {
                let (vrf, w) = match w {
                    [w @ .., "vrf", v] => (check_name(v)?, w),
                    w => ("default".into(), w),
                };
                let text = w.join(" ");
                let known = ALWAYS.iter().find(|a| **a == text).ok_or(CmdError::Unknown)?;
                if on { self.conf.always.insert((vrf, known)) } else { self.conf.always.remove(&(vrf, *known)) };
            }
        }
        self.rib.set_keep(Duration::from_secs(self.conf.group_keep.unwrap_or(0).into()));
        Ok(())
    }

    /// `mpls label bind PREFIX LABEL`
    pub(super) fn configure_binding(&mut self, prefix: &str, label: Option<&str>) -> Result<(), CmdError> {
        const STATIC: Owner = (Proto::Static, false);
        let p: Prefix = prefix.parse()?;
        let ordinary = |l: u32| Labels::DYNAMIC.contains(&l);
        let new = match label {
            None => None,
            Some("implicit-null") => Some(Labels::IMPLICIT_NULL),
            Some("explicit-null") => Some(if p.is_ipv6() { 2 } else { 0 }),
            Some(l) => Some(l.parse().ok().filter(|l| ordinary(*l)).ok_or(format!("invalid label '{l}'"))?),
        };
        let old = self.conf.bindings.get(&p).copied();
        if old == new {
            return if new.is_none() { Err(CmdError::Absent("this prefix has no label")) } else { Ok(()) };
        }
        if let Some(l) = new.filter(|l| ordinary(*l)) {
            if self.conf.lsps.keys().any(|k| k.0 == l) || self.conf.bindings.values().any(|b| *b == l) || !self.pool.reserve(STATIC, l, 1) {
                return Err(format!("label {l} is in use").into());
            }
        }
        if let Some(l) = old.filter(|l| ordinary(*l)) {
            self.pool.release(Proto::Static, l, 1);
        }
        match new {
            Some(l) => self.conf.bindings.insert(p, l),
            None => self.conf.bindings.remove(&p),
        };
        let all: Vec<(Prefix, u32)> = self.conf.bindings.iter().map(|(p, l)| (*p, *l)).collect();
        self.clients.values_mut().filter(|c| c.sub.label_bindings).for_each(|c| (c.sink)(RibEvent::LabelBindings(all.clone())));
        Ok(())
    }
}
