//! Route maps between protocols and kernel, router IDs, and what else can be
//! set for each VRF.

use super::*;
use ::filter::Filters;

impl Server {
    /// Prefix lists and route maps are different from now on.
    pub(super) fn use_routing_filters(&mut self, f: Filters) {
        self.routing = f;
        self.statics.import = true;
        self.sync_maps();
        self.report_mapped();
    }

    /// Bring the RIB in line with configuration, filters and names of interfaces.
    pub(super) fn sync_maps(&mut self) {
        self.rib.set_maps(self.route_maps());
        let vrfs = self.net.links.values().filter(|l| l.is_vrf()).map(|l| (l.index, l.name.clone())).chain([(0, "default".to_string())]);
        let none = vrfs.flat_map(|(i, n)| [false, true].map(|v6| (i, n.clone(), v6))).filter(|(_, n, v6)| !self.conf.resolves_via_default(n, *v6)).map(|(i, _, v6)| (i, v6)).collect();
        self.rib.set_no_default(none);
    }

    /// Those between protocols and kernel, as the RIB wants them.
    pub(super) fn route_maps(&self) -> rib::Maps {
        let mut m = rib::Maps::default();
        for ((vrf, v6), by) in &self.conf.proto_maps {
            let Some(v) = self.vrf_named(vrf) else { continue };
            m.by.extend(by.iter().map(|(p, name)| ((v, *v6, *p), name.clone())));
        }
        if !m.by.is_empty() {
            m.filters = self.routing.clone();
            m.ifnames = self.net.links.values().map(|l| (l.index, l.name.clone())).collect();
        }
        m
    }

    /// Clients whose next hops go through a route map may have to hear something else now.
    fn report_mapped(&mut self) {
        if !self.conf.nht_maps.is_empty() {
            self.rib.report_all();
        }
    }

    /// `ip nht PROTOCOL route-map NAME`: what `proto` gets to know about a next hop.
    pub(super) fn mapped_status(&self, proto: Proto, s: &NextHopStatus) -> NextHopStatus {
        let vrf = if s.vrf.0 == 0 { "default".into() } else { self.net.name(s.vrf.0) };
        let maps = self.conf.nht_maps.get(&(vrf, s.addr.is_ipv6()));
        let (Some(map), Some(p)) = (maps.and_then(|m| m.get(&Some(proto)).or(m.get(&None))), s.prefix) else { return s.clone() };
        let from = self.rib.best_proto(s.vrf.0, &p);
        let good = |n: &NextHop| {
            let name = self.net.name(n.ifindex);
            let mut r = ::filter::Route { metric: Some(s.metric), proto: from, nexthop: n.gateway, ifname: &name, ..::filter::Route::new(p) };
            self.routing.route_map(map, &mut r) == Some(true)
        };
        let mut s = s.clone();
        s.nexthops.retain(good);
        s.ifindexes.retain(|i| s.nexthops.iter().any(|n| n.ifindex == *i));
        if s.nexthops.is_empty() {
            (s.reachable, s.connected) = (false, false);
        }
        s
    }

    /// Settings that exist once per VRF. `w` is without `no` and `vrf NAME`. They count when
    /// the whole batch is there.
    pub(super) fn configure_vrf(&mut self, on: bool, vrf: &str, w: &[&str]) -> Result<(), CmdError> {
        let v6 = w[0] == "ipv6";
        let key = (check_name(vrf)?, v6);
        match w {
            ["router-id", rest @ ..] | ["ip" | "ipv6", "router-id", rest @ ..] => {
                match (on, rest) {
                    (true, [a]) => {
                        let a = a.parse::<IpAddr>().ok().filter(|a| a.is_ipv6() == v6 && !a.is_unspecified()).ok_or("invalid router ID")?;
                        self.conf.router_ids.insert(key, a);
                    }
                    (false, _) => drop(self.conf.router_ids.remove(&key)),
                    _ => return Err(CmdError::Unknown),
                }
            }
            ["ip" | "ipv6", "nht", "resolve-via-default"] => {
                let (yes, no) = (&mut self.conf.via_default, &mut self.conf.no_default);
                let (put, take) = if on { (yes, no) } else { (no, yes) };
                take.remove(&key);
                put.insert(key);
            }
            ["ip" | "ipv6", what @ ("protocol" | "nht"), p, rest @ ..] => {
                let proto = match *p {
                    "any" => None,
                    p => Some(::filter::parse_proto(p).ok_or_else(|| format!("unknown protocol '{p}'"))?),
                };
                let all = if *what == "nht" { &mut self.conf.nht_maps } else { &mut self.conf.proto_maps };
                let maps = all.entry(key.clone()).or_default();
                match (on, rest) {
                    (true, ["route-map", m]) => drop(maps.insert(proto, m.to_string())),
                    (false, [] | ["route-map", ..]) => drop(maps.remove(&proto)),
                    _ => return Err(CmdError::Unknown),
                }
                if maps.is_empty() {
                    all.remove(&key);
                }
                self.tuning.report |= *what == "nht";
            }
            _ => return Err(CmdError::Unknown),
        }
        Ok(())
    }

    /// `ip import-table N [mrib] [distance D] [route-map NAME]`
    pub(super) fn configure_import(&mut self, on: bool, v6: bool, w: &[&str]) -> Result<(), CmdError> {
        let table = w[0].parse::<u32>().ok().filter(|t| (1..253).contains(t)).ok_or("the table must be from 1 to 252")?;
        self.statics.import = true;
        let multicast = w.get(1) == Some(&"mrib");
        let w = &w[multicast as usize..];
        if !on {
            return self.conf.imports.remove(&(v6, table, multicast)).map(|_| ()).ok_or("this table is not imported".into());
        }
        let mut i = Import { distance: DISTANCE_IMPORT, map: None };
        for o in w[1..].chunks(2) {
            match o {
                ["distance", d] => i.distance = d.parse().ok().filter(|d| *d != 0).ok_or("invalid distance")?,
                ["route-map", m] => i.map = Some(m.to_string()),
                _ => return Err(CmdError::Unknown),
            }
        }
        self.conf.imports.insert((v6, table, multicast), i);
        Ok(())
    }

    /// `debug zebra KIND [...]`, `debug static ...`, `debug pbr ...`
    pub(super) fn configure_debug(&mut self, on: bool, w: &[&str]) -> Result<(), CmdError> {
        let kind = match w {
            ["zebra", k, ..] => *k,
            [k @ ("static" | "pbr"), ..] => *k,
            _ => return Err(CmdError::Unknown),
        };
        if !DEBUG.contains(&kind) {
            return Err(CmdError::Unknown);
        }
        if on { self.conf.debug.insert(kind.into()) } else { self.conf.debug.remove(kind) };
        Ok(())
    }

    pub(super) fn debug(&self, kind: &str, text: impl FnOnce() -> String) {
        if !self.conf.debug.is_empty() && self.conf.debug.contains(kind) {
            crate::log!("{kind}: {}", text());
        }
    }

    pub(super) fn show_debugging(&self) -> String {
        let mut s = String::from("Zebra debugging status:\n");
        for d in &self.conf.debug {
            s += &format!("  Zebra {d} debugging is on\n");
        }
        s
    }
}
