//! `show ... json`, with the names that FRR uses.

use super::*;

impl Server {
    /// `w`: without `show` and `json`.
    pub(super) fn show_json(&self, w: &[&str]) -> Result<String, CmdError> {
        let j = match w {
            ["interface", "brief"] | ["interface"] => Json::from_iter(self.net.links.values().map(|l| (l.name.clone(), self.json_interface(l)))),
            ["interface", n] => {
                let l = self.net.by_name(n).ok_or(format!("no interface {n}"))?;
                Json::from_iter([(l.name.clone(), self.json_interface(l))])
            }
            ["vrf"] => {
                let known = self.sent_vrfs.values().map(|v| {
                    let members = self.net.links.values().filter(|l| !l.is_vrf() && v.id.0 != 0 && l.master == v.id.0).map(|l| l.name.as_str().into()).collect::<Vec<Json>>();
                    let system = v.id.0 != 0 && !self.conf.vrfs.contains_key(&v.name);
                    (v.name.clone(), json!({ "vrfId": v.id.0, "table": v.table, "active": true, "system": system, "interfaces": members }))
                });
                let missing = self.conf.vrfs.iter().filter(|(n, _)| self.net.by_name(n).is_none()).map(|(n, _)| (n.clone(), json!({ "active": false })));
                Json::from_iter(known.chain(missing))
            }
            ["nexthop-group", ..] => self.rib.json_groups(&|i| self.net.name(i)),
            ["memory"] | ["zebra"] => {
                let r = self.rib.stats();
                json!({
                    "ipv4Prefixes": r.routes4, "ipv6Prefixes": r.routes6, "tableBytes": r.table_bytes, "paths": r.paths,
                    "nexthopGroups": r.groups, "kernelNexthops": r.nexthops, "queued": r.queued + self.in_flight, "failed": self.rib.failed,
                })
            }
            ["mpls", "table"] => self.rib.json_labels(&|i| self.net.name(i)),
            ["label-table"] => {
                let used = self.pool.iter().map(|(a, b, p)| json!({ "start": a, "end": b, "proto": p.name() })).collect::<Vec<_>>();
                json!({ "dynamicStart": self.pool.dynamic.0, "dynamicEnd": self.pool.dynamic.1, "chunks": used })
            }
            ["fpm", ..] => self.json_fpm(),
            ["ipv6", "nd", "ra-interfaces"] => self.json_ra(&|_| true),
            ["evpn", rest @ ..] => self.json_evpn(rest)?,
            ["segment-routing", "srv6", rest @ ..] => self.json_srv6(rest)?,
            ["pbr", rest @ ..] => self.json_pbr(rest)?,
            _ => return Err("not available as JSON".into()),
        };
        Ok(format!("{j}\n"))
    }

    pub(super) fn json_interface(&self, l: &Link) -> Json {
        let updown = |b| if b { "up" } else { "down" };
        let conf = self.conf.ifs.get(&l.name);
        let addrs = self.net.addrs(l.index).iter().map(|a| {
            let mut j = json!({ "address": a.cidr.to_string(), "configured": conf.is_some_and(|c| c.addrs.contains(&a.cidr)), "dynamic": a.dynamic() });
            if let Some(p) = a.peer {
                j["peer"] = json!(p.to_string());
            }
            j
        }).collect::<Vec<_>>();
        let mut j = json!({
            "administrativeStatus": updown(l.up()), "operationalStatus": updown(l.usable()), "vrfName": self.net.vrf_name(self.net.vrf_of(l)),
            "index": l.index, "mtu": l.mtu, "hardwareAddress": fmt_mac(&l.mac), "ipAddresses": addrs,
        });
        for (k, v) in [("description", self.description(l)), ("type", &l.kind)] {
            if !v.is_empty() {
                j[k] = json!(v);
            }
        }
        if l.master != 0 {
            j["master"] = json!(self.net.name(l.master));
        }
        let failed = self.ifs.get(&l.name).iter().flat_map(|i| &i.failed).map(|(w, e)| (w.clone(), e.as_str().into())).collect::<serde_json::Map<_, Json>>();
        if !failed.is_empty() {
            j["failed"] = json!(failed);
        }
        j
    }

    pub(super) fn json_ra(&self, inside: &dyn Fn(&str) -> bool) -> Json {
        Json::from_iter(self.ra.sending().filter(|s| inside(s.1)).map(|(i, name, every)| {
            let routers = self.ra.routers.iter().filter(|r| r.0 .0 == i).map(|((_, a), m)| {
                json!({ "address": a.to_string(), "mac": m.map_or(String::new(), |m| fmt_mac(&m)) })
            }).collect::<Vec<_>>();
            (name.to_string(), json!({ "intervalMsec": every.as_millis() as u64, "routers": routers }))
        }))
    }
}
