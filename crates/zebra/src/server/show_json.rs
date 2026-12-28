//! `show ... json`, with the names that FRR uses.

use super::*;

impl Server {
    /// `w`: without `show` and `json`.
    pub(super) fn show_json(&self, w: &[&str]) -> Result<String, CmdError> {
        let j = match w {
            ["vrf"] => {
                let known = self.sent_vrfs.values().map(|v| {
                    let members = self.net.links.values().filter(|l| !l.is_vrf() && v.id.0 != 0 && l.master == v.id.0).map(|l| l.name.as_str().into()).collect::<Vec<Json>>();
                    let system = v.id.0 != 0 && !self.conf.vrfs.contains_key(&v.name);
                    (v.name.clone(), json!({ "vrfId": v.id.0, "table": v.table, "active": true, "system": system, "interfaces": members }))
                });
                let missing = self.conf.vrfs.iter().filter(|(n, _)| self.net.by_name(n).is_none()).map(|(n, _)| (n.clone(), json!({ "active": false })));
                Json::from_iter(known.chain(missing))
            }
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

    pub(super) fn json_ra(&self, inside: &dyn Fn(&str) -> bool) -> Json {
        Json::from_iter(self.ra.sending().filter(|s| inside(s.1)).map(|(i, name, every)| {
            let routers = self.ra.routers.iter().filter(|r| r.0 .0 == i).map(|((_, a), m)| {
                json!({ "address": a.to_string(), "mac": m.map_or(String::new(), |m| fmt_mac(&m)) })
            }).collect::<Vec<_>>();
            (name.to_string(), json!({ "intervalMsec": every.as_millis() as u64, "routers": routers }))
        }))
    }
}
