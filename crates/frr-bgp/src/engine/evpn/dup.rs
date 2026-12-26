//! Addresses that are used twice (RFC 7432, section 15.1).
//!
//! A host that moves here starts a time window. If it moves too often in it,
//! back and forth, there are probably two of them, or a loop. With `freeze`
//! it is then left alone: not announced, and remote ones are not installed.

use super::*;
use serde_json::json;
use crate::config::DupDetect;
use crate::wire::nlri;

#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Dup {
    /// Start of the window.
    #[serde(with = "handover::maybe_time")]
    from: Option<Instant>,
    moves: u32,
    /// Found to be used twice.
    #[serde(with = "handover::maybe_time")]
    found: Option<Instant>,
}

fn name(h: &Host) -> String {
    match h {
        Host::Mac(m) => nlri::octets(m),
        Host::Ip(a) | Host::Vtep(a) => a.to_string(),
    }
}

impl Engine {
    pub(super) fn dup_conf(&self) -> Option<DupDetect> {
        Some(self.insts[self.evpn.inst?].conf.evpn.dup).filter(|d| d.on)
    }

    /// Is the host left alone at the moment? `local`: is it here?
    pub(super) fn dup_held(&self, vni: u32, h: Host, mac: Option<Mac>, local: bool) -> bool {
        if self.evpn.dups.is_empty() || self.dup_conf().is_none_or(|c| c.freeze.is_none()) {
            return false;
        }
        let found = |h: Host| self.evpn.dups.get(&(vni, h)).is_some_and(|d| d.found.is_some());
        found(h) || local && mac.is_some_and(|m| found(Host::Mac(m)))
    }

    /// A host has moved: here if `local`, else away or on to another router.
    pub(super) fn dup_moved(&mut self, vni: u32, h: Host, local: bool, vtep: Option<IpAddr>) {
        let Some(c) = self.dup_conf() else { return };
        if !local && !self.evpn.dups.contains_key(&(vni, h)) {
            return;
        }
        let now = Instant::now();
        let d = self.evpn.dups.entry((vni, h)).or_default();
        if d.found.is_some() {
            return;
        }
        if d.from.is_none_or(|t| now.duration_since(t).as_secs() > c.time as u64) {
            if !local {
                self.evpn.dups.remove(&(vni, h));
                return;
            }
            (d.from, d.moves) = (Some(now), 0);
        }
        d.moves += 1;
        if d.moves < c.moves {
            return;
        }
        d.found = Some(now);
        let from = vtep.map_or(String::new(), |v| format!(", last {} {v}", if local { "from" } else { "to" }));
        let what = if matches!(h, Host::Mac(_)) { "MAC" } else { "IP" };
        module_api::warn!("VNI {vni}: {what} {} has moved {} times{from}: it is probably used twice", name(&h), d.moves);
        self.dup_touch(vni, h);
    }

    /// Look at a host again, and at the addresses of a MAC address.
    fn dup_touch(&mut self, vni: u32, h: Host) {
        self.evpn.todo.insert((vni, h));
        if let Host::Mac(m) = h {
            let ips = self.evpn.macs.range((vni, m, None)..).take_while(|x| (x.0 .0, x.0 .1) == (vni, m)).filter_map(|x| x.0 .2);
            self.evpn.todo.extend(ips.map(|i| (vni, Host::Ip(i))));
        }
    }

    pub(super) fn dup_tick(&mut self) {
        if self.evpn.dups.is_empty() {
            return;
        }
        let conf = self.dup_conf();
        let over = |d: &Dup| match (conf, d.found) {
            (None, _) => true,
            (Some(c), None) => d.from.is_none_or(|t| t.elapsed().as_secs() > c.time as u64),
            (Some(c), Some(t)) => c.freeze.is_some_and(|f| f > 0 && t.elapsed().as_secs() >= f as u64),
        };
        let old: Vec<_> = self.evpn.dups.iter().filter(|d| over(d.1)).map(|d| (*d.0, d.1.found.is_some())).collect();
        self.dup_forget(old);
    }

    /// Configuration that decides about hosts has changed.
    pub(super) fn dup_refresh(&mut self) {
        let c = self.dup_conf();
        if self.evpn.dup_conf != c {
            self.evpn.dup_conf = c;
            let all: Vec<_> = self.evpn.dups.iter().filter(|d| d.1.found.is_some()).map(|d| *d.0).collect();
            all.into_iter().for_each(|(v, h)| self.dup_touch(v, h));
        }
    }

    fn dup_forget(&mut self, list: Vec<((u32, Host), bool)>) {
        let mut found = false;
        for ((vni, h), f) in list {
            self.evpn.dups.remove(&(vni, h));
            if f {
                found = true;
                self.dup_touch(vni, h);
            }
        }
        if found {
            self.evpn_eval();
        }
    }

    /// `clear evpn dup-addr vni <all|N> [<mac X|ip X>]`
    pub(in crate::engine) fn dup_clear(&mut self, r: &[&str]) -> String {
        let Some((vni, r)) = vni_arg(r) else { return "% Unknown command\n".into() };
        let one = match r {
            [] => None,
            ["mac", m] => match crate::config::parse_mac(m) {
                Ok(m) => Some(Host::Mac(m)),
                Err(e) => return format!("% {e}\n"),
            },
            ["ip", a] => match a.parse() {
                Ok(a) => Some(Host::Ip(a)),
                Err(_) => return "% Malformed address\n".into(),
            },
            _ => return "% Unknown command\n".into(),
        };
        let mut l: Vec<_> = self.evpn.dups.iter().filter(|(k, _)| vni.is_none_or(|v| v == k.0) && one.is_none_or(|h| h == k.1)).map(|(k, d)| (*k, d.found.is_some())).collect();
        if one.is_some() && !l.iter().any(|x| x.1) {
            return "% Requested address is not a duplicate\n".into();
        }
        // The IP addresses of a MAC address go with it.
        if let Some(Host::Mac(m)) = one {
            let with = |v: u32, a: IpAddr| self.evpn.macs.range((v, m, Some(a))..=(v, m, Some(a))).next().is_some();
            l.extend(self.evpn.dups.iter().filter(|(k, _)| vni.is_none_or(|v| v == k.0) && matches!(k.1, Host::Ip(a) if with(k.0, a))).map(|(k, d)| (*k, d.found.is_some())));
        }
        self.dup_forget(l);
        String::new()
    }

    /// `show evpn <mac|arp-cache> vni <all|N> duplicate`
    pub(in crate::engine) fn dup_show(&self, macs: bool, r: &[&str], js: bool) -> String {
        let Some((vni, [])) = vni_arg(r) else { return "% Unknown command\n".into() };
        let mut l: Vec<_> = self.evpn.dups.iter().filter(|(k, d)| d.found.is_some() && vni.is_none_or(|v| v == k.0) && matches!(k.1, Host::Mac(_)) == macs).collect();
        l.sort_by_key(|x| (x.0 .0, name(&x.0 .1)));
        let place = |v: u32, h: &Host| match self.evpn.inst.map(|j| self.evpn_best(j, v, *h)) {
            Some((p, Some(b))) if p[b].1.peer == LOCAL => ("local", String::new()),
            Some((p, Some(b))) => ("remote", self.store.get(p[b].1.attr).attrs.nexthop.to_string()),
            _ => ("-", String::new()),
        };
        if js {
            let (count, list) = if macs { ("numMacs", "macs") } else { ("numArpNd", "neighbors") };
            let mut all: BTreeMap<u32, serde_json::Map<_, _>> = vni.map(|v| (v, Default::default())).into_iter().collect();
            for ((v, h), d) in l {
                let (kind, at) = place(*v, h);
                let mut e = json!({ "type": kind, "detectionCount": d.moves, "isDuplicate": true, "secondsSinceDetection": d.found.map_or(0, |t| t.elapsed().as_secs()) });
                if !at.is_empty() {
                    e["remoteVtep"] = at.into();
                }
                all.entry(*v).or_default().insert(name(h), e);
            }
            // With "all" there is one more level.
            let mut o: serde_json::Map<_, _> = all.into_iter().map(|(v, m)| (v.to_string(), json!({ count: m.len(), list: m }))).collect();
            let o = vni.and_then(|v| o.remove(&v.to_string())).unwrap_or(o.into());
            return serde_json::to_string_pretty(&o).unwrap() + "\n";
        }
        let mut o = format!("{:<10} {:<39} {:<6} {:<39} {:>5} {}\n", "VNI", if macs { "MAC" } else { "Neighbor" }, "Type", "Remote VTEP", "Moves", "Detected");
        for ((v, h), d) in l {
            let (kind, at) = place(*v, h);
            o += &format!("{v:<10} {:<39} {kind:<6} {at:<39} {:>5} {} s ago\n", name(h), d.moves, d.found.map_or(0, |t| t.elapsed().as_secs()));
        }
        o
    }

    #[cfg(test)]
    pub fn dup_age(&mut self, by: Duration) {
        for d in self.evpn.dups.values_mut() {
            d.from = d.from.and_then(|t| t.checked_sub(by));
            d.found = d.found.and_then(|t| t.checked_sub(by));
        }
    }
}

/// `vni <all|N>` and what follows. `None`: all.
fn vni_arg<'a, 'b>(r: &'a [&'b str]) -> Option<(Option<u32>, &'a [&'b str])> {
    match r {
        ["vni", "all", r @ ..] => Some((None, r)),
        ["vni", v, r @ ..] => Some((Some(v.parse().ok()?), r)),
        _ => None,
    }
}
