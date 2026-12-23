//! `show ... nhrp` and `show dmvpn`, laid out as in FRR.

use crate::engine::{Engine, Kind};
use crate::packet::bits;
use proto_rt::putln;
use serde_json::{json, Value};
use std::net::IpAddr;

fn or(a: Option<IpAddr>, s: &str) -> String {
    a.map_or(s.into(), |a| a.to_string())
}

/// `None`: no such display.
pub type Shown = Option<(String, Value)>;

impl Engine {
    fn identity(&self, ix: u32, peer: IpAddr) -> &str {
        let l = self.ifs.get(&ix).and_then(|f| f.nbma);
        l.and_then(|l| self.vcs.get(&(l, peer))).map_or("", |v| &v.id)
    }

    fn cache_table(&self, v6: bool) -> (String, Vec<Value>) {
        let mut o = format!("{:<8} {:<8} {:<24} {:<24} {:<24} {:<6} {}\n", "Iface", "Type", "Protocol", "NBMA", "Claimed NBMA", "Flags", "Identity");
        let mut j = vec![];
        for (k, e) in self.cache.iter().filter(|e| e.0 .1.is_ipv6() == v6) {
            let Some(f) = self.ifs.get(&k.0) else { continue };
            let (nbma, claimed) = if e.cur.kind == Kind::Local { (f.nat.or(f.nbma), f.nbma) } else { (e.cur.peer, e.cur.claimed) };
            let (nbma, claimed) = (or(nbma, "-"), or(claimed, "-"));
            let id = e.cur.peer.map_or("-", |p| self.identity(k.0, p));
            let (expires, auth) = (self.expires(k), self.authorizing(k));
            let flag = |on, c| if on { c } else { ' ' };
            let flags = [flag(e.used, 'U'), flag(expires, 'T'), flag(auth, 'A')].iter().collect::<String>();
            putln!(o, "{:<8} {:<8} {:<24} {nbma:<24} {claimed:<24} {flags}    {id}", f.name, e.cur.kind.name(), k.1.to_string());
            j.push(json!({
                "interface": f.name, "type": e.cur.kind.name(), "protocol": k.1.to_string(), "nbma": nbma,
                "claimed_nbma": claimed, "used": e.used, "timeout": expires, "auth": auth, "identity": id,
            }));
        }
        (o, j)
    }

    fn server_table(&self, v6: bool) -> (String, Vec<Value>) {
        let mut o = format!("{:<8} {:<24} {:<16} {:<16}\n", "Iface", "FQDN", "NBMA", "Protocol");
        let mut j = vec![];
        for (f, x) in self.ifs.values().flat_map(|f| f.side[v6 as usize].servers.iter().map(move |x| (f, x))) {
            let mut all: Vec<_> = x.regs.iter().map(|(a, r)| (a.to_string(), r.proto)).collect();
            if all.is_empty() {
                all.push(("-".into(), x.proto));
            }
            for (nbma, proto) in all {
                let proto = or(proto, "(unspec)");
                putln!(o, "{:<8} {:<24} {nbma:<16} {proto:<16}", f.name, x.name);
                j.push(json!({ "interface": f.name, "fqdn": x.name, "nbma": nbma, "protocol": proto }));
            }
        }
        (o, j)
    }

    fn shortcut_table(&self, v6: bool) -> (String, Vec<Value>) {
        let mut o = format!("{:<8} {:<24} {:<24} {}\n", "Type", "Prefix", "Via", "Identity");
        let mut j = vec![];
        for (p, x) in self.shortcuts.iter().filter(|x| x.0.is_ipv6() == v6) {
            let via = x.cache.map(|k| k.1);
            let peer = x.cache.and_then(|k| Some((k.0, self.cache.get(&k)?.cur.peer?)));
            let id = peer.map_or("", |(i, p)| self.identity(i, p));
            putln!(o, "{:<8} {:<24} {:<24} {id}", x.kind.name(), p.to_string(), or(via, ""));
            let mut v = json!({ "type": x.kind.name(), "prefix": p.to_string(), "identity": id });
            if let Some(a) = via {
                v["via"] = a.to_string().into();
            }
            j.push(v);
        }
        (o, j)
    }

    fn opennhrp(&self, v6: bool) -> (String, Vec<Value>) {
        let mut o = vec![];
        let mut j = vec![];
        for (k, e) in self.cache.iter().filter(|e| e.0 .1.is_ipv6() == v6) {
            let up = e.cur.peer.is_some_and(|p| self.peers.get(&(k.0, p)).is_some_and(|p| p.online));
            let mut t = format!("Type: {}\nFlags:{}{}\nProtocol-Address: {}/{}\n", e.cur.kind.name(), if up { " up" } else { "" }, if e.used { " used" } else { "" }, k.1, bits(k.1));
            let mut v = json!({
                "type": e.cur.kind.name(), "up": up, "used": e.used, "protocolAddress": k.1.to_string(), "protocolAddressSize": bits(k.1),
            });
            if let Some(p) = e.cur.peer {
                putln!(t, "NBMA-Address: {p}");
                v["nbmaAddress"] = p.to_string().into();
            }
            if let Some(n) = e.cur.nat {
                putln!(t, "NBMA-NAT-OA-Address: {n}");
                v["nbmaNatOaAddress"] = n.to_string().into();
            }
            o.push(t);
            j.push(v);
        }
        (format!("Status: ok\n\n{}", o.join("\n")), j)
    }

    /// `what`: cache, nhs, shortcut or opennhrp.
    pub fn show(&self, what: &str, v6: bool) -> Shown {
        let (o, j) = match what {
            "cache" => self.cache_table(v6),
            "nhs" => self.server_table(v6),
            "shortcut" => self.shortcut_table(v6),
            "opennhrp" => self.opennhrp(v6),
            _ => return None,
        };
        let mut attr = json!({ "entriesCount": j.len() });
        if what == "opennhrp" {
            attr["status"] = "ok".into();
        }
        let none = if what == "opennhrp" { "Status: ok\n\n% No entries\n" } else { "% No entries\n" };
        Some((if j.is_empty() { none.into() } else { o }, json!({ "attr": attr, "table": j })))
    }

    pub fn show_dmvpn(&self) -> (String, Value) {
        let mut o = format!("{:<24} {:<24} {:<6} {:<4} {:<24}\n", "Src", "Dst", "Flags", "SAs", "Identity");
        let mut j = vec![];
        let mut all: std::collections::BTreeMap<(IpAddr, IpAddr), bool> = self.vcs.keys().map(|k| (*k, false)).collect();
        for p in self.peers.keys() {
            if let Some(l) = self.ifs.get(&p.0).and_then(|f| f.nbma) {
                all.insert((l, p.1), true);
            }
        }
        for (k, active) in all {
            let vc = self.vcs.get(&k);
            let (n, id) = vc.map_or((0, ""), |v| (v.sas.len(), &v.id));
            putln!(o, "{:<24} {:<24} {}      {n:<4} {id:<24}", k.0.to_string(), k.1.to_string(), if active { 'n' } else { ' ' });
            j.push(json!({ "src": k.0.to_string(), "dst": k.1.to_string(), "notifierActive": active, "sas": n, "identity": id }));
        }
        (o, j.into())
    }
}
