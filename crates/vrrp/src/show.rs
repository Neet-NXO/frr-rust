//! `show vrrp`, laid out as in FRR.

use crate::engine::{Engine, State, Virtual};
use crate::packet::virtual_mac;
use proto_rt::putln;
use serde_json::{json, Value};

fn mac(v6: bool, vrid: u8) -> String {
    let m: Vec<String> = virtual_mac(v6, vrid).iter().map(|b| format!("{b:02x}")).collect();
    m.join(":")
}

fn yes(b: bool) -> &'static str {
    if b { "Yes" } else { "No" }
}

fn table(rows: &[Vec<String>], rule: bool) -> String {
    let n = rows.first().map_or(0, |r| r.len());
    let width: Vec<usize> = (0..n).map(|i| rows.iter().map(|r| r[i].len()).max().unwrap_or(0)).collect();
    let mut o = String::from("\n");
    for (i, r) in rows.iter().enumerate() {
        let cells: Vec<String> = r.iter().zip(&width).map(|(c, w)| format!(" {c:<w$}  ")).collect();
        putln!(o, "{} ", cells.concat());
        if rule && i == 0 {
            putln!(o, " {}", "-".repeat(width.iter().map(|w| w + 3).sum::<usize>()));
        }
    }
    o + "\n"
}

impl Engine {
    fn chosen(&self, ifname: Option<&str>, vrid: Option<u8>) -> impl Iterator<Item = (&str, u8, &Virtual)> {
        let f = move |k: &(String, u8)| ifname.is_none_or(|i| i == k.0) && vrid.is_none_or(|v| v == k.1);
        let v: Vec<_> = self.groups.iter().filter(|(k, _)| f(k)).map(|(k, g)| (k.0.as_str(), k.1, g)).collect();
        v.into_iter()
    }

    pub fn show(&self, ifname: Option<&str>, vrid: Option<u8>) -> String {
        self.chosen(ifname, vrid).map(|(name, vrid, g)| text(name, vrid, g)).collect()
    }

    pub fn show_json(&self, ifname: Option<&str>, vrid: Option<u8>) -> Value {
        self.chosen(ifname, vrid).map(|(name, vrid, g)| value(name, vrid, g)).collect()
    }

    pub fn show_summary(&self, ifname: Option<&str>, vrid: Option<u8>) -> String {
        let head = ["Interface", "VRID", "Priority", "IPv4", "IPv6", "State (v4)", "State (v6)"];
        let mut rows = vec![head.map(String::from).to_vec()];
        for (name, vrid, g) in self.chosen(ifname, vrid) {
            let [a, b] = &g.routers;
            let state = |s| if s == State::Master { "Master" } else { "Backup" };
            rows.push(vec![
                name.into(),
                vrid.to_string(),
                g.conf.priority.to_string(),
                a.addrs.len().to_string(),
                b.addrs.len().to_string(),
                state(a.state).into(),
                state(b.state).into(),
            ]);
        }
        table(&rows, true)
    }
}

fn text(name: &str, vrid: u8, g: &Virtual) -> String {
    let mut rows: Vec<Vec<String>> = vec![];
    // A row, or one for each family.
    macro_rules! row {
        ($k:expr, $v:expr) => { rows.push(vec![$k.to_string(), $v]) };
    }
    macro_rules! both {
        ($k:expr, $after:expr, $f:expr) => { for i in 0..2 { row!(format!("{} ({}){}", $k, ["v4", "v6"][i], $after), $f(i)) } };
    }
    let c = &g.conf;
    let r = &g.routers;
    row!("Virtual Router ID", vrid.to_string());
    row!("Protocol Version", c.version.to_string());
    row!("Autoconfigured", yes(g.auto).into());
    row!("Shutdown", yes(c.shutdown).into());
    row!("Interface", name.into());
    let times = [g.times(false), g.times(true)];
    both!("VRRP interface", "", (|i: usize| r[i].shared.as_ref().map_or("None".into(), |s| s.1.clone())));
    both!("Primary IP", "", (|i: usize| r[i].src.map_or(["", "::"][i].into(), |a| a.to_string())));
    both!("Virtual MAC", "", (|i: usize| mac(i == 1, vrid)));
    both!("Status", "", (|i: usize| r[i].state.name().into()));
    row!("Priority", c.priority.to_string());
    both!("Effective Priority", "", (|_: usize| c.priority.to_string()));
    row!("Preempt Mode", yes(c.preempt).into());
    row!("Accept Mode", "Yes".into());
    row!("Checksum with IPv4 Pseudoheader", yes(c.pseudo).into());
    row!("Advertisement Interval", format!("{} ms", c.interval as u32 * 10));
    both!("Master Advertisement Interval", " Rx", (|i: usize| format!("{} ms (stale)", r[i].master_interval as u32 * 10)));
    both!("Advertisements Tx", "", (|i: usize| r[i].stats.sent.to_string()));
    both!("Advertisements Rx", "", (|i: usize| r[i].stats.received.to_string()));
    row!("Gratuitous ARP Tx (v4)", r[0].stats.announced.to_string());
    row!("Neigh. Adverts Tx (v6)", r[1].stats.announced.to_string());
    both!("State transitions", "", (|i: usize| r[i].stats.transitions.to_string()));
    both!("Skew Time", "", (|i: usize| format!("{} ms", times[i].0 * 10)));
    both!("Master Down Interval", "", (|i: usize| format!("{} ms", times[i].1 * 10)));
    for (i, k) in ["IPv4 Addresses", "IPv6 Addresses"].iter().enumerate() {
        row!(k, r[i].addrs.len().to_string());
        r[i].addrs.iter().for_each(|a| row!(&".".repeat(34), a.to_string()));
    }
    table(&rows, false)
}

fn value(name: &str, vrid: u8, g: &Virtual) -> Value {
    let c = &g.conf;
    let family = |i: usize| {
        let r = &g.routers[i];
        let (skew, down) = g.times(i == 1);
        json!({
            "interface": r.shared.as_ref().map_or("", |s| &s.1),
            "vmac": mac(i == 1, vrid),
            "primaryAddress": r.src.map_or(["", "::"][i].into(), |a| a.to_string()),
            "status": r.state.name(),
            "effectivePriority": c.priority,
            "masterAdverInterval": r.master_interval as u32 * 10,
            "skewTime": skew * 10,
            "masterDownInterval": down * 10,
            "stats": {
                "adverTx": r.stats.sent,
                "adverRx": r.stats.received,
                (["garpTx", "neighborAdverTx"][i]): r.stats.announced,
                "transitions": r.stats.transitions,
            },
            "addresses": r.addrs,
        })
    };
    json!({
        "vrid": vrid,
        "version": c.version,
        "autoconfigured": g.auto,
        "shutdown": c.shutdown,
        "preemptMode": c.preempt,
        "acceptMode": true,
        "checksumWithIpv4Pseudoheader": c.pseudo,
        "interface": name,
        "advertisementInterval": c.interval as u32 * 10,
        "priority": c.priority,
        "v4": family(0),
        "v6": family(1),
    })
}
