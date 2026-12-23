//! Flowspec rules as packet filters. Redirected packets get a mark, by which a
//! routing rule sends them to another table.

use super::pbr::{Redirect, MARK_MASK};
use super::*;
use std::fmt::Write;

/// Before connection tracking puts fragments together.
const PRIORITY: i32 = -450;

fn set<T: PartialEq + std::fmt::Display>(r: &[(T, T)]) -> String {
    let v: Vec<String> = r.iter().map(|(a, b)| if a == b { a.to_string() } else { format!("{a}-{b}") }).collect();
    format!("{{ {} }}", v.join(", "))
}

/// Ranges sorted and merged; nft does not accept overlapping ones. Values above `max` go.
fn tidy<T: Copy + Into<u32>>(r: &[(T, T)], max: u32) -> Vec<(u32, u32)> {
    let mut v: Vec<(u32, u32)> = r.iter().map(|(a, b)| ((*a).into(), (*b).into())).filter(|(a, b)| a <= b && *a <= max).map(|(a, b)| (a, b.min(max))).collect();
    v.sort_unstable();
    let mut out: Vec<(u32, u32)> = vec![];
    for (a, b) in v {
        match out.last_mut() {
            Some(l) if a <= l.1 + 1 => l.1 = l.1.max(b),
            _ => out.push((a, b)),
        }
    }
    out
}

/// The alternatives for one condition; the packet matches if one of them does.
/// None at all: nothing can match.
fn alternatives(m: &FlowMatch, v6: bool) -> Vec<String> {
    let ip = if v6 { "ip6" } else { "ip" };
    const PORTS: &str = "meta l4proto { 6, 17, 33, 132, 136 }";
    let one = |field: &str, r: &Ranges, max: u32| {
        let r = tidy(r, max);
        if r.is_empty() { vec![] } else { vec![format!("{field} {}", set(&r))] }
    };
    let bits = |what: &str, mask: &Ipv6Addr, value: &Ipv6Addr| if v6 { vec![format!("ip6 {what} & {mask} == {value}")] } else { vec![] };
    let prefix = |what: &str, p: &Prefix| match p {
        p if p.is_ipv6() != v6 => vec![],
        p if p.is_default() => vec![String::new()],
        p => vec![format!("{ip} {what} {p}")],
    };
    match m {
        FlowMatch::Destination(p) => prefix("daddr", p),
        FlowMatch::Source(p) => prefix("saddr", p),
        FlowMatch::DestinationBits { mask, value } => bits("daddr", mask, value),
        FlowMatch::SourceBits { mask, value } => bits("saddr", mask, value),
        FlowMatch::FlowLabel(r) => match tidy(r, 0xfffff) {
            r if r.is_empty() || !v6 => vec![],
            r => vec![format!("ip6 flowlabel {}", set(&r))],
        },
        FlowMatch::Protocol(r) => one("meta l4proto", r, 255),
        FlowMatch::DestinationPort(r) => one(&format!("{PORTS} th dport"), r, u16::MAX as u32),
        FlowMatch::SourcePort(r) => one(&format!("{PORTS} th sport"), r, u16::MAX as u32),
        FlowMatch::Port(r) => {
            let r = tidy(r, u16::MAX as u32);
            if r.is_empty() {
                return vec![];
            }
            // The second must not match again what the first did.
            vec![format!("{PORTS} th dport {}", set(&r)), format!("{PORTS} th sport {} th dport != {}", set(&r), set(&r))]
        }
        FlowMatch::IcmpType(r) => one(if v6 { "meta l4proto 58 icmpv6 type" } else { "ip protocol 1 icmp type" }, r, 255),
        FlowMatch::IcmpCode(r) => one(if v6 { "meta l4proto 58 icmpv6 code" } else { "ip protocol 1 icmp code" }, r, 255),
        FlowMatch::TcpFlags(f) => {
            let all: Ranges = (0..=255u16).filter(|v| f.iter().any(|(mask, value)| *v as u8 & mask == *value)).map(|v| (v, v)).collect();
            // As a number at its place in the header, for want of ranges of flags.
            one("meta l4proto 6 @th,104,8", &all, 255)
        }
        FlowMatch::Length(r) => one("meta length", r, u16::MAX as u32),
        FlowMatch::Dscp(r) => one(&format!("{ip} dscp"), r, 63),
        FlowMatch::Fragment(k) => {
            let one = |k: &FragmentKind| Some(match (v6, k) {
                (false, FragmentKind::DontFragment) => "ip frag-off & 0x4000 != 0",
                (false, FragmentKind::IsFragment) => "ip frag-off & 0x1fff != 0",
                (false, FragmentKind::First) => "ip frag-off & 0x3fff == 0x2000",
                (false, FragmentKind::Last) => "ip frag-off & 0x1fff != 0 ip frag-off & 0x2000 == 0",
                (false, FragmentKind::NotFragment) => "ip frag-off & 0x3fff == 0",
                (true, FragmentKind::DontFragment) => return None,
                (true, FragmentKind::IsFragment) => "frag frag-off != 0",
                (true, FragmentKind::First) => "frag frag-off 0 frag more-fragments 1",
                (true, FragmentKind::Last) => "frag frag-off != 0 frag more-fragments 0",
                (true, FragmentKind::NotFragment) => "exthdr frag missing",
            }.to_string());
            k.iter().filter_map(one).collect()
        }
    }
}

/// The filter lines for `rules`; `name` makes the names of its chains unique.
fn chains(name: &str, vrf: u32, rules: &[FlowRule], marks: &BTreeMap<Redirect, u32>) -> String {
    let (mut acts, mut list) = (String::new(), String::new());
    for (n, r) in rules.iter().enumerate() {
        let mut alt = vec![format!("meta nfproto {}", if r.ipv6 { "ipv6" } else { "ipv4" })];
        if !r.interfaces.is_empty() {
            // Names come from the configuration; none with these can exist.
            let ok = |n: &&String| !n.is_empty() && n.len() < 16 && !n.contains(['"', '\\', '*', '\n']);
            let names: Vec<String> = r.interfaces.iter().filter(ok).map(|n| format!("\"{n}\"")).collect();
            if names.is_empty() {
                continue;
            }
            alt[0] += &format!(" iifname {{ {} }}", names.join(", "));
        }
        for m in &r.matches {
            let a = alternatives(m, r.ipv6);
            alt = alt.iter().flat_map(|x| a.iter().map(move |y| format!("{x} {y}"))).collect();
        }
        if alt.is_empty() {
            continue;
        }
        let a = &r.actions;
        let _ = writeln!(acts, " chain {name}_{n} {{\n  counter");
        for (rate, unit, burst) in [(a.rate_bytes, "bytes/second", " bytes"), (a.rate_packets, "/second", " packets")] {
            match rate {
                Some(0) => acts.push_str("  drop\n"),
                Some(v) => {
                    // A tenth of a second, but at least some full packets.
                    let b = (v / 10).max(if unit.starts_with('b') { 15_000 } else { 10 }).min(u32::MAX as u64 / 2);
                    let space = if unit.starts_with('b') { " " } else { "" };
                    let _ = writeln!(acts, "  limit rate over {v}{space}{unit} burst {b}{burst} drop");
                }
                None => {}
            }
        }
        if let Some(d) = a.set_dscp {
            let _ = writeln!(acts, "  {} dscp set {}", if r.ipv6 { "ip6" } else { "ip" }, d & 63);
        }
        for to in redirects_of(vrf, a) {
            if let Some(m) = marks.get(&to) {
                let _ = writeln!(acts, "  meta mark set meta mark and {:#x} or {m:#x}", !MARK_MASK);
            }
        }
        let _ = writeln!(acts, "  {}\n }}", if a.continue_ { "return" } else { "accept" });
        for m in alt {
            let _ = writeln!(list, "  {m} jump {name}_{n}");
        }
    }
    format!("{acts} chain {name} {{\n{list} }}\n")
}

fn redirects_of(vrf: u32, a: &FlowActions) -> Vec<Redirect> {
    let to = a.redirect_to.map(|ip| Redirect::To(a.redirect_vrf.map_or(vrf, |v| v.0), ip));
    to.or(a.redirect_vrf.map(|v| Redirect::Vrf(v.0))).into_iter().collect()
}

impl Server {
    /// All places that Flowspec rules send packets to.
    pub(super) fn redirects(&self) -> BTreeSet<Redirect> {
        self.own.flows.iter().flat_map(|(vrf, rules)| rules.iter().flat_map(|r| redirects_of(*vrf, &r.actions))).collect()
    }

    pub(super) fn flow_filters(&self) -> String {
        if self.own.flows.iter().next().is_none() {
            return String::new();
        }
        let (mut all, mut entry) = (String::new(), String::new());
        let quote = |v: Vec<&String>| v.iter().map(|n| format!("\"{n}\"")).collect::<Vec<_>>().join(", ");
        for (vrf, rules) in self.own.flows.iter() {
            // Packets in a VRF pass a second time, coming from the VRF device.
            let names: Vec<&String> = self.net.links.values().filter(|l| match vrf {
                0 => self.net.vrf_of(l) != 0 || l.loopback(),
                v => !l.is_vrf() && self.net.vrf_of(l) == *v,
            }).map(|l| &l.name).collect();
            if *vrf != 0 && names.is_empty() {
                continue;
            }
            let name = format!("vrf_{vrf}");
            all += &chains(&name, *vrf, rules, &self.pbr.marks);
            match vrf {
                0 if names.is_empty() => drop(writeln!(entry, "  jump {name}")),
                v => drop(writeln!(entry, "  iifname {}{{ {} }} jump {name}", if *v == 0 { "!= " } else { "" }, quote(names))),
            }
        }
        format!("table inet frr_flowspec {{\n{all} chain in {{\n  type filter hook prerouting priority {PRIORITY};\n{entry} }}\n}}\n")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges() {
        assert_eq!(tidy::<u16>(&[(10, 20), (5, 9), (15, 30), (40, 40), (300, 400)], 255), [(5, 30), (40, 40)]);
        assert!(tidy::<u16>(&[(9, 5)], 255).is_empty());
    }

    #[test]
    fn rule_text() {
        let r = FlowRule {
            ipv6: false,
            matches: vec![FlowMatch::Destination("10.0.0.0/8".parse().unwrap()), FlowMatch::Port(vec![(80, 80)]), FlowMatch::TcpFlags(vec![(2, 2)])],
            actions: FlowActions { rate_bytes: Some(0), ..Default::default() },
            interfaces: vec!["eth0".into(), "a\"b".into()],
        };
        let t = chains("x", 0, std::slice::from_ref(&r), &BTreeMap::new());
        assert!(t.contains("  drop\n") && t.contains("iifname { \"eth0\" } ip daddr") && t.contains("ip daddr 10.0.0.0/8 meta l4proto { 6, 17, 33, 132, 136 } th dport { 80 } meta l4proto 6 @th,104,8 { 2-3, 6-7,"), "{t}");
        assert_eq!(t.matches("jump x_0").count(), 2);
        let r6 = FlowRule { ipv6: true, matches: vec![FlowMatch::DestinationBits { mask: "0:ff::".parse().unwrap(), value: "0:12::".parse().unwrap() }, FlowMatch::FlowLabel(vec![(3, 5), (6, 0xffffff)])], ..r.clone() };
        assert!(chains("x", 0, &[r6], &BTreeMap::new()).contains("ip6 daddr & 0:ff:: == 0:12:: ip6 flowlabel { 3-1048575 }"));
        // An impossible condition: no rule rather than one that matches everything.
        let r = FlowRule { matches: vec![FlowMatch::Length(vec![])], ..r };
        assert!(!chains("x", 0, &[r], &BTreeMap::new()).contains("jump"));
    }
}
