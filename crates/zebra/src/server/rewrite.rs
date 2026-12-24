//! Policy routing that the kernel's rules cannot do alone: matching the ECN bits, and
//! changing packets. A filter looks at packets as they arrive and marks those that belong
//! to such a rule; the kernel's rule then goes by the mark, and another filter changes the
//! packets once it is known where they go. Hence it is still the address that the packet
//! came with that decides about the way.

use super::pbr::{FIRST_MARK, MARK_MASK};
use super::*;
use std::fmt::Write;

/// After those for EVPN (-150) and Flowspec (-450). Before the kernel looks for the way.
const PRIORITY: i32 = -140;

impl PbrRule {
    /// Is it more than the kernel's rules can express?
    pub fn needs_filter(&self) -> bool {
        self.ecn.is_some() || self.rewrite != Rewrite::default()
    }

    pub fn fits(&self, v6: bool) -> bool {
        let p = self.src.iter().chain(&self.dst).map(|p| p.is_ipv6());
        p.chain(self.rewrite.src.iter().chain(&self.rewrite.dst).map(|a| a.is_ipv6())).all(|f| f == v6)
    }

    fn matches(&self, v6: bool) -> String {
        let ip = if v6 { "ip6" } else { "ip" };
        let mut s = format!("meta nfproto {}", if v6 { "ipv6" } else { "ipv4" });
        let ports = "meta l4proto { 6, 17, 33, 132, 136 } th";
        let mut add = |t: Option<String>| s.extend(t.into_iter().map(|t| format!(" {t}")));
        add(self.src.filter(|p| !p.is_default()).map(|p| format!("{ip} saddr {p}")));
        add(self.dst.filter(|p| !p.is_default()).map(|p| format!("{ip} daddr {p}")));
        add(self.proto.map(|p| format!("meta l4proto {p}")));
        add(self.sport.map(|p| format!("{ports} sport {p}")));
        add(self.dport.map(|p| format!("{ports} dport {p}")));
        add(self.dscp.map(|d| format!("{ip} dscp {d}")));
        add(self.ecn.map(|e| format!("{ip} ecn {e}")));
        add(self.mark.map(|m| format!("meta mark {m}")));
        s
    }
}

impl Rewrite {
    fn statements(&self, v6: bool) -> Vec<String> {
        let ip = if v6 { "ip6" } else { "ip" };
        let mut v = vec![];
        v.extend(self.src.map(|a| format!("{ip} saddr set {a}")));
        v.extend(self.dst.map(|a| format!("{ip} daddr set {a}")));
        for (what, p) in [("sport", self.sport), ("dport", self.dport)] {
            // Other protocols have no ports, or a checksum that this does not know.
            v.extend(p.into_iter().flat_map(|p| ["tcp", "udp"].map(|l4| format!("{l4} {what} set {p}"))));
        }
        v.extend(self.dscp.map(|d| format!("{ip} dscp set {d}")));
        v.extend(self.ecn.map(|e| format!("{ip} ecn set {e}")));
        v
    }
}

impl Server {
    /// The filters for all interfaces with a policy. `usable`: whether a rule has a way for
    /// this family; packets fall through to the next one if it has not.
    pub(super) fn pbr_filters(&self) -> String {
        let marks = &self.pbr.sequence_marks;
        if marks.is_empty() {
            return String::new();
        }
        let (mut chains, mut entry, mut out) = (String::new(), String::new(), String::new());
        let good = |n: &str| !n.contains(['"', '\\', '*']);
        for (n, (ifname, map)) in self.conf.ifs.iter().filter_map(|(n, c)| Some((n, c.pbr_policy.as_ref()?))).enumerate() {
            let rules: Vec<_> = self.conf.pbr_maps.range((map.clone(), 0)..).take_while(|m| m.0 .0 == *map).collect();
            let Some(last) = rules.iter().rposition(|r| marks.contains_key(r.0)).filter(|_| good(ifname)) else { continue };
            // The marks of Flowspec go first, as the rules for them do.
            let _ = writeln!(chains, " chain in_{n} {{\n  meta mark and 0xff0000 == {FIRST_MARK:#x} return");
            for (k, m) in &rules[..=last] {
                for v6 in [false, true].into_iter().filter(|v6| m.fits(*v6) && self.pbr_usable(k, m, *v6)) {
                    let then = match marks.get(*k) {
                        Some(mark) => format!("meta mark set meta mark and {:#x} or {mark:#x} accept", !MARK_MASK),
                        None => "return".into(),
                    };
                    let _ = writeln!(chains, "  {} {then}", m.matches(v6));
                    if let Some(mark) = marks.get(*k) {
                        for s in m.rewrite.statements(v6) {
                            let family = if v6 { "ipv6" } else { "ipv4" };
                            let _ = writeln!(out, "  iifname \"{ifname}\" meta nfproto {family} meta mark and {MARK_MASK:#x} == {mark:#x} {s}");
                        }
                    }
                }
            }
            chains.push_str(" }\n");
            let _ = writeln!(entry, "  iifname \"{ifname}\" jump in_{n}");
        }
        if entry.is_empty() {
            return String::new();
        }
        format!("table inet frr_pbr {{\n{chains} chain in {{\n  type filter hook prerouting priority {PRIORITY};\n{entry} }}\n chain out {{\n  type filter hook forward priority 0;\n{out} }}\n}}\n")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text() {
        let m = PbrRule {
            src: Some("10.0.0.0/8".parse().unwrap()), dport: Some(80), ecn: Some(3),
            rewrite: Rewrite { dst: Some("192.0.2.1".parse().unwrap()), dport: Some(8080), dscp: Some(46), ..Default::default() },
            ..Default::default()
        };
        assert!(m.needs_filter() && m.fits(false) && !m.fits(true));
        assert_eq!(m.matches(false), "meta nfproto ipv4 ip saddr 10.0.0.0/8 meta l4proto { 6, 17, 33, 132, 136 } th dport 80 ip ecn 3");
        assert_eq!(m.rewrite.statements(false), ["ip daddr set 192.0.2.1", "tcp dport set 8080", "udp dport set 8080", "ip dscp set 46"]);
        assert!(!PbrRule { dscp: Some(1), ..Default::default() }.needs_filter());
    }
}
