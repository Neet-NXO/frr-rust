//! Labels: the kernel's limits and leftovers, and static label switched paths.

use super::*;

const LABELS: &str = "/proc/sys/net/mpls/platform_labels";
const STATIC: Owner = (Proto::Static, false);

/// Make the kernel's label table big enough for `label`.
pub(super) fn make_room(label: u32) -> Result<(), String> {
    let have = std::fs::read_to_string(LABELS).map_err(|e| format!("{LABELS}: {e}"))?;
    if have.trim().parse().unwrap_or(0u32) > label {
        return Ok(());
    }
    let n = (label + 1).next_power_of_two().clamp(1024, 1 << 20);
    std::fs::write(LABELS, n.to_string()).map_err(|e| format!("{LABELS}: {e}"))
}

pub fn load_module(name: &str) {
    let _ = std::process::Command::new("modprobe").arg("-q").arg(name).stdin(std::process::Stdio::null()).status();
}

impl Server {
    pub(super) fn mpls_ready(&mut self) -> bool {
        let there = || std::path::Path::new(LABELS).exists();
        if !there() && !self.no_mpls {
            load_module("mpls_router");
            load_module("mpls_iptunnel");
            if !there() {
                crate::log!("MPLS: the kernel has no support for it (module mpls_router), so labels are ignored");
            }
        }
        self.no_mpls = !there();
        // Linux 4.1 and 4.2 forward by label, but routes cannot add any.
        !self.no_mpls && self.rib.caps().encap
    }

    pub(super) fn set_labels(&mut self, proto: Proto, labels: Vec<(u32, Option<LabelAction>)>) {
        let max = labels.iter().filter(|l| l.1.is_some()).map(|l| l.0).max();
        if let Some(m) = max.filter(|m| self.label_room <= *m) {
            let room = if self.mpls_ready() { make_room(m) } else { Err("the kernel has no MPLS support".into()) };
            match room {
                Ok(()) => self.label_room = m + 1,
                Err(e) => {
                    if !self.no_mpls {
                        crate::log!("MPLS: {e}");
                    }
                    for (label, _) in labels.iter().filter(|l| l.1.is_some()) {
                        self.tell(proto, RibEvent::LabelFailed { label: *label, error: e.clone() });
                    }
                    // Only removals make sense then.
                    for (l, _) in labels.into_iter().filter(|l| l.1.is_none()) {
                        self.rib.set_label(proto, l, None);
                    }
                    return;
                }
            }
        }
        for (l, a) in labels {
            self.rib.set_label(proto, l, a);
        }
    }

    pub(super) fn report_labels(&mut self) {
        for (label, errno) in std::mem::take(&mut self.rib.label_errors) {
            let error = io::Error::from_raw_os_error(errno).to_string();
            crate::log!("label {label}: {error}");
            for c in self.clients.values_mut() {
                if self.rib.label_owners(label).contains(&c.proto) {
                    (c.sink)(RibEvent::LabelFailed { label, error: error.clone() });
                }
            }
        }
    }

    /// Remove labels from the kernel that nobody has asked for, such as those
    /// of a previous run.
    pub(super) fn sweep_labels(&mut self, all: bool) {
        let mut have = vec![];
        let r = self.ctl.dump(libc::RTM_GETROUTE, &[nl::AF_MPLS, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], |_| {}, |m| {
            have.extend(net::parse_label_route(m.body));
        });
        if r.is_err() {
            return; // No MPLS in this kernel.
        }
        for (l, proto) in have {
            if rib::is_our_rtprot(proto) && (all || !self.rib.has_label(l)) {
                let _ = self.ctl.request(libc::RTM_DELROUTE, 0, &nl::label_msg(0), |m| m.attr(libc::RTA_DST, &nl::label_bytes(&[l])));
            }
        }
    }

    /// `mpls lsp IN GATEWAY OUT`
    pub(super) fn configure_lsp(&mut self, on: bool, w: &[&str]) -> Result<(), CmdError> {
        let label = |s: &str| s.parse::<u32>().ok().filter(|l| Labels::DYNAMIC.contains(l)).ok_or(format!("invalid label '{s}'"));
        let input = label(w[0])?;
        let gw: Option<IpAddr> = w.get(1).map(|g| g.parse().map_err(|_| format!("invalid address '{g}'"))).transpose()?;
        if on {
            let (Some(gw), Some(out)) = (gw, w.get(2)) else { return Err("expected: mpls lsp LABEL GATEWAY (LABEL|explicit-null|implicit-null)".into()) };
            let out = match *out {
                "implicit-null" => Labels::IMPLICIT_NULL,
                "explicit-null" => if gw.is_ipv4() { 0 } else { 2 },
                l => label(l)?,
            };
            if self.conf.bindings.values().any(|b| *b == input) || !self.pool.reserve(STATIC, input, 1) {
                return Err(format!("label {input} is in use").into());
            }
            self.conf.lsps.insert((input, gw), out);
        } else {
            let n = self.conf.lsps.len();
            self.conf.lsps.retain(|k, _| !(k.0 == input && gw.is_none_or(|g| g == k.1)));
            if n == self.conf.lsps.len() {
                return Err(CmdError::Absent("no such LSP"));
            }
        }
        if !self.conf.lsps.keys().any(|k| k.0 == input) {
            self.pool.release(Proto::Static, input, 1);
        }
        self.net_dirty = true;
        Ok(())
    }

    /// Static labels are an agreement with a neighbor. Without its link there is no other
    /// way to it: whoever is there would not know the label.
    pub(super) fn sync_lsps(&mut self) {
        let mut new: BTreeMap<u32, Vec<NextHop>> = BTreeMap::new();
        for ((input, gw), out) in &self.conf.lsps {
            let near = self.net.links.values().filter(|l| l.usable() && self.net.vrf_of(l) == 0)
                .find(|l| self.net.addrs(l.index).iter().any(|a| a.connected().is_some_and(|p| p.contains(*gw))));
            let paths = new.entry(*input).or_default();
            if let Some(l) = near {
                let n = NextHop { ifindex: l.index, ..NextHop::gateway(*gw) };
                paths.push(n.with_encap(Encap::Mpls(Labels::new(&[*out]).expect("checked"))));
            }
        }
        let mut changes: Vec<(u32, Option<LabelAction>)> = self.lsps.keys().filter(|l| !new.contains_key(l)).map(|l| (*l, None)).collect();
        for (l, paths) in new.iter().filter(|(l, p)| self.lsps.get(l) != Some(p)) {
            changes.push((*l, (!paths.is_empty()).then(|| LabelAction::Forward(NextHopGroup::new(paths.clone(), true)))));
        }
        self.lsps = new;
        if !changes.is_empty() {
            self.set_labels(Proto::Static, changes);
        }
    }

    pub(super) fn show_mpls(&self) -> String {
        let mut s = format!("{:<10}{:<10}{:<10}Next hop\n", "Label", "Protocol", "Status");
        for (l, p, on, to) in self.rib.show_labels(&|i| self.net.name(i)) {
            s += &format!("{l:<10}{:<10}{:<10}{to}\n", p.name(), if on { "installed" } else { "" });
        }
        s
    }
}
