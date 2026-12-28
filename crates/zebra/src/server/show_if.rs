//! `show interface ...`

use super::show_more::{on, Answer};
use super::*;
use std::fmt::Write;

/// The hardware types (ARPHRD_...) that are found on routers.
fn hardware(t: u16) -> &'static str {
    match t {
        libc::ARPHRD_ETHER => "Ethernet",
        libc::ARPHRD_LOOPBACK => "Loopback",
        libc::ARPHRD_IPGRE => "GRE over IP",
        823 => "GRE over IPv6",
        libc::ARPHRD_TUNNEL => "IPIP Tunnel",
        libc::ARPHRD_TUNNEL6 => "IPIP6 Tunnel",
        libc::ARPHRD_SIT => "IPv6-in-IPv4 SIT",
        libc::ARPHRD_PPP => "PPP",
        libc::ARPHRD_INFINIBAND => "InfiniBand",
        libc::ARPHRD_PIMREG => "PIMSM registration",
        libc::ARPHRD_IEEE80211 => "IEEE 802.11",
        _ => "Unknown",
    }
}

/// The names that FRR has for kinds of interfaces.
fn kind(k: &str) -> &str {
    match k {
        "" => "Other",
        "bridge" => "Bridge",
        "vlan" => "Vlan",
        "vxlan" => "Vxlan",
        "vrf" => "VRF",
        "veth" => "VETH",
        "gre" => "GRE",
        "ip6gre" => "IP6GRE",
        "gretap" => "GRETAP",
        "ip6gretap" => "IP6GRETAP",
        k => k,
    }
}

fn port_of(k: &str) -> &str {
    match k {
        "" => "None",
        "bridge" => "Bridge",
        "vrf" => "Vrf",
        "bond" => "Bond",
        k => k,
    }
}

fn flags(f: u32) -> String {
    const NAMES: [(i32, &str); 14] = [
        (libc::IFF_UP, "UP"), (libc::IFF_LOWER_UP, "LOWER_UP"), (libc::IFF_BROADCAST, "BROADCAST"), (libc::IFF_DEBUG, "DEBUG"),
        (libc::IFF_LOOPBACK, "LOOPBACK"), (libc::IFF_POINTOPOINT, "POINTOPOINT"), (libc::IFF_NOTRAILERS, "NOTRAILERS"),
        (libc::IFF_RUNNING, "RUNNING"), (libc::IFF_NOARP, "NOARP"), (libc::IFF_PROMISC, "PROMISC"), (libc::IFF_ALLMULTI, "ALLMULTI"),
        (libc::IFF_MULTICAST, "MULTICAST"), (libc::IFF_DYNAMIC, "DYNAMIC"), (libc::IFF_DORMANT, "DORMANT"),
    ];
    let v: Vec<&str> = NAMES.iter().filter(|n| f & n.0 as u32 != 0).map(|n| n.1).collect();
    format!("<{}>", v.join(","))
}

fn configured(o: Option<bool>) -> &'static str {
    match o {
        None => "Not specified by CLI",
        Some(true) => "Enabled by CLI",
        Some(false) => "Disabled by CLI",
    }
}

fn updown(up: bool) -> &'static str {
    if up { "up" } else { "down" }
}

fn preference(c: &RaConf) -> &'static str {
    match c.preference {
        Some(Preference::High) => "high",
        Some(Preference::Low) => "low",
        _ => "medium",
    }
}

impl Server {
    fn links_in(&self, vrf: Option<&str>) -> Result<Vec<&Link>, CmdError> {
        // All of them unless asked, as interfaces have names of their own.
        let v = self.vrfs(vrf.or(Some("all")))?;
        Ok(self.net.links.values().filter(|l| v.iter().any(|v| v.id.0 == self.net.vrf_of(l))).collect())
    }

    pub(super) fn show_descriptions(&self, vrf: Option<&str>, json: bool) -> Result<Answer, CmdError> {
        let l = self.links_in(vrf)?;
        if json {
            return Ok(Answer::Json(Json::from_iter(l.iter().map(|l| {
                (l.name.clone(), json!({ "status": updown(l.up()), "protocol": updown(l.usable()), "vrfName": self.net.vrf_name(self.net.vrf_of(l)), "description": self.description(l) }))
            }))));
        }
        let mut s = format!("{:<16}{:<8}{:<10}{:<16}Description\n", "Interface", "Status", "Protocol", "VRF");
        for l in l {
            let _ = writeln!(s, "{:<16}{:<8}{:<10}{:<16}{}", l.name, updown(l.up()), updown(l.usable()), self.net.vrf_name(self.net.vrf_of(l)), self.description(l));
        }
        Ok(Answer::Text(s))
    }

    /// IPv4 first, and link-local ones at the end: the kernel adds those whenever it likes.
    fn addresses_of(&self, l: &Link) -> Vec<&Addr> {
        let mut v: Vec<&Addr> = self.net.addrs(l.index).iter().collect();
        v.sort_by_key(|a| (a.cidr.addr.is_ipv6(), a.cidr.is_link_local6()));
        v
    }

    /// `brief`: link-local addresses only where there is no other IPv6 address, except as JSON.
    pub(super) fn show_addresses(&self, vrf: Option<&str>, json: bool) -> Result<Answer, CmdError> {
        let mut s = format!("{:<16}{:<8}{:<16}Addresses\n", "Interface", "Status", "VRF");
        let mut all = serde_json::Map::new();
        for l in self.links_in(vrf)? {
            let a = self.addresses_of(l);
            let global = a.iter().any(|a| a.cidr.addr.is_ipv6() && !a.cidr.is_link_local6());
            let shown: Vec<String> = a.iter().filter(|a| json || !global || !a.cidr.is_link_local6()).map(|a| a.cidr.to_string()).collect();
            let (st, vrf) = (updown(l.usable()), self.net.vrf_name(self.net.vrf_of(l)));
            let _ = writeln!(s, "{:<16}{st:<8}{vrf:<16}{}", l.name, shown.join(" "));
            if json {
                all.insert(l.name.clone(), json!({ "status": st, "vrfName": vrf, "addresses": shown }));
            }
        }
        Ok(if json { Answer::Json(all.into()) } else { Answer::Text(s) })
    }

    pub(super) fn show_interfaces(&mut self, vrf: Option<&str>, only: Option<&str>, json: bool) -> Result<Answer, CmdError> {
        let details = net::link_details(&mut self.ctl).map_err(|e| e.to_string())?;
        let links: Vec<&Link> = self.links_in(vrf)?.into_iter().filter(|l| only.is_none_or(|o| o == l.name)).collect();
        if let (Some(n), true) = (only, links.is_empty()) {
            return Err(format!("no interface {n}{}", vrf.map_or(String::new(), |v| format!(" in VRF {v}"))).into());
        }
        let none = net::LinkDetails::default();
        let d = |l: &Link| details.get(&l.index).unwrap_or(&none);
        if json {
            return Ok(Answer::Json(Json::from_iter(links.iter().map(|l| (l.name.clone(), self.json_interface(l, d(l)))))));
        }
        let mut s = String::new();
        links.iter().for_each(|l| self.write_interface(&mut s, l, d(l)));
        Ok(Answer::Text(s))
    }

    fn speed_of(&self, l: &Link) -> u32 {
        self.speeds.get(&l.index).copied().flatten().unwrap_or(0)
    }

    /// Who holds it down, as far as known.
    fn protodown_reasons(&self, l: &Link, d: &net::LinkDetails) -> Vec<String> {
        let ours = self.conf.protodown_bit.unwrap_or(PROTODOWN_BIT);
        let mut v: Vec<String> = self.own.protodown.owners(&l.index).into_iter().map(|p| p.name().to_string()).collect();
        let known = !v.is_empty();
        v.extend((0..32).filter(|b| d.protodown_reason >> b & 1 != 0 && (*b != ours as u32 || !known)).map(|b| format!("reason bit {b}")));
        v
    }

    fn write_interface(&self, s: &mut String, l: &Link, d: &net::LinkDetails) {
        let none = IfConf::default();
        let conf = self.conf.ifs.get(&l.name).unwrap_or(&none);
        let name = |i: u32| self.net.name(i);
        let _ = writeln!(s, "Interface {} is {}, line protocol is {}", l.name, updown(l.up()), updown(l.usable()));
        let f = self.flaps.get(&l.index).copied().unwrap_or_default();
        let last = |t: u64| if t == 0 { "(never)".into() } else { sys::local_time(t) };
        let _ = writeln!(s, "  Link ups:   {:5}    last: {}", f.ups, last(f.last_up));
        let _ = writeln!(s, "  Link downs: {:5}    last: {}", f.downs, last(f.last_down));
        let _ = writeln!(s, "  Total Carrier Changes: {}", d.carrier_changes);
        let _ = writeln!(s, "  vrf: {}", self.net.vrf_name(self.net.vrf_of(l)));
        let text = self.description(l);
        if !text.is_empty() {
            let _ = writeln!(s, "  Description: {text}");
        }
        if !l.alias.is_empty() && l.alias != text {
            let _ = writeln!(s, "  OS Description: {}", l.alias);
        }
        let _ = writeln!(s, "  index {} metric 0 mtu {} speed {} txqlen {}", l.index, l.mtu, self.speed_of(l), d.queue);
        let _ = writeln!(s, "  flags: {}", flags(l.flags));
        let _ = writeln!(s, "  MPLS {}, {}", if self.takes_labels(l) { "enabled" } else { "disabled" }, configured(conf.mpls));
        for (v, dir) in [(4, "ipv4"), (6, "ipv6")] {
            if sysctl_is(&format!("net/{dir}/conf/{}/ignore_routes_with_linkdown", l.name)) == Some(true) {
                let _ = writeln!(s, "  Ignore all v{v} routes with linkdown");
            }
        }
        for (v, dir) in [(4, "ipv4"), (6, "ipv6")] {
            if sysctl_is(&format!("net/{dir}/conf/{}/mc_forwarding", l.name)) == Some(true) {
                let _ = writeln!(s, "  v{v} Multicast forwarding is on");
            }
        }
        let _ = writeln!(s, "  Multicast config is {}", configured(conf.multicast));
        let _ = writeln!(s, "  Shutdown config is {}", configured(conf.up.map(|u| !u)));
        let _ = writeln!(s, "  Type: {}", hardware(d.hardware));
        if !l.mac.is_empty() {
            let _ = writeln!(s, "  HWaddr: {}", fmt_mac(&l.mac));
        }
        if let Some(b) = conf.bandwidth {
            let _ = writeln!(s, "  bandwidth {b} Mbps");
        }
        for a in self.addresses_of(l) {
            let origin = if conf.addrs.contains(&a.cidr) { "configured" } else if a.dynamic() { "dynamic" } else { "system" };
            let peer = a.peer.map_or(String::new(), |p| format!(" peer {p}"));
            let label = conf.addr_options.get(&a.cidr).and_then(|o| o.label.as_ref()).map_or(String::new(), |l| format!(" label {l}"));
            let more = if a.secondary() { " secondary" } else { "" };
            let _ = writeln!(s, "  {} {}{peer}{label}{more} ({origin})", if a.cidr.addr.is_ipv4() { "inet" } else { "inet6" }, a.cidr);
        }
        let _ = writeln!(s, "  Interface Type {}", kind(&l.kind));
        let _ = writeln!(s, "  Interface Slave Type {}", port_of(&d.port_of));
        match l.kind.as_str() {
            "bridge" => {
                let _ = writeln!(s, "  Bridge VLAN-aware: {}", if l.vlan_filtering { "yes" } else { "no" });
            }
            "vlan" => {
                let _ = writeln!(s, "  VLAN Id {}", l.vlan);
            }
            _ => {}
        }
        if let Some(m) = d.macvlan {
            let _ = writeln!(s, "  Macvlan mode {m}");
        }
        if let Some((from, to)) = d.tunnel {
            let to = to.map_or(String::new(), |t| format!(", remote {t}"));
            let _ = writeln!(s, "  VTEP IP: {}{to}", from.map_or("none".into(), |a| a.to_string()));
        }
        if let Some(x) = &l.vxlan {
            if let Some(a) = x.local {
                let _ = writeln!(s, "  VTEP IP: {a}");
            }
            for (vlan, vni) in self.networks_of(l) {
                let vlan = if vlan == 0 { String::new() } else { format!(" Access VLAN Id {vlan}") };
                let _ = writeln!(s, "  VxLAN Id {vni}{vlan}");
            }
            if let Some(g) = x.remote {
                let _ = writeln!(s, "  {} {g}", if g.is_multicast() { "Mcast Group" } else { "Remote" });
            }
        }
        if d.bound != 0 {
            let _ = writeln!(s, "  Link Interface {}", name(d.bound));
        }
        if l.master != 0 {
            let _ = writeln!(s, "  Master interface: {}", name(l.master));
        }
        if conf.es_id.is_some() || conf.es_sys_mac.is_some() || conf.uplink {
            s.push_str("  EVPN-MH:");
            if let Some(EsId::Local(n)) = conf.es_id {
                let _ = write!(s, " ES id {n}");
            }
            if let Some(m) = conf.es_sys_mac {
                let _ = write!(s, " ES sysmac {}", fmt_mac(&m));
            }
            if let Some(e) = conf.esi() {
                let _ = write!(s, " ESI {}", fmt_mac(&e));
            }
            if conf.uplink {
                let _ = write!(s, " uplink ({})", updown(l.usable()));
            }
            s.push('\n');
        }
        if conf.es_bypass {
            let _ = writeln!(s, "  LACP bypass: on");
        }
        let _ = writeln!(s, "  protodown: {}{}", on(l.protodown), if self.held_down.contains_key(&l.index) { " (shut down instead, as the driver has no protodown)" } else { "" });
        let why = self.protodown_reasons(l, d);
        if !why.is_empty() {
            let _ = writeln!(s, "  protodown reasons: {}", why.join(", "));
        }
        if l.parent != 0 && d.parent_elsewhere {
            let _ = writeln!(s, "  Parent ifindex: {}, in another network namespace", l.parent);
        } else if l.parent != 0 {
            let _ = writeln!(s, "  Parent interface: {}", name(l.parent));
        }
        if let Some((every, n)) = self.ra.on(l.index) {
            self.write_ra(s, &conf.nd, every, n);
        }
        for (what, e) in self.ifs.get(&l.name).iter().flat_map(|i| &i.failed) {
            let _ = writeln!(s, "  Failed to {what}: {e}");
        }
    }

    fn write_ra(&self, s: &mut String, c: &RaConf, every: Duration, n: ra::Count) {
        let _ = writeln!(s, "  ND advertised reachable time is {} milliseconds", c.reachable);
        let _ = writeln!(s, "  ND advertised retransmit interval is {} milliseconds", c.retransmit);
        let _ = writeln!(s, "  ND advertised hop-count limit is {} hops", c.hop_limit.unwrap_or(64));
        let _ = writeln!(s, "  ND router solicit rcvd: {}", n.solicited);
        let _ = writeln!(s, "  ND router advertisements sent: {} rcvd: {}", n.sent, n.received);
        let ms = every.as_millis();
        let every = if ms % 1000 == 0 { format!("{} seconds", ms / 1000) } else { format!("{ms} milliseconds") };
        let _ = writeln!(s, "  ND router advertisements are sent every {every}");
        if c.no_fast {
            let _ = writeln!(s, "  ND router advertisements do not use fast retransmit");
        }
        let _ = match c.lifetime {
            Some(t) => writeln!(s, "  ND router advertisements live for {t} seconds"),
            None => writeln!(s, "  ND router advertisements lifetime tracks ra-interval"),
        };
        let _ = writeln!(s, "  ND router advertisement default router preference is {}", preference(c));
        let _ = writeln!(s, "  Hosts use {} addresses.", if c.managed { "DHCP to obtain routable" } else { "stateless autoconfig for" });
        if c.other {
            let _ = writeln!(s, "  Hosts use DHCP to obtain other information.");
        }
        if c.home_agent {
            let _ = writeln!(s, "  ND router advertisements with Home Agent flag bit set.");
            let _ = match c.home_agent_lifetime {
                Some(t) => writeln!(s, "  Home Agent lifetime is {t} seconds"),
                None => writeln!(s, "  Home Agent lifetime tracks ra-lifetime"),
            };
            let _ = writeln!(s, "  Home Agent preference is {}", c.home_agent_preference);
        }
        if c.interval_option {
            let _ = writeln!(s, "  ND router advertisements with Adv. Interval option.");
        }
    }

    /// Does it accept labeled packets?
    fn takes_labels(&self, l: &Link) -> bool {
        sysctl_is(&format!("net/mpls/conf/{}/input", l.name)) == Some(true)
    }

    fn json_interface(&self, l: &Link, d: &net::LinkDetails) -> Json {
        let none = IfConf::default();
        let conf = self.conf.ifs.get(&l.name).unwrap_or(&none);
        let name = |i: u32| self.net.name(i);
        let on = |family: &str, what: &str| sysctl_is(&format!("net/{family}/conf/{}/{what}", l.name)) == Some(true);
        let f = self.flaps.get(&l.index).copied().unwrap_or_default();
        let mut j = json!({
            "administrativeStatus": updown(l.up()), "operationalStatus": updown(l.usable()), "linkDetection": true, "linkUps": f.ups, "linkDowns": f.downs,
        });
        for (k, t) in [("lastLinkUp", f.last_up), ("lastLinkDown", f.last_down)] {
            if t != 0 {
                j[k] = json!(sys::local_time(t));
            }
        }
        j["carrierChanges"] = json!(d.carrier_changes);
        j["vrfName"] = json!(self.net.vrf_name(self.net.vrf_of(l)));
        let text = self.description(l);
        if !text.is_empty() {
            j["description"] = json!(text);
        }
        if !l.alias.is_empty() && l.alias != text {
            j["OsDescription"] = json!(l.alias);
        }
        for (k, v) in [
            ("mplsEnabled", self.takes_labels(l)), ("linkDown", on("ipv4", "ignore_routes_with_linkdown")), ("linkDownV6", on("ipv6", "ignore_routes_with_linkdown")),
            ("mcForwardingV4", on("ipv4", "mc_forwarding")), ("mcForwardingV6", on("ipv6", "mc_forwarding")),
        ] {
            j[k] = json!(v);
        }
        for (k, v) in [("multicastConfig", conf.multicast), ("shutdownConfig", conf.up.map(|u| !u)), ("mplsConfig", conf.mpls)] {
            j[k] = json!(configured(v));
        }
        for (k, v) in [("index", l.index), ("metric", 0), ("mtu", l.mtu), ("speed", self.speed_of(l)), ("txqlen", d.queue)] {
            j[k] = json!(v);
        }
        for (k, v) in [("flags", flags(l.flags).as_str()), ("type", hardware(d.hardware)), ("hardwareAddress", &fmt_mac(&l.mac)), ("kind", &l.kind)] {
            j[k] = json!(v);
        }
        if let Some(b) = conf.bandwidth {
            j["bandwidth"] = json!(b);
        }
        j["ipAddresses"] = self.addresses_of(l).into_iter().map(|a| {
            let mut j = json!({
                "address": a.cidr.to_string(), "secondary": a.secondary(), "noPrefixRoute": a.no_route(), "configured": conf.addrs.contains(&a.cidr), "dynamic": a.dynamic(),
            });
            if let Some(p) = a.peer {
                j["peer"] = json!(p.to_string());
            }
            if let Some(t) = conf.addr_options.get(&a.cidr).and_then(|o| o.label.as_ref()) {
                j["label"] = json!(t);
            }
            j
        }).collect();
        j["interfaceType"] = json!(kind(&l.kind));
        j["interfaceSlaveType"] = json!(port_of(&d.port_of));
        match l.kind.as_str() {
            "bridge" => j["bridgeVlanAware"] = json!(l.vlan_filtering),
            "vlan" => j["vlanId"] = json!(l.vlan),
            _ => {}
        }
        if let Some(m) = d.macvlan {
            j["macvlanMode"] = json!(m);
        }
        let (from, to) = d.tunnel.unwrap_or((l.vxlan.and_then(|x| x.local), None));
        for (k, a) in [("vtepIp", from), ("vtepRemoteIp", to)] {
            if let Some(a) = a {
                j[k] = json!(a.to_string());
            }
        }
        if let Some(x) = &l.vxlan {
            j["vxlanId"] = Json::from_iter(self.networks_of(l).into_iter().map(|(vlan, vni)| {
                let mut n = json!({});
                if vlan != 0 {
                    n["accessVlanId"] = json!(vlan);
                }
                if let Some(g) = x.remote {
                    n[if g.is_multicast() { "mcastGroup" } else { "remoteIp" }] = json!(g.to_string());
                }
                (vni.to_string(), n)
            }));
        }
        if d.bound != 0 {
            j["linkInterface"] = json!(name(d.bound));
        }
        if l.master != 0 {
            j["masterInterface"] = json!(name(l.master));
        }
        let mut mh = json!({});
        if let Some(EsId::Local(n)) = conf.es_id {
            mh["esId"] = json!(n);
        }
        if let Some(m) = conf.es_sys_mac {
            mh["esSysmac"] = json!(fmt_mac(&m));
        }
        if let Some(e) = conf.esi() {
            mh["esi"] = json!(fmt_mac(&e));
        }
        if conf.uplink {
            mh["uplink"] = json!(updown(l.usable()));
        }
        j["evpnMh"] = mh;
        j["lacpBypass"] = json!(conf.es_bypass);
        j["protodown"] = json!(super::show_more::on(l.protodown));
        let why = self.protodown_reasons(l, d);
        if !why.is_empty() {
            j["protodownReason"] = json!(why.join(", "));
        }
        if l.parent != 0 && d.parent_elsewhere {
            j["parentIfindex"] = json!(l.parent);
        } else if l.parent != 0 {
            j["parentInterface"] = json!(name(l.parent));
        }
        if let Some((every, n)) = self.ra.on(l.index) {
            self.add_ra(&mut j, &conf.nd, every, n);
        }
        let failed = self.ifs.get(&l.name).iter().flat_map(|i| &i.failed).map(|(w, e)| (w.clone(), e.as_str().into())).collect::<serde_json::Map<_, Json>>();
        if !failed.is_empty() {
            j["failed"] = json!(failed);
        }
        j
    }

    fn add_ra(&self, j: &mut Json, c: &RaConf, every: Duration, n: ra::Count) {
        let ms = every.as_millis() as u64;
        for (k, v) in [
            ("ndAdvertisedReachableTimeMsecs", c.reachable), ("ndAdvertisedRetransmitIntervalMsecs", c.retransmit), ("ndAdvertisedHopCountLimitHops", c.hop_limit.unwrap_or(64) as u32),
            ("ndRouterSolicitsRcvd", n.solicited), ("ndRouterAdvertisementsSent", n.sent), ("ndRouterAdvertisementsRcvd", n.received),
        ] {
            j[k] = json!(v);
        }
        if ms.is_multiple_of(1000) {
            j["ndRouterAdvertisementsIntervalSecs"] = json!(ms / 1000);
        } else {
            j["ndRouterAdvertisementsIntervalMsecs"] = json!(ms);
        }
        j["ndRouterAdvertisementsDoNotUseFastRetransmit"] = json!(c.no_fast);
        match c.lifetime {
            Some(t) => j["ndRouterAdvertisementsLiveForSecs"] = json!(t),
            None => j["ndRouterAdvertisementsLifetimeTracksRaInterval"] = json!(true),
        }
        j["ndRouterAdvertisementDefaultRouterPreference"] = json!(preference(c));
        j[if c.managed { "hostsUseDhcpToObtainRoutableAddresses" } else { "hostsUseStatelessAutoconfigForAddresses" }] = json!(true);
        if c.other {
            j["hostsUseDhcpToObtainOtherInformation"] = json!(true);
        }
        if c.home_agent {
            j["ndRouterAdvertisementsWithHomeAgentFlagBit"] = json!(true);
            match c.home_agent_lifetime {
                Some(t) => j["homeAgentLifetimeSecs"] = json!(t),
                None => j["homeAgentLifetimeTracksRaLifetime"] = json!(true),
            }
            j["homeAgentPreference"] = json!(c.home_agent_preference);
        }
        if c.interval_option {
            j["ndRouterAdvertisementsWithAdvIntervalOption"] = json!(true);
        }
    }
}
