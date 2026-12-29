//! The structure of FRR's configuration language: which statements open a
//! section, and where a section ends.

use std::sync::Arc;

/// A kind of section (a "node" in FRR).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Section {
    /// Not configuration: operational commands.
    Exec,
    /// Outside of any section.
    Top,
    Interface, LinkParams, Vrf, VrfRpki, NexthopGroup, RouteMap, PbrMap, KeyChain, Key, LineVty, LogTarget, Pseudowire,
    Bgp, BgpAf, BgpVni, BgpSrv6, Bmp, VrfPolicy, VncDefaults, VncNveGroup, VncL2Group, Rpki,
    Ospf, Ospf6, Isis, IsisFlexAlgo, IsisSrv6, IsisSrv6Msd, OpenFabric, Rip, Ripng, Eigrp, Babel, Pim, Pim6,
    Ldp, LdpAf, LdpInterface, L2vpn, L2vpnPw,
    Bfd, BfdPeer, BfdProfile, Mlag,
    SegmentRouting, TrafficEng, SegmentList, SrPolicy, CandidatePath, Pcep, PceConfig, Pce, Pcc,
    Srv6, Srv6Sids, Srv6Locators, Srv6Locator, Srv6Encap, Srv6Formats, Srv6Format,
}

impl Section {
    /// The section that a statement opens here.
    pub fn opens(self, w: &[&str]) -> Option<Section> {
        use Section::*;
        Some(match (self, w) {
            (Top, ["interface", _] | ["interface", _, "vrf", _]) => Interface,
            (Top, ["vrf", _]) => Vrf,
            (Top, ["nexthop-group", _]) => NexthopGroup,
            (Top, ["route-map", _, "permit" | "deny", _]) => RouteMap,
            (Top, ["pbr-map", _, "seq", _]) => PbrMap,
            (Top, ["key", "chain", _]) => KeyChain,
            (Top, ["line", "vty"]) => LineVty,
            (Top, ["log", "extended", _]) => LogTarget,
            (Top, ["pseudowire", _]) => Pseudowire,
            (Top, ["router", "bgp", ..]) => Bgp,
            (Top, ["router", "ospf", ..]) => Ospf,
            (Top, ["router", "ospf6", ..]) => Ospf6,
            (Top, ["router", "isis", ..]) => Isis,
            (Top, ["router", "openfabric", ..]) => OpenFabric,
            (Top, ["router", "rip", ..]) => Rip,
            (Top, ["router", "ripng", ..]) => Ripng,
            (Top, ["router", "eigrp", ..]) => Eigrp,
            (Top, ["router", "babel", ..]) => Babel,
            (Top, ["router", "pim", ..]) => Pim,
            (Top, ["router", "pim6", ..]) => Pim6,
            (Top, ["mpls", "ldp"]) => Ldp,
            (Top, ["l2vpn", _, "type", "vpls"]) => L2vpn,
            (Top, ["rpki"]) => Rpki,
            (Top, ["bfd"]) => Bfd,
            (Top, ["mlag"]) => Mlag,
            (Top, ["segment-routing"]) => SegmentRouting,
            (Interface, ["link-params"]) => LinkParams,
            (Vrf, ["rpki"]) => VrfRpki,
            (KeyChain, ["key", _]) => Key,
            (Bgp, ["address-family", ..]) => BgpAf,
            (Bgp, ["segment-routing", "srv6"]) => BgpSrv6,
            (Bgp, ["bmp", "targets", _]) => Bmp,
            (Bgp, ["vrf-policy", _]) => VrfPolicy,
            (Bgp, ["vnc", "defaults"]) => VncDefaults,
            (Bgp, ["vnc", "nve-group", _]) => VncNveGroup,
            (Bgp, ["vnc", "l2-group", _]) => VncL2Group,
            (BgpAf, ["vni", _]) => BgpVni,
            (Isis, ["flex-algo", _]) => IsisFlexAlgo,
            (Isis, ["segment-routing", "srv6"]) => IsisSrv6,
            (IsisSrv6, ["node-msd"]) => IsisSrv6Msd,
            (Ldp, ["address-family", _]) => LdpAf,
            (LdpAf, ["interface", _]) => LdpInterface,
            (L2vpn, ["member", "pseudowire", _]) => L2vpnPw,
            (Bfd, ["peer", _, ..]) => BfdPeer,
            (Bfd, ["profile", _]) => BfdProfile,
            (SegmentRouting, ["traffic-eng"]) => TrafficEng,
            (SegmentRouting, ["srv6"]) => Srv6,
            (TrafficEng, ["segment-list", _]) => SegmentList,
            (TrafficEng, ["policy", "color", _, "endpoint", _]) => SrPolicy,
            (TrafficEng, ["pcep"]) => Pcep,
            (SrPolicy, ["candidate-path", .., "dynamic"]) => CandidatePath,
            (Pcep, ["pce-config", _]) => PceConfig,
            (Pcep, ["pce", _]) => Pce,
            (Pcep, ["pcc"]) => Pcc,
            (Srv6, ["static-sids"]) => Srv6Sids,
            (Srv6, ["locators"]) => Srv6Locators,
            (Srv6, ["encapsulation"]) => Srv6Encap,
            (Srv6, ["formats"]) => Srv6Formats,
            (Srv6Locators, ["locator", _]) => Srv6Locator,
            (Srv6Formats, ["format", _]) => Srv6Format,
            _ => return None,
        })
    }

    /// Statements that look like one of an enclosing section but are not.
    fn keeps(self, w: &[&str]) -> bool {
        matches!((self, w), (Section::BfdPeer, ["profile", _]) | (Section::IsisSrv6, ["interface", _]))
    }

    /// As in the prompt `host(config-router)#`.
    pub fn prompt(self) -> &'static str {
        use Section::*;
        match self {
            Exec => "",
            Top => "config",
            Interface => "config-if",
            LinkParams => "config-link-params",
            Vrf => "config-vrf",
            VrfRpki => "config-vrf-rpki",
            NexthopGroup => "config-nh-group",
            RouteMap => "config-route-map",
            PbrMap => "config-pbr-map",
            KeyChain => "config-keychain",
            Key => "config-keychain-key",
            LineVty => "config-line",
            LogTarget => "config-ext-log",
            Pseudowire => "config-pw",
            Bgp | Ospf | Isis | OpenFabric | Rip | Ripng | Eigrp | Babel => "config-router",
            BgpAf => "config-router-af",
            BgpVni => "config-router-af-vni",
            BgpSrv6 | IsisSrv6 => "config-router-srv6",
            Bmp => "config-bgp-bmp",
            VrfPolicy => "config-router-vrf-policy",
            VncDefaults => "config-router-vnc-defaults",
            VncNveGroup => "config-router-vnc-nve-group",
            VncL2Group => "config-router-vnc-l2-group",
            Rpki => "config-rpki",
            Ospf6 => "config-ospf6",
            IsisFlexAlgo => "config-router-flex-algo",
            IsisSrv6Msd => "config-router-srv6-node-msd",
            Pim => "config-pim",
            Pim6 => "config-pim6",
            Ldp => "config-ldp",
            LdpAf => "config-ldp-af",
            LdpInterface => "config-ldp-af-if",
            L2vpn => "config-l2vpn",
            L2vpnPw => "config-l2vpn-pw",
            Bfd => "config-bfd",
            Mlag => "config-mlag",
            BfdPeer => "config-bfd-peer",
            BfdProfile => "config-bfd-profile",
            SegmentRouting => "config-sr",
            TrafficEng => "config-sr-te",
            SegmentList => "config-sr-te-segment-list",
            SrPolicy => "config-sr-te-policy",
            CandidatePath => "config-sr-te-candidate",
            Pcep => "config-sr-te-pcep",
            PceConfig => "config-sr-te-pcep-pce-config",
            Pce => "config-sr-te-pcep-pce-peer",
            Pcc => "config-sr-te-pcep-pcc",
            Srv6 => "config-srv6",
            Srv6Sids => "config-srv6-sids",
            Srv6Locators => "config-srv6-locators",
            Srv6Locator => "config-srv6-locator",
            Srv6Encap => "config-srv6-encap",
            Srv6Formats => "config-srv6-formats",
            Srv6Format => "config-srv6-format",
        }
    }

    /// What ends the section in a written configuration.
    pub fn end(self) -> &'static str {
        match self {
            Section::Vrf => "exit-vrf",
            Section::BgpAf | Section::LdpAf => "exit-address-family",
            Section::BgpVni => "exit-vni",
            Section::LinkParams => "exit-link-params",
            Section::VrfPolicy => "exit-vrf-policy",
            Section::VncDefaults | Section::VncNveGroup | Section::VncL2Group => "exit-vnc",
            _ => "exit",
        }
    }
}

/// One configuration statement with its place.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ConfigLine {
    /// The statements that opened the enclosing sections, outermost first:
    /// `["router bgp 65000", "address-family ipv4 unicast"]`.
    pub path: Arc<[(Section, Arc<str>)]>,
    /// The statement, with single spaces between words. The opening of a
    /// section is itself a statement of the section around it.
    pub line: String,
}

/// The path with these opening statements, as [`Cursor`] would build it.
/// `None` if they do not open sections of each other.
pub fn path<'a>(open: impl IntoIterator<Item = &'a str>) -> Option<Arc<[(Section, Arc<str>)]>> {
    let mut at = Section::Top;
    open.into_iter()
        .map(|l| {
            at = at.opens(&l.split(' ').collect::<Vec<_>>())?;
            Some((at, l.into()))
        })
        .collect()
}

impl ConfigLine {
    pub fn section(&self) -> Section {
        self.path.last().map_or(Section::Top, |p| p.0)
    }
    /// The opening statement of the outermost section, or of the one at `depth`.
    pub fn parent(&self, depth: usize) -> Option<&str> {
        self.path.get(depth).map(|p| &*p.1)
    }
    /// The words of the outermost statement: of the section that it is in, or else its own
    /// without `no`.
    pub fn top(&self) -> Vec<&str> {
        self.parent(0).map_or_else(|| self.words().1, |p| p.split(' ').collect())
    }
    /// The words after an optional `no`, and whether there was one.
    pub fn words(&self) -> (bool, Vec<&str>) {
        let mut w: Vec<&str> = self.line.split(' ').collect();
        let no = w[0] == "no" && w.len() > 1;
        if no {
            w.remove(0);
        }
        (no, w)
    }
}

/// Follows a configuration, or somebody typing one, through its sections.
#[derive(Clone, Debug, Default)]
pub struct Cursor {
    path: Vec<(Section, Arc<str>)>,
    shared: Option<Arc<[(Section, Arc<str>)]>>,
    /// How far the statements that opened the sections are indented, if that counts.
    indents: Option<Vec<usize>>,
}

impl Cursor {
    /// For what a module has written. What people write need not be indented; there it is, so
    /// a section also ends before a statement that is no deeper than the one that opened it.
    /// Older versions wrote no `exit` for some sections with nothing in them.
    pub fn written() -> Cursor {
        Cursor { indents: Some(vec![]), ..Default::default() }
    }

    pub fn section(&self) -> Section {
        self.path.last().map_or(Section::Top, |p| p.0)
    }

    pub fn path(&mut self) -> Arc<[(Section, Arc<str>)]> {
        self.shared.get_or_insert_with(|| self.path.as_slice().into()).clone()
    }

    pub fn truncate(&mut self, depth: usize) {
        self.path.truncate(depth);
        self.shared = None;
    }

    /// `None` for comments and the ends of sections.
    pub fn feed(&mut self, line: &str) -> Option<ConfigLine> {
        let w: Vec<&str> = line.split_whitespace().collect();
        let first = *w.first()?;
        if first.starts_with(['!', '#']) {
            // FRR writes no `exit` after this one.
            if self.section() == Section::LogTarget && line.starts_with('!') {
                self.truncate(0);
            }
            return None;
        }
        let depth = self.path.len();
        match w[..] {
            ["end"] => {
                self.truncate(0);
                return None;
            }
            ["exit" | "quit"] => {
                self.truncate(depth.saturating_sub(1));
                return None;
            }
            [e] if e.starts_with("exit-") => {
                let i = self.path.iter().rposition(|p| p.0.end() == e).unwrap_or(depth.saturating_sub(1));
                self.truncate(i);
                return None;
            }
            _ => {}
        }
        let indent = line.len() - line.trim_start().len();
        if let Some(i) = &self.indents {
            let d = i.iter().take(self.path.len()).position(|i| *i >= indent);
            d.into_iter().for_each(|d| self.truncate(d));
        }
        let depth = self.path.len();
        let line = w.join(" ");
        // The innermost section that knows the statement as an opening.
        let mut open = None;
        for d in (0..=depth).rev() {
            let s = if d == 0 { Section::Top } else { self.path[d - 1].0 };
            if s.keeps(&w) {
                break;
            }
            if let Some(o) = s.opens(&w) {
                open = Some((d, o));
                break;
            }
        }
        if let Some((d, _)) = open {
            self.truncate(d);
        }
        let path = self.path();
        if let Some((_, s)) = open {
            self.path.push((s, line.as_str().into()));
            self.shared = None;
            if let Some(i) = &mut self.indents {
                i.truncate(self.path.len() - 1);
                i.push(indent);
            }
        }
        Some(ConfigLine { path, line })
    }
}

/// Split a configuration into statements.
pub fn parse(text: &str) -> Vec<ConfigLine> {
    let mut c = Cursor::default();
    text.lines().filter_map(|l| c.feed(l)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flat(t: &str) -> Vec<String> {
        parse(t)
            .iter()
            .map(|l| l.path.iter().map(|p| &*p.1).chain([l.line.as_str()]).collect::<Vec<_>>().join(" > "))
            .collect()
    }

    /// As BGP wrote it up to 10.7.1-3.
    #[test]
    fn without_exit() {
        let t = "\
router bgp 65000
 bmp targets A
  bmp monitor ipv4 unicast loc-rib
 neighbor 10.0.0.1 remote-as 1
 address-family l2vpn evpn
  vni 100
  exit-vni
  advertise-all-vni
 exit-address-family
exit
!
route-map IN permit 10
bgp as-path access-list 10000 seq 5 permit _65001_
route-map IN permit 20
 match as-path 10000
exit
!
bgp as-path access-list 10001 seq 5 permit _65002_
";
        let read = |mut c: Cursor| t.lines().filter_map(|l| c.feed(l)).map(|l| (l.path.len(), l.line)).collect::<Vec<_>>();
        let of = |v: &[(usize, String)], w: &str| v.iter().filter(|l| l.1.starts_with(w)).map(|l| l.0).collect::<Vec<_>>();
        let v = read(Cursor::written());
        assert_eq!((of(&v, "neighbor"), of(&v, "advertise"), of(&v, "bgp as-path"), of(&v, "match")), (vec![1], vec![2], vec![0, 0], vec![1]));
        // In a file only `exit` ends a section, or the next one.
        let v = read(Cursor::default());
        assert_eq!((of(&v, "neighbor"), of(&v, "bgp as-path")), (vec![2], vec![1, 0]));
    }

    #[test]
    fn nesting() {
        let t = "
router bgp 65000
 neighbor 10.0.0.1  remote-as 1
 !
 address-family l2vpn evpn
  vni 100
   rd 1:1
  exit-vni
  advertise-all-vni
 exit-address-family
 no bgp default ipv4-unicast
exit
!
interface eth0
 link-params
  metric 5
 exit-link-params
 ip ospf cost 5
interface eth1 vrf RED
 mtu 9000
vrf RED
 vni 5
 ip route 0.0.0.0/0 10.0.0.2
exit-vrf
ip route 1.0.0.0/8 blackhole
";
        assert_eq!(flat(t), [
            "router bgp 65000",
            "router bgp 65000 > neighbor 10.0.0.1 remote-as 1",
            "router bgp 65000 > address-family l2vpn evpn",
            "router bgp 65000 > address-family l2vpn evpn > vni 100",
            "router bgp 65000 > address-family l2vpn evpn > vni 100 > rd 1:1",
            "router bgp 65000 > address-family l2vpn evpn > advertise-all-vni",
            "router bgp 65000 > no bgp default ipv4-unicast",
            "interface eth0",
            "interface eth0 > link-params",
            "interface eth0 > link-params > metric 5",
            "interface eth0 > ip ospf cost 5",
            "interface eth1 vrf RED",
            "interface eth1 vrf RED > mtu 9000",
            "vrf RED",
            "vrf RED > vni 5",
            "vrf RED > ip route 0.0.0.0/0 10.0.0.2",
            "ip route 1.0.0.0/8 blackhole",
        ]);
    }

    #[test]
    fn same_words_in_different_places() {
        assert_eq!(flat("bfd\n profile a\n  shutdown\n peer 10.0.0.1\n  profile a\n  shutdown\n profile b\nend\nkey chain K\n key 1\n  key-string s\n key 2")[3..], [
            "bfd > peer 10.0.0.1",
            "bfd > peer 10.0.0.1 > profile a",
            "bfd > peer 10.0.0.1 > shutdown",
            // Not told apart from a setting of the peer without `exit`.
            "bfd > peer 10.0.0.1 > profile b",
            "key chain K", "key chain K > key 1", "key chain K > key 1 > key-string s", "key chain K > key 2",
        ]);
        assert_eq!(flat("log extended T\n destination none\n!\nno ip forwarding").last().unwrap(), "no ip forwarding");
        assert_eq!(flat("router isis 1\n segment-routing srv6\n  locator L\nsegment-routing\n srv6\n  locators\n   locator L\n    prefix a::/48\n   locator M").last().unwrap(),
            "segment-routing > srv6 > locators > locator M");
    }

    #[test]
    fn words() {
        let l = &parse("no ip route  1.0.0.0/8 blackhole")[0];
        assert_eq!(l.words(), (true, vec!["ip", "route", "1.0.0.0/8", "blackhole"]));
    }
}
