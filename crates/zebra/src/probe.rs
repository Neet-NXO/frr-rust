//! Finding out what the kernel can do, by trying it in a network namespace that nobody
//! else sees. Version numbers would tell little, as distributions add features to old
//! kernels and leave others out.

use crate::inline::Caps;
use crate::net::{self, Kind};
use crate::nl::{self, NlSock};
use module_api::kernel::Feature;
use std::io;
use std::net::Ipv6Addr;
use std::process::{Command, Stdio};

const FRA_L3MDEV: u16 = 19;
const FRA_IP_PROTO: u16 = 22;
const FRA_PRIORITY: u16 = 6;
const RULE: [u8; 12] = [libc::AF_INET as u8, 0, 0, 0, libc::RT_TABLE_MAIN, 0, 0, 1, 0, 0, 0, 0];

/// Is a module there to be loaded? Then it is taken to work, without loading it.
fn module(name: &str) -> bool {
    let Ok(v) = std::fs::read_to_string("/proc/sys/kernel/osrelease") else { return false };
    let file = format!("/{name}.ko");
    ["modules.builtin", "modules.dep"].iter().any(|f| {
        let t = std::fs::read_to_string(format!("/lib/modules/{}/{f}", v.trim())).unwrap_or_default();
        t.lines().any(|l| l.split(':').next().is_some_and(|l| l.contains(&file)))
    })
}

fn rules_have(s: &mut NlSock, attr: u16) -> bool {
    rules_of_have(s, libc::AF_INET as u8, attr)
}

fn rules_of_have(s: &mut NlSock, family: u8, attr: u16) -> bool {
    let mut found = false;
    let _ = s.dump(libc::RTM_GETRULE, &[family, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], |_| {}, |m| {
        // Others come if there are none of this family.
        found |= m.body.first() == Some(&family) && nl::Attrs::after(m.body, 12).any(|a| a.0 == attr);
    });
    found
}

/// Which families have the rule for all VRFs that comes with the first one? `None`: there
/// cannot be one now.
fn vrf_multicast(s: &mut NlSock) -> Option<(bool, bool)> {
    const FAMILIES: [u8; 2] = [128, 129]; // RTNL_FAMILY_IPMR, RTNL_FAMILY_IP6MR
    if index(s, "probe").is_none() {
        net::create_vrf(s, "probe", 4242).ok()?;
    }
    let [v4, v6] = FAMILIES.map(|f| rules_of_have(s, f, FRA_L3MDEV));
    Some((v4, v6))
}

/// Linux 4.8 and 4.9 lose IPv4 packets to groups that leave through an interface in a VRF:
/// most routing protocols cannot work without.
fn vrf_groups(s: &mut NlSock, dev: u32) -> Option<bool> {
    let vrf = index(s, "probe")?;
    net::set_master(s, dev, vrf).ok()?;
    net::add_addr(s, dev, "192.0.2.1/24".parse().ok()?, &Default::default()).ok()?;
    let r = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, None).and_then(|u| {
        // Otherwise it would not be said.
        sys::setopt(&u, libc::IPPROTO_IP, libc::IP_RECVERR, &1i32)?;
        // struct ip_mreqn: the interface comes last.
        sys::setopt(&u, libc::IPPROTO_IP, libc::IP_MULTICAST_IF, &[0, 0, dev])?;
        u.send_to(&[0], &std::net::SocketAddr::from(([224, 0, 0, 9], 9)).into())
    });
    let _ = net::set_master(s, dev, 0);
    Some(!matches!(r, Err(e) if e.raw_os_error() == Some(libc::ENOBUFS)))
}

/// VRF devices came some versions before the rule for all of them.
fn vrf(s: &mut NlSock) -> bool {
    net::create_vrf(s, "probe", 4242).is_ok() && rules_have(s, FRA_L3MDEV)
}

fn mpls(c: &Caps) -> bool {
    let there = || std::path::Path::new("/proc/sys/net/mpls").exists();
    if !c.encap {
        return false;
    }
    if there() || module("mpls_router") && module("mpls_iptunnel") {
        return true;
    }
    crate::server::load_module("mpls_router");
    there()
}

fn index(s: &mut NlSock, name: &str) -> Option<u32> {
    net::dump_links(s).ok()?.values().find(|l| l.name == name).map(|l| l.index)
}

/// Some interface that is not the loopback one, for which the kernel would not look at what
/// routes are to do.
fn device(s: &mut NlSock) -> Option<u32> {
    let mut made = |k: Kind| net::create_link(s, "probe0", &k, 0).is_ok();
    if !made(Kind::Veth { peer: "probe1".into() }) && !made(Kind::Dummy) {
        return None;
    }
    let _ = net::up_by_name(s, "probe1");
    let _ = net::up_by_name(s, "probe0");
    index(s, "probe0")
}

/// A local segment. Older kernels overlook what they do not know: this gives the numbers of
/// the attributes that are still there when the route is read back.
fn srv6(s: &mut NlSock, dev: u32, a: nl::Seg6Action, micro: bool) -> Result<Vec<u16>, i32> {
    let b = nl::rtmsg(true, 128, libc::RT_TABLE_MAIN as u32, crate::rib::RTPROT_ZEBRA, 0, libc::RTN_UNICAST, 0);
    let dst = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
    s.request(libc::RTM_NEWROUTE, nl::NLM_F_CREATE | nl::NLM_F_REPLACE, &b, |m| {
        m.ip(libc::RTA_DST, dst.into());
        m.u32(libc::RTA_OIF, dev);
        nl::put_seg6_local(m, &a, micro.then_some((32, 16)), false);
    }).map_err(|e| e.errno)?;
    let mut kept = vec![];
    let _ = s.dump(libc::RTM_GETROUTE, &nl::rtmsg(true, 0, 0, 0, 0, 0, 0), |_| {}, |m| {
        let get = |t: u16| nl::Attrs::after(m.body, 12).find(|a| a.0 == t).map(|a| a.1);
        if get(libc::RTA_DST) == Some(&dst.octets()) {
            kept.extend(nl::Attrs::new(get(nl::RTA_ENCAP).unwrap_or(&[])).map(|a| a.0));
        }
    });
    Ok(kept)
}

/// Does the kernel know the segments for IPv4 in VRFs? Others are possible that it only
/// refuses for lack of the VRF, or of the guarantee that there is one for a table.
fn segments_v4(s: &mut NlSock, dev: u32, vrf: bool) -> bool {
    match srv6(s, dev, nl::Seg6Action::EndDt46(4242), false) {
        Ok(_) => true,
        // As well if the module for VRFs is not loaded yet.
        Err(libc::EOPNOTSUPP) => vrf,
        Err(e) => e != libc::EINVAL,
    }
}

/// Without it the kernel has no field for the source in its table.
fn sources(s: &mut NlSock) -> bool {
    let mut b = nl::rtmsg(true, 128, libc::RT_TABLE_MAIN as u32, crate::rib::RTPROT_ZEBRA, 0, libc::RTN_UNICAST, 0);
    b[2] = 48;
    let r = s.request(libc::RTM_NEWROUTE, nl::NLM_F_CREATE, &b, |m| {
        m.ip(libc::RTA_DST, Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2).into());
        m.ip(libc::RTA_SRC, Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 0).into());
        m.u32(libc::RTA_OIF, 1);
    });
    !matches!(r, Err(e) if e.errno == libc::EINVAL)
}

/// Does the kernel take this? If the program is not there, that is no matter of the kernel.
fn nft(text: &str) -> bool {
    let mut p = Command::new("nft");
    p.arg(text).stdin(Stdio::null()).stderr(Stdio::null()).stdout(Stdio::null());
    p.status().map_or(true, |s| s.success())
}

/// Kernels that have next hop objects can do it, if they have the module. In others it is
/// tried.
fn filters(c: &Caps) -> bool {
    c.objects && module("nf_tables")
        || nft("add table inet probe; add chain inet probe c { type filter hook prerouting priority -150 ; }; add rule inet probe c meta nfproto ipv4 ip dscp set 1 meta mark set 1")
}

/// What two routers need that share a bridge, see `server::mlag`. Without one of these a host
/// would get frames twice, be looked for at the wrong port, or see two different routers.
fn mlag(s: &mut NlSock, dev: u32) -> bool {
    if net::create_link(s, "probebr", &Kind::Bridge, 0).is_err() {
        return false;
    }
    let Some(bridge) = index(s, "probebr") else { return false };
    if net::set_master(s, dev, bridge).is_err() {
        return false;
    }
    let mac = [2, 0, 0, 0, 0, 1];
    let mut m = nl::MsgBuf::new();
    let e = nl::Fdb { port: dev, mac, vlan: 0, vni: 0, sticky: false, to: nl::FdbDest::Vtep([0; 4].into()) };
    nl::put_fdb(&mut m, 0, true, &e, nl::FdbIn::Bridge);
    s.send_and_forget(&m.buf);
    let mut found = false;
    let _ = net::dump_neighbors(s, true, |n| found |= n.mac == Some(mac) && n.flags & nl::NTF_EXT_LEARNED != 0);
    found && net::set_port_learning(s, dev, false, false).is_ok() && nft(MLAG_FILTER) && lacp_system(s)
}

const MLAG_FILTER: &str = "add table bridge probe; add chain bridge probe c { type filter hook forward priority 0 ; }; \
    add rule bridge probe c iifname \"probe0\" oifname { \"probe1\", \"probe2\" } drop; \
    add rule bridge probe c iifname != \"probe0\" oifname { \"probe1\" } ether daddr & 01:00:00:00:00:00 == 01:00:00:00:00:00 drop";

/// Can a bond be told how to call itself? Loading the module would create a bond, so then it
/// is taken to work.
fn lacp_system(s: &mut NlSock) -> bool {
    if !std::path::Path::new("/sys/module/bonding").exists() && module("bonding") {
        return true;
    }
    if net::create_link(s, "probebond", &Kind::Bond { mode: 4 }, 0).is_err() {
        return false;
    }
    let Some(i) = index(s, "probebond") else { return false };
    let want = net::Bond { lacp: true, system: Some([2, 0, 0, 0, 0, 2]), priority: 7, key: 9, partner: None };
    let _ = net::set_bond(s, i, &want, true);
    net::bond_of(s, i).is_some_and(|b| b.system == want.system && b.key == want.key)
}

/// Is an entry still marked as learned elsewhere after the kernel has it?
fn learned_elsewhere(s: &mut NlSock) -> bool {
    let mut m = nl::MsgBuf::new();
    nl::put_neigh(&mut m, 0, true, 1, [192, 0, 2, 7].into(), [2, 0, 0, 0, 0, 1], false);
    s.send_and_forget(&m.buf);
    let mut found = false;
    let _ = net::dump_neighbors(s, false, |n| found |= n.flags & nl::NTF_EXT_LEARNED != 0);
    found
}

/// A kernel that does not know a match leaves it out: the rule would match everything.
fn rule_ports(s: &mut NlSock) -> bool {
    let r = s.request(libc::RTM_NEWRULE, nl::NLM_F_CREATE, &RULE, |m| {
        m.u32(FRA_PRIORITY, 4242);
        m.attr(FRA_IP_PROTO, &[17]);
    });
    r.is_ok() && rules_have(s, FRA_IP_PROTO)
}

fn try_all() -> io::Result<Vec<Feature>> {
    let mut s = NlSock::open(&[], 1 << 16)?;
    net::set_up(&mut s, 1, true).map_err(|e| io::Error::from_raw_os_error(e.errno))?;
    let caps = Caps::find(&mut s);
    let vrf = module("vrf") && rules_can(&mut s) || vrf(&mut s);
    let multicast = if vrf { vrf_multicast(&mut s) } else { None }.unwrap_or((true, true));
    let evpn = learned_elsewhere(&mut s);
    // Not where it would be of no use.
    let dev = if caps.encap || evpn || vrf { device(&mut s) } else { None }.unwrap_or_default();
    // It has been tried with VRFs as far as they can be created here.
    let groups = vrf_groups(&mut s, dev).unwrap_or(true);
    let segments = caps.encap && dev != 0 && srv6(&mut s, dev, nl::Seg6Action::End, false).is_ok();
    let has = [
        (Feature::Vrf, vrf),
        (Feature::VrfGroups, groups),
        (Feature::VrfMulticast, multicast.0),
        // Without IPv6 at all, nobody can use it.
        (Feature::VrfMulticast6, multicast.1 || !std::path::Path::new("/proc/sys/net/ipv6").exists()),
        (Feature::Mpls, mpls(&caps)),
        (Feature::Srv6, segments),
        (Feature::Usid, segments && srv6(&mut s, dev, nl::Seg6Action::End, true).is_ok_and(|a| a.contains(&nl::SEG6_LOCAL_FLAVORS))),
        (Feature::SegmentsV4, segments && segments_v4(&mut s, dev, vrf)),
        (Feature::Evpn, evpn),
        // What is needed besides came one version after these.
        (Feature::EvpnMh, evpn && caps.bridge_groups),
        (Feature::Mlag, evpn && dev != 0 && mlag(&mut s, dev)),
        (Feature::ViaV6, caps.via6),
        (Feature::RulePorts, rule_ports(&mut s)),
        (Feature::Sources, sources(&mut s)),
        (Feature::Resilient, caps.objects && net::has_resilient_groups(&mut s)),
        (Feature::Filters, filters(&caps)),
    ];
    Ok(has.into_iter().filter(|h| !h.1).map(|h| h.0).collect())
}

/// Does the kernel know the rule for all VRFs?
fn rules_can(s: &mut NlSock) -> bool {
    let b = [libc::AF_INET as u8, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0];
    let r = s.request(libc::RTM_NEWRULE, nl::NLM_F_CREATE, &b, |m| {
        m.u32(FRA_PRIORITY, 4243);
        m.attr(FRA_L3MDEV, &[1]);
    });
    r.is_ok() && rules_have(s, FRA_L3MDEV)
}

/// What the kernel cannot do. Without the right to try, nothing is said to be missing;
/// then statements fail one by one, as far as the kernel refuses them.
pub fn missing() -> Vec<Feature> {
    let t = std::thread::Builder::new().name("probe".into()).spawn(|| {
        // Of this thread alone. It goes away with the thread, and with all that is in it.
        nix::sched::unshare(nix::sched::CloneFlags::CLONE_NEWNET)?;
        try_all()
    });
    match t.map(std::thread::JoinHandle::join) {
        Ok(Ok(Ok(v))) => v,
        Ok(Ok(Err(e))) => {
            module_api::debug!("what the kernel can do is not known: {e}");
            vec![]
        }
        _ => vec![],
    }
}
