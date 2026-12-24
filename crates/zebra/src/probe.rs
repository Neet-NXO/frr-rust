//! Finding out what the kernel can do, by trying it in a network namespace that nobody
//! else sees. Version numbers would tell little, as distributions add features to old
//! kernels and leave others out.

use crate::inline::Caps;
use crate::net;
use crate::nl::{self, NlSock};
use module_api::kernel::Feature;
use std::io;
use std::net::Ipv6Addr;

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
    let mut found = false;
    let _ = s.dump(libc::RTM_GETRULE, &[libc::AF_INET as u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], |_| {}, |m| {
        found |= nl::Attrs::after(m.body, 12).any(|a| a.0 == attr);
    });
    found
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

/// A local segment on the loopback interface, which has to be there for encapsulation
/// to be of use.
fn srv6(s: &mut NlSock, a: nl::Seg6Action, micro: bool) -> Result<(), i32> {
    let b = nl::rtmsg(true, 128, libc::RT_TABLE_MAIN as u32, crate::rib::RTPROT_ZEBRA, 0, libc::RTN_UNICAST, 0);
    s.request(libc::RTM_NEWROUTE, nl::NLM_F_CREATE | nl::NLM_F_REPLACE, &b, |m| {
        m.ip(libc::RTA_DST, Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).into());
        m.u32(libc::RTA_OIF, 1);
        nl::put_seg6_local(m, &a, micro.then_some((32, 16)), false);
    }).map_err(|e| e.errno)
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

/// Kernels that have next hop objects can do it, if they have the module. In others it is
/// tried, if the program is there; if not, that is no matter of the kernel.
fn filters(c: &Caps) -> bool {
    if c.objects && module("nf_tables") {
        return true;
    }
    let mut p = std::process::Command::new("nft");
    p.args(["add table inet probe; add chain inet probe c { type filter hook prerouting priority -150 ; }; add rule inet probe c meta nfproto ipv4 ip dscp set 1 meta mark set 1"]);
    match p.stdin(std::process::Stdio::null()).stderr(std::process::Stdio::null()).stdout(std::process::Stdio::null()).status() {
        Ok(s) => s.success(),
        Err(_) => true,
    }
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
    let segments = caps.encap && srv6(&mut s, nl::Seg6Action::End, false).is_ok();
    let evpn = learned_elsewhere(&mut s);
    let has = [
        (Feature::Vrf, module("vrf") && rules_can(&mut s) || vrf(&mut s)),
        (Feature::Mpls, mpls(&caps)),
        (Feature::Srv6, segments),
        (Feature::Usid, segments && srv6(&mut s, nl::Seg6Action::End, true).is_ok()),
        // Known, if it only misses the VRF or the guarantee that there is one for a table.
        (Feature::SegmentsV4, segments && !matches!(srv6(&mut s, nl::Seg6Action::EndDt46(4242), false), Err(libc::EINVAL | libc::EOPNOTSUPP))),
        (Feature::Evpn, evpn),
        // What is needed besides came one version after these.
        (Feature::EvpnMh, evpn && caps.bridge_groups),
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
