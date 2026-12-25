//! VRRP over real interfaces, between ourselves and with the original FRR.

use testnet::*;

const MODULES: &[&dyn module_api::Module] = &[&vrrp::MODULE];

/// A router with the shared interfaces, attached to the network of `hub`.
fn router(hub: &Ns, name: &str, r: u8) -> Ns {
    let n = Ns::new(name);
    link((&n, "eth0", &format!("10.0.0.{r}/24")), (hub, &format!("port{r}"), ""));
    hub.ip(&format!("link set port{r} master br0"));
    // Otherwise Linux also speaks for the shared address on eth0, with its MAC.
    n.sh("sysctl -qw net.ipv4.conf.all.arp_ignore=1 net.ipv4.conf.all.arp_announce=2");
    let mut all = vec![("sh4", "01", "10.0.0.100/24")];
    if has_ipv6() {
        all.push(("sh6", "02", "2001:db8::100/64"));
    }
    for (i, f, a) in all {
        // Kernels before 4.5 cannot do this, see README.md.
        let random = !has_ipv6() || n.try_sh(&format!("ip link add {i} link eth0 type macvlan mode bridge; ip link set {i} addrgenmode random")).is_ok();
        if !has_ipv6() {
            n.sh(&format!("ip link add {i} link eth0 type macvlan mode bridge"));
        }
        n.sh(&format!("ip link set {i} address 00:00:5e:00:{f}:05; ip addr add {a} dev {i} $(echo {a} | grep -q : && echo nodad); ip link set {i} up"));
        if !random {
            n.sh(&format!("ip addr add fe80::5:{r}/64 dev {i} nodad"));
        }
    }
    n
}

fn hub() -> Ns {
    let h = Ns::new("hub");
    h.sh("ip link add br0 type bridge; echo 0 > /sys/class/net/br0/bridge/multicast_snooping; ip addr add 10.0.0.50/24 dev br0; ip link set br0 up");
    if has_ipv6() {
        h.ip("addr add 2001:db8::50/64 dev br0 nodad");
    }
    h
}

fn conf(settings: &str) -> String {
    let v6 = if has_ipv6() { " vrrp 5 ipv6 2001:db8::100\n" } else { "" };
    let s: String = settings.lines().map(|l| format!(" vrrp 5 {}\n", l.trim())).collect();
    format!("interface eth0\n vrrp 5\n{s} vrrp 5 ip 10.0.0.100\n{v6}exit\n")
}

fn supported() -> bool {
    available() && Ns::new("probe").try_sh("ip link add e type veth peer name f && ip link add shared link e type macvlan mode bridge").is_ok()
}

fn is(s: &str, state: &str) -> bool {
    let n = if has_ipv6() { 2 } else { 1 };
    s.lines().filter(|l| l.starts_with(" Status (v") && l.trim_end().ends_with(state)).count() == n
}

/// Kernels before 4.1, and many drivers, do not know `protodown`; there it is shut down.
fn held_down(n: &Ns) -> bool {
    let l = n.ip("link show sh4");
    l.contains("protodown on") || !l.contains(",UP")
}

/// The shared address answers.
fn answers(hub: &Ns) -> bool {
    hub.try_sh("ping -c1 -W1 10.0.0.100").is_ok() && (!has_ipv6() || hub.try_sh("ping -c1 -W1 2001:db8::100").is_ok())
}

#[test]
fn between_ourselves() {
    if !have("macvlan", supported()) {
        return;
    }
    let h = hub();
    let (a, b) = (router(&h, "a", 1), router(&h, "b", 2));
    let ha = Host::start(&a, MODULES, &conf("priority 200\nadvertisement-interval 300"));
    let hb = Host::start(&b, MODULES, &conf("advertisement-interval 300"));
    let show = |h: &Host| h.show("show vrrp");
    eventually("master and backup", 10, || is(&show(&ha), "Master") && is(&show(&hb), "Backup"));
    eventually("answers", 5, || answers(&h));
    assert!(h.sh("ip neigh show 10.0.0.100").contains("00:00:5e:00:01:05"));
    // The backup keeps its interface down.
    assert!(held_down(&b), "{}", b.ip("link show sh4"));
    // Its port fails.
    h.ip("link set port1 down");
    eventually("the other one takes over", 5, || is(&show(&hb), "Master"));
    eventually("answers", 5, || answers(&h));
    h.ip("link set port1 up");
    eventually("roles again", 10, || is(&show(&ha), "Master") && is(&show(&hb), "Backup"));
    // It says goodbye.
    drop(ha);
    eventually("the other one takes over", 2, || is(&show(&hb), "Master"));
    assert!(held_down(&a));
    eventually("answers", 5, || answers(&h));
    // By itself, from what the system has.
    hb.conf("interface eth0\n no vrrp 5\nexit\nvrrp autoconfigure");
    eventually("made by itself", 10, || is(&show(&hb), "Master") && show(&hb).contains("10.0.0.100"));
}

#[test]
fn with_frr() {
    if !have("macvlan", supported()) || !has_frr() {
        return;
    }
    let h = hub();
    let (a, b) = (router(&h, "a", 1), router(&h, "b", 2));
    let ha = Host::start(&a, MODULES, &conf("priority 200\nadvertisement-interval 300"));
    let f = Frr::start(&b, &["mgmtd", "vrrpd"], &conf("advertisement-interval 300"));
    let ours = || ha.show("show vrrp");
    let theirs = || f.vtysh(&["show vrrp"]);
    eventually("we are master", 15, || is(&ours(), "Master") && is(&theirs(), "Backup"));
    eventually("answers", 5, || answers(&h));
    ha.conf(&conf("priority 50\nadvertisement-interval 300"));
    eventually("FRR is master", 15, || is(&ours(), "Backup") && is(&theirs(), "Master"));
    eventually("answers", 5, || answers(&h));

    // The same display, but for counters and what differs between the two.
    let plain = |s: String| -> Vec<String> {
        let mine = ["Tx", "Rx", "transitions", "Primary IP", "Status", "Priority", "Skew", "Down Interval"];
        s.trim_start().lines().filter(|l| !mine.iter().any(|m| l.contains(m))).map(|l| l.trim().to_string()).collect()
    };
    assert_eq!(plain(ours()), plain(theirs()));
    let shape = |s: String| -> Vec<String> { s.trim_start().lines().map(|l| l.chars().take(38).collect::<String>()).collect() };
    assert_eq!(shape(ours()), shape(theirs()));
    let head = |s: String| -> Vec<String> { s.trim_start().lines().take(2).map(String::from).collect() };
    assert_eq!(head(ha.show("show vrrp summary")), head(f.vtysh(&["show vrrp summary"])));
    f.vtysh(&["configure terminal", "interface eth0", "vrrp 5 priority 77", "no vrrp 5 preempt", "vrrp 5 shutdown", "no vrrp 5 checksum-with-ipv4-pseudoheader", "vrrp 6 version 2"]);
    let mine = |s: String| -> Vec<String> { s.lines().filter(|l| l.contains(" vrrp ")).map(String::from).collect() };
    let text = mine(f.vtysh(&["show running-config"]));
    ha.conf(&format!("interface eth0\n no vrrp 5\n{}\n", text.join("\n")));
    assert_eq!(mine(ha.config()), text);
    f.vtysh(&["configure terminal", "interface eth0", "vrrp 5 priority 100", "vrrp 5 preempt", "no vrrp 5 shutdown", "vrrp 5 checksum-with-ipv4-pseudoheader", "no vrrp 6"]);
    ha.conf("interface eth0\n vrrp 5 preempt\n no vrrp 5 shutdown\n vrrp 5 checksum-with-ipv4-pseudoheader\n no vrrp 6\n");

    if has_ipv6() {
        return;
    }
    // Version 2, and version 3 with the other checksum.
    for (v, extra) in [(" version 2", ""), ("", " no vrrp 5 checksum-with-ipv4-pseudoheader\n")] {
        let c = format!("interface eth0\n vrrp 5{v}\n{extra}");
        ha.conf(&format!("{c} vrrp 5 priority 200\n vrrp 5 advertisement-interval 1000\n"));
        let mut cmds = vec!["configure terminal", "interface eth0"];
        let c = c.replace("interface eth0\n", "");
        cmds.extend(c.lines().map(|l| l.trim()));
        cmds.push("vrrp 5 advertisement-interval 1000");
        f.vtysh(&cmds);
        eventually("we are master", 15, || is(&ours(), "Master") && is(&theirs(), "Backup"));
        ha.conf("interface eth0\n vrrp 5 priority 50\n");
        eventually("FRR is master", 15, || is(&ours(), "Backup") && is(&theirs(), "Master"));
    }
}
