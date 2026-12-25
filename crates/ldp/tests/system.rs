//! LDP over real sockets, between ourselves and with the original FRR.

use ldp_api::LdpSync;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use testnet::*;

/// Three routers in a row, a - b - c, with loopbacks 1.1.1.1 to 3.3.3.3.
fn row(names: [&str; 3]) -> [Ns; 3] {
    let n = names.map(Ns::new);
    link(
        (&n[0], "eth0", "10.0.1.1/24"),
        (&n[1], "eth0", "10.0.1.2/24"),
    );
    link(
        (&n[1], "eth1", "10.0.2.2/24"),
        (&n[2], "eth1", "10.0.2.3/24"),
    );
    for (i, n) in n.iter().enumerate() {
        n.sh(&format!(
            "ip addr add {0}.{0}.{0}.{0}/32 dev lo; sysctl -qw net.ipv4.ip_forward=1",
            i + 1
        ));
    }
    n
}

fn routes(r: u8) -> &'static str {
    match r {
        1 => "ip route 2.2.2.2/32 10.0.1.2\nip route 3.3.3.3/32 10.0.1.2\n",
        2 => "ip route 1.1.1.1/32 10.0.1.1\nip route 3.3.3.3/32 10.0.2.3\n",
        _ => "ip route 2.2.2.2/32 10.0.2.2\nip route 1.1.1.1/32 10.0.2.2\n",
    }
}

fn conf(r: u8, ifs: &[&str], af: &str, global: &str) -> String {
    let mpls: String = ifs
        .iter()
        .filter(|_| has_mpls())
        .map(|i| format!("interface {i}\n mpls enable\nexit\n"))
        .collect();
    let mut s = format!("{mpls}{}mpls ldp\n router-id {r}.{r}.{r}.{r}\n{global} address-family ipv4\n  discovery transport-address {r}.{r}.{r}.{r}\n{af}", routes(r));
    for i in ifs {
        s += &format!("  interface {i}\n  exit\n");
    }
    s + " exit-address-family\nexit\n"
}

/// The same for FRR, where static routes would need two more daemons: they are
/// put in the kernel instead.
fn frr(ns: &Ns, conf: &str) -> Frr {
    let (routes, conf): (Vec<&str>, Vec<&str>) = conf
        .lines()
        .partition(|l| l.starts_with("ip route") || l.starts_with("ipv6 route"));
    for r in routes {
        let w: Vec<&str> = r.split(' ').collect();
        ns.sh(&format!("ip route add {} via {}", w[2], w[3]));
    }
    // So is this, which is a command of zebra.
    let mut conf = conf.join("\n");
    for i in ["eth0", "eth1"] {
        let block = format!("interface {i}\n mpls enable\nexit\n");
        if conf.contains(&block) {
            conf = conf.replace(&block, "");
            ns.sh(&format!(
                "sysctl -qw net.mpls.platform_labels=100000 net.mpls.conf.{i}.input=1"
            ));
        }
    }
    // Several instances would otherwise fight over one control socket.
    // ldpd drops its privileges before it binds there.
    let dir = format!("/tmp/frr-{}.ctl", ns.name);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o777)).unwrap();
    Frr::start(
        ns,
        &[&format!("ldpd --ctl_socket /tmp/frr-{}.ctl", ns.name)],
        &conf,
    )
}

fn up(h: &Host, nbr: &str) -> bool {
    h.show("show mpls ldp neighbor")
        .lines()
        .any(|l| l.contains(nbr) && l.contains("OPERATIONAL"))
}

/// Columns of a table without the times.
fn table(s: &str) -> Vec<Vec<String>> {
    let mut l: Vec<Vec<String>> = s
        .lines()
        .skip(1)
        .filter(|l| !l.is_empty())
        .map(|l| {
            l.split_whitespace()
                .filter(|w| w.split(':').count() != 3)
                .map(String::from)
                .collect()
        })
        .collect();
    l.sort();
    l
}

#[test]
fn labels_between_ourselves() {
    if !available() {
        return;
    }
    let [a, b, c] = row(["a", "b", "c"]);
    let ha = Host::start(&a, &[&ldp::MODULE], &conf(1, &["eth0"], "", ""));
    let hb = Host::start(&b, &[&ldp::MODULE], &conf(2, &["eth0", "eth1"], "", ""));
    eventually("interface", 3, || {
        ha.show("show mpls ldp ipv4 interface")
            .contains("eth0        ACTIVE")
    });
    let hc = Host::start(&c, &[&ldp::MODULE], &conf(3, &["eth1"], "", ""));
    eventually("sessions", 15, || up(&hb, "1.1.1.1") && up(&hb, "3.3.3.3"));
    eventually("labels", 5, || {
        let s = ha.show("show mpls ldp binding 3.3.3.3/32");
        s.contains("2.2.2.2") && s.contains("yes") && !s.contains("imp-null")
    });
    // Stopping says goodbye.
    drop(hc);
    eventually("session closed", 3, || !up(&hb, "3.3.3.3"));
    ha.conf("no mpls ldp");
    eventually("session closed", 3, || !up(&hb, "1.1.1.1"));
    assert!(!a.sh("cat /proc/net/udp").contains(":0286"));
    ha.conf(&conf(1, &["eth0"], "", ""));
    eventually("session again", 15, || up(&hb, "1.1.1.1"));
    eventually("labels again", 5, || {
        ha.show("show mpls ldp binding 3.3.3.3/32")
            .contains("2.2.2.2")
    });
}

#[test]
fn forwarding() {
    if !available() || !has_mpls() {
        return;
    }
    let n = row(["a", "b", "c"]);
    let ifs: [&[&str]; 3] = [&["eth0"], &["eth0", "eth1"], &["eth1"]];
    let mut hosts = vec![];
    for (i, n) in n.iter().enumerate() {
        let explicit = if i == 2 {
            "  label local advertise explicit-null\n"
        } else {
            ""
        };
        hosts.push(Host::start(
            n,
            &[&ldp::MODULE],
            &conf(i as u8 + 1, ifs[i], explicit, ""),
        ));
    }
    // And one for the answers.
    eventually("label switched paths", 20, || {
        n[0].sh("ip route show 3.3.3.3").contains("encap mpls")
            && n[2].sh("ip route show 1.1.1.1").contains("encap mpls")
            && n[1].sh("ip -f mpls route").contains("via inet 10.0.1.1")
            && n[1]
                .sh("ip -f mpls route")
                .contains("as to 0 via inet 10.0.2.3")
    });
    n[1].sh("sysctl -qw net.ipv4.ip_forward=0");
    // Router b does not forward IP any more, so this must be MPLS.
    n[0].sh("ping -c 2 -W 2 -I 1.1.1.1 3.3.3.3");
    hosts[2].conf("mpls ldp\n address-family ipv4\n  no label local advertise explicit-null");
    eventually("label popped before the end", 10, || {
        !n[1].sh("ip -f mpls route").contains("as to 0")
            && n[1].sh("ip -f mpls route").contains("via inet 10.0.2.3")
    });
    drop(hosts);
    assert!(!n[0].sh("ip route").contains("encap") && n[1].sh("ip -f mpls route").is_empty());
}

/// Panics with everything about the session unless it comes up.
fn wait_up(h: &Host, nbr: &str, f: &Frr, us: &str) {
    let theirs = || f.vtysh(&["show mpls ldp neighbor"]);
    let ok = || {
        up(h, nbr)
            && theirs()
                .lines()
                .any(|l| l.contains(us) && l.contains("OPERATIONAL"))
    };
    let end = std::time::Instant::now() + std::time::Duration::from_secs(25);
    while !ok() {
        if std::time::Instant::now() > end {
            panic!(
                "no session with {nbr}\n{}\n{}\n{}",
                h.show("show mpls ldp neighbor detail"),
                theirs(),
                f.log("ldpd")
            );
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
}

#[test]
fn interoperates_with_frr() {
    if !available() || !has_frr() {
        return;
    }
    // FRR in the middle.
    let [a, b, c] = row(["a", "b", "c"]);
    let f = frr(&b, &conf(2, &["eth0", "eth1"], "", ""));
    let ha = Host::start(&a, &[&ldp::MODULE], &conf(1, &["eth0"], "", ""));
    let hc = Host::start(&c, &[&ldp::MODULE], &conf(3, &["eth1"], "", ""));
    // We connect to it from c, and it connects to us at a.
    wait_up(&ha, "2.2.2.2", &f, "1.1.1.1");
    wait_up(&hc, "2.2.2.2", &f, "3.3.3.3");
    eventually("labels", 5, || {
        ha.show("show mpls ldp binding 3.3.3.3/32").contains(" yes")
    });
    // What FRR says it gave us is what we have.
    let theirs = |p: &str| f.vtysh(&[&format!("show mpls ldp binding {p} detail")]);
    for p in [
        "1.1.1.1/32",
        "2.2.2.2/32",
        "3.3.3.3/32",
        "10.0.1.0/24",
        "10.0.2.0/24",
    ] {
        let local = |s: &str| {
            s.lines()
                .find_map(|l| {
                    l.trim()
                        .strip_prefix("Local binding: label: ")
                        .map(String::from)
                })
                .unwrap_or_default()
        };
        let ours = || ha.show(&format!("show mpls ldp binding {p} detail"));
        let agreed = || {
            let (t, o) = (theirs(p), ours());
            // Without a route there is no label, nor does FRR give any if the
            // kernel does not support them.
            if (p.starts_with("10.") || !has_mpls()) && (local(&t) == "-" || local(&o) == "-") {
                return true;
            }
            local(&t) != "-"
                && o.contains(&format!("2.2.2.2:0, label {}", local(&t)))
                && t.contains(&format!("1.1.1.1:0, label {}", local(&o)))
        };
        let end = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !agreed() {
            assert!(
                std::time::Instant::now() < end,
                "{p}\n{}\n{}",
                theirs(p),
                ours()
            );
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    }
    // The same tables, apart from the point of view.
    for cmd in [
        "show mpls ldp neighbor",
        "show mpls ldp discovery",
        "show mpls ldp interface",
        "show mpls ldp binding",
    ] {
        let heads = |s: String| s.lines().next().unwrap_or_default().to_string();
        assert_eq!(
            heads(f.vtysh(&[cmd])).trim_end(),
            heads(ha.show(cmd)).trim_end()
        );
        assert_eq!(
            table(&f.vtysh(&[cmd]))[0].len(),
            table(&ha.show(cmd))[0].len(),
            "{cmd}"
        );
    }
    // The same keys in JSON at any depth; names of things (with digits) differ.
    fn keys(v: &serde_json::Value, out: &mut std::collections::BTreeSet<String>) {
        match v {
            serde_json::Value::Object(o) => o.iter().for_each(|(k, v)| {
                if !k.contains(|c: char| c.is_ascii_digit()) {
                    out.insert(k.clone());
                }
                keys(v, out);
            }),
            serde_json::Value::Array(a) => a.iter().for_each(|v| keys(v, out)),
            _ => {}
        }
    }
    let shape = |s: String| {
        let mut out = Default::default();
        keys(
            &serde_json::from_str(&s).unwrap_or_else(|e| panic!("{e}: {s}")),
            &mut out,
        );
        out
    };
    let mut differ = vec![];
    for cmd in [
        "neighbor",
        "neighbor detail",
        "neighbor capabilities",
        "binding",
        "binding detail",
        "discovery",
        "discovery detail",
        "interface",
        "igp-sync",
    ] {
        let cmd = format!("show mpls ldp {cmd} json");
        let (theirs, ours) = (f.vtysh(&[&cmd]), ha.show(&cmd));
        if shape(theirs.clone()) != shape(ours.clone()) {
            differ.push(format!("{cmd}\n{theirs}\n{ours}"));
        }
    }
    assert!(differ.is_empty(), "{}", differ.join("\n"));

    // Changes on either side.
    hc.conf("no ip route 1.1.1.1/32 10.0.2.2");
    eventually("withdrawal", 5, || {
        !theirs("1.1.1.1/32").contains("3.3.3.3:0, label")
    });
    if !has_mpls() {
        return;
    }
    b.sh("ip route del 3.3.3.3");
    eventually("withdrawal by FRR", 5, || {
        !ha.show("show mpls ldp binding 3.3.3.3/32")
            .contains("2.2.2.2")
    });
    b.sh("ip route add 3.3.3.3 via 10.0.2.3");
    eventually("new label from FRR", 5, || {
        ha.show("show mpls ldp binding 3.3.3.3/32").contains(" yes")
    });
    ha.conf("access-list P permit 3.3.3.3/32\nmpls ldp\n address-family ipv4\n  label remote accept for P");
    assert!(!ha
        .show("show mpls ldp binding 2.2.2.2/32")
        .contains("2.2.2.2  "));
    ha.conf("mpls ldp\n address-family ipv4\n  no label remote accept for P");
    eventually("labels after a request", 5, || {
        ha.show("show mpls ldp binding 2.2.2.2/32")
            .lines()
            .any(|l| l.contains("2.2.2.2/32") && l.contains(" yes"))
    });

    // Passwords.
    ha.conf("mpls ldp\n neighbor 2.2.2.2 password secret");
    eventually("no session", 5, || !up(&ha, "2.2.2.2"));
    std::thread::sleep(std::time::Duration::from_secs(8));
    assert!(!up(&ha, "2.2.2.2"));
    f.vtysh(&[
        "configure terminal",
        "mpls ldp",
        "neighbor 1.1.1.1 password secret",
    ]);
    wait_up(&ha, "2.2.2.2", &f, "1.1.1.1");
    assert!(ha
        .show("show mpls ldp neighbor 2.2.2.2 detail")
        .contains("Authentication: TCP MD5 Signature"));
    // A reset by either side is recovered from.
    f.vtysh(&["clear mpls ldp neighbor 1.1.1.1"]);
    wait_up(&ha, "2.2.2.2", &f, "1.1.1.1");
}

#[test]
fn targeted_with_frr() {
    if !available() || !has_frr() {
        return;
    }
    // A pseudowire from a to FRR at c, over b.
    let [a, b, c] = row(["a", "b", "c"]);
    let pw = |peer: &str, x: &str| {
        format!("l2vpn V type vpls\n member pseudowire mpw0\n  neighbor lsr-id {peer}\n  pw-id 100\n{x} exit\nexit\n")
    };
    let ha = Host::start(
        &a,
        &[&ldp::MODULE],
        &(conf(1, &["eth0"], "", "") + &pw("3.3.3.3", "")),
    );
    let _hb = Host::start(&b, &[&ldp::MODULE], &conf(2, &["eth0", "eth1"], "", ""));
    let f = frr(&c, &(conf(3, &["eth1"], "", "") + &pw("1.1.1.1", "")));
    wait_up(&ha, "3.3.3.3", &f, "1.1.1.1");
    eventually("pseudowire", 10, || {
        ha.show("show l2vpn atom vc")
            .contains("V                UP")
    });
    let theirs = || f.vtysh(&["show l2vpn atom binding"]);
    let ours = || ha.show("show l2vpn atom binding");
    let label = |s: &str, k: &str| {
        s.lines()
            .find_map(|l| l.trim().strip_prefix(k).map(|l| l.trim().to_string()))
            .unwrap_or_default()
    };
    assert!(!label(&ours(), "Local Label:").is_empty());
    eventually("the same labels", 5, || {
        label(&ours(), "Local Label:") == label(&theirs(), "Remote Label:")
            && label(&ours(), "Remote Label:") == label(&theirs(), "Local Label:")
    });
    let without = || {
        let end = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !theirs()
            .split("Remote")
            .nth(1)
            .is_some_and(|r| r.contains("Cbit: 0"))
            || ours().matches("Cbit: 0").count() != 2
        {
            assert!(
                std::time::Instant::now() < end,
                "control word\n{}\n{}\n{}",
                theirs(),
                ours(),
                f.log("ldpd")
            );
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    };
    // Negotiation of the control word, with either side against it.
    ha.conf("l2vpn V type vpls\n member pseudowire mpw0\n  control-word exclude");
    without();
    ha.conf("l2vpn V type vpls\n member pseudowire mpw0\n  no control-word exclude");
    f.vtysh(&[
        "configure terminal",
        "l2vpn V type vpls",
        "member pseudowire mpw0",
        "control-word exclude",
    ]);
    without();
}

#[test]
fn dual_stack_with_frr() {
    if !available() || !has_frr() || !has_ipv6() {
        return;
    }
    let (a, b) = (Ns::new("a"), Ns::new("b"));
    link(
        (&a, "eth0", "10.0.1.1/24 2001:db8:1::1/64"),
        (&b, "eth0", "10.0.1.2/24 2001:db8:1::2/64"),
    );
    a.sh("ip addr add 1.1.1.1/32 dev lo; ip addr add 2001:db8::1/128 dev lo");
    b.sh("ip addr add 2.2.2.2/32 dev lo; ip addr add 2001:db8::2/128 dev lo");
    let conf = |r: u8, o: u8, x: &str| {
        format!("ip route {o}.{o}.{o}.{o}/32 10.0.1.{o}\nipv6 route 2001:db8::{o}/128 2001:db8:1::{o}\nmpls ldp\n router-id {r}.{r}.{r}.{r}\n{x} address-family ipv4\n  discovery transport-address {r}.{r}.{r}.{r}\n  interface eth0\n  exit\n exit-address-family\n address-family ipv6\n  discovery transport-address 2001:db8::{r}\n  interface eth0\n  exit\n exit-address-family\nexit\n")
    };
    let ha = Host::start(&a, &[&ldp::MODULE], &conf(1, 2, ""));
    let f = frr(&b, &conf(2, 1, ""));
    eventually("session over IPv6", 40, || {
        ha.show("show mpls ldp neighbor")
            .contains("ipv6 2.2.2.2         OPERATIONAL")
    });
    for p in ["2.2.2.2/32", "2001:db8::2/128"] {
        eventually(p, 5, || {
            ha.show(&format!("show mpls ldp binding {p}"))
                .contains(" yes")
        });
    }
    ha.conf("mpls ldp\n dual-stack transport-connection prefer ipv4");
    f.vtysh(&[
        "configure terminal",
        "mpls ldp",
        "dual-stack transport-connection prefer ipv4",
    ]);
    eventually("session over IPv4", 60, || {
        ha.show("show mpls ldp neighbor")
            .contains("ipv4 2.2.2.2         OPERATIONAL")
    });
    eventually("labels", 5, || {
        ha.show("show mpls ldp binding 2001:db8::2/128")
            .contains(" yes")
    });
}

/// Another process goes on for this one, as in an upgrade.
fn replace(h: &Host) {
    replace_after(h, || Ok(())).unwrap();
}
fn replace_after(h: &Host, between: impl Fn() -> Result<(), String>) -> Result<(), String> {
    let end = Instant::now() + secs(5);
    loop {
        // The RIB has to have answered the last one.
        match h.try_replace(&ldp::MODULE, &between) {
            Err(e) if e.contains("just taken over") && Instant::now() < end => std::thread::sleep(millis(50)),
            r => return r.map(drop),
        }
    }
}
fn secs(s: u64) -> Duration {
    Duration::from_secs(s)
}
fn millis(s: u64) -> Duration {
    Duration::from_millis(s)
}

/// What a router knows of its sessions: all but how long they are there, and what is only
/// there to keep them.
fn sessions(h: &Host) -> String {
    let all: serde_json::Value = serde_json::from_str(&h.show("show mpls ldp neighbor detail json")).unwrap();
    let mut o = String::new();
    for (id, n) in all.as_object().unwrap() {
        for k in ["tcpLocalPort", "tcpRemotePort", "state", "discoverySources", "sentMessages", "receivedMessages"] {
            let v: Vec<String> = match &n[k] {
                serde_json::Value::Array(a) => a.iter().map(|v| v.to_string()).filter(|v| !v.contains("keepalive")).collect(),
                v => vec![v.to_string()],
            };
            o += &format!("{id} {k} {v:?}\n");
        }
    }
    o
}
fn seconds_up(h: &Host, nbr: &str) -> u64 {
    let s = h.show("show mpls ldp neighbor");
    let l = s.lines().find(|l| l.contains(nbr) && l.contains("OPERATIONAL")).unwrap_or_else(|| panic!("{nbr}: {s}"));
    let t: Vec<u64> = l.split_whitespace().last().unwrap().split(':').map(|n| n.parse().unwrap()).collect();
    t.iter().fold(0, |s, n| s * 60 + n)
}

/// What the kernel is told about routes from now on.
struct Kernel(std::process::Child, std::path::PathBuf);
impl Kernel {
    fn watch(n: &Ns) -> Kernel {
        let file = std::env::temp_dir().join(format!("routes-{}", n.name));
        let out = std::fs::File::create(&file).unwrap();
        let mut c = std::process::Command::new("ip");
        let c = c.args(["netns", "exec", &n.name, "ip", "monitor", "route"]).stdout(out).spawn().unwrap();
        // It says that it has begun by what it sees.
        let k = Kernel(c, file);
        eventually("ip monitor", 5, || {
            n.sh("ip route add 192.0.2.1 dev lo; ip route del 192.0.2.1 dev lo");
            k.seen().contains("192.0.2.1")
        });
        k
    }
    fn seen(&self) -> String {
        std::fs::read_to_string(&self.1).unwrap()
    }
    fn changes(&self) -> Vec<String> {
        self.seen().lines().filter(|l| !l.contains("192.0.2.1")).map(String::from).collect()
    }
}
impl Drop for Kernel {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
        let _ = std::fs::remove_file(&self.1);
    }
}

#[test]
fn another_process_goes_on() {
    if !available() {
        return;
    }
    let mpls = has_mpls();
    let n = row(["a", "b", "c"]);
    let more: String = (0..300).map(|i| format!("ip route 20.0.{}.{}/32 10.0.2.3\n", i / 256, i % 256)).collect();
    let ha = Host::start(&n[0], &[&ldp::MODULE], &conf(1, &["eth0"], "", ""));
    let hb = Host::start(&n[1], &[&ldp::MODULE], &(more + &conf(2, &["eth0", "eth1"], "", "")));
    let hc = Host::start(&n[2], &[&ldp::MODULE], &conf(3, &["eth1"], "", ""));
    let bindings = |h: &Host| h.show("show mpls ldp binding json");
    eventually("sessions", 20, || up(&hb, "1.1.1.1") && up(&hb, "3.3.3.3"));
    eventually("labels", 5, || {
        let all = |h: &Host| bindings(h).contains("20.0.1.43/32") && bindings(h).contains("20.0.0.0/32");
        all(&ha) && all(&hc) && (!mpls || n[1].sh("ip -f mpls route").contains("via inet 10.0.2.3") && n[0].sh("ip route show 3.3.3.3").contains("encap mpls"))
    });
    if mpls {
        // Then it must be the labels that get packets through.
        eventually("the way back", 5, || n[2].sh("ip route show 1.1.1.1").contains("encap mpls"));
        n[1].sh("sysctl -qw net.ipv4.ip_forward=0");
    }

    // The interfaces in sync, as an IGP is told.
    let (tx, events) = std::sync::mpsc::channel::<Option<Vec<(u32, bool)>>>();
    let watch = Mutex::new(None);
    let _sub = hb.services.watch::<dyn LdpSync>(move |s| {
        let Some(s) = s else { return tx.send(None).unwrap() };
        let at_once = Arc::new(Mutex::new(vec![]));
        let list = at_once.clone();
        *watch.lock().unwrap() = Some(s.watch(Box::new(move |i, up| list.lock().unwrap().push((i, up)))));
        tx.send(Some(at_once.lock().unwrap().clone())).unwrap();
    });
    eventually("both in sync", 15, || hb.show("show mpls ldp igp-sync").matches("exchange complete").count() == 2);
    assert!(events.try_iter().count() > 0);

    let hosts = [&ha, &hb, &hc];
    let watches = [0, 1, 2].map(|i| Kernel::watch(&n[i]));
    // That was a route, of which they told each other.
    std::thread::sleep(secs(1));
    let before: Vec<_> = hosts.iter().map(|h| (sessions(h), bindings(h))).collect();
    let since = Instant::now() - secs(seconds_up(&ha, "2.2.2.2").min(seconds_up(&hc, "2.2.2.2")));
    let mut ping = std::process::Command::new("ip")
        .args(["netns", "exec", &n[0].name, "ping", "-q", "-i", "0.005", "-W", "1", "-I", "1.1.1.1", "3.3.3.3"])
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    std::thread::sleep(millis(200));
    let links = [n[1].ifindex("eth0"), n[1].ifindex("eth1")].map(|i| (i, true));
    for h in [&hb, &hb, &ha, &hc, &hb] {
        replace(h);
        for (h, (s, b)) in hosts.iter().zip(&before) {
            assert_eq!((&sessions(h), &bindings(h)), (s, b));
        }
    }
    // One service followed the other, and it knew all of this at once.
    let all: Vec<_> = events.try_iter().map(|e| e.map(|mut l| { l.sort(); l })).collect();
    assert_eq!(all, vec![Some(links.to_vec()); 3]);
    // Longer than hellos and keepalives are valid.
    std::thread::sleep(secs(20));
    for (h, (s, b)) in hosts.iter().zip(&before) {
        assert_eq!((&sessions(h), &bindings(h)), (s, b));
    }
    for (h, nbr) in [(&ha, "2.2.2.2"), (&hc, "2.2.2.2"), (&hb, "1.1.1.1"), (&hb, "3.3.3.3")] {
        assert!(secs(seconds_up(h, nbr) + 2) > since.elapsed(), "{nbr} is up for {}", seconds_up(h, nbr));
    }
    sh(&format!("kill -INT {}", ping.id())).unwrap();
    let mut s = String::new();
    std::io::Read::read_to_string(&mut ping.stdout.take().unwrap(), &mut s).unwrap();
    ping.wait().unwrap();
    println!("{s}");
    // The last one can be under way.
    let count: Vec<u32> = s.lines().find(|l| l.contains("transmitted")).unwrap().split(' ').filter_map(|w| w.parse().ok()).collect();
    assert!(count[0] > 200 && count[0] - count[1] <= 1, "{s}");
    for w in &watches {
        assert_eq!(w.changes(), Vec::<String>::new());
    }
    drop(watches);

    // It takes part in everything that comes: a route, a new session, the end.
    hb.conf("ip route 20.0.2.1/32 10.0.2.3\nno ip route 20.0.0.7/32 10.0.2.3");
    eventually("news", 5, || bindings(&ha).contains("20.0.2.1/32") && !bindings(&ha).contains("20.0.0.7/32"));
    hc.show("clear mpls ldp neighbor");
    ha.show("clear mpls ldp neighbor");
    eventually("sessions have ended", 5, || seconds_up_or_0(&ha, "2.2.2.2") + seconds_up_or_0(&hc, "2.2.2.2") < 15);
    eventually("sessions again", 20, || up(&hb, "1.1.1.1") && up(&hb, "3.3.3.3") && up(&ha, "2.2.2.2") && up(&hc, "2.2.2.2"));
    eventually("labels again", 5, || bindings(&ha).contains("20.0.2.1/32"));
    hb.conf("no mpls ldp");
    eventually("goodbye", 3, || !up(&ha, "2.2.2.2") && !up(&hc, "2.2.2.2"));
    assert!(!n[1].sh("cat /proc/net/udp").contains(":0286"));
    if mpls {
        eventually("no labels", 5, || n[1].sh("ip -f mpls route").is_empty());
    }
}

fn seconds_up_or_0(h: &Host, nbr: &str) -> u64 {
    if up(h, nbr) { seconds_up(h, nbr) } else { 0 }
}
