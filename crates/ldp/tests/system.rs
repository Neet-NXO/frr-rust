//! LDP over real sockets, between ourselves and with the original FRR.

use ldp::packet::{self, Body, Capabilities, Fec, Hello, Init, LabelMsg, LabelOp, Message, PORT};
use ldp_api::{Asking, LdpSync, RemoteLabels, Tunnel};
use module_api::{CmdError, Command, ConfigLine, Context, Instance, Module, Stop};
use proto_rt::wire::Rd;
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream, UdpSocket};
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

/// One every 5 ms, all of which are answered.
struct Ping(std::process::Child);
impl Ping {
    fn start(n: &Ns, from: &str, to: &str) -> Ping {
        let mut c = std::process::Command::new("ip");
        let c = c.args(["netns", "exec", &n.name, "ping", "-q", "-i", "0.005", "-W", "1", "-I", from, to]);
        Ping(c.stdout(std::process::Stdio::piped()).spawn().unwrap())
    }
    #[track_caller]
    fn end(mut self) {
        sh(&format!("kill -INT {}", self.0.id())).unwrap();
        let mut s = String::new();
        self.0.stdout.take().unwrap().read_to_string(&mut s).unwrap();
        self.0.wait().unwrap();
        println!("{s}");
        // The last one can be under way.
        let count: Vec<u32> = s.lines().find(|l| l.contains("transmitted")).unwrap().split(' ').filter_map(|w| w.parse().ok()).collect();
        assert!(count[0] > 200 && count[0] - count[1] <= 1, "{s}");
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
    let ping = Ping::start(&n[0], "1.1.1.1", "3.3.3.3");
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
    ping.end();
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

/// Sessions over IPv6, with labels for both.
#[test]
fn both_families_go_on() {
    if !available() || !has_ipv6() {
        return;
    }
    let mpls = has_mpls();
    let n = row(["a", "b", "c"]);
    for (i, a) in [(0, "eth0 1::1"), (1, "eth0 1::2"), (1, "eth1 2::2"), (2, "eth1 2::3")] {
        let (dev, a) = a.split_once(' ').unwrap();
        n[i].sh(&format!("ip addr add 2001:db8:{a}/64 dev {dev} nodad"));
    }
    let conf = |r: u8, ifs: &[&str], routes: &[(u8, &str)]| {
        let mut s: String = routes.iter().map(|(o, via)| format!("ipv6 route 2001:db8::{o}/128 2001:db8:{via}\n")).collect();
        s += &conf(r, ifs, "", "");
        let ifs: String = ifs.iter().map(|i| format!("  interface {i}\n  exit\n")).collect();
        s + &format!("mpls ldp\n address-family ipv6\n  discovery transport-address 2001:db8::{r}\n{ifs} exit-address-family\nexit\n")
    };
    for (i, n) in n.iter().enumerate() {
        n.sh(&format!("ip addr add 2001:db8::{}/128 dev lo; sysctl -qw net.ipv6.conf.all.forwarding=1", i + 1));
    }
    let ha = Host::start(&n[0], &[&ldp::MODULE], &conf(1, &["eth0"], &[(2, "1::2"), (3, "1::2")]));
    let hb = Host::start(&n[1], &[&ldp::MODULE], &conf(2, &["eth0", "eth1"], &[(1, "1::1"), (3, "2::3")]));
    let hc = Host::start(&n[2], &[&ldp::MODULE], &conf(3, &["eth1"], &[(2, "2::2"), (1, "2::2")]));
    let hosts = [&ha, &hb, &hc];
    eventually("sessions over IPv6", 40, || {
        let s = hb.show("show mpls ldp neighbor");
        ["1.1.1.1", "3.3.3.3"].iter().all(|i| s.contains(&format!("ipv6 {i}         OPERATIONAL")))
    });
    let bindings = |h: &Host| h.show("show mpls ldp binding json");
    eventually("labels", 10, || {
        let route = |i: usize, p: &str| n[i].sh(&format!("ip -{} route show {p}", if p.contains(':') { 6 } else { 4 })).contains("encap mpls");
        ["3.3.3.3/32", "2001:db8::3/128"].iter().all(|p| ha.show(&format!("show mpls ldp binding {p}")).contains(" yes"))
            && (!mpls || route(0, "3.3.3.3") && route(0, "2001:db8::3") && route(2, "1.1.1.1") && route(2, "2001:db8::1"))
    });
    let watches = [0, 1, 2].map(|i| Kernel::watch(&n[i]));
    std::thread::sleep(secs(2));
    let all = || hosts.map(|h| (sessions(h), bindings(h), h.show("show mpls ldp discovery json")));
    let before = all();
    let start = Instant::now();
    let pings = [Ping::start(&n[0], "1.1.1.1", "3.3.3.3"), Ping::start(&n[0], "2001:db8::1", "2001:db8::3")];
    for h in [&hb, &ha, &hb, &hc] {
        replace(h);
        assert_eq!(all(), before);
    }
    std::thread::sleep(secs(20));
    assert_eq!(all(), before);
    for (h, nbr) in [(&ha, "2.2.2.2"), (&hc, "2.2.2.2"), (&hb, "1.1.1.1"), (&hb, "3.3.3.3")] {
        assert!(seconds_up(h, nbr) + 1 >= start.elapsed().as_secs());
    }
    pings.into_iter().for_each(Ping::end);
    for w in &watches {
        assert_eq!(w.changes(), Vec::<String>::new());
    }
    // The sockets that listen are still there for both.
    ha.show("clear mpls ldp neighbor");
    hc.show("clear mpls ldp neighbor");
    eventually("they have ended", 5, || seconds_up_or_0(&ha, "2.2.2.2") + seconds_up_or_0(&hc, "2.2.2.2") < 15);
    eventually("again", 40, || up(&hb, "1.1.1.1") && up(&hb, "3.3.3.3"));
}

/// An IGP that wants labels of a distant router asks the successor for them again, but not at
/// once.
#[test]
fn labels_for_an_igp_go_on() {
    if !available() {
        return;
    }
    type News = (Tunnel, Option<RemoteLabels>);
    let n = row(["a", "b", "c"]);
    let ha = Host::start(&n[0], &[&ldp::MODULE], &conf(1, &["eth0"], "", ""));
    let hb = Host::start(&n[1], &[&ldp::MODULE], &conf(2, &["eth0", "eth1"], "", ""));
    let hc = Host::start(&n[2], &[&ldp::MODULE], &conf(3, &["eth1"], "  discovery targeted-hello accept\n", ""));
    let service = Arc::new(Mutex::new(None::<Arc<dyn LdpSync>>));
    let s = service.clone();
    let _sub = ha.services.watch::<dyn LdpSync>(move |l| *s.lock().unwrap() = l);
    let t = |p: &str| -> Tunnel { ([3, 3, 3, 3].into(), p.parse().unwrap()) };
    let want = [t("2.2.2.2/32"), t("3.3.3.3/32"), t("7.7.7.7/32")];
    let ask = || -> (Box<dyn Asking>, std::sync::mpsc::Receiver<News>) {
        let (tx, rx) = std::sync::mpsc::channel();
        let s = service.lock().unwrap().clone().unwrap();
        let a = s.remote_labels(Box::new(move |t, l| tx.send((t, l)).unwrap()));
        a.want(want.into());
        (a, rx)
    };

    let mut known = BTreeMap::new();
    let (mut asking, mut rx) = ask();
    eventually("labels", 40, || {
        known.extend(rx.try_iter());
        known.values().flatten().count() == 2
    });
    assert!(up(&ha, "3.3.3.3") && known[&want[2]].is_none());
    // The labels do not need the sessions of the one between, which can come up later.
    eventually("the other sessions", 20, || up(&ha, "2.2.2.2") && up(&hb, "3.3.3.3") && up(&hc, "2.2.2.2"));
    std::thread::sleep(secs(1));
    let before = [&ha, &hb, &hc].map(sessions);
    let start = Instant::now();
    for h in [&ha, &hc, &ha] {
        let new = std::ptr::eq(h, &ha);
        replace(h);
        std::thread::sleep(secs(5));
        if new {
            (asking, rx) = ask();
            assert_eq!(rx.try_iter().collect::<BTreeMap<_, _>>(), known, "all of it at once");
        }
        assert!(rx.recv_timeout(secs(1)).is_err());
        assert_eq!([&ha, &hb, &hc].map(sessions), before);
    }
    // For longer than the successor would wait.
    std::thread::sleep(secs(35));
    assert!(rx.try_recv().is_err() && seconds_up(&ha, "3.3.3.3") + 1 >= start.elapsed().as_secs());
    // This one waits, and nobody comes.
    replace(&ha);
    drop(asking);
    std::thread::sleep(secs(20));
    assert!(up(&ha, "3.3.3.3"));
    eventually("the end of the session", 15, || !up(&ha, "3.3.3.3") && !up(&hc, "1.1.1.1"));
    assert!(up(&ha, "2.2.2.2"));
}

fn seconds_up_or_0(h: &Host, nbr: &str) -> u64 {
    if up(h, nbr) { seconds_up(h, nbr) } else { 0 }
}

/// Hellos are valid for three seconds, and what is said in sessions for 15.
fn impatient(r: u8, ifs: &[&str], global: &str) -> String {
    conf(r, ifs, "  session holdtime 15\n", &(global.to_string() + " discovery hello interval 1\n discovery hello holdtime 3\n"))
}

#[test]
fn a_successor_that_is_slow_or_fails() {
    if !available() {
        return;
    }
    let n = row(["a", "b", "c"]);
    let ha = Host::start(&n[0], &[&ldp::MODULE], &impatient(1, &["eth0"], ""));
    let hb = Host::start(&n[1], &[&ldp::MODULE], &impatient(2, &["eth0", "eth1"], ""));
    let hc = Host::start(&n[2], &[&ldp::MODULE], &impatient(3, &["eth1"], ""));
    let hosts = [&ha, &hb, &hc];
    let all = || hosts.map(|h| (sessions(h), h.show("show mpls ldp binding json")));
    eventually("sessions", 20, || up(&hb, "1.1.1.1") && up(&hb, "3.3.3.3"));
    eventually("labels", 5, || ha.show("show mpls ldp binding 3.3.3.3/32").contains(" yes") && hc.show("show mpls ldp binding 1.1.1.1/32").contains(" yes"));
    let before = all();
    let start = Instant::now();
    // As long as the time that it may take: longer than a hello is valid, and than the interval
    // of keepalives.
    for i in 0..6 {
        let r = replace_after(&hb, || {
            std::thread::sleep(millis(4800));
            if i % 3 == 2 { Ok(()) } else { Err("no".into()) }
        });
        assert_eq!(r.is_ok(), i % 3 == 2);
        assert_eq!(all(), before);
    }
    assert!(seconds_up(&ha, "2.2.2.2") + 1 >= start.elapsed().as_secs());
    std::thread::sleep(secs(16));
    assert_eq!(all(), before);

    // What happens in the meantime is dealt with by whoever goes on.
    for fails in [true, false] {
        let r = replace_after(&hb, || {
            n[1].sh("ip link set eth1 down");
            // It says it again, and does not get an answer.
            ha.conf("mpls ldp\n address-family ipv4\n  label local advertise explicit-null");
            std::thread::sleep(secs(1));
            if fails { Err("no".into()) } else { Ok(()) }
        });
        assert_eq!(r.is_err(), fails);
        eventually("the session on the link has ended", 3, || !up(&hb, "3.3.3.3") && !up(&hc, "2.2.2.2"));
        eventually("the other label", 3, || hb.show("show mpls ldp binding 1.1.1.1/32").contains("exp-null"));
        assert!(seconds_up(&ha, "2.2.2.2") + 1 >= start.elapsed().as_secs());
        n[1].sh("ip link set eth1 up");
        ha.conf("mpls ldp\n address-family ipv4\n  no label local advertise explicit-null");
        eventually("again", 25, || up(&hb, "3.3.3.3") && up(&hc, "2.2.2.2"));
        eventually("the first label", 3, || hb.show("show mpls ldp binding 1.1.1.1/32").contains("imp-null"));
    }
}

#[test]
fn passwords_and_pseudowires_go_on() {
    if !available() {
        return;
    }
    let n = row(["a", "b", "c"]);
    let pw = |peer: u8, id: u32| {
        format!("l2vpn V type vpls\n member pseudowire mpw0\n  neighbor lsr-id {peer}.{peer}.{peer}.{peer}\n  pw-id {id}\n exit\nexit\n")
    };
    let secret = |r: u8| format!(" neighbor {r}.{r}.{r}.{r} password secret\n");
    let ha = Host::start(&n[0], &[&ldp::MODULE], &(impatient(1, &["eth0"], &(secret(2) + &secret(3))) + &pw(3, 100)));
    let hb = Host::start(&n[1], &[&ldp::MODULE], &impatient(2, &["eth0", "eth1"], &secret(1)));
    let hc = Host::start(&n[2], &[&ldp::MODULE], &(impatient(3, &["eth1"], &secret(1)) + &pw(1, 100)));
    let hosts = [&ha, &hb, &hc];
    let ready = || {
        let vc = |h: &Host| h.show("show l2vpn atom vc").contains("V                UP");
        up(&ha, "2.2.2.2") && up(&ha, "3.3.3.3") && up(&hb, "3.3.3.3") && vc(&ha) && vc(&hc)
    };
    eventually("sessions and the pseudowire", 40, ready);
    let all = || hosts.map(|h| (sessions(h), h.show("show mpls ldp binding json"), h.show("show l2vpn atom binding"), h.show("show mpls ldp discovery json")));
    std::thread::sleep(secs(1));
    let before = all();
    let start = Instant::now();
    for h in [&ha, &hc, &hb, &ha] {
        replace(h);
        assert_eq!(all(), before);
    }
    std::thread::sleep(secs(20));
    assert_eq!(all(), before);
    assert!(seconds_up(&ha, "3.3.3.3").min(seconds_up(&hb, "1.1.1.1")) + 1 >= start.elapsed().as_secs());

    // The socket that listens knows the passwords, and those who have none may not connect.
    let failures = |h: &Host| h.show("show mpls ldp neighbor 3.3.3.3 detail");
    for h in [&ha, &hc] {
        h.show("clear mpls ldp neighbor");
        eventually("again", 40, ready);
        assert!(failures(&ha).contains("TCP MD5 Signature"));
    }
    hc.conf("mpls ldp\n neighbor 1.1.1.1 password other");
    eventually("no session", 5, || !up(&ha, "3.3.3.3"));
    std::thread::sleep(secs(5));
    assert!(!up(&ha, "3.3.3.3") && up(&ha, "2.2.2.2"));
    replace(&hc);
    replace(&ha);
    hc.conf("mpls ldp\n neighbor 1.1.1.1 password secret");
    eventually("again", 60, ready);
}

/// A neighbor that does with its connection what it wants. Its hellos end with it.
struct Fake {
    id: Ipv4Addr,
    tcp: TcpStream,
    msg: u32,
    _hellos: std::sync::mpsc::Sender<()>,
}

/// Says hello from eth0 of `n`.
fn hellos(n: &Ns, id: Ipv4Addr) -> std::sync::mpsc::Sender<()> {
    let (tx, rx) = std::sync::mpsc::channel();
    n.run(move || {
        let s = UdpSocket::bind(("10.0.1.2", PORT)).unwrap();
        std::thread::spawn(move || {
            let hello = Hello { hold: 15, transport4: Some(id), sequence: Some(1), ..Default::default() };
            let p = pdu(id, 1, Body::Hello(hello));
            while rx.recv_timeout(secs(1)) == Err(std::sync::mpsc::RecvTimeoutError::Timeout) {
                let _ = s.send_to(&p, ("224.0.0.2", PORT));
            }
        });
    });
    tx
}
fn pdu(id: Ipv4Addr, msg: u32, body: Body) -> Vec<u8> {
    let mut b = vec![];
    packet::start_pdu(&mut b, id);
    Message { id: msg, body }.write(&mut b);
    packet::finish_pdu(&mut b);
    b
}

impl Fake {
    fn write(&mut self, body: Body) {
        self.msg += 1;
        self.tcp.write_all(&pdu(self.id, self.msg, body)).unwrap();
    }
    /// The messages of the next PDU.
    fn read(&mut self) -> Vec<Message> {
        let mut b = vec![0; packet::PDU_HEADER];
        self.tcp.read_exact(&mut b).unwrap();
        let (len, id) = packet::header(&b, packet::MAX_PDU).unwrap().unwrap();
        assert_eq!(id, Ipv4Addr::new(1, 1, 1, 1));
        b.resize(len, 0);
        self.tcp.read_exact(&mut b[packet::PDU_HEADER..]).unwrap();
        let mut r = Rd(&b[packet::PDU_HEADER..]);
        std::iter::from_fn(|| (!r.is_empty()).then(|| packet::message(&mut r).unwrap().unwrap())).collect()
    }
    fn begin(&mut self) {
        self.tcp.set_read_timeout(Some(secs(10))).unwrap();
        self.write(Body::Init(Init {
            keepalive: 180,
            on_demand: false,
            loop_detection: false,
            path_vector_limit: 0,
            max_pdu: 0,
            receiver: [1, 1, 1, 1].into(),
            receiver_space: 0,
            caps: Capabilities::default(),
        }));
        self.write(Body::KeepAlive);
    }
}

/// Router a, the namespace of a neighbor that is none, and `routes` static routes over it.
fn half(routes: u32) -> (Ns, Ns, Host) {
    let (a, b) = (Ns::new("a"), Ns::new("b"));
    link((&a, "eth0", "10.0.1.1/24"), (&b, "eth0", "10.0.1.2/24"));
    a.sh("ip addr add 1.1.1.1/32 dev lo");
    b.sh("ip route add 224.0.0.0/4 dev eth0; ip route add 1.1.1.1 via 10.0.1.1; echo 0 > /proc/sys/net/ipv4/ip_forward");
    let mut c: String = (0..routes).map(|i| format!("ip route 20.0.{}.{}/32 10.0.1.2\n", i / 256, i % 256)).collect();
    c += "ip route 9.9.9.9/32 10.0.1.2\nip route 0.9.9.9/32 10.0.1.2\n";
    let h = Host::start(&a, &[&ldp::MODULE], &(c + &conf(1, &["eth0"], "", "")));
    (a, b, h)
}

/// Neither what has arrived in part gets lost, nor what could be sent only in part.
#[test]
fn streams_go_on() {
    if !available() {
        return;
    }
    const N: u32 = 2000;
    let (a, b, h) = half(N);
    // Then not much gets out before it is read.
    a.sh("sysctl -qw net.ipv4.tcp_wmem=\"4096 4096 4096\"");
    b.sh("sysctl -qw net.ipv4.tcp_rmem=\"4096 4096 4096\"; ip addr add 9.9.9.9/32 dev lo; \
          ip route change 1.1.1.1 via 10.0.1.1 src 9.9.9.9");
    let id = Ipv4Addr::new(9, 9, 9, 9);
    let _hellos = hellos(&b, id);
    let there = || h.show("show mpls ldp neighbor").contains("9.9.9.9");
    eventually("the first hello", 5, there);
    let tcp = b.run(|| TcpStream::connect(("1.1.1.1", PORT)).unwrap());
    let mut f = Fake { id, tcp, msg: 1, _hellos };
    f.begin();
    eventually("the session", 5, || up(&h, "9.9.9.9"));

    // In every message there is one, between its parts.
    let label = |p: &str, l| Body::Label(LabelMsg::new(LabelOp::Mapping, Fec::Prefix(p.parse().unwrap()), Some(l)));
    for i in 0..8u32 {
        let p = pdu(id, 100 + i, label(&format!("20.0.0.{i}/32"), 700 + i));
        let (x, y) = p.split_at([1, 3, 9, 10, 13, 20, p.len() - 1, p.len()][i as usize]);
        f.tcp.write_all(x).unwrap();
        // Not every time: they can also arrive after the last look.
        if i % 2 == 0 {
            std::thread::sleep(millis(100));
        }
        replace(&h);
        f.tcp.write_all(y).unwrap();
        eventually("the label", 5, || h.show(&format!("show mpls ldp binding 20.0.0.{i}/32")).contains(&format!(" {} ", 700 + i)));
    }
    let mut all = BTreeMap::new();
    let mut last = 0;
    for n in 1.. {
        if all.len() == N as usize {
            break;
        }
        for m in f.read() {
            assert!(m.id > last, "{} after {last}", m.id);
            last = m.id;
            match m.body {
                Body::Label(LabelMsg { op: LabelOp::Mapping, fecs, label, .. }) => {
                    let Fec::Prefix(p) = fecs[0] else { panic!("{fecs:?}") };
                    if p.to_string().starts_with("20.") {
                        assert!(all.insert(p, label).is_none(), "{p} twice");
                    }
                }
                Body::Init(_) | Body::KeepAlive | Body::Address { .. } => {}
                b => panic!("{b:?}"),
            }
        }
        if n % 3 == 0 {
            replace(&h);
        }
    }
    // And both ends agree on what was said.
    let s = h.show("show mpls ldp binding 20.0.0.0/8 longer-prefixes json");
    let s: serde_json::Value = serde_json::from_str(&s).unwrap();
    for b in s["bindings"].as_array().unwrap() {
        let p = b["prefix"].as_str().unwrap().parse().unwrap();
        assert_eq!(all[&p].unwrap().to_string(), b["localLabel"]);
    }
    assert!(up(&h, "9.9.9.9"));
}

/// A connection that is still being set up.
#[test]
fn a_connection_goes_on() {
    if !available() {
        return;
    }
    let (_a, b, h) = half(3);
    // With this id, it is not the one that connects.
    let id = Ipv4Addr::new(0, 9, 9, 9);
    let l = b.run(|| TcpListener::bind(("0.0.0.0", PORT)).unwrap());
    let _hellos = hellos(&b, id);
    eventually("the first hello", 5, || h.show("show mpls ldp neighbor").contains("0.9.9.9"));
    // Its address is nowhere.
    replace(&h);
    b.sh("ip addr add 0.9.9.9/32 dev lo");
    replace(&h);
    let (tcp, _) = l.accept().unwrap();
    replace(&h);
    let mut f = Fake { id, tcp, msg: 1, _hellos };
    f.begin();
    eventually("the session", 5, || up(&h, "0.9.9.9"));
    f.write(Body::Label(LabelMsg::new(LabelOp::Mapping, Fec::Prefix("20.0.0.1/32".parse().unwrap()), Some(77))));
    eventually("the label", 5, || h.show("show mpls ldp binding 20.0.0.1/32").contains(" 77 "));
}

/// Not even if it is there before the first hello says that there has to be a signature.
#[test]
fn a_connection_without_a_signature() {
    if !available() {
        return;
    }
    let (_a, b, h) = half(0);
    h.conf("mpls ldp\n neighbor 9.9.9.9 password secret");
    b.sh("ip addr add 9.9.9.9/32 dev lo; ip route change 1.1.1.1 via 10.0.1.1 src 9.9.9.9");
    let id = Ipv4Addr::new(9, 9, 9, 9);
    let connect = || b.run(|| TcpStream::connect_timeout(&"1.1.1.1:646".parse().unwrap(), secs(2)));
    let tcp = connect().unwrap();
    std::thread::sleep(millis(500));
    let mut f = Fake { id, tcp, msg: 1, _hellos: hellos(&b, id) };
    f.begin();
    let mut buf = [0; 100];
    assert!(matches!(f.tcp.read(&mut buf), Ok(0) | Err(_)));
    assert!(h.show("show mpls ldp neighbor").contains("9.9.9.9") && !up(&h, "9.9.9.9"));
    assert!(connect().is_err());
}

/// LDP, with commands that stop it for a restart, and start it again.
struct Restarts;
struct Restarted {
    ctx: Context,
    inner: Mutex<Arc<dyn Instance>>,
    lines: Mutex<Vec<ConfigLine>>,
}
impl Module for Restarts {
    fn name(&self) -> &'static str {
        "ldp"
    }
    fn commands(&self) -> &'static [Command] {
        ldp::MODULE.commands()
    }
    fn start(&self, ctx: Context) -> Result<Arc<dyn Instance>, String> {
        let inner = Mutex::new(ldp::MODULE.start(ctx.clone())?);
        Ok(Arc::new(Restarted { ctx, inner, lines: Mutex::default() }))
    }
}
impl Restarted {
    fn inner(&self) -> Arc<dyn Instance> {
        self.inner.lock().unwrap().clone()
    }
}
impl Instance for Restarted {
    fn configure(&self, lines: &[ConfigLine]) -> Vec<Result<(), CmdError>> {
        self.lines.lock().unwrap().extend_from_slice(lines);
        self.inner().configure(lines)
    }
    fn running_config(&self) -> String {
        self.inner().running_config()
    }
    fn command(&self, line: &str, out: &mut dyn Write) -> Result<(), CmdError> {
        match line {
            "stop for a restart" => {
                self.ctx.hold_routes(secs(60));
                self.inner().stop(Stop::Restart);
            }
            "start again" => {
                let new = ldp::MODULE.start(self.ctx.clone()).unwrap();
                new.configure(&self.lines.lock().unwrap());
                *self.inner.lock().unwrap() = new;
            }
            l => return self.inner().command(l, out),
        }
        Ok(())
    }
    fn stop(&self, why: Stop) {
        self.inner().stop(why);
    }
}

#[test]
fn a_restart_leaves_the_labels() {
    if !available() || !has_mpls() {
        return;
    }
    let n = row(["a", "b", "c"]);
    let ha = Host::start(&n[0], &[&ldp::MODULE], &conf(1, &["eth0"], "", ""));
    let hb = Host::start(&n[1], &[&Restarts], &conf(2, &["eth0", "eth1"], "", ""));
    let _hc = Host::start(&n[2], &[&ldp::MODULE], &conf(3, &["eth1"], "", ""));
    let ready = || up(&hb, "1.1.1.1") && up(&hb, "3.3.3.3") && ["1.1.1.1", "3.3.3.3"].iter().all(|a| hb.show(&format!("show mpls ldp binding {a}/32")).contains(" yes"));
    eventually("sessions and labels", 25, ready);
    let table = || (hb.show("show mpls fec"), hb.show("show mpls table"), n[1].sh("ip -f mpls route"));
    let complete = || {
        let (fecs, labels, _) = table();
        fecs.contains("1.1.1.1/32") && fecs.contains("3.3.3.3/32") && labels.contains("10.0.1.1") && labels.contains("10.0.2.3")
    };
    std::thread::sleep(secs(1));
    let before = table();
    assert!(complete(), "{before:?}");
    let _ = hb.show("stop for a restart");
    assert!(!up(&ha, "2.2.2.2"), "it says goodbye");
    std::thread::sleep(secs(1));
    assert_eq!(table(), before);
    let _ = hb.show("start again");
    eventually("sessions and labels", 25, ready);
    assert!(complete());
}
