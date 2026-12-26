//! IS-IS and OpenFabric over real sockets, between ourselves: what neighbours, the kernel and
//! packets notice of a router whose process is replaced.

use isis::{Isis, OpenFabric};
use ldp_api::{Asking, LdpSync, TunnelSink};
use module_api::kernel::Feature;
use module_api::Module;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use testnet::*;

const MODULES: &[&dyn Module] = &[&bfd::MODULE, &Isis, &OpenFabric];

/// a - b - c: a network with a switch, which stays up when one end goes, and a direct link.
struct Row {
    a: Ns,
    b: Ns,
    c: Ns,
    switch: Ns,
}

fn row() -> Row {
    let [a, b, c, switch] = ["a", "b", "c", "s"].map(Ns::new);
    switch.ip("link add br0 type bridge");
    switch.ip("link set br0 up");
    link((&a, "eth0", "10.0.1.1/24"), (&switch, "pa", ""));
    link((&b, "eth0", "10.0.1.2/24"), (&switch, "pb", ""));
    switch.ip("link set pa master br0");
    switch.ip("link set pb master br0");
    link((&b, "eth1", "10.0.2.2/24"), (&c, "eth0", "10.0.2.3/24"));
    for (n, i) in [(&a, 1), (&b, 2), (&c, 3)] {
        n.ip(&format!("addr add 10.0.0.{i}/32 dev lo"));
        n.try_sh(&format!("ip addr add 2001:db8::{i}/128 dev lo")).unwrap_or_default();
    }
    Row { a, b, c, switch }
}

/// Short times, so that a neighbour gives up after three seconds.
fn conf(proto: &str, i: usize, each: &str, more: &str) -> String {
    let ifs = ["lo", "eth0", "eth1"].map(|n| {
        let mut s = format!("interface {n}\n ip router {proto} A\n ipv6 router {proto} A\n");
        if n != "lo" {
            s += &format!(" {proto} hello-interval 1\n {proto} hello-multiplier 3\n{each}");
        }
        if proto == "isis" && (n == "eth1" || n == "eth0" && i == 3) {
            s += " isis network point-to-point\n";
        }
        s + "exit\n"
    });
    format!("{}router {proto} A\n net 49.0001.0000.0000.000{i}.00\n{more}exit\n", ifs.concat())
}

impl Row {
    /// `each` is for the interfaces, `more` for the instances, with `%` for the number.
    fn hosts(&self, modules: &[&dyn Module], proto: &str, each: &str, more: &str) -> [Host; 3] {
        [(&self.a, 1), (&self.b, 2), (&self.c, 3)].map(|(n, i)| Host::start(n, modules, &conf(proto, i, each, &more.replace('%', &i.to_string()))))
    }
}

/// Echo requests all the time, with one lost if there is nobody for 5 ms.
struct Ping(Option<Child>);

impl Ping {
    fn start(from: &Ns, args: &str) -> Ping {
        let c = Command::new("ip").args(["netns", "exec", &from.name, "ping", "-q", "-i", "0.005"]).args(args.split(' ')).stdout(Stdio::piped()).spawn().unwrap();
        Ping(Some(c))
    }

    /// How many were sent, and how many have come back.
    fn end(mut self) -> (u32, u32) {
        let c = self.0.take().unwrap();
        sh(&format!("kill -INT {}", c.id())).unwrap();
        let text = String::from_utf8(c.wait_with_output().unwrap().stdout).unwrap();
        let of = |what: &str| text.lines().find_map(|l| l.split(", ").find_map(|p| p.strip_suffix(what)?.trim().parse().ok())).unwrap_or_else(|| panic!("{text}"));
        (of(" packets transmitted"), of(" received"))
    }
}

impl Drop for Ping {
    fn drop(&mut self) {
        if let Some(mut c) = self.0.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

/// The routes that change.
struct Monitor(Child, std::path::PathBuf);

impl Monitor {
    fn start(ns: &Ns) -> Monitor {
        let f = std::env::temp_dir().join(format!("monitor-{}", ns.name));
        let c = Command::new("ip").args(["-n", &ns.name, "monitor", "route"]).stdout(std::fs::File::create(&f).unwrap()).spawn().unwrap();
        Monitor(c, f)
    }
    fn seen(&self) -> String {
        std::fs::read_to_string(&self.1).unwrap()
    }
}

impl Drop for Monitor {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
        let _ = std::fs::remove_file(&self.1);
    }
}

/// What a router thinks of its neighbours and the network, without the times, and the number
/// of LSPs that it has got.
fn view(h: &Host, proto: &str) -> (String, String, String) {
    let not = |l: &&str| !["Expires in", "Last:"].iter().any(|w| l.contains(w));
    let flaps = |s: &str| s.split("Adjacency flaps: ").skip(1).map(|x| x.split(',').next().unwrap().to_string()).collect::<Vec<_>>();
    let n = h.show(&format!("show {proto} neighbor detail"));
    let neighbors = n.lines().filter(not).map(|l| format!("{l}\n")).collect::<String>() + &format!("{:?}", flaps(&n));
    // The column with what is left of the lifetime.
    let db = h.show(&format!("show {proto} database detail"));
    let held = |l: &str| {
        let w: Vec<&str> = l.split_whitespace().collect();
        if w.iter().any(|w| w.starts_with("0x0000")) { w.into_iter().enumerate().filter(|(_, w)| !w.parse::<u32>().is_ok_and(|n| n > 200)).map(|x| x.1).collect::<Vec<_>>().join(" ") } else { l.into() }
    };
    let s: serde_json::Value = serde_json::from_str(&h.show(&format!("show {proto} summary json"))).unwrap();
    let rx = s.pointer("/vrfs/0/areas/0/rx-pdu-type").unwrap_or_else(|| panic!("{s:#}"));
    let count = |k: &&String| ["lsp", "psnp"].iter().any(|p| k.to_lowercase().contains(p));
    let lsps = rx.as_object().unwrap().iter().filter(|(k, _)| count(k)).map(|(k, v)| format!("{k}: {v}, ")).collect();
    (neighbors, db.lines().map(held).collect::<Vec<_>>().join("\n"), lsps)
}

fn has(ns: &Ns, route: &str) -> bool {
    !ns.ip(&format!("route show {route}")).is_empty()
}

fn pause(ms: u64) {
    std::thread::sleep(Duration::from_millis(ms));
}

/// Both, with a designated router and without.
#[test]
fn nobody_notices() {
    if !available() {
        return;
    }
    let row = row();
    for (module, proto) in [(&Isis as &dyn Module, "isis"), (&OpenFabric, "openfabric")] {
        let hosts = row.hosts(MODULES, proto, "", "");
        eventually("routes", 40, || has(&row.a, "10.0.0.3") && has(&row.c, "10.0.0.1"));
        // Until all is said: the first ones are sent again if nobody acknowledges them.
        pause(12_000);
        let before = hosts.each_ref().map(|h| view(h, proto));
        // One for each level on the LAN.
        let flaps = if proto == "isis" { r#"["1", "1", "1"]"# } else { r#"["1", "1"]"# };
        assert!(before[1].0.ends_with(flaps), "{}", before[1].0);
        let monitors = [&row.a, &row.b, &row.c].map(Monitor::start);
        let ping = Ping::start(&row.a, "-I 10.0.0.1 10.0.0.3");
        pause(300);
        let mut slowest = Duration::ZERO;
        for h in [&hosts[1], &hosts[1], &hosts[0], &hosts[2], &hosts[1]] {
            slowest = slowest.max(h.replace(module));
            pause(1500);
        }
        // The new one cannot, and the old one goes on after more time than neighbours have
        // patience; then one that needs as long.
        for r in [Err("no".to_string()), Ok(())] {
            let works = r.is_ok();
            let got = hosts[1].try_replace(module, || {
                pause(4000);
                r
            });
            assert_eq!(got.is_ok(), works);
            pause(4000);
        }
        let (sent, back) = ping.end();
        eprintln!("{proto}: {sent} packets, {} lost, at most {slowest:?} between two processes", sent - back);
        assert_eq!((sent > 500, sent - back), (true, 0));
        for (h, before) in hosts.iter().zip(&before) {
            assert_eq!(&view(h, proto), before);
        }
        monitors.iter().for_each(|m| assert_eq!(m.seen(), ""));

        // The one that works now does everything: neighbours come and go.
        row.c.ip("link set eth0 down");
        eventually("no route", 5, || !has(&row.a, "10.0.0.3"));
        row.c.ip("link set eth0 up");
        eventually("a route", 30, || has(&row.a, "10.0.0.3"));
        // Also when that happens between two processes.
        hosts[1].try_replace(module, || {
            row.c.ip("link set eth0 down");
            Ok(())
        }).unwrap();
        eventually("no route", 5, || !has(&row.a, "10.0.0.3"));
        row.c.ip("link set eth0 up");
        eventually("a route", 30, || has(&row.a, "10.0.0.3"));
        // A goodbye is still one.
        hosts[1].conf(&format!("no router {proto} A"));
        eventually("no routes", 5, || !has(&row.a, "10.0.0.3") && !has(&row.b, "10.0.0.1"));
        // And this process can begin once more.
        hosts[1].conf(&conf(proto, 2, "", ""));
        eventually("routes again", 30, || has(&row.a, "10.0.0.3") && has(&row.b, "10.0.0.1"));
    }
}

/// Labels, segments of IPv6 with their backups, and another algorithm.
#[test]
fn segments() {
    if !available() || !has_ipv6() || !has_mpls() || !can(Feature::Srv6) {
        return;
    }
    let row = row();
    // A second way from b to c.
    link((&row.b, "eth2", "10.0.3.2/24"), (&row.c, "eth1", "10.0.3.3/24"));
    let more = " topology ipv6-unicast\n mpls-te on\n segment-routing on\n segment-routing node-msd 8\n segment-routing prefix 10.0.0.%/32 index %\n segment-routing prefix 2001:db8::%/128 index 10%\n \
                segment-routing prefix 10.0.0.%/32 algorithm 128 index 20%\n flex-algo 128\n  advertise-definition\n exit\n segment-routing srv6\n  locator L\n exit\n";
    let hosts = [(&row.a, 1), (&row.b, 2), (&row.c, 3)].map(|(n, i)| {
        let zebra = format!("segment-routing\n srv6\n  locators\n   locator L\n    prefix fc00:0:{i}::/48 block-len 32 node-len 16 func-bits 16\n   exit\n  exit\n exit\nexit\n");
        let mpls: String = ["lo", "eth0", "eth1", "eth2"].map(|n| format!("interface {n}\n mpls enable\nexit\n")).concat();
        let eth2 = "interface eth2\n ip router isis A\n ipv6 router isis A\n isis network point-to-point\n isis fast-reroute ti-lfa\nexit\n";
        let more = more.replace('%', &i.to_string());
        Host::start(n, MODULES, &(zebra + &mpls + &conf("isis", i, " isis fast-reroute ti-lfa\n", &more) + eth2))
    });
    let labels = |n: &Ns| n.ip("-M route show") + &n.ip("route show") + &n.ip("-6 route show").lines().filter(|l| l.contains("encap") || l.contains("nhid") || l.contains("proto isis")).collect::<String>();
    eventually("labels", 40, || row.a.ip("route show 10.0.0.3").contains("encap mpls") && row.b.ip("-M route show").lines().count() >= 9);
    pause(12_000);
    let all = |h: &Host| ["segment-routing node", "segment-routing srv6 node", "flex-algo", "route prefix-sid", "route backup", "mpls-te database detail"].map(|w| h.show(&format!("show isis {w}"))).concat();
    let state = || ([&row.a, &row.b, &row.c].map(labels), hosts.each_ref().map(|h| (view(h, "isis"), all(h), h.show("show mpls table"), h.show("show segment-routing srv6 sid"))));
    let before = state();
    assert!(before.1[1].1.contains("fc00:0:3::") && before.1[1].3.contains("fc00:0:2:"), "{:?}", before.1[1]);
    let monitors = [&row.a, &row.b, &row.c].map(Monitor::start);
    let pings = [Ping::start(&row.a, "-I 10.0.0.1 10.0.0.3"), Ping::start(&row.a, "-I 2001:db8::1 2001:db8::3")];
    pause(300);
    for h in [&hosts[1], &hosts[0], &hosts[2], &hosts[1]] {
        h.replace(&Isis);
        pause(1500);
    }
    for p in pings {
        let (sent, back) = p.end();
        assert_eq!((sent > 200, sent - back), (true, 0));
    }
    let after = state();
    for i in 0..3 {
        assert_eq!((&after.0[i], &after.1[i]), (&before.0[i], &before.1[i]));
    }
    monitors.iter().for_each(|m| assert_eq!(m.seen(), ""));
    // The labels of the neighbour that goes are free again.
    row.c.ip("link set eth0 down");
    eventually("the other way", 10, || row.a.ip("route show 10.0.0.3").contains("encap mpls") && !row.b.ip("-M route show").contains("eth1"));
}

/// The sessions stay, and the new process hears of their end.
#[test]
fn with_bfd() {
    if !available() {
        return;
    }
    let row = row();
    let hosts = row.hosts(MODULES, "isis", " isis bfd\n", "");
    let up = |h: &Host| h.show("show bfd peers").matches("Status: up").count();
    eventually("sessions", 30, || up(&hosts[1]) == 2 && has(&row.a, "10.0.0.3"));
    let downs = || hosts.each_ref().map(|h| h.show("show bfd peers counters").lines().filter(|l| l.contains("Session down events")).map(|l| l.trim().to_string()).collect::<Vec<_>>());
    let before = downs();
    assert_eq!(before[1], ["Session down events: 0"; 2]);
    for (h, m) in [(1, &Isis as &dyn Module), (0, &Isis), (1, &bfd::MODULE), (2, &Isis), (1, &Isis), (0, &bfd::MODULE)].map(|(i, m)| (&hosts[i], m)) {
        h.replace(m);
        pause(1200);
        assert_eq!((downs(), up(h)), (before.clone(), if std::ptr::eq(h, &hosts[1]) { 2 } else { 1 }));
    }
    // Hello would need three seconds.
    let start = std::time::Instant::now();
    row.switch.ip("link set pa nomaster");
    eventually("no neighbour", 5, || !hosts[1].show("show isis neighbor").contains("eth0"));
    assert!(start.elapsed() < Duration::from_millis(2500) || slow(), "{:?}", start.elapsed());
    row.switch.ip("link set pa master br0");
    eventually("the neighbour", 30, || up(&hosts[1]) == 2);
}

/// Routes that are redistributed belong to the new process as well, and to an instance that
/// is configured when others have them already.
#[test]
fn routes_from_elsewhere() {
    if !available() {
        return;
    }
    let row = row();
    let hosts = row.hosts(MODULES, "isis", "", " redistribute ipv4 kernel level-2\n");
    row.b.ip("route add 172.20.0.0/16 via 10.0.1.77");
    eventually("the route", 30, || has(&row.a, "172.20.0.0/16") && has(&row.c, "172.20.0.0/16"));
    pause(6000);
    let before = view(&hosts[0], "isis");
    hosts[1].replace(&Isis);
    pause(1000);
    assert_eq!(view(&hosts[0], "isis"), before);
    hosts[1].try_replace(&Isis, || {
        row.b.ip("route add 172.21.0.0/16 via 10.0.1.77");
        row.b.ip("route del 172.20.0.0/16");
        Ok(())
    }).unwrap();
    eventually("the other route", 10, || has(&row.a, "172.21.0.0/16") && !has(&row.a, "172.20.0.0/16"));
    hosts[1].conf("router isis B\n net 49.0002.0000.0000.0002.00\n redistribute ipv4 kernel level-2\nexit");
    let db = || hosts[1].show("show isis database detail");
    eventually("the route in both", 10, || db().split_once("Area B:").is_some_and(|(a, b)| a.contains("172.21.0.0/16") && b.contains("172.21.0.0/16")));
    hosts[1].replace(&Isis);
    pause(1000);
    assert_eq!(db().matches("172.21.0.0/16").count(), 2, "{}", db());
}

/// An area in a VRF beside another one.
#[test]
fn in_a_vrf() {
    if !available() || !can(Feature::Vrf) {
        return;
    }
    let row = row();
    row.b.ip("link add RED type vrf table 10");
    row.b.ip("link set RED up");
    row.b.ip("link set eth1 master RED");
    let hosts = [(&row.a, "A", "A"), (&row.b, "A", "B vrf RED"), (&row.c, "B", "B")].map(|(n, eth0, second)| {
        let i = if eth0 == "B" { 3 } else { 1 + (second != "A") as usize };
        let each = |n: &str, area: &str| format!("interface {n}\n ip router isis {area}\n isis hello-interval 1\n isis hello-multiplier 3\nexit\n");
        let area = |a: &str| format!("router isis {a}\n net 49.0001.0000.0000.000{i}.00\nexit\n");
        let own = if eth0 == second { String::new() } else { area(second) };
        Host::start(n, MODULES, &format!("{}{}{}{}{own}", each("lo", eth0), each("eth0", eth0), each("eth1", &second[..1]), area(eth0)))
    });
    eventually("routes", 40, || has(&row.b, "10.0.0.1") && has(&row.b, "10.0.0.3 table 10") && has(&row.c, "10.0.2.0/24"));
    pause(12_000);
    // What all three are called here, which tables cut.
    let name: String = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap().trim().chars().take(8).collect();
    let all = |h: &Host| [h.show("show isis vrf all neighbor"), h.show("show isis vrf all summary json"), h.show("show isis vrf all database")].map(|s| s.lines().filter(|l| l.contains(&name) || l.contains("Area") || l.contains("vrf")).map(|l| l.split_whitespace().filter(|w| !w.parse::<u32>().is_ok()).collect::<Vec<_>>().join(" ") + "\n").collect::<String>());
    let before = hosts.each_ref().map(all);
    assert_eq!((before[1][0].matches(" Up ").count(), before[1][1].contains("RED")), (4, true));
    let monitors = [&row.a, &row.b, &row.c].map(Monitor::start);
    for h in [&hosts[1], &hosts[0], &hosts[2], &hosts[1]] {
        h.replace(&Isis);
        pause(4000);
        assert_eq!(hosts.each_ref().map(all), before);
    }
    monitors.iter().for_each(|m| assert_eq!(m.seen(), ""));
    hosts[1].conf("no router isis B vrf RED");
    eventually("no route", 5, || !has(&row.b, "10.0.0.3 table 10") && has(&row.b, "10.0.0.1"));
}

type SyncSink = Box<dyn Fn(u32, bool) + Send + Sync>;

/// LDP as others see it.
#[derive(Clone, Default)]
struct Ldp(Arc<Mutex<Vec<SyncSink>>>);

impl LdpSync for Ldp {
    fn watch(&self, sink: SyncSink) -> Box<dyn Send + Sync> {
        self.0.lock().unwrap().push(sink);
        Box::new(())
    }
    fn remote_labels(&self, _: TunnelSink) -> Box<dyn Asking> {
        struct Nobody;
        impl Asking for Nobody {
            fn want(&self, _: std::collections::BTreeSet<ldp_api::Tunnel>) {}
        }
        Box::new(Nobody)
    }
}

/// An interface is ready until the next LDP says otherwise, or says nothing for a while.
#[test]
fn another_ldp() {
    if !available() {
        return;
    }
    let row = row();
    let hosts = row.hosts(MODULES, "isis", "", " mpls ldp-sync\n");
    let h = &hosts[1];
    // Only the direct link needs it.
    let i = row.b.ifindex("eth1");
    let ready = || h.show("show isis mpls ldp-sync").contains("  State: Sync achieved");
    let say = |l: &Ldp, up| l.0.lock().unwrap().iter().for_each(|f| f(i, up));
    let offer = |l: &Ldp| h.services.provide::<dyn LdpSync>(Arc::new(l.clone()));
    let one = Ldp::default();
    let s1 = offer(&one);
    eventually("neighbours", 30, || has(&row.a, "10.0.0.3"));
    assert!(!ready(), "{}", h.show("show isis mpls ldp-sync"));
    say(&one, true);
    eventually("synchronization", 5, ready);
    // Another process of LDP, then one of ours.
    let two = Ldp::default();
    let s2 = offer(&two);
    pause(1000);
    assert!(ready());
    say(&two, true);
    pause(6000);
    assert!(ready());
    h.replace(&Isis);
    say(&two, true);
    pause(6000);
    assert!(ready());
    // Neither process says anything any more.
    h.replace(&Isis);
    pause(1000);
    assert!(ready());
    eventually("no synchronization", 8, || !ready());
    say(&two, true);
    eventually("synchronization", 5, ready);
    let three = Ldp::default();
    let s3 = offer(&three);
    pause(1000);
    assert!(ready());
    eventually("no synchronization", 8, || !ready());
    // One that has gone.
    say(&three, true);
    eventually("synchronization", 5, ready);
    drop((s1, s2, s3));
    eventually("no synchronization", 2, || !ready());
}
