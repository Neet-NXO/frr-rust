//! A router in the middle with everything it can do is upgraded, with all of its processes.
//! Its neighbours are not to notice.

use serde_json::Value;
use std::collections::BTreeMap;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use testnet::*;

mod router;
use router::Router;

/// 1 -e0---e0- 2 -e1---e0- 3, where 2 is the one. Beside each link there is another one, f0
/// and f1, for OpenFabric, which cannot share one with IS-IS. The first of these also has a
/// virtual router of VRRP, of which 2 is the master, and a tunnel of NHRP, whose hub is 2. Where
/// there is MPLS, a label of a policy of 2 leads from 1 to 9.9.9.9 on 3.
struct Line {
    r: Vec<Router>,
}

fn conf(r: u8, ports: &[(&str, &str)]) -> String {
    let (v6, mpls) = (has_ipv6(), has_mpls());
    let mut s = String::from("bfd\n profile quick\n  detect-multiplier 3\n  receive-interval 100\n  transmit-interval 100\n exit\nexit\n");
    s += &format!("interface lo\n ip address {r}.{r}.{r}.{r}/32\n ip ospf area 0\n ip router isis one\nexit\n");
    for (i, net) in ports {
        s += &format!("interface {i}\n ip address {net}.{r}/24\n ip ospf area 0\n ip ospf hello-interval 1\n ip ospf dead-interval 4\n ip ospf bfd profile quick\n");
        s += &format!(" ip router isis one\n isis hello-interval 1\n isis hello-multiplier 4\n isis network point-to-point\n");
        s += " ip pim\n ip pim hello 1\n ip igmp\n babel hello-interval 1000\n";
        if v6 {
            s += &format!(" ipv6 address 2001:db8:{}::{r}/64\n ipv6 ospf6 area 0\n ipv6 ospf6 hello-interval 1\n ipv6 ospf6 dead-interval 4\n", &net[5..]);
            s += " ipv6 pim\n ipv6 pim hello 1\n ipv6 mld\n";
        }
        s += if mpls { " mpls enable\nexit\n" } else { "exit\n" };
        let (i, net) = (i.replace('e', "f"), net.replace("10.0.", "172.16."));
        s += &format!("interface {i}\n ip address {net}.{r}/24\n ip router openfabric two\n openfabric hello-interval 1\n openfabric hello-multiplier 4\nexit\n");
    }
    if r < 3 {
        s += &format!("interface f0\n vrrp 5\n vrrp 5 priority {r}00\n vrrp 5 advertisement-interval 100\n vrrp 5 ip 172.16.1.100\nexit\n");
        if has_tunnels() {
            s += "interface dm0\n ip nhrp network-id 42\n ip nhrp holdtime 5\n tunnel source f0\n";
            s += if r == 1 { " ip nhrp nhs dynamic nbma 172.16.1.2\nexit\n" } else { "exit\n" };
        }
    }
    s += &format!("router ospf\n ospf router-id {r}.{r}.{r}.{r}\nexit\n");
    s += &format!("router isis one\n net 49.0001.0000.0000.000{r}.00\n is-type level-1\nexit\nrouter openfabric two\n net 49.0002.0000.0000.000{r}.00\nexit\n");
    s += "router rip\n network 10.0.0.0/8\n timers basic 2 8 8\nexit\nrouter eigrp 7\n network 10.0.0.0/8\nexit\nrouter babel\n network e0\n network e1\nexit\n";
    s += "router pim\n rp 2.2.2.2\nexit\n";
    if v6 {
        s += &format!("router ospf6\n ospf6 router-id {r}.{r}.{r}.{r}\nexit\nrouter ripng\n network ::/0\nexit\n");
    }
    if mpls {
        s += &format!("mpls ldp\n router-id {r}.{r}.{r}.{r}\n address-family ipv4\n  discovery transport-address {r}.{r}.{r}.{r}\n");
        s += &ports.iter().map(|(i, _)| format!("  interface {i}\n  exit\n")).collect::<String>();
        s += " exit-address-family\nexit\n";
        if r == 2 {
            s += "mpls lsp 17003 10.0.2.3 17003\nsegment-routing\n traffic-eng\n  segment-list A\n   index 1 mpls label 17003\n  exit\n";
            s += "  policy color 1 endpoint 3.3.3.3\n   binding-sid 1111\n   candidate-path preference 100 name a explicit segment-list A\n  exit\n exit\nexit\n";
        }
    }
    s += &format!("router bgp 6500{r}\n bgp router-id {r}.{r}.{r}.{r}\n no bgp ebgp-requires-policy\n no bgp network import-check\n timers bgp 1 3\n network 198.51.{r}0.0/24\n");
    for n in [r - 1, r + 1].iter().filter(|n| (1..=3).contains(*n)) {
        let link = r.min(*n);
        s += &format!(" neighbor 10.0.{link}.{n} remote-as 6500{n}\n neighbor 10.0.{link}.{n} bfd profile quick\n");
    }
    s + "exit\n"
}

impl Line {
    fn new() -> Line {
        let ns: Vec<Ns> = (1..=3).map(|r| Ns::new(&r.to_string())).collect();
        link((&ns[0], "e0", ""), (&ns[1], "e0", ""));
        link((&ns[1], "e1", ""), (&ns[2], "e0", ""));
        link((&ns[0], "f0", ""), (&ns[1], "f0", ""));
        link((&ns[1], "f1", ""), (&ns[2], "f0", ""));
        let ports: [&[(&str, &str)]; 3] = [&[("e0", "10.0.1")], &[("e0", "10.0.1"), ("e1", "10.0.2")], &[("e0", "10.0.2")]];
        let r = ns.into_iter().zip(1..).map(|(n, r)| {
            n.sh(&format!("sysctl -qw net.ipv4.ip_forward=1; ip addr add 198.51.{r}0.1/32 dev lo"));
            if r < 3 {
                n.sh("ip link add sh4 link f0 type macvlan mode bridge; ip link set sh4 address 00:00:5e:00:01:05; ip addr add 172.16.1.100/24 dev sh4; ip link set sh4 up");
                n.sh("sysctl -qw net.ipv4.conf.all.arp_ignore=1 net.ipv4.conf.all.arp_announce=2");
            }
            if r < 3 && has_tunnels() {
                n.sh(&format!("ip tunnel add dm0 mode gre key 42 ttl 64 dev f0; ip link set dm0 up; ip addr add 172.31.0.{r}/32 dev dm0"));
            }
            if r == 1 && has_tunnels() {
                n.sh("ip route add 172.31.0.0/24 via 172.31.0.2 dev dm0 onlink");
            }
            if r == 1 && has_mpls() {
                n.sh("ip route add 9.9.9.9/32 encap mpls 1111 via 10.0.1.2 dev e0 onlink");
            }
            if r == 3 && has_mpls() {
                n.sh("sysctl -qw net.mpls.platform_labels=100000 net.mpls.conf.e0.input=1; ip addr add 9.9.9.9/32 dev lo; ip -f mpls route add 17003 dev lo");
            }
            Router::start(n, &conf(r, ports[r as usize - 1]))
        });
        Line { r: r.collect() }
    }
}

/// h:m:s
fn clock(t: &str) -> Option<u64> {
    (t.split(':').count() == 3).then(|| t.split(':').try_fold(0, |s, x| Some(s * 60 + x.parse::<u64>().ok()?)))?
}

fn has_tunnels() -> bool {
    static HAS: std::sync::LazyLock<bool> = std::sync::LazyLock::new(|| Ns::new("probe").try_sh("ip tunnel add dm0 mode gre key 1").is_ok());
    *HAS
}

/// How long each neighbour has been there, in seconds.
fn ages(r: &Router) -> BTreeMap<String, u64> {
    fn secs(k: &str, v: &Value) -> Option<u64> {
        match (k, v) {
            ("peerUptimeMsec" | "lastPrgrsvChangeMsec", v) => Some(v.as_u64()? / 1000),
            ("uptime", Value::Number(n)) => n.as_u64(),
            // 5s, 1m2s
            ("last-ago", v) => v.as_str()?.split_inclusive(['h', 'm', 's']).try_fold(0, |s, x| {
                let unit = [("h", 3600), ("m", 60), ("s", 1)].iter().find(|u| x.ends_with(u.0))?.1;
                Some(s + x[..x.len() - 1].parse::<u64>().ok()? * unit)
            }),
            ("upTime" | "uptime", v) => clock(v.as_str()?),
            _ => None,
        }
    }
    fn find(at: &str, v: &Value, out: &mut BTreeMap<String, u64>) {
        match v {
            Value::Object(o) => o.iter().for_each(|(k, v)| match secs(k, v) {
                Some(t) => { out.insert(at.into(), t); }
                None => find(&format!("{at} {k}"), v, out),
            }),
            Value::Array(l) => l.iter().enumerate().for_each(|(i, v)| find(&format!("{at} {i}"), v, out)),
            _ => {}
        }
    }
    let mut out = BTreeMap::new();
    for c in ["bgp summary", "bfd peers", "ip ospf neighbor detail", "isis neighbor detail", "openfabric neighbor detail", "mpls ldp neighbor", "ip pim neighbor", "ipv6 pim neighbor"] {
        find(c, &serde_json::from_str(&r.show(&format!("show {c} json"))).unwrap_or_default(), &mut out);
    }
    let t = r.show("show ipv6 ospf6 neighbor detail");
    t.lines().filter_map(|l| clock(l.split_once("Full for a duration of ")?.1)).enumerate().for_each(|(i, t)| { out.insert(format!("ospf6 {i}"), t); });
    let t = r.show("show ip eigrp neighbor");
    t.lines().filter_map(|l| clock(l.split_whitespace().nth(4)?)).enumerate().for_each(|(i, t)| { out.insert(format!("eigrp {i}"), t); });
    out
}

/// What stays as it is, of protocols that do not say for how long it has been so.
fn state(r: &Router) -> Vec<String> {
    let all = ["show vrrp summary", "show ip nhrp nhs", "show ip nhrp cache", "show sr-te policy"].map(|c| r.show(c));
    // NHRP also says whether an entry is in use: U.
    all.iter().flat_map(|t| t.lines()).map(|l| l.split_whitespace().filter(|w| clock(w).is_none()).map(|w| if w == "UT" { "T" } else { w }).collect::<Vec<_>>().join(" ")).collect()
}

/// Something that runs in the background and tells at its end what it has seen.
struct Watch(Child);
impl Watch {
    fn new(r: &Router, args: &str) -> Watch {
        Watch(Command::new("ip").args(["netns", "exec", &r.ns.name]).args(args.split(' ')).stdin(Stdio::null()).stdout(Stdio::piped()).spawn().unwrap())
    }
    fn end(self) -> String {
        sh(&format!("kill -INT {}", self.0.id())).unwrap();
        String::from_utf8(self.0.wait_with_output().unwrap().stdout).unwrap()
    }
}

/// What nobody but the router itself may see.
struct Before {
    at: Instant,
    ages: Vec<BTreeMap<String, u64>>,
    states: Vec<Vec<String>>,
    logs: Vec<usize>,
    routes: Vec<Vec<Watch>>,
    pings: Vec<Watch>,
}

impl Line {
    fn log(&self, r: usize) -> String {
        std::fs::read_to_string(self.r[r].dir.join("log")).unwrap()
    }

    fn watch(&self) -> Before {
        let mut pings = vec!["ping -q -i 0.005 -I 1.1.1.1 3.3.3.3", "ping -q -i 0.005 -I 198.51.10.1 198.51.30.1"];
        if has_ipv6() {
            pings.push("ping -q -i 0.005 -I 2001:db8:1::1 2001:db8:2::3");
        }
        if has_mpls() {
            pings.push("ping -q -i 0.005 -I 10.0.1.1 9.9.9.9");
        }
        if has_tunnels() {
            pings.push("ping -q -i 0.005 -I 172.31.0.1 172.31.0.2");
        }
        let mut routes = vec!["ip monitor route nexthop address link rule"];
        if has_mpls() {
            routes.push("ip -f mpls monitor route");
        }
        Before {
            ages: self.r.iter().map(ages).collect(),
            at: Instant::now(),
            logs: (0..3).map(|i| self.log(i).len()).collect(),
            routes: self.r.iter().map(|r| routes.iter().map(|w| Watch::new(r, w)).collect()).collect(),
            states: self.r.iter().map(state).collect(),
            pings: pings.iter().map(|p| Watch::new(&self.r[0], p)).collect(),
        }
    }

    /// All that has been noticed since then.
    fn noticed(&self, b: Before) -> Vec<String> {
        let secs = b.at.elapsed().as_secs();
        let mut out = vec![];
        for (r, before) in b.ages.iter().enumerate() {
            let now = ages(&self.r[r]);
            let young = before.iter().filter(|(k, t)| now.get(*k).is_none_or(|n| n + 2 < *t + secs));
            out.extend(young.map(|(k, t)| format!("router {}: {k}: {t} s before, {:?} {secs} s later", r + 1, now.get(k))));
        }
        for (r, was) in b.states.iter().enumerate() {
            let now = state(&self.r[r]);
            if now != *was {
                out.push(format!("router {}: {was:#?} before, {now:#?} later", r + 1));
            }
        }
        for r in [0, 2] {
            out.extend(self.log(r)[b.logs[r]..].lines().map(|l| format!("log of router {}: {l}", r + 1)));
        }
        for (r, w) in b.routes.into_iter().enumerate() {
            let all: Vec<String> = w.into_iter().map(Watch::end).collect();
            out.extend(all.iter().flat_map(|t| t.lines()).map(|l| format!("kernel of router {}: {l}", r + 1)));
        }
        for w in b.pings {
            let t = w.end();
            println!("{}", t.lines().find(|l| l.contains("transmitted")).unwrap_or("no ping"));
            if !t.contains(" 0% packet loss") {
                out.push(t);
            }
        }
        out
    }
}

#[test]
fn nobody_notices() {
    if !available() || !have("multicast routing", std::path::Path::new("/proc/net/ip_mr_vif").exists()) {
        return;
    }
    let l = Line::new();
    let mut kinds = vec!["bgp", "bfd", "ip ospf", "isis", "openfabric", "ip pim", "eigrp"];
    if has_ipv6() {
        kinds.extend(["ospf6", "ipv6 pim"]);
    }
    if has_mpls() {
        kinds.push("mpls ldp");
    }
    eventually("everything up", 60, || {
        let all = l.r.iter().map(ages).zip([1, 2, 1]).all(|(a, n)| kinds.iter().all(|k| a.keys().filter(|x| x.starts_with(k)).count() == n));
        let policy = !has_mpls() || l.r[1].show("show sr-te policy").contains(" Active ");
        let tunnel = !has_tunnels() || l.r[1].show("show ip nhrp cache").contains("172.31.0.1");
        all && policy && tunnel && l.r[1].show("show vrrp").contains("Master") && l.r[0].ns.sh("ip route show 198.51.30.0/24").contains("e0") && l.r[2].ns.sh("ip route show 198.51.10.0/24").contains("e0")
    });
    // Until the first exchange of everything is over.
    std::thread::sleep(Duration::from_secs(20));
    println!("{:?}\n{:#?}", ages(&l.r[0]), l.r.iter().map(state).collect::<Vec<_>>());
    let x = &l.r[1];
    for round in 1..=2 {
        let was = x.children();
        let before = l.watch();
        std::thread::sleep(Duration::from_secs(2));
        let o = Command::new(env!("CARGO_BIN_EXE_frr")).args(["upgrade", "--all", "-s"]).arg(x.dir.join("vtysh.sock")).arg("-R").arg(&x.dir).output().unwrap();
        let t = String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr);
        println!("{t}");
        assert!(o.status.success() && !t.contains("restarted"), "{t}\n{}", l.log(1));
        // Longer than anybody remembers a neighbour that says nothing.
        std::thread::sleep(Duration::from_secs(20));
        let now = x.children();
        assert!(was.len() > 8 && was.keys().eq(now.keys()) && was.iter().all(|(k, p)| now[k] != *p), "{was:?} {now:?}");
        let n = l.noticed(before);
        assert!(n.is_empty(), "round {round}:\n{}\nrouter 2: {}", n.join("\n"), l.log(1));
    }

    // The new processes do more than nothing.
    l.r[0].configure(&["interface lo", "ip address 1.1.1.9/32", "exit", "router bgp 65001", "network 198.51.11.0/24"]);
    eventually("news get through", 20, || ["1.1.1.9", "198.51.11.0/24"].iter().all(|p| l.r[2].ns.sh(&format!("ip route show {p}")).contains("e0")));
    l.r[2].ns.sh("ip link set e0 down");
    eventually("a neighbour that goes is missed", 20, || !x.ns.sh("ip route").contains("198.51.30.0/24") && !l.r[0].ns.sh("ip route").contains("3.3.3.3"));
}
