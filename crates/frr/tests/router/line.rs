//! Three routers in a line with everything they can do.

use super::Router;
use testnet::*;

/// 1 -e0---e0- 2 -e1---e0- 3, where 2 is the one. Beside each link there is another one, f0
/// and f1, for OpenFabric, which cannot share one with IS-IS. The first of these also has a
/// virtual router of VRRP, of which 2 is the master, and a tunnel of NHRP, whose hub is 2. Where
/// there is MPLS, a label of a policy of 2 leads from 1 to 9.9.9.9 on 3.
pub struct Line {
    pub r: Vec<Router>,
}

fn conf(r: u8, ports: &[(&str, &str)]) -> String {
    let (v6, mpls) = (has_ipv6(), has_mpls());
    let mut s = String::from("bfd\n profile quick\n  detect-multiplier 3\n  receive-interval 100\n  transmit-interval 100\n exit\nexit\n");
    s += &format!("interface lo\n ip address {r}.{r}.{r}.{r}/32\n ip ospf area 0\n ip router isis one\nexit\n");
    for (i, net) in ports {
        s += &format!("interface {i}\n ip address {net}.{r}/24\n ip ospf area 0\n ip ospf hello-interval 1\n ip ospf dead-interval 4\n ip ospf bfd profile quick\n");
        s += " ip router isis one\n isis hello-interval 1\n isis hello-multiplier 4\n isis network point-to-point\n";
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
    // Before 10.7.1-4 what follows an empty section looked as if it were in there.
    s + "exit\nroute-map ALL permit 10\nexit\nbgp as-path access-list LONG seq 5 permit _65009_\nbgp community-list standard OWN seq 5 permit 65000:1\n"
}

impl Line {
    pub fn new() -> Line {
        Line::with(|_| String::new())
    }

    /// `more`: what else each router is to have, from 1.
    pub fn with(more: impl Fn(u8) -> String) -> Line {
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
            Router::start(n, &(conf(r, ports[r as usize - 1]) + &more(r)))
        });
        Line { r: r.collect() }
    }
}

pub fn has_tunnels() -> bool {
    static HAS: std::sync::LazyLock<bool> = std::sync::LazyLock::new(|| Ns::new("probe").try_sh("ip tunnel add dm0 mode gre key 1").is_ok());
    *HAS
}
