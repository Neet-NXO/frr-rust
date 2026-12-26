//! BFD over real sockets, between ourselves and with the original FRR.

use bfd_api::*;
use rib_api::VrfId;
use std::sync::mpsc::{channel, Receiver};
use std::time::{Duration, Instant};
use testnet::*;

fn client(h: &Host) -> (Box<dyn BfdClient>, Receiver<BfdEvent>) {
    let (tx, rx) = channel();
    let c = h.inside(|| {
        h.services
            .get::<dyn Bfd>()
            .unwrap()
            .connect("test", Box::new(move |e| tx.send(e).unwrap_or(())))
            .unwrap()
    });
    (c, rx)
}

fn next(rx: &Receiver<BfdEvent>) -> BfdEvent {
    rx.recv_timeout(Duration::from_secs(8))
        .expect("no BFD event")
}

#[test]
fn client_session_follows_the_link() {
    if !available() {
        return;
    }
    let (a, b) = (Ns::new("a"), Ns::new("b"));
    link((&a, "eth0", "10.0.0.1/24"), (&b, "eth0", "10.0.0.2/24"));
    let ha = Host::start(&a, &[&bfd::MODULE], "");
    let hb = Host::start(
        &b,
        &[&bfd::MODULE],
        "bfd\n peer 10.0.0.1 interface eth0\n  receive-interval 50\n  transmit-interval 50\n",
    );
    // Nothing runs until it is needed.
    assert_eq!(ha.show("show bfd peers"), "BFD Peers:\n");
    assert!(!a.sh("cat /proc/net/udp").contains(":0EC8"));

    let (c, rx) = client(&ha);
    let key = SessionKey::single_hop(
        "10.0.0.2".parse().unwrap(),
        a.ifindex("eth0"),
        VrfId::DEFAULT,
    );
    c.register(key, SessionParams::default().intervals(3, 50, 50))
        .unwrap();
    assert_eq!(next(&rx).state, SessionState::Down);
    let e = next(&rx);
    assert_eq!((e.state, e.key), (SessionState::Up, key));
    let s = ha.show("show bfd peers");
    assert!(
        s.contains("Status: up") && s.contains("Used by: test") && s.contains("Peer Type: dynamic"),
        "{s}"
    );

    // Loss without the link going down is found within three intervals.
    std::thread::sleep(Duration::from_millis(1500));
    b.sh("ip link add dummy0 type dummy; ip addr del 10.0.0.2/24 dev eth0");
    let t = Instant::now();
    let e = next(&rx);
    assert!(e.failed() && e.diag == Diag::ControlExpired, "{e:?}");
    assert!(
        t.elapsed() < Duration::from_millis(400),
        "{:?}",
        t.elapsed()
    );
    b.sh("ip addr add 10.0.0.2/24 dev eth0");
    assert_eq!(next(&rx).state, SessionState::Up);

    // Administratively down is not a failure.
    hb.conf("bfd\n peer 10.0.0.1 interface eth0\n  shutdown");
    let e = next(&rx);
    assert!(e.state == SessionState::AdminDown && !e.failed(), "{e:?}");
    hb.conf("bfd\n peer 10.0.0.1 interface eth0\n  no shutdown");
    // It is up at once if our packet has come to the neighbor before it has sent one.
    let e = next(&rx);
    assert!(e.state == SessionState::Up || e.state == SessionState::Down && next(&rx).state == SessionState::Up, "{e:?}");

    // A peer that is no longer configured says so.
    hb.conf("no bfd");
    assert_eq!(next(&rx).state, SessionState::AdminDown);
    drop(c);
    eventually("session removed", 5, || {
        !ha.show("show bfd peers").contains("10.0.0.2")
    });
    // Not at once: a program just started by another test holds a copy until its exec.
    eventually("no socket", 5, || !a.sh("cat /proc/net/udp").contains(":0EC8"));
}

#[test]
fn echo_between_ourselves() {
    if !available() {
        return;
    }
    let (a, b) = (Ns::new("a"), Ns::new("b"));
    link((&a, "eth0", "10.0.0.1/24"), (&b, "eth0", "10.0.0.2/24"));
    // Three lost ones end the session, so this is how long the machine may do something else.
    let every = if slow() { 200 } else { 20 };
    let conf =
        |p: &str| format!("bfd\n peer {p} interface eth0\n  echo-mode\n  echo-interval {every}\n");
    let ha = Host::start(&a, &[&bfd::MODULE], &conf("10.0.0.2"));
    let hb = Host::start(&b, &[&bfd::MODULE], &conf("10.0.0.1"));
    eventually("echo running", 10, || {
        ha.show("show bfd peers").contains("RTT") && hb.show("show bfd peers").contains("RTT")
    });
    std::thread::sleep(Duration::from_secs(2));
    let c = ha.show("show bfd peers counters");
    assert!(
        c.contains("Session down events: 0") && c.contains("Tx fail packet: 0"),
        "{c}"
    );
    // The neighbor stops forwarding, while its control plane goes on.
    b.sh("echo 0 > /proc/sys/net/ipv4/ip_forward");
    // Control packets still get through, so it comes up again and fails again.
    eventually("echo failure", 3, || {
        !ha.show("show bfd peers counters")
            .contains("Session down events: 0")
    });
}

/// Closing their sockets takes the kernel 10 ms and more for each. Others hear of us meanwhile.
#[test]
fn peers_with_echo_go() {
    if !available() {
        return;
    }
    let (a, b) = (Ns::new("a"), Ns::new("b"));
    let addrs: Vec<String> = (2..18).map(|i| format!("10.0.0.{i}/24")).collect();
    link((&a, "eth0", "10.0.0.1/24"), (&b, "eth0", &addrs.join(" ")));
    let every = if slow() { 200 } else { 50 };
    let ordinary = format!("  transmit-interval {every}\n  receive-interval {every}\n");
    let conf = |peer: &dyn Fn(u32) -> String| {
        let echo: String = (3..18).map(|i| format!(" {}  echo-mode\n  echo-interval 200\n", peer(i))).collect();
        format!("bfd\n {}{ordinary}{echo}", peer(2))
    };
    let there = |i| format!("peer 10.0.0.{i} interface eth0\n");
    let ha = Host::start(&a, &[&bfd::MODULE], &conf(&there));
    let hb = Host::start(&b, &[&bfd::MODULE], &conf(&|i| format!("peer 10.0.0.1 local-address 10.0.0.{i} interface eth0\n")));
    eventually("echo running", 20, || {
        ha.show("show bfd peers").matches("RTT").count() == 15 && hb.show("show bfd peers").matches("Status: up").count() == 16
    });
    std::thread::sleep(Duration::from_secs(3));
    ha.conf(&("bfd\n".to_string() + &(3..18).map(|i| format!(" no {}", there(i))).collect::<String>()));
    std::thread::sleep(Duration::from_secs(1));
    let c = hb.show("show bfd peer 10.0.0.1 local-address 10.0.0.2 counters");
    assert!(c.contains("Session down events: 0"), "{c}");
}

#[test]
fn multihop() {
    if !available() {
        return;
    }
    let (a, r, b) = (Ns::new("a"), Ns::new("r"), Ns::new("b"));
    link((&a, "eth0", "10.0.1.1/24"), (&r, "eth0", "10.0.1.2/24"));
    link((&r, "eth1", "10.0.2.2/24"), (&b, "eth0", "10.0.2.1/24"));
    a.ip("route add 10.0.2.0/24 via 10.0.1.2");
    b.ip("route add 10.0.1.0/24 via 10.0.2.2");
    let ha = Host::start(
        &a,
        &[&bfd::MODULE],
        "bfd\n peer 10.0.2.1 multihop local-address 10.0.1.1\n",
    );
    let hb = Host::start(
        &b,
        &[&bfd::MODULE],
        "bfd\n peer 10.0.1.1 multihop local-address 10.0.2.1\n",
    );
    let up = |h: &Host| h.show("show bfd peers").contains("Status: up");
    eventually("up", 8, || up(&ha) && up(&hb));
    // One hop further than allowed.
    ha.conf("bfd\n peer 10.0.2.1 multihop local-address 10.0.1.1\n  minimum-ttl 254");
    assert!(up(&ha));
    ha.conf("no bfd\nbfd\n peer 10.0.2.1 multihop local-address 10.0.1.1\n  minimum-ttl 254");
    eventually("still fine at 254", 8, || up(&ha));
}

/// The original bfdd cannot do echo while it has a session without: it then
/// closes the echo socket. So this is separate.
#[test]
fn echo_with_frr() {
    if !available() || !has_frr() {
        return;
    }
    let (a, f) = (Ns::new("a"), Ns::new("f"));
    link((&a, "eth0", "10.0.0.1/24"), (&f, "eth0", "10.0.0.2/24"));
    let conf = |x: &str| {
        format!("bfd\n peer 10.0.0.{x} interface eth0\n  echo-mode\n  echo transmit-interval 50\n  echo receive-interval 50\n")
    };
    let frr = Frr::start(&f, &["bfdd"], &conf("1"));
    let h = Host::start(&a, &[&bfd::MODULE], &conf("2"));
    eventually("echo", 10, || {
        h.show("show bfd peers").contains("RTT") && frr.vtysh(&["show bfd peers"]).contains("RTT")
    });
    std::thread::sleep(Duration::from_secs(2));
    let c = h.show("show bfd peers counters");
    assert!(c.contains("Session down events: 0"), "{c}");
}

/// With the original bfdd: plain, authenticated, with changing timers.
#[test]
fn interoperates_with_frr() {
    if !available() || !has_frr() {
        return;
    }
    let (a, f) = (Ns::new("a"), Ns::new("f"));
    link((&a, "eth0", "10.0.0.1/24"), (&f, "eth0", "10.0.0.2/24"));
    link((&a, "eth1", "10.0.1.1/24"), (&f, "eth1", "10.0.1.2/24"));
    let keys = "key chain sha\n key 1\n  key-string s3cret\n  cryptographic-algorithm hmac-sha-1\n exit\nexit\nkey chain plain\n key 7\n  key-string hello\n  cryptographic-algorithm cleartext\n exit\nexit\n";
    let conf = |x: &str| {
        format!(
            "{keys}bfd
 peer 10.0.0.{x} interface eth0
  detect-multiplier 4
  transmit-interval 100
  receive-interval 100
 exit
 peer 10.0.1.{x} interface eth1
 exit
exit
"
        )
    };
    let frr = Frr::start(&f, &["bfdd"], &conf("1"));
    let h = Host::start(&a, &[&bfd::MODULE], &conf("2"));
    let peers = || h.show("show bfd peers");
    let theirs = || frr.vtysh(&["show bfd peers"]);
    let ups = |s: &str| s.matches("Status: up").count();
    eventually("two sessions up", 10, || {
        ups(&peers()) == 2 && ups(&theirs()) == 2
    });
    std::thread::sleep(Duration::from_secs(2));
    let c = h.show("show bfd peers counters");
    assert_eq!(
        c.matches("Session down events: 0").count(),
        2,
        "{c}{}",
        frr.vtysh(&["show bfd peers counters"])
    );
    // The negotiated values agree.
    let t = theirs();
    assert!(
        t.contains("Detect-multiplier: 4") && t.contains("Transmission interval: 100ms"),
        "{t}"
    );

    // Change timers in flight, on both sides.
    h.conf("bfd\n peer 10.0.0.2 interface eth0\n  transmit-interval 40");
    frr.vtysh(&[
        "conf t",
        "bfd",
        "peer 10.0.0.1 interface eth0",
        "receive-interval 40",
        "transmit-interval 200",
    ]);
    std::thread::sleep(Duration::from_secs(3));
    let c = h.show("show bfd peers counters");
    assert_eq!(c.matches("Session down events: 0").count(), 2, "{c}");

    // Authentication, starting on one side only.
    for (chain, meticulous) in [("sha", false), ("sha", true), ("plain", false)] {
        let m = if meticulous {
            "authentication algorithm meticulous"
        } else {
            "no authentication algorithm meticulous"
        };
        h.conf(&format!(
            "bfd\n peer 10.0.0.2 interface eth0\n  authentication key-chain {chain}\n  {m}"
        ));
        eventually("down", 5, || ups(&peers()) == 1);
        frr.vtysh(&[
            "conf t",
            "bfd",
            "peer 10.0.0.1 interface eth0",
            &format!("authentication key-chain {chain}"),
            m,
        ]);
        eventually(&format!("{chain} {m}"), 10, || {
            ups(&peers()) == 2 && ups(&theirs()) == 2
        });
        std::thread::sleep(Duration::from_secs(2));
        assert_eq!(ups(&peers()), 2);
    }

    // FRR goes away.
    frr.vtysh(&["conf t", "bfd", "peer 10.0.0.1 interface eth0", "shutdown"]);
    eventually("neighbor down", 5, || {
        peers().contains("neighbor signaled session down")
    });
    drop(frr);
    eventually("expired", 5, || ups(&peers()) == 0);
}

#[test]
fn ipv6_with_frr() {
    if !available() || !has_ipv6() || !has_frr() {
        return;
    }
    let (a, f) = (Ns::new("a"), Ns::new("f"));
    link(
        (&a, "eth0", "2001:db8::1/64"),
        (&f, "eth0", "2001:db8::2/64"),
    );
    let ll = |n: &Ns| {
        n.ip("-6 -o addr show dev eth0 scope link")
            .split_whitespace()
            .nth(3)
            .unwrap()
            .split('/')
            .next()
            .unwrap()
            .to_string()
    };
    eventually("link-local addresses", 5, || {
        [&a, &f]
            .iter()
            .all(|n| n.ip("-6 addr show dev eth0 scope link").contains("fe80"))
    });
    let (la, lf) = (ll(&a), ll(&f));
    let conf = |local: &str, peer: &str, ll: &str, lp: &str| {
        format!("bfd\n peer {peer} local-address {local} interface eth0\n  echo-mode\n exit\n peer {lp} local-address {ll} interface eth0\n  echo-mode\n exit\nexit\n")
    };
    let frr = Frr::start(
        &f,
        &["bfdd"],
        &("ipv6 forwarding\n".to_string() + &conf("2001:db8::2", "2001:db8::1", &lf, &la)),
    );
    let h = Host::start(
        &a,
        &[&bfd::MODULE],
        &conf("2001:db8::1", "2001:db8::2", &la, &lf),
    );
    let ups = |s: &str| s.matches("Status: up").count();
    eventually("both up", 20, || {
        ups(&h.show("show bfd peers")) == 2 && ups(&frr.vtysh(&["show bfd peers"])) == 2
    });
    eventually("echo", 10, || {
        h.show("show bfd peers").contains("RTT")
            && frr.vtysh(&["show bfd peers"]).matches("RTT").count() == 2
    });
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!(
        ups(&h.show("show bfd peers")),
        2,
        "{}",
        h.show("show bfd peers")
    );
}

/// Our initiator with FRR's reflector, FRR's initiator with ours, and an S-BFD
/// echo through an SRv6 path.
#[test]
fn seamless_bfd() {
    if !available() || !has_ipv6() || !has_frr() {
        return;
    }
    let (a, f) = (Ns::new("a"), Ns::new("f"));
    link(
        (&a, "eth0", "2001:db8::1/64"),
        (&f, "eth0", "2001:db8::2/64"),
    );
    let frr = Frr::start(&f, &["bfdd"], "bfd\n sbfd reflector source-address 2001:db8::2 discriminator 456\n peer 2001:db8::1 bfd-mode sbfd-init bfd-name back multihop local-address 2001:db8::2 remote-discr 789\n exit\nexit\n");
    // The segment decapsulates and sends the packet back to us.
    f.ip("-6 route add 100::d/128 encap seg6local action End.DT6 table 254 dev eth0");
    a.ip("-6 route add 100::d/128 via 2001:db8::2");
    let h = Host::start(&a, &[&bfd::MODULE], "bfd
 peer 2001:db8::2 bfd-mode sbfd-init bfd-name there multihop local-address 2001:db8::1 remote-discr 456
 exit
 peer 2001:db8::1 bfd-mode sbfd-echo bfd-name loop local-address 2001:db8::1 srv6-source-ipv6 2001:db8::1 srv6-encap-data 100::d
 exit
 sbfd reflector source-address 2001:db8::1 discriminator 789
exit
");
    let up = |s: String| s.contains("Status: up");
    eventually("ours to FRR", 10, || up(h.show("show bfd bfd-name there")));
    eventually("FRR to ours", 10, || {
        up(frr.vtysh(&["show bfd bfd-name back"]))
    });
    eventually("echo through a segment", 10, || {
        up(h.show("show bfd bfd-name loop"))
    });
    f.ip("-6 route del 100::d/128");
    eventually("path broken", 5, || !up(h.show("show bfd bfd-name loop")));
    assert!(up(h.show("show bfd bfd-name there")));
}

#[test]
fn sessions_in_a_vrf() {
    if !available()
        || !have(
            "VRF",
            sh("ip link add frrtprobe type vrf table 77 && ip link del frrtprobe").is_ok(),
        )
    {
        return;
    }
    let (a, b) = (Ns::new("a"), Ns::new("b"));
    link((&a, "eth0", ""), (&b, "eth0", "10.0.0.2/24"));
    a.ip("link add RED type vrf table 10");
    a.ip("link set RED up");
    a.ip("link set eth0 master RED");
    a.ip("addr add 10.0.0.1/24 dev eth0");
    let ha = Host::start(
        &a,
        &[&bfd::MODULE],
        "bfd\n peer 10.0.0.2 vrf RED\n exit\n peer 10.0.0.2\n exit\n",
    );
    let _hb = Host::start(&b, &[&bfd::MODULE], "bfd\n peer 10.0.0.1\n");
    let up = |v: &str| {
        ha.show(&format!("show bfd vrf {v} peers"))
            .contains("Status: up")
    };
    eventually("up", 8, || up("RED"));
    assert!(!up("default"));
    // The VRF goes away and comes back with another index.
    a.ip("link del RED");
    eventually("down", 5, || !up("RED"));
    a.ip("link add RED type vrf table 11");
    a.ip("link set RED up");
    a.ip("link set eth0 master RED");
    eventually("up again", 10, || up("RED"));
}
