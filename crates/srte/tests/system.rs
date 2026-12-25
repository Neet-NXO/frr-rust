//! Policies and servers over real sockets, compared with the original FRR.

use proto_rt::Sock;
use srte::packet::*;
use std::io::{Read, Write};
use std::net::{IpAddr, TcpStream};
use std::time::{Duration, Instant};
use testnet::*;

const MODULES: &[&dyn module_api::Module] = &[&srte::MODULE];

const CONF: &str = "segment-routing
 traffic-eng
  segment-list A
   index 1 mpls label 16010
   index 2 mpls label 16020
  exit
  policy color 1 endpoint 1.1.1.1
   name one
   binding-sid 1111
   candidate-path preference 100 name fix explicit segment-list A
   candidate-path preference 200 name dyn dynamic
    bandwidth 5000 required
    affinity exclude-any 0x0000000f
    metric bound msd 8 required
    objective-function mcp required
   exit
  exit
  pcep
   pce P
    address ip 10.0.1.2
    source-address ip 10.0.1.1
    pce-initiated
   exit
   pcc
    peer P
   exit
  exit
 exit
exit
";

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

/// A server that does what it is told to.
struct Pce {
    s: TcpStream,
    input: Vec<u8>,
}

struct Listener(Sock);

impl Listener {
    /// The client at 10.0.1.1 may have to know a password.
    fn new(ns: &Ns, key: &'static str) -> Listener {
        Listener(ns.run(move || {
            let s = Sock::tcp(false).unwrap().reuse().unwrap().port(4189).unwrap();
            s.tcp_md5(ip("10.0.1.1"), key).unwrap();
            s.listen().unwrap();
            s
        }))
    }
    /// Wait for a connection.
    fn accept(&self) -> TcpStream {
        let end = Instant::now() + Duration::from_secs(60);
        loop {
            if let Some((s, _)) = self.0.accept().unwrap() {
                let s = TcpStream::from(s.socket().try_clone().unwrap());
                s.set_nonblocking(false).unwrap();
                return s;
            }
            assert!(Instant::now() < end, "nobody connects");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    /// Open a session. Also returns the client's open message.
    fn session(&self) -> (Pce, Message) {
        let mut p = Pce { s: self.accept(), input: vec![] };
        let open = p.next(20).unwrap();
        let can = Capabilities { stateful: Some(CAN_UPDATE | CAN_INITIATE), segments: Some((0, 10)), ..Default::default() };
        p.send(Message::new(OPEN, [Body::Open { keepalive: 30, dead: 120, session: 1, can }.into()]));
        p.send(Message::new(KEEPALIVE, []));
        (p, open)
    }
}

impl Pce {
    fn send(&mut self, m: Message) {
        self.s.write_all(&m.encode()).unwrap();
    }
    /// The next message that is not a keepalive.
    fn next(&mut self, secs: u64) -> Option<Message> {
        let end = Instant::now() + Duration::from_secs(secs);
        loop {
            while let Some(n) = frame(&self.input).unwrap() {
                let m = Message::decode(&self.input[..n]).unwrap();
                self.input.drain(..n);
                if m.kind != KEEPALIVE {
                    return Some(m);
                }
            }
            let left = end.checked_duration_since(Instant::now()).filter(|d| !d.is_zero())?;
            self.s.set_read_timeout(Some(left)).unwrap();
            let mut b = [0; 4096];
            match self.s.read(&mut b) {
                Ok(0) => panic!("the client has closed the connection"),
                Ok(n) => self.input.extend(&b[..n]),
                Err(_) => return None,
            }
        }
    }
    /// All messages until there are none for some time. FRR holds reports back for 3 s.
    fn all(&mut self) -> Vec<Message> {
        std::iter::from_fn(|| self.next(5)).collect()
    }
}

fn hops(v: &[u32]) -> Body {
    Body::Route(v.iter().map(|l| Hop::label(*l)).collect())
}
fn lsp(m: &Message) -> Lsp {
    m.objects.iter().find_map(|o| if let Body::Lsp(l) = &o.body { Some(l.clone()) } else { None }).unwrap_or_default()
}
fn number(m: &Message) -> u32 {
    m.objects.iter().find_map(|o| if let Body::Request { id } | Body::Change { id, .. } = o.body { Some(id) } else { None }).unwrap()
}

fn pair() -> [Ns; 2] {
    let n = ["a", "b"].map(Ns::new);
    link((&n[0], "eth0", "10.0.1.1/24"), (&n[1], "eth0", "10.0.1.2/24"));
    n
}

/// The same conversation with every client. Returns what it says at each step.
fn conversation(l: &Listener) -> (Pce, Vec<Vec<Message>>) {
    let (mut p, open) = l.session();
    let mut steps = vec![vec![open], p.all()];
    let asked = steps[1].iter().find(|m| m.kind == REQUEST).expect("no request");
    p.send(Message::new(REPLY, [Body::Request { id: number(asked) }.into(), hops(&[17001, 17002]).into()]));
    steps.push(p.all());
    let id = lsp(steps[2].iter().rfind(|m| lsp(m).delegated).unwrap_or_else(|| panic!("not delegated: {steps:#?}"))).id;
    p.send(Message::new(UPDATE, [Body::Change { id: 5, remove: false }.into(), Body::Lsp(Lsp { id, delegated: true, ..Lsp::default() }).into(), hops(&[17003]).into()]));
    steps.push(p.all());
    let made = Lsp { name: Some("made".into()), delegated: true, ..Lsp::default() };
    p.send(Message::new(
        INITIATE,
        [Body::Change { id: 6, remove: false }.into(), Body::Lsp(made).into(), Body::Ends(ip("10.0.1.1"), ip("9.9.9.9")).into(), hops(&[17004]).into(), Body::Color(7).into()],
    ));
    steps.push(p.all());
    let id = steps[4].iter().map(lsp).find(|l| l.name.as_deref() == Some("made")).expect("not created").id;
    p.send(Message::new(INITIATE, [Body::Change { id: 7, remove: true }.into(), Body::Lsp(Lsp { id, delegated: true, ..Lsp::default() }).into()]));
    steps.push(p.all());
    (p, steps)
}

/// What does not have to be the same: the order, repeated reports, and the way
/// a path comes up. FRR also says that the server has made what it has changed.
fn essence(steps: Vec<Vec<Message>>) -> Vec<Vec<String>> {
    let one = |mut m: Message| {
        for o in &mut m.objects {
            match &mut o.body {
                Body::Lsp(l) => (l.status, l.created) = (0, l.created && l.name.as_deref() == Some("made")),
                Body::Open { session, .. } => *session = 0,
                _ => {}
            }
        }
        format!("{m:?}")
    };
    let step = |s: Vec<Message>| s.into_iter().map(one).collect::<std::collections::BTreeSet<_>>().into_iter().collect();
    steps.into_iter().map(step).collect()
}

#[test]
fn like_frr() {
    if !available() {
        return;
    }
    let shows = ["show sr-te policy", "show sr-te policy detail", "show sr-te pcep pce", "show sr-te pcep pcc", "show sr-te pcep session"];
    let ours = {
        let [a, b] = pair();
        let l = Listener::new(&b, "");
        let h = Host::start(&a, MODULES, CONF);
        let (_p, steps) = conversation(&l);
        let t = h.show("show sr-te policy detail");
        assert!(t.contains("  * Preference: 200  Name: dyn  Type: dynamic  Segment-List: (created by PCE)  Protocol-Origin: Local\n"), "{t}");
        assert_eq!(h.config().trim_start_matches("!\n"), CONF);
        (essence(steps), shows.map(|c| h.show(c)))
    };
    if !has_frr() {
        return;
    }
    let [a, b] = pair();
    let l = Listener::new(&b, "");
    // Given in a file, it makes pathd crash.
    let f = Frr::start(&a, &["mgmtd", "pathd -M pathd_pcep"], "");
    f.vtysh(&["configure"].into_iter().chain(CONF.lines().map(|l| l.trim())).collect::<Vec<_>>());
    let (_p, steps) = conversation(&l);
    let theirs = essence(steps);
    for (i, (ours, theirs)) in ours.0.iter().zip(&theirs).enumerate() {
        assert_eq!(ours, theirs, "step {i}");
    }
    // Except times, ports and how many reports there were.
    let mut different = vec![];
    let varies = ["Connected for", "PCC IP", "Message Report", "Total:"];
    let same = |t: &str| t.lines().filter(|l| !varies.iter().any(|v| l.contains(v)) && !l.is_empty()).map(|l| format!("{l}\n")).collect::<String>();
    for (c, ours) in shows.iter().zip(&ours.1) {
        // Unless told otherwise, FRR also uses the server's port on its side.
        let theirs = f.vtysh(&[c]).replace("ip 10.0.1.1 port 4189", "ip 10.0.1.1");
        let (ours, theirs) = (same(ours), same(&theirs));
        if ours != theirs {
            different.push(format!("{c}\n{ours}\n{theirs}"));
        }
    }
    assert!(different.is_empty(), "{}", different.join("\n"));
}

#[test]
fn sessions_come_back() {
    if !available() {
        return;
    }
    let [a, b] = pair();
    let l = Listener::new(&b, "secret");
    let h = Host::start(&a, MODULES, &CONF.replace("    pce-initiated\n", "    pce-initiated\n    tcp-md5-auth secret\n"));
    let (mut p, steps) = conversation(&l);
    assert!(h.show("show sr-te pcep session P").contains(" TCP MD5 Auth Str: secret\n"));
    drop(p);
    // The path stays, and the server is told about it.
    let want = hops(&[17003]).required(true);
    p = l.session().0;
    assert!(p.all().iter().any(|m| lsp(m).delegated && lsp(m).sync && m.objects.contains(&want)));
    assert_eq!(h.show("clear sr-te pcep session P").trim(), "PCEP session cleared for peer P");
    assert_eq!(p.next(5).unwrap().objects, [Body::Close(1).into()]);
    p = l.session().0;
    p.all();
    let j = h.show("show sr-te pcep session json");
    assert!(j.contains("\"pcepSessionsConnected\": 1") && j.contains("\"sessionStatus\": \"UP\""), "{j}");
    let t = h.show("show sr-te pcep counters");
    assert!(t.contains("RX Message counters") && t.contains("Message Report"), "{t}");
    assert_eq!(steps.len(), 6);
    // Without a server the configured path is used again.
    h.conf("segment-routing\ntraffic-eng\npcep\npcc\nno peer P");
    assert_eq!(p.next(5).unwrap().objects, [Body::Close(1).into()]);
    eventually("the configured path", 5, || h.show("show sr-te policy detail").contains("  * Preference: 100"));
    assert!(h.try_show("show sr-te pcep session P").unwrap_err().contains("PCC is not connected to PCE [P]."));
    h.conf("no segment-routing");
    assert_eq!(h.show("show sr-te policy").trim(), "No SR Policies to display.");
}

/// A server notices nothing of a new process, and neither does it when one fails. What it says
/// meanwhile is not lost.
#[test]
fn processes_are_replaced() {
    if !available() {
        return;
    }
    let [a, b] = pair();
    let l = Listener::new(&b, "secret");
    let h = Host::start(&a, MODULES, &CONF.replace("    pce-initiated\n", "    pce-initiated\n    tcp-md5-auth secret\n"));
    let (mut p, steps) = conversation(&l);
    let id = lsp(steps[2].iter().rfind(|m| lsp(m).delegated).unwrap()).id;
    let set = |n, label| Message::new(UPDATE, [Body::Change { id: n, remove: false }.into(), Body::Lsp(Lsp { id, delegated: true, ..Lsp::default() }).into(), hops(&[label]).into()]);
    let made = Lsp { name: Some("made".into()), delegated: true, ..Lsp::default() };
    p.send(Message::new(INITIATE, [Body::Change { id: 8, remove: false }.into(), Body::Lsp(made).into(), Body::Ends(ip("10.0.1.1"), ip("9.9.9.9")).into(), hops(&[17004]).into(), Body::Color(7).into()]));
    let made = p.all().iter().map(lsp).find(|l| l.name.as_deref() == Some("made")).unwrap().id;
    let shows = || ["show sr-te policy detail", "show sr-te pcep session P json"].map(|c| h.show(c).lines().filter(|l| !["message", "total", "Duration"].iter().any(|n| l.contains(n))).map(String::from).collect::<Vec<_>>());
    let before = shows();
    let mut n = 10;
    for (wait, fails) in [(0, false), (1000, true), (1000, false), (0, false), (20, true), (300, false)] {
        n += 1;
        let r = h.try_replace(&srte::MODULE, || {
            // Half of it is there when one of them goes on.
            let m = set(n, 17000 + n).encode();
            p.s.write_all(&m[..9]).unwrap();
            std::thread::sleep(Duration::from_millis(wait));
            p.s.write_all(&m[9..]).unwrap();
            if fails { Err("no".into()) } else { Ok(()) }
        });
        assert_eq!(r.is_err(), fails);
        // As without all this: it goes down and up, and that is all.
        let got = [p.next(5).unwrap(), p.next(5).unwrap()];
        assert!(got.iter().all(|m| m.kind == REPORT && number(m) == n && lsp(m).id == id && m.objects.contains(&hops(&[17000 + n]).required(true))), "{got:?}");
        assert_eq!(p.next(1), None);
    }
    p.send(set(20, 17003));
    assert_eq!(p.all().len(), 2);
    assert_eq!(shows(), before);
    let counters = h.show("show sr-te pcep session P json");
    assert!(["\"messageOpen\": 1,", "\"messageUpdate\": 8,"].iter().all(|c| counters.contains(c)) && !counters.contains("\"messageOpen\": 2"), "{counters}");
    // It knows its own path, too, and ends the session in the end.
    p.send(Message::new(INITIATE, [Body::Change { id: 21, remove: true }.into(), Body::Lsp(Lsp { id: made, delegated: true, ..Lsp::default() }).into()]));
    assert!(p.all().iter().any(|m| lsp(m).removed && lsp(m).id == made));
    h.replace(&srte::MODULE);
    drop(h);
    assert_eq!(p.next(5).unwrap().objects, [Body::Close(1).into()]);
}

/// d - a - b - c. The policy of a is reached from d by its binding SID.
#[test]
fn the_binding_sid_forwards() {
    if !available() || !has_mpls() {
        return;
    }
    let n = ["a", "b", "c", "d"].map(Ns::new);
    let [a, b, c, d] = &n;
    link((d, "eth0", "10.0.4.4/24"), (a, "eth4", "10.0.4.1/24"));
    link((a, "eth0", "10.0.1.1/24"), (b, "eth0", "10.0.1.2/24"));
    link((b, "eth1", "10.0.2.2/24"), (c, "eth0", "10.0.2.3/24"));
    for n in &n {
        n.sh("sysctl -qw net.mpls.platform_labels=100000 net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=0; for i in /proc/sys/net/mpls/conf/*/input; do echo 1 > $i; done");
    }
    c.sh("ip addr add 3.3.3.3/32 dev lo; ip route add 10.0.4.0/24 via 10.0.2.2");
    b.sh("ip -f mpls route add 17003 via inet 10.0.2.3 dev eth1; ip route add 10.0.4.0/24 via 10.0.1.1");
    d.sh("ip route add 3.3.3.3/32 encap mpls 1111 via 10.0.4.1");
    let conf = "mpls lsp 17003 10.0.1.2 17003
segment-routing
 traffic-eng
  segment-list A
   index 1 mpls label 17003
  exit
  segment-list B
   index 1 mpls label 18000
  exit
  policy color 1 endpoint 3.3.3.3
   binding-sid 1111
   candidate-path preference 100 name a explicit segment-list A
";
    let route = || a.ip("-f mpls route show").lines().find(|l| l.starts_with("1111 ")).unwrap_or_default().split_whitespace().take(8).collect::<Vec<_>>().join(" ");
    let ours = {
        let h = Host::start(a, MODULES, conf);
        eventually("the label", 10, || !route().is_empty());
        let r = route();
        assert!(h.show("show sr-te policy").contains(" Active "));
        d.sh("ping -c1 -W3 3.3.3.3");
        // A path whose first label leads nowhere.
        h.conf("segment-routing\ntraffic-eng\npolicy color 1 endpoint 3.3.3.3\ncandidate-path preference 200 name b explicit segment-list B");
        eventually("nothing", 5, || h.show("show sr-te policy").contains(" Inactive ") && route().is_empty());
        h.conf("mpls lsp 18000 10.0.1.2 17003");
        eventually("the other label", 5, || h.show("show sr-te policy").contains(" Active "));
        d.sh("ping -c1 -W3 3.3.3.3");
        // Another process takes over: no packet is lost, and it is responsible from then on.
        let changes = a.sh("timeout 6 ip -f mpls monitor route > /tmp/changes-$$ & sleep 0.3; echo $$");
        let pings = std::thread::scope(|s| {
            let pings = s.spawn(|| d.sh("ping -q -i 0.005 -c 800 -W 2 3.3.3.3 | grep received"));
            for _ in 0..5 {
                h.replace(&srte::MODULE);
                std::thread::sleep(Duration::from_millis(500));
            }
            pings.join().unwrap()
        });
        eprintln!("{pings}");
        assert!(pings.contains(" 0% packet loss"), "{pings}");
        std::thread::sleep(Duration::from_secs(4));
        let changes = std::fs::read_to_string(format!("/tmp/changes-{}", changes.trim())).unwrap();
        assert_eq!(changes, "", "the label was set again");
        h.conf("segment-routing\ntraffic-eng\npolicy color 1 endpoint 3.3.3.3\nno binding-sid");
        eventually("no label", 5, || route().is_empty());
        h.replace(&srte::MODULE);
        h.conf("segment-routing\ntraffic-eng\npolicy color 1 endpoint 3.3.3.3\nbinding-sid 1111");
        eventually("the label again", 5, || !route().is_empty());
        r
    };
    eventually("cleaned up", 5, || route().is_empty());
    // FRR expects the same label to mean the same everywhere, so the second path would not work.
    if has_frr() {
        let f = Frr::start(a, &["mgmtd", "staticd", "pathd"], "");
        f.vtysh(&["configure"].into_iter().chain(conf.lines().map(|l| l.trim())).collect::<Vec<_>>());
        eventually("FRR's label", 20, || !route().is_empty());
        let (o, t) = (ours.replace("proto 196", ""), route().replace("proto 196", ""));
        assert_eq!(o, t);
    }
}

/// Segments by address, with labels from the database of a protocol that comes and goes.
#[test]
fn labels_from_the_database() {
    use std::sync::Arc;
    use ted_api::*;
    if !available() {
        return;
    }
    let a = Ns::new("a");
    let h = Host::start(&a, MODULES, "segment-routing
 traffic-eng
  segment-list A
   index 1 nai prefix 2.2.2.2/32 algorithm 0
  exit
  policy color 1 endpoint 2.2.2.2
   candidate-path preference 100 name a explicit segment-list A
");
    let used = || h.show("show sr-te policy detail").contains("  * Preference: 100");
    assert_eq!(h.show("show pathd ted database verbose"), "Traffic Engineering database is not enabled\n");
    let id = |n: u8| NodeId::Isis { system: [0, 0, 0, 0, 0, n], circuit: 0 };
    let topology = |label| {
        let mut t = Topology::default();
        t.nodes.insert(id(1), Node { local: true, srgb: vec![LabelRange { start: label, size: 10 }], ..Node::default() });
        let sid = PrefixSid { algorithm: 0, sid: Sid::Index(2), no_php: false, explicit_null: false, readvertised: false };
        t.prefixes.insert(PrefixKey { node: id(2), prefix: "2.2.2.2/32".parse().unwrap() }, Reach { sids: vec![sid], ..Reach::default() });
        t
    };
    let origin = Origin { protocol: Protocol::Isis, instance: "I".into(), vrf: rib_api::VrfId::DEFAULT, area: 2 };
    let d = Database::new(|_| ());
    let sub = h.services.provide(Arc::new(Provider::<ISIS>(Arc::new(d.clone()))));
    h.conf("segment-routing\ntraffic-eng\nmpls-te on\nmpls-te import ospfv2");
    assert!(!d.is_wanted());
    h.conf("segment-routing\ntraffic-eng\nmpls-te import isis");
    assert!(d.is_wanted() && !used());
    d.publish(origin.clone(), topology(16000));
    eventually("the label", 5, used);
    assert!(h.show("show pathd ted database verbose").contains("SRGB: [16000/16009]"));
    assert!(h.show("show pathd ted database json").contains("\"subnet-id\": \"2.2.2.2/32\""));
    d.withdraw(&origin);
    eventually("the end of it", 5, || !used());
    d.publish(origin, topology(17000));
    eventually("another one", 5, used);
    // Another process looks the label up in what the last one knew.
    let shown = h.show("show pathd ted database verbose");
    let policy = h.show("show sr-te policy detail");
    for _ in 0..3 {
        h.replace(&srte::MODULE);
        let end = Instant::now() + Duration::from_millis(300);
        while Instant::now() < end {
            assert_eq!(h.show("show sr-te policy detail"), policy);
        }
        assert_eq!(h.show("show pathd ted database verbose"), shown);
    }
    assert!(d.is_wanted());
    drop(sub);
    eventually("the end of the protocol", 5, || !used());
    assert!(!d.is_wanted());
    let _sub = h.services.provide(Arc::new(Provider::<ISIS>(Arc::new(d.clone()))));
    assert!(d.is_wanted());
    h.conf("segment-routing\ntraffic-eng\nno mpls-te on");
    assert!(!d.is_wanted());
}
