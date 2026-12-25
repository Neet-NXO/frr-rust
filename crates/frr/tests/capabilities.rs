//! What the kernel cannot do does not exist: with the commands of the real modules, on a
//! kernel that is said to lack things.

use frr::host::{Host, Options};
use frr::session::Session;
use module_api::kernel::{declare, Feature};
use module_api::*;
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

/// Takes every statement, so that it shows what has come through and where.
struct Taker;
#[derive(Default)]
struct Taken(Mutex<Vec<ConfigLine>>);

impl Module for Taker {
    fn name(&self) -> &'static str {
        "taker"
    }
    fn commands(&self) -> &'static [Command] {
        static ALL: std::sync::OnceLock<Vec<Command>> = std::sync::OnceLock::new();
        ALL.get_or_init(|| {
            let z = zebra::module::ZebraModule { graceful: Default::default(), retain: false };
            let all: Vec<Box<dyn Module>> = vec![Box::new(z), Box::new(frr_bgp::module::BgpModule), Box::new(isis::Isis), Box::new(ldp::MODULE), Box::new(srte::MODULE), Box::new(mlag::MODULE)];
            all.iter().flat_map(|m| m.commands()).chain(frr_pim::PIM.commands()).copied().collect()
        })
    }
    fn start(&self, _: Context) -> Result<Arc<dyn Instance>, String> {
        Ok(Arc::new(Taken::default()))
    }
}

impl Instance for Taken {
    fn configure(&self, new: &[ConfigLine]) -> Vec<Result<(), CmdError>> {
        let mut g = self.0.lock().unwrap();
        new.iter().map(|l| {
            let gone = l.line.strip_prefix("no ").map(str::to_string);
            g.retain(|o| o.line != *gone.as_ref().unwrap_or(&l.line) || o.path != l.path);
            if gone.is_none() {
                g.push(l.clone());
            }
            Ok(())
        }).collect()
    }
    fn running_config(&self) -> String {
        let mut t = frr::tree::Tree::default();
        self.0.lock().unwrap().iter().for_each(|l| t.add(l));
        t.render()
    }
    fn command(&self, line: &str, out: &mut dyn Write) -> Result<(), CmdError> {
        writeln!(out, "done: {line}")?;
        Ok(())
    }
    fn stop(&self, _: Stop) {}
}

const FILE: &str = "\
vrf RED
 vni 100
 ip route 10.9.0.0/16 10.0.0.1
exit-vrf
interface eth0
 ip address 10.0.0.1/24 label mpls
 mpls enable
 evpn mh uplink
 ip pim
 ip pim active-active
exit
mlag
 peer-link peer0
 system-mac 44:38:39:ff:00:01
exit
interface bond1
 mlag id 1
exit
interface eth1 vrf RED
 ip address 10.1.0.1/24
 shutdown
exit
ip route 10.2.0.0/16 10.0.0.2
ip route 10.3.0.0/16 10.0.0.2 vrf RED
ip route 10.4.0.0/16 10.0.0.2 label 100
ip prefix-list vrf seq 5 permit any
ipv6 route 2001:db8::/32 from 2001:db8:1::/48 eth0
nexthop-group G
 resilient buckets 64 idle-timer 10 unbalanced-timer 20
 nexthop 10.0.0.9
exit
route-map vrf permit 10
 match ip address prefix-list vrf
exit
route-map M permit 10
 match source-vrf RED
 set metric 5
exit
route-map M permit 20
 description only in vrf RED
exit
pbr-map P seq 5
 match dst-ip 10.0.0.0/8
 match dst-port 80
 set nexthop 10.0.0.3
exit
pbr-map P seq 6
 match dst-ip 10.0.0.0/8
 set nexthop 10.0.0.4
exit
pbr-map P seq 7
 set dscp 8
 set nexthop 10.0.0.4
exit
router bgp 65000
 neighbor 10.0.0.2 remote-as 65001
 neighbor 10.0.0.2 capability extended-nexthop
 address-family ipv4 unicast
  network 10.0.0.0/8
  import vrf RED
  rd vpn export 1:1
 exit-address-family
 address-family ipv4 labeled-unicast
  neighbor 10.0.0.2 activate
 exit-address-family
 address-family ipv4 vpn
  neighbor 10.0.0.2 activate
 exit-address-family
 address-family l2vpn evpn
  neighbor 10.0.0.2 activate
  advertise-all-vni
  vni 100
   rd 1:2
  exit-vni
 exit-address-family
exit
router bgp 65000 vrf RED
 neighbor 10.1.0.2 remote-as 65001
 address-family ipv4 unicast
  network 10.1.0.0/16
 exit-address-family
exit
router isis A
 segment-routing on
 is-type level-1
exit
mpls ldp
 router-id 1.1.1.1
exit
segment-routing
 srv6
  locators
   locator L
    prefix fc00::/48
   exit
  exit
 exit
exit
";

/// Whole sections and map entries are gone; what stays is where it was.
const LEFT: &str = "\
!
interface eth0
 ip address 10.0.0.1/24 label mpls
 ip pim
exit
!
interface bond1
exit
!
nexthop-group G
 nexthop 10.0.0.9
exit
!
ip route 10.2.0.0/16 10.0.0.2
!
ip prefix-list vrf seq 5 permit any
!
route-map vrf permit 10
 match ip address prefix-list vrf
exit
!
route-map M permit 20
 description only in vrf RED
exit
!
pbr-map P seq 6
 match dst-ip 10.0.0.0/8
 set nexthop 10.0.0.4
exit
!
router bgp 65000
 neighbor 10.0.0.2 remote-as 65001
 address-family ipv4 unicast
  network 10.0.0.0/8
 exit-address-family
 address-family ipv4 vpn
  neighbor 10.0.0.2 activate
 exit-address-family
 address-family l2vpn evpn
  neighbor 10.0.0.2 activate
 exit-address-family
exit
!
router isis A
 is-type level-1
exit
!
";

struct Test {
    dir: PathBuf,
    s: Session,
    host: Arc<Host>,
}

impl Test {
    fn new(name: &str) -> Test {
        declare(Feature::ALL);
        let dir = std::env::temp_dir().join(format!("frr-lacks-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("frr.conf"), FILE).unwrap();
        let (host, _) = Host::start(vec![Box::new(Taker)], Options { config: dir.join("frr.conf"), state_dir: dir.clone() }, None).unwrap();
        Test { dir, s: Session::new(host.clone()), host }
    }
    fn run(&mut self, lines: &str) -> String {
        let mut out = vec![];
        lines.split(';').for_each(|l| assert!(self.s.execute(l, &mut out).is_ok()));
        String::from_utf8(out).unwrap()
    }
}

impl Drop for Test {
    fn drop(&mut self) {
        self.host.stop();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn files() {
    let mut t = Test::new("files");
    assert_eq!(t.run("show running-config"), LEFT);
    // The original is not lost, whoever saves and however often.
    let full = t.dir.join("frr.conf.full");
    let dir = t.dir.clone();
    let read = |f: &str| std::fs::read_to_string(dir.join(f)).unwrap();
    let r = t.run("write");
    assert!(r.contains(" statements not read, as this kernel does not support ") && r.contains(&format!("kept in {}", full.display())), "{r}");
    assert_eq!((read("frr.conf.full"), read("frr.conf")), (FILE.to_string(), LEFT.to_string()));
    assert!(!t.run("write").contains("kept in"));
    assert_eq!(read("frr.conf.full"), FILE);

    let f = full.display();
    t.run("conf t;no router isis A;end");
    let r = t.run(&format!("configuration load replace {f}"));
    assert!(r.contains("VRFs (Linux 4.8): ") && !r.contains('%'), "{r}");
    assert_eq!(t.run("show running-config"), LEFT);
    assert!(!t.run(&format!("configuration load merge {f}")).contains('%'));
    assert_eq!(t.run("show running-config"), LEFT);
    // For programs that must get what they ask for.
    let r = t.run(&format!("configuration apply {f} strict"));
    assert!(r.starts_with("% ") && r.contains("not supported") | r.contains("does not support"), "{r}");
    assert!(!t.run(&format!("configuration apply {f}")).contains('%'));
    assert_eq!(t.run("show running-config"), LEFT);
}

/// Somebody writes such statements into the file again and again: none of them is lost.
#[test]
fn copies_have_numbers() {
    let mut t = Test::new("copies");
    let dir = t.dir.clone();
    let conf = dir.join("frr.conf");
    let read = |f: &str| std::fs::read_to_string(dir.join(f)).unwrap_or_else(|e| panic!("{f}: {e}"));
    let count = || std::fs::read_dir(&dir).unwrap().filter(|e| e.as_ref().unwrap().file_name().to_str().unwrap().starts_with("frr.conf.full")).count();
    t.run("write");
    let one = format!("{LEFT}vrf BLUE\n");
    std::fs::write(&conf, &one).unwrap();
    let r = t.run("write");
    assert!(r.contains(&format!("kept in {}\n", dir.join("frr.conf.full").display())), "{r}");
    assert_eq!((read("frr.conf.full"), read("frr.conf.full.1"), read("frr.conf"), count()), (one.clone(), FILE.to_string(), LEFT.to_string(), 2));
    let two = format!("{LEFT}vrf GREEN\n");
    std::fs::write(&conf, &two).unwrap();
    t.run("write");
    assert_eq!((read("frr.conf.full"), read("frr.conf.full.1"), read("frr.conf.full.2"), count()), (two.clone(), FILE.to_string(), one.clone(), 3));
    // Known already, so there is no other copy.
    for (text, at) in [(FILE, "frr.conf.full.1"), (&two, "frr.conf.full")] {
        std::fs::write(&conf, text).unwrap();
        let r = t.run("write");
        assert!(r.contains(&format!("kept in {}\n", dir.join(at).display())), "{r}");
        assert_eq!((read("frr.conf.full"), read("frr.conf.full.1"), read("frr.conf.full.2"), count()), (two.clone(), FILE.to_string(), one.clone(), 3));
    }
    // One that cannot be kept is not overwritten.
    std::fs::remove_file(dir.join("frr.conf.full")).unwrap();
    std::fs::create_dir(dir.join("frr.conf.full")).unwrap();
    let three = format!("{LEFT}vrf WHITE\n");
    std::fs::write(&conf, &three).unwrap();
    let r = t.run("write");
    assert!(r.contains("cannot be kept") && read("frr.conf") == three, "{r}");
}

/// Nobody has to enter `write`.
#[test]
fn saved_by_itself() {
    let mut t = Test::new("itself");
    t.run("conf t;ip prefix-list NEW seq 5 permit any;end");
    let conf = t.dir.join("frr.conf");
    let end = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while !std::fs::read_to_string(&conf).unwrap().contains("NEW") {
        assert!(std::time::Instant::now() < end);
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    for f in ["frr.conf.full", "frr.conf.orig"] {
        assert_eq!(std::fs::read_to_string(t.dir.join(f)).unwrap(), FILE, "{f}");
    }
}

#[test]
fn commands() {
    let mut t = Test::new("commands");
    let has = |t: &mut Test, line: &str, w: &str| t.s.complete(line).iter().any(|c| c.split('\t').next().unwrap().trim() == w);
    for (line, w) in [("show ", "vrf"), ("show ", "evpn"), ("show ", "mpls"), ("show ", "mlag"), ("clear ", "mlag"), ("debug ", "mlag"), ("show ip route ", "vrf"), ("show segment-routing ", "srv6"), ("show ", "segment-routing")] {
        assert!(!has(&mut t, line, w), "{line}{w}");
    }
    for (line, w) in [("show ", "ip"), ("show ip route ", "summary"), ("show bgp ", "l2vpn"), ("show ip route ", "<cr>")] {
        assert!(has(&mut t, line, w), "{line}{w}");
    }
    let why = "(this kernel does not support VRFs (Linux 4.8))\n";
    assert_eq!(t.run("show ip route vrf RED"), format!("% Unknown command: show ip route vrf RED {why}"));
    assert_eq!(t.run("show vrf"), format!("% Unknown command: show vrf {why}"));
    assert!(t.run("show mlag hosts").contains("does not support MLAG"));
    assert_eq!(t.run("show ip route"), "done: show ip route\n");
    // Nothing else than without it.
    assert_eq!(t.run("show ip route vrf default"), "done: show ip route vrf default\n");
    let v = t.run("show version");
    assert!(v.contains("This kernel does not support: VRFs (Linux 4.8); ") && v.contains("; MPLS (") && v.contains("are hidden"), "{v}");

    for mode in ["conf t", "configure transaction"] {
        t.run(mode);
        for w in ["vrf", "mpls", "segment-routing", "vni", "evpn", "mlag"] {
            assert!(!has(&mut t, "", w), "{mode}: {w}");
        }
        for w in ["interface", "route-map", "router"] {
            assert!(has(&mut t, "", w), "{mode}: {w}");
        }
        assert_eq!(t.run("vrf RED"), format!("% Unknown command: vrf RED {why}"));
        // The section is still the same one.
        assert_eq!(t.run("interface eth0;interface eth1 vrf RED"), format!("% Unknown command: interface eth1 vrf RED {why}"));
        assert!(t.s.prompt().ends_with("(config-if)# "));
        assert!(!has(&mut t, "", "evpn") && !has(&mut t, "", "mlag") && !has(&mut t, "ip pim ", "active-active") && has(&mut t, "ip pim ", "hello") && !has(&mut t, "", "mpls") && has(&mut t, "", "ip"));
        assert!(t.run("mpls enable").contains("does not support MPLS"));
        assert!(t.run("end;conf tr;router bgp 65000;address-family l2vpn evpn;vni 100").contains("does not support EVPN"));
        assert!(!has(&mut t, "", "advertise-all-vni") && has(&mut t, "", "neighbor"));
        t.run("discard;end");
        t.run("end");
    }
    assert_eq!(t.run("show running-config"), LEFT);
}

/// The program itself, with a kernel that is said to lack only one thing.
#[test]
fn check_of_a_file() {
    let dir = std::env::temp_dir().join(format!("frr-lacks-{}-check", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let f = dir.join("frr.conf");
    std::fs::write(&f, "vrf RED\n vni 100\nexit-vrf\nrouter bgp 65000 vrf RED\n no bgp ebgp-requires-policy\nexit\nip prefix-list A permit any\n").unwrap();
    let check = |lacks: &str| {
        let o = std::process::Command::new(env!("CARGO_BIN_EXE_frr")).args(["-C", "-f"]).arg(&f).env("FRR_TEST_LACKS", lacks).output().unwrap();
        (o.status.success(), String::from_utf8_lossy(&o.stderr).into_owned())
    };
    let skipped = ": 4 statements not read, as this kernel does not support VRFs (Linux 4.8): 4";
    let (ok, e) = check("vrf");
    assert!(ok && e.contains(skipped), "{e}");
    // Where nothing can be tried out, as on CentOS 7 for users other than root.
    let (ok, e) = check("vrf,namespaces");
    assert!(ok && e.contains(skipped) && e.contains("; only the syntax was checked (no separate network"), "{e}");
    std::fs::write(&f, "router bgp 65000\n neighbor 10.0.0.1 remote-as 1\n neighbour 10.0.0.1 remote-as 1\n network 10.0.0.0/8\n").unwrap();
    let (ok, e) = check("namespaces");
    std::fs::remove_dir_all(&dir).unwrap();
    assert!(!ok && e.contains("line 3: Unknown command: neighbour 10.0.0.1 remote-as 1") && e.lines().count() == 2, "{e}");
}
