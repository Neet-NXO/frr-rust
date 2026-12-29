//! Taking a configuration away, whatever the order: what belongs to something that is
//! gone already is gone too, and saying so again is no error.

use frr::host::{Host, Options};
use frr::tree::{self, Tree};
use module_api::{ConfigLine, Module};
use std::sync::Arc;

/// Statements of all protocols, with everything that refers to something else.
const CONFIG: &str = include_str!("removal.conf");

struct Test(Arc<Host>, std::path::PathBuf);

impl Test {
    /// All modules in this process, in a network of their own.
    fn new(name: &str) -> Test {
        // SAFETY: only a system call. It concerns this thread, and those that it starts.
        nix::sched::unshare(nix::sched::CloneFlags::CLONE_NEWNET).expect("needs root");
        let modules: Vec<Box<dyn Module>> = vec![
            Box::new(frr::core::Core { names_machine: false }),
            Box::new(zebra::module::ZebraModule { graceful: Default::default(), retain: false }),
            Box::new(bfd::MODULE),
            Box::new(frr_bgp::module::BgpModule),
            Box::new(ldp::MODULE),
            Box::new(rip::RIP),
            Box::new(rip::RIPNG),
            Box::new(ospf::Ospf { api: None }),
            Box::new(ospf::Ospf6),
            Box::new(isis::Isis),
            Box::new(isis::OpenFabric),
            Box::new(vrrp::MODULE),
            Box::new(mlag::MODULE),
            Box::new(frr_pim::run::PimModule::<false>),
            Box::new(frr_pim::run::PimModule::<true>),
            Box::new(nhrp::MODULE),
            Box::new(eigrp::MODULE),
            Box::new(babel::MODULE),
            Box::new(srte::MODULE),
        ];
        let dir = std::env::temp_dir().join(format!("frr-removal-{name}-{}", std::process::id()));
        let opt = Options { config: "/dev/null".into(), state_dir: dir.clone() };
        Test(Host::start(modules, opt, None).unwrap().0, dir)
    }

    /// Sorted: the order of what comes back later can differ.
    fn lines(&self) -> Vec<String> {
        let mut v: Vec<String> = tree::lines(&self.0.running()).iter().map(show).collect();
        v.sort();
        v
    }
}

impl Drop for Test {
    fn drop(&mut self) {
        self.0.stop();
        let _ = std::fs::remove_dir_all(&self.1);
    }
}

fn show(l: &ConfigLine) -> String {
    l.path.iter().map(|p| &*p.1).chain([l.line.as_str()]).collect::<Vec<_>>().join(" / ")
}

/// What takes each statement back. Not for the statements that are a `no` themselves:
/// those are settings of something that has to be there.
fn removals(t: &Tree) -> Vec<ConfigLine> {
    let all = tree::lines(t).into_iter().filter(|l| !l.line.starts_with("no "));
    all.map(|l| ConfigLine { line: format!("no {}", l.line), ..l }).collect()
}

/// Shuffled, always in the same way.
fn shuffle<T>(v: &mut [T], mut seed: u64) {
    for i in (1..v.len()).rev() {
        seed = seed.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(0x1405_7b7e_f767_814f);
        v.swap(i, (seed >> 33) as usize % (i + 1));
    }
}

fn check(name: &str, order: impl Fn(&mut Vec<ConfigLine>)) {
    let t = Test::new(name);
    let empty = t.lines();
    let (lines, _) = tree::numbered(CONFIG);
    let bad: Vec<String> = t.0.configure(&lines).errors.into_iter().map(|(n, e)| format!("{}: {e}", show(&lines[n]))).collect();
    assert!(bad.is_empty(), "{bad:#?}");
    let (full, text) = (t.lines(), t.0.running().render());
    let mut gone = removals(&t.0.running());
    order(&mut gone);
    let mut bad = vec![];
    for l in &gone {
        for (_, e) in t.0.configure(std::slice::from_ref(l)).errors {
            bad.push(format!("{}: {e}", show(l)));
        }
    }
    // Interfaces are there anyway, and a `no` can be a setting.
    let setting = |l: &str| l.split(" / ").last().is_some_and(|l| l.starts_with("no ") || l.starts_with("interface "));
    let left: Vec<String> = t.lines().into_iter().filter(|l| !empty.contains(l) && !setting(l)).collect();
    assert!(bad.is_empty() && left.is_empty(), "{} errors: {bad:#?}\nleft over: {left:#?}", bad.len());
    let bad = t.0.replace(&text);
    assert!(bad.is_empty(), "{bad:#?}");
    assert_eq!(t.lines(), full);
    // All at once, in the order that the host finds.
    let bad = t.0.replace("");
    assert!(bad.is_empty(), "{bad:#?}");
}

/// Parts of the configuration go and come back, as with `configuration replace`.
#[test]
fn parts() {
    let t = Test::new("parts");
    t.0.configure(&tree::numbered(CONFIG).0);
    let (full, text) = (t.lines(), t.0.running().render());
    // Without a section or a statement at the top each time.
    let heads: Vec<String> = Tree::parse(&text).top.iter().map(|n| n.line.clone()).collect();
    for h in heads {
        let mut less = Tree::default();
        tree::lines(&Tree::parse(&text)).iter().filter(|l| l.path.first().map_or(l.line.as_str(), |p| &*p.1) != h).for_each(|l| less.add(l));
        let bad = t.0.replace(&less.render());
        assert!(bad.is_empty(), "without {h}: {bad:#?}");
        let bad = t.0.replace(&text);
        assert!(bad.is_empty(), "{h} again: {bad:#?}");
        assert_eq!(t.lines(), full, "after {h}");
    }
}

/// `systemctl reload` with a file that says the same in another way than the program.
#[test]
fn written_in_another_way() {
    let t = Test::new("another-way");
    let text = "interface eth0\n vrrp 5\n vrrp 5 priority 150\n vrrp 5 ip 192.0.2.100\nexit\nrouter pim\n rp 1.1.1.1\nexit\n";
    assert!(t.0.configure(&tree::numbered(text).0).errors.is_empty());
    let all = t.lines();
    assert!(all.iter().any(|l| l.ends_with("vrrp 5 version 3")), "{all:#?}");
    let bad = t.0.replace(text);
    assert!(bad.is_empty(), "{bad:#?}");
    assert_eq!(t.lines(), all);
}

/// Opened again only to take back what is gone already.
#[test]
fn a_removed_section_stays_removed() {
    let t = Test::new("again");
    let run = |s: &str| t.0.configure(&tree::numbered(s).0);
    let two = "router bgp 65000\n neighbor 192.0.2.1 remote-as 1\n neighbor 192.0.2.1 description x\n address-family ipv4 unicast\n  network 10.0.0.0/8\n";
    assert!(run(two).errors.is_empty());
    let r = run("no router bgp 65000\nrouter bgp 65000\n no neighbor 192.0.2.1 description x\n address-family ipv4 unicast\n  no network 10.0.0.0/8\n");
    assert!(r.errors.is_empty() && t.lines().iter().all(|l| !l.contains("bgp")), "{r:?} {:#?}", t.lines());
    // To go on inside is a mistake, and says so.
    let (mut inside, _) = tree::numbered("router bgp 65000\n neighbor 192.0.2.2 remote-as 1\n no neighbor 192.0.2.1\n ip prefix-list P seq 5 permit any\n");
    inside.remove(0);
    let r = t.0.configure(&inside);
    assert_eq!(r.errors, [(0, "'router bgp 65000' has been removed".to_string())]);
    assert_eq!(t.lines().iter().filter(|l| l.contains("bgp") || l.contains("prefix-list")).collect::<Vec<_>>(), ["ip prefix-list P seq 5 permit any"]);
    // A neighbour goes with everything that names it, and its peer group with the members.
    run("router bgp 65000\n no bgp ebgp-requires-policy\n neighbor G peer-group\n neighbor G remote-as 2\n neighbor 192.0.2.3 peer-group G\n bgp listen range 10.0.0.0/8 peer-group G\n neighbor 192.0.2.4 remote-as 4\n neighbor 192.0.2.4 bfd\n address-family ipv4 unicast\n  neighbor 192.0.2.3 allowas-in 2\n");
    let r = run("router bgp 65000\n no neighbor 192.0.2.4 remote-as 4\n no neighbor G peer-group\n no neighbor 192.0.2.4 bfd\n address-family ipv4 unicast\n  no neighbor 192.0.2.3 allowas-in 2\n  no neighbor 192.0.2.3 activate\n");
    assert!(r.errors.is_empty(), "{r:?}");
    assert_eq!(t.lines().iter().filter(|l| l.contains("bgp") && !l.ends_with("unicast")).collect::<Vec<_>>(), ["router bgp 65000", "router bgp 65000 / no bgp ebgp-requires-policy"]);
    // Also if nothing else is left of it than what is in an address family.
    run("router bgp 65000\n neighbor 192.0.2.5 remote-as 5\n address-family ipv4 unicast\n  neighbor 192.0.2.5 weight 7\n");
    let r = run("router bgp 65000\n no neighbor 192.0.2.5 remote-as 5\n");
    assert!(r.errors.is_empty() && t.lines().iter().all(|l| !l.contains("192.0.2.5")), "{r:?}");
    // One that gets an AS of its own in the same step keeps the rest.
    run("router bgp 65000\n neighbor G peer-group\n neighbor G remote-as 2\n neighbor 192.0.2.3 peer-group G\n neighbor 192.0.2.3 description kept\n");
    let r = run("router bgp 65000\n no neighbor 192.0.2.3 peer-group G\n neighbor 192.0.2.3 remote-as 3\n");
    assert!(r.errors.is_empty() && t.lines().iter().any(|l| l.contains("description kept")), "{r:?}");
}

#[test]
fn outer_statements_first() {
    check("outer", |_| {});
}

#[test]
fn inner_statements_first() {
    check("inner", |v| v.reverse());
}

#[test]
fn any_order() {
    std::thread::scope(|s| {
        for seed in 1..=4 {
            s.spawn(move || check(&format!("any{seed}"), |v| shuffle(v, seed)));
        }
    });
}

/// `show` while the configuration is changed: where one is, or what the words begin.
#[test]
fn show_a_part() {
    let t = Test::new("show");
    let mut s = frr::session::Session::new(t.0.clone());
    let mut run = |l: &str| {
        let mut o = vec![];
        l.split(';').for_each(|l| assert!(s.execute(l, &mut o).is_ok()));
        String::from_utf8(o).unwrap().lines().filter(|l| *l != "!").map(|l| l.to_string() + "\n").collect::<String>()
    };
    run("conf t;ip prefix-list P1 seq 5 permit any;ip prefix-list P2 seq 5 permit any;ip route 10.0.0.0/8 blackhole");
    run("interface eth1; description one;interface eth10; description ten");
    run("router bgp 65000;neighbor 10.0.0.1 remote-as 1;neighbor 10.0.0.11 remote-as 2;no bgp ebgp-requires-policy;address-family ipv4 unicast;neighbor 10.0.0.1 weight 5;network 10.0.0.0/8;end;conf t");
    assert_eq!(run("show ip prefix"), "ip prefix-list P1 seq 5 permit any\nip prefix-list P2 seq 5 permit any\n");
    assert_eq!(run("show ip prefix-list P2"), "ip prefix-list P2 seq 5 permit any\n");
    assert_eq!(run("show ip route"), "ip route 10.0.0.0/8 blackhole\n");
    assert_eq!(run("show interface eth1"), "interface eth1\n description one\nexit\n");
    assert_eq!(run("show interface eth10 desc"), "interface eth10\n description ten\nexit\n");
    // The section that one is in, and what is around it.
    assert_eq!(run("interface eth10;show"), "interface eth10\n description ten\nexit\n");
    let neighbor = "router bgp 65000\n neighbor 10.0.0.1 remote-as 1\n address-family ipv4 unicast\n  neighbor 10.0.0.1 weight 5\n exit-address-family\nexit\n";
    assert_eq!(run("router bgp 65000;show neighbor 10.0.0.1"), neighbor);
    assert_eq!(run("show bgp ebgp"), "router bgp 65000\n no bgp ebgp-requires-policy\nexit\n");
    assert_eq!(run("address-family ipv4 unicast;show net"), "router bgp 65000\n address-family ipv4 unicast\n  network 10.0.0.0/8\n exit-address-family\nexit\n");
    assert_eq!(run("show ip prefix-list P1"), "ip prefix-list P1 seq 5 permit any\n");
    assert!(run("show | include weight").contains("weight 5") && !run("show | include weight").contains("network"));
    // Commands, and nothing at all.
    assert!(run("show modules").contains("running") && run("do show ip route 10.0.0.0/8").contains("S>"));
    assert_eq!(run("show route-map"), "Nothing is configured here. For the state: do show route-map\n");
    // What waits for `commit` is told apart.
    let r = run("end;configure transaction;router bgp 65000;neighbor 10.0.0.12 remote-as 3;show neighbor 10.0.0.12;end;discard;end");
    assert!(r.starts_with("To be committed:\nrouter bgp 65000\n neighbor 10.0.0.12 remote-as 3\n"), "{r}");
}

/// Half of a route map would let through what the other half denies.
#[test]
fn route_maps_take_effect_as_a_whole() {
    let t = Test::new("maps");
    let mut s = frr::session::Session::new(t.0.clone());
    let mut run = |l: &str| {
        let mut o = vec![];
        l.split(';').for_each(|l| assert!(s.execute(l, &mut o).is_ok()));
        String::from_utf8(o).unwrap()
    };
    let maps = || t.lines().into_iter().filter(|l| l.contains("route-map")).collect::<Vec<_>>().join("; ");
    assert_eq!(run("conf t;route-map M permit 10;match ip address prefix-list P;ip prefix-list P seq 5 permit any;set metric 5"), "");
    assert_eq!(maps(), "");
    let r = run("show");
    assert!(r.contains("In effect when you leave the route map:\n!\nroute-map M permit 10\n match ip address prefix-list P\n"), "{r}");
    // What is wrong is said at once, and is not kept.
    assert_eq!(run("match nonsense;set metric"), "% Unknown command: match nonsense\n% Command incomplete: set metric\n");
    // Several entries together, as another one can be what denies.
    assert_eq!(run("route-map M deny 5;match tag 7"), "");
    assert_eq!(maps(), "");
    assert_eq!(run("exit"), "");
    let all = "route-map M deny 5; route-map M deny 5 / match tag 7; route-map M permit 10; route-map M permit 10 / match ip address prefix-list P; route-map M permit 10 / set metric 5";
    assert_eq!(maps(), all);

    // Changed: the old entry counts until the new one is complete.
    assert_eq!(run("no route-map M deny 5;route-map M permit 10;no match ip address prefix-list P"), "");
    assert_eq!(maps(), all[all.find("route-map M permit 10").unwrap()..]);
    let one = maps();
    assert_eq!(run("match tag 8;discard;show route-map M"), "!\nroute-map M permit 10\n match ip address prefix-list P\n set metric 5\nexit\n!\n");
    // All or nothing, here because of what only the modules can tell. The rest goes on.
    let r = run("route-map M permit 10;no match ip address prefix-list P;set community x:y;hostname other;router bgp 65000;no bgp ebgp-requires-policy");
    assert!(r.starts_with("% 'route-map M permit 10' has no effect, nor what followed it: 'set community x:y': ") && r.lines().count() == 1, "{r}");
    assert_eq!(maps(), one);
    assert!(t.0.running().render().contains("no bgp ebgp-requires-policy") && t.0.hostname() != "other");
    // Every way to leave it.
    for (n, l) in ["exit", "end;conf t", "ip prefix-list Q seq 5 permit any;exit", "router bgp 65000", "commit", "do conf t"].iter().enumerate() {
        run(&format!("route-map N permit {};match tag 1;{l}", n + 1));
        assert!(maps().contains(&format!("route-map N permit {} / match tag 1", n + 1)), "{l}");
    }
    // The end of a script, but not a lost connection.
    run("route-map O permit 1");
    let mut o = vec![];
    assert!(s.finish(&mut o).unwrap() && o.is_empty());
    assert!(maps().contains("route-map O permit 1"));
    let mut s = frr::session::Session::new(t.0.clone());
    ["conf t", "route-map O permit 2"].iter().for_each(|l| assert!(s.execute(l, &mut o).unwrap()));
    drop(s);
    assert!(!maps().contains("route-map O permit 2"));
}

/// A wrong statement is reported, also when another neighbour is removed together with it.
#[test]
fn nothing_disappears_silently() {
    let t = Test::new("orphans");
    let lines = |l: &str| module_api::config::parse(l);
    let base = "router bgp 65000\n neighbor 10.0.0.1 remote-as 1\n neighbor 10.0.0.2 remote-as 2\n neighbor 10.0.0.2 weight 5\nexit\n";
    assert!(t.0.configure(&lines(base)).errors.is_empty());
    let r = t.0.configure(&lines("router bgp 65000\n no neighbor 10.0.0.1\n neighbor 10.0.0.9 weight 7\n neighbor 10.0.0.2 timers 5 15\n"));
    assert_eq!(r.errors, [(2, "neighbor 10.0.0.9: remote-as is missing".to_string())]);
    // Removed again later on: that is no mistake.
    let r = t.0.configure(&lines("router bgp 65000\n neighbor 10.0.0.3 remote-as 3\n neighbor 10.0.0.3 weight 7\n no neighbor 10.0.0.3 remote-as 3\n"));
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    // Another in its place keeps the rest.
    let r = t.0.configure(&lines("router bgp 65000\n no neighbor 10.0.0.2 remote-as 2\n neighbor 10.0.0.2 remote-as 4\n"));
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    let c = t.0.running().render();
    assert!(!c.contains("10.0.0.1 ") && !c.contains("10.0.0.3") && !c.contains("10.0.0.9"), "{c}");
    assert!(c.contains("10.0.0.2 remote-as 4") && c.contains("10.0.0.2 weight 5") && c.contains("10.0.0.2 timers 5 15"), "{c}");
}

/// `frr -C`, `commit check` and `show | compare` must not touch files of what runs.
#[test]
fn a_check_leaves_files_alone() {
    let dir = std::env::temp_dir().join(format!("frr-dry-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = |n: &str| dir.join(n).display().to_string();
    let (old, new, conf) = (file("dump"), file("new"), file("frr.conf"));
    std::fs::write(&old, "in use").unwrap();
    std::fs::write(&conf, format!("dump bgp all {old}\ndump bgp updates {new}\nlog file {new}\nrouter bgp 65000\ninterface lo\n ip pim active-active\n")).unwrap();
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_frr")).args(["-C", "-f", &conf]).output().unwrap();
    assert!(o.status.success(), "{o:?}");
    assert_eq!(std::fs::read_to_string(&old).unwrap(), "in use");
    assert!(!std::path::Path::new(&new).exists());
    let _ = std::fs::remove_dir_all(&dir);
}

/// What FRR 10.7.1 writes that is easily forgotten: rare statements, those that only change
/// something inside FRR, and its order. All is accepted, nothing is lost, and what has no
/// effect is named.
#[test]
fn a_configuration_of_frr() {
    let file = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/from_frr.conf");
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_frr")).args(["-C", "-f", file]).env("FRR_TEST_LACKS", "nothing").output().unwrap();
    let said = String::from_utf8_lossy(&[o.stdout, o.stderr].concat()).into_owned();
    assert!(o.status.success(), "{said}");
    assert!(said.contains("kept without effect: ") && said.contains("'zebra work-queue 20' (there is no such queue)"), "{said}");
    assert!(!said.contains("nexthop kernel enable"), "{said}");
    let t = Test::new("from-frr");
    let all = module_api::config::parse(include_str!("from_frr.conf"));
    let r = t.0.configure(&all);
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    let now = t.lines();
    let lost: Vec<String> = all.iter().map(show).filter(|l| !now.contains(l)).collect();
    assert_eq!(lost, [""; 0], "{}", t.0.running().render());
    // Once more, from what is written.
    let again = Test::new("from-frr-2");
    let (lines, _) = tree::numbered(&t.0.running().render());
    let r = again.0.configure(&lines);
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    assert_eq!(again.0.running().render(), t.0.running().render());
}

/// What the process of a module writes is given to the next one, line by line: nothing may
/// seem to be in a section that has ended, also if there is nothing in that section.
#[test]
fn a_module_reads_what_it_has_written() {
    let files = [CONFIG, include_str!("from_frr.conf"), include_str!("../../northbound/tests/sample.conf")].map(|f| tree::numbered(f).0);
    // Sections with nothing in them, down to some depth, and all else after them, since new
    // statements are added at the end.
    let hollow = |f: &[ConfigLine], depth: usize| {
        let opens = |l: &ConfigLine| f.iter().any(|x| x.path.len() > l.path.len() && x.path[..l.path.len()] == *l.path && *x.path[l.path.len()].1 == *l.line);
        let (a, b): (Vec<_>, Vec<_>) = f.iter().filter(|l| l.path.len() <= depth).cloned().partition(opens);
        [a, b].concat()
    };
    for (n, f) in files.iter().flat_map(|f| [f.clone(), hollow(f, 0), hollow(f, 1), hollow(f, 2)]).enumerate() {
        let t = Test::new(&format!("written-{n}"));
        t.0.configure(&f);
        let (mut all, mut lines) = (Tree::default(), vec![]);
        for (m, text) in t.0.parts() {
            let strictly = tree::written(&text);
            for (a, b) in strictly.iter().zip(&tree::numbered(&text).0) {
                assert_eq!(show(a), show(b), "{n} {m}: a section does not end\n{text}");
                let mut lifted = a.clone();
                t.0.lift(&mut lifted);
                assert_eq!(show(a), show(&lifted), "{n} {m}\n{text}");
            }
            all.merge(&text);
            lines.extend(strictly);
        }
        assert_eq!(all.render(), t.0.running().render(), "{n}");
        // The modules accept it.
        let again = Test::new(&format!("written-{n}-again"));
        let r = again.0.configure(&lines).errors;
        assert!(r.is_empty(), "{n}: {:?}", r.iter().map(|(i, e)| format!("{}: {e}", show(&lines[*i]))).collect::<Vec<_>>());
    }
}
