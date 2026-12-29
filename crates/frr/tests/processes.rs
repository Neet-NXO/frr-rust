//! The whole program with modules made for testing: this file is both the test
//! and, when started with options, the program.

use frr::app;
use frr::child::ServiceDef;
use frr::core;
use module_api::rib_api::wire::Acceptor;
use module_api::*;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command as Run, ExitCode, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

// ---- the program ----

/// Keeps `NAME ...` statements in the section `bfd`.
struct Fake {
    name: &'static str,
    rib: bool,
    survives: bool,
}
struct Live {
    name: &'static str,
    ctx: Context,
    lines: Mutex<Vec<String>>,
    lists: Mutex<Vec<String>>,
    /// How often the RIB was there.
    seen: Arc<Mutex<u32>>,
    /// What only this process knows, until it hands it over.
    count: Mutex<u32>,
    held: AtomicBool,
    /// How many times it refuses to hand over.
    busy: Mutex<u32>,
    /// It never lets go of what it has.
    stuck: AtomicBool,
    adopted: AtomicBool,
    _keep: Subscription,
}

/// What is in the file `version` beside the program: its version in the first line, and then
/// processes with another code than those of version 1, perhaps with what is wrong with them.
fn mine(name: &str) -> Option<String> {
    let t = std::fs::read_to_string(std::env::current_exe().ok()?.with_file_name("version")).ok()?;
    t.lines().skip(1).find_map(|l| Some(l.strip_prefix(name)?.trim().to_string()))
}
fn oom_score(pid: i32) -> String {
    std::fs::read_to_string(format!("/proc/{pid}/oom_score_adj")).unwrap()
}
fn is_broken(name: &str, how: &str) -> bool {
    mine(name).is_some_and(|m| m == how)
}
fn codes() -> frr::code::Codes {
    let t = std::fs::read_to_string(std::env::current_exe().unwrap().with_file_name("version")).unwrap_or("0".into());
    let version = t.lines().next().unwrap().to_string();
    let keep = |t: String| -> &'static str { Box::leak(t.into_boxed_str()) };
    let mut v = vec![("version", keep(version.clone())), ("mgmt", keep(format!("mgmt {version}")))];
    for n in ["zebra", "aa", "bb", "cc", "dd", "ee", "northbound"] {
        v.push((n, if mine(n).is_some() { keep(format!("{n} {version}")) } else { n }));
    }
    Box::leak(v.into_boxed_slice())
}

/// Stands for the RIB.
trait Num: Send + Sync {}
struct There;
impl Num for There {}

fn overflow(n: u64) -> u64 {
    let a = std::hint::black_box([n; 1000]);
    if a[3] == u64::MAX { 0 } else { overflow(n + 1) + a[5] }
}

impl Module for Fake {
    fn name(&self) -> &'static str {
        self.name
    }
    fn uses_rib(&self) -> bool {
        self.rib
    }
    fn survives_rib(&self) -> bool {
        self.survives
    }
    /// `dd` runs with `dd run`, and `ee` while others mention it.
    fn demand(&self) -> Option<Demand> {
        fn need(l: &ConfigLine) -> Need {
            match l.words().1[..] {
                ["dd", "run"] => Need::Run,
                ["dd", ..] | ["debug", "dd", ..] => Need::Judge,
                _ => Need::No,
            }
        }
        match self.name {
            "dd" => (!is_broken("dd", "always")).then_some(Demand { need, word: None }),
            "ee" => Some(Demand { need: |_| Need::No, word: Some("ee") }),
            _ => None,
        }
    }
    fn handover_format(&self) -> u32 {
        // One cannot do it.
        if self.name == "cc" { 0 } else { 1 }
    }
    fn handover_limit(&self) -> Duration {
        Duration::from_secs(2)
    }
    fn commands(&self) -> &'static [Command] {
        const DD: &[Command] = &[Command::config(Section::Top, "debug dd <in|out>", ""), Command::exec("dd lists", ""), Command::exec("dd boom", ""), Command::exec("dd state [json]", "")];
        if self.name == "dd" { DD } else { &[] }
    }
    fn start(&self, ctx: Context) -> Result<Arc<dyn Instance>, String> {
        let seen = Arc::new(Mutex::new(0));
        let s = seen.clone();
        let keep = if self.name == "zebra" {
            ctx.services().provide::<dyn Num>(Arc::new(There))
        } else {
            ctx.services().watch::<dyn Num>(move |v| *s.lock().unwrap() += v.is_some() as u32)
        };
        info!("started, again: {}", ctx.restarted());
        let broken = is_broken(self.name, "start") || is_broken(self.name, "alone") && !ctx.takes_over();
        if broken && !context::is_dry_run() {
            return Err("this version does not work".into());
        }
        Ok(Arc::new(Live { name: self.name, ctx, lines: Mutex::default(), lists: Mutex::default(), seen, count: Mutex::new(0), held: AtomicBool::new(false), busy: Mutex::default(), stuck: AtomicBool::new(false), adopted: AtomicBool::new(false), _keep: keep }))
    }
}

impl Instance for Live {
    fn configure(&self, new: &[ConfigLine]) -> Vec<Result<(), CmdError>> {
        let mut g = self.lines.lock().unwrap();
        new.iter()
            .map(|l| {
                let (no, w) = l.words();
                if l.line == "bfd" {
                    return Ok(());
                }
                // Like the protocols: used, but shown by the core.
                if w.starts_with(&["ip", "prefix-list"]) {
                    let mut lists = self.lists.lock().unwrap();
                    lists.retain(|o| *o != w.join(" "));
                    if !no {
                        lists.push(l.line.clone());
                    }
                    return Ok(());
                }
                if l.path.is_empty() && w.starts_with(&["debug", self.name]) {
                    g.retain(|o| *o != w.join(" "));
                    if !no {
                        g.push(w.join(" "));
                    }
                    return Ok(());
                }
                if l.section() != Section::Bfd || (w[0] != self.name && w[0] != "all") {
                    return Err(CmdError::Unknown);
                }
                if is_broken(self.name, &format!("refuses {}", w[1])) || !context::is_dry_run() && is_broken(self.name, &format!("hates {}", w[1])) {
                    return Err("not any more".into());
                }
                if is_broken(self.name, &format!("dies at {}", w[1])) {
                    std::process::abort();
                }
                match w[1] {
                    "crash" => panic!("bad statement"),
                    "abort" => std::process::abort(),
                    "refuse" => return Err("refused".into()),
                    _ => {}
                }
                g.retain(|o| *o != w.join(" "));
                if !no {
                    g.push(l.line.clone());
                }
                Ok(())
            })
            .collect()
    }
    fn running_config(&self) -> String {
        let g = self.lines.lock().unwrap();
        let (debug, g): (Vec<_>, Vec<_>) = g.iter().partition(|l| l.starts_with("debug"));
        let debug: String = debug.iter().map(|l| format!("{l}\n")).collect();
        debug + &if g.is_empty() { String::new() } else { format!("bfd\n{}exit\n", g.iter().map(|l| format!(" {l}\n")).collect::<String>()) }
    }
    fn command(&self, line: &str, out: &mut dyn Write) -> Result<(), CmdError> {
        match line.strip_prefix(self.name).ok_or(CmdError::Unknown)?.trim() {
            "boom" => {
                self.ctx.spawn("boom", || panic!("boom")).unwrap();
                std::thread::sleep(Duration::from_secs(5));
            }
            "abort" => std::process::abort(),
            "state" => writeln!(out, "up")?,
            // The name of a neighbour, for example, who would like to write a file.
            "evil" => writeln!(out, "name\0{}r# \n{}output file /tmp/frr-evil\0{}r# ", '0', '\x04', '0')?,
            "sleep" => std::thread::sleep(Duration::from_secs(8)),
            "says warn" => warn!("something is odd"),
            "says debug" => debug!("a detail"),
            "says lots" => (0..5000).for_each(|n| debug!("detail {n}")),
            "overflow" => drop(writeln!(out, "{}", overflow(0))),
            "trap" => snmp::trap(snmp::Trap { oid: oid("9"), objects: vec![(oid("1.0"), "x".into())] }),
            "panic" => panic!("in a command"),
            "stuck" => self.stuck.store(true, Ordering::Relaxed),
            "busy" => *self.busy.lock().unwrap() = 2,
            "lists" => writeln!(out, "{}", self.lists.lock().unwrap().join(","))?,
            "count" => {
                let mut c = self.count.lock().unwrap();
                *c += 1;
                writeln!(out, "{c}")?;
            }
            // Not while it is being replaced, as a protocol does it.
            "slow" if self.adopted.load(Ordering::Relaxed) => writeln!(out, "done by the new one")?,
            "slow" => {
                while !self.held.load(Ordering::Relaxed) {
                    std::thread::sleep(Duration::from_millis(1));
                }
                std::thread::sleep(Duration::from_secs(30));
            }
            "seen" => writeln!(out, "{}", self.seen.lock().unwrap())?,
            "lots" => {
                for n in 0..200_000 {
                    writeln!(out, "line {n}")?;
                }
            }
            _ => return Err(CmdError::Unknown),
        }
        Ok(())
    }
    fn mib(&self) -> Option<Arc<dyn snmp::Mib>> {
        let mut o = snmp::Objects::new(&oid(""));
        let name = self.name;
        o.scalar(&[1], move || Some(name.into()));
        o.table(&[2, 1], Three);
        (name == "aa").then(|| Arc::new(vec![o]) as _)
    }
    fn export(&self, out: &mut handover::Out) -> Result<(), String> {
        let mut busy = self.busy.lock().unwrap();
        if *busy > 0 {
            *busy -= 1;
            return Err("it is busy".into());
        }
        self.held.store(true, Ordering::Relaxed);
        if is_broken(self.name, "export") {
            std::thread::sleep(Duration::from_secs(1000));
        }
        out.put("count", &*self.count.lock().unwrap()).map_err(|e| e.to_string())
    }
    fn adopt(&self, input: &mut handover::In) -> Result<(), String> {
        if is_broken(self.name, "crash") {
            std::process::abort();
        }
        if is_broken(self.name, "hang") {
            std::thread::sleep(Duration::from_secs(20));
        }
        if is_broken(self.name, "slow") || is_broken(self.name, "alone") {
            std::thread::sleep(Duration::from_millis(1500));
        }
        if oom_score(std::process::id() as i32) != "1000\n" {
            return Err("the kernel may end the old one if memory runs out".into());
        }
        self.adopted.store(true, Ordering::Relaxed);
        while let Some(r) = input.next().map_err(|e| e.to_string())? {
            *self.count.lock().unwrap() = r.get().map_err(|e| e.to_string())?;
        }
        if is_broken(self.name, "adopt") { Err("this version cannot do it".into()) } else { Ok(()) }
    }
    fn resume(&self) {
        self.held.store(false, Ordering::Relaxed);
        info!("resumed");
    }
    fn release(&self) {
        while self.stuck.load(Ordering::Relaxed) || is_broken(self.name, "release") {
            std::thread::park();
        }
    }
    fn go(&self) {
        if is_broken(self.name, "go") {
            panic!("it does not go on");
        }
        info!("goes on");
    }
    fn stop(&self, why: Stop) {
        info!("stopped: {why:?}");
    }
}

const MIB: &str = "1.3.6.1.4.1.48233.7";
fn oid(rest: &str) -> Vec<u32> {
    format!("{MIB}.{rest}").split('.').filter_map(|n| n.parse().ok()).collect()
}
struct Three;
impl snmp::Table for Three {
    fn columns(&self) -> &[u32] {
        &[1, 2]
    }
    fn next(&self, after: Option<&[u32]>) -> Option<Vec<u32>> {
        (1..=3).map(|n| vec![n]).find(|i| after.is_none_or(|a| i.as_slice() > a))
    }
    fn value(&self, index: &[u32], column: u32) -> Option<snmp::Value> {
        let n = index.first().filter(|n| (1..=3).contains(*n) && index.len() == 1)?;
        Some(if column == 1 { snmp::Value::Integer(*n as i32) } else { snmp::Value::Counter64(*n as u64 * 5_000_000_000) })
    }
}

fn client(s: &Services, _: &Path) -> Option<Subscription> {
    Some(s.provide::<dyn Num>(Arc::new(There)))
}
fn server(s: &Services, l: UnixListener) -> Subscription {
    let there = Mutex::new(None);
    s.watch::<dyn Num>(move |v| {
        *there.lock().unwrap() = v.map(|_| Acceptor::start("rib", l.try_clone().unwrap(), Arc::new(|| {}), |_| {}).unwrap());
    })
}

const SERVICES: &[ServiceDef] = &[ServiceDef { name: "rib", owner: "zebra", users: &[], client, server }, ServiceDef { name: "extra", owner: "aa", users: &["dd"], client, server }];

fn program() -> ExitCode {
    if is_broken("mgmt", "crash") && std::env::args().any(|a| a == "mgmt") {
        std::process::abort();
    }
    let f = |name, rib, survives| Box::new(Fake { name, rib, survives }) as Box<dyn Module>;
    app::main(
        |_| vec![Box::new(core::Core { names_machine: false }), f("zebra", false, false), f("aa", false, false), f("bb", true, false), f("cc", true, true), f("dd", true, false), f("ee", false, false)],
        // Some versions have one more.
        &SERVICES[..1 + mine("extra").is_some() as usize],
        codes(),
    )
}

// ---- the test ----

struct Test {
    dir: PathBuf,
    p: Child,
}

impl Test {
    fn new(name: &str, config: &str) -> Test {
        Test::with(name, config, &[])
    }
    fn with(name: &str, config: &str, args: &[&str]) -> Test {
        let dir = std::env::temp_dir().join(format!("frr-proc-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("frr.conf"), config).unwrap();
        Test { p: Test::launch(&dir, args), dir }
    }
    fn launch(dir: &Path, args: &[&str]) -> Child {
        Test::launch_program(&std::env::current_exe().unwrap(), dir, args)
    }
    fn launch_program(program: &Path, dir: &Path, args: &[&str]) -> Child {
        let log = std::fs::OpenOptions::new().create(true).append(true).open(dir.join("out")).unwrap();
        let d = |n: &str| dir.join(n).display().to_string();
        let p = Run::new(program)
            // For the script that gets releases, and not as a service of systemd.
            .env("PATH", format!("{}:{}", dir.display(), std::env::var("PATH").unwrap()))
            .env_remove("INVOCATION_ID")
            .args(["-f", &d("frr.conf"), "-s", &d("v.sock"), "-d", &d("state")])
            .args(args)
            .stdin(Stdio::null())
            .stderr(log.try_clone().unwrap())
            .stdout(log)
            .spawn()
            .unwrap();
        // Not what an earlier one has left.
        eventually("start", || UnixStream::connect(dir.join("v.sock")).is_ok_and(|mut s| {
            listener(&s) == p.id() as i32 && s.write_all(b"show version\n").is_ok() && s.set_read_timeout(Some(Duration::from_secs(5))).is_ok() && s.read(&mut [0]).is_ok_and(|n| n > 0)
        }));
        p
    }
    /// Commands separated by `;` in one session. Ends early if the other side goes away.
    fn run(&self, lines: &str) -> String {
        let Ok(mut s) = UnixStream::connect(self.dir.join("v.sock")) else { return "connection lost".into() };
        s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        let mut o = vec![];
        for l in lines.split(';') {
            if s.write_all(format!("{l}\n").as_bytes()).is_err() {
                return "connection lost".into();
            }
            let mut b = [0; 4096];
            let mut answer = vec![];
            while !(answer.ends_with(b"\n") && answer.contains(&0)) {
                match s.read(&mut b) {
                    Ok(n) if n > 0 => answer.extend(&b[..n]),
                    _ => return "connection lost".into(),
                }
            }
            o.extend(answer.split(|c| *c == 0).next().unwrap());
        }
        String::from_utf8(o).unwrap()
    }
    fn pid(&self, name: &str) -> i32 {
        let t = self.run("show memory");
        t.lines().map(|l| l.split_whitespace().collect::<Vec<_>>()).find(|w| w[0] == name).map_or(0, |w| w[1].parse().unwrap())
    }
    fn is_new(&self, name: &str, old: i32) -> bool {
        let p = self.pid(name);
        p > 0 && p != old
    }
    fn pids(&self) -> Vec<i32> {
        ["zebra", "aa", "bb", "cc"].iter().map(|n| self.pid(n)).collect()
    }
    fn all_up(&self) -> bool {
        self.pids().iter().all(|p| *p > 0)
    }
    fn conf(&self) -> String {
        self.run("show running-config")
    }
    fn log(&self) -> String {
        std::fs::read_to_string(self.dir.join("out")).unwrap()
    }
    /// After it was told to.
    fn end_quietly(mut self) {
        assert!(self.p.wait().unwrap().success(), "{}", self.log());
        std::fs::remove_dir_all(&self.dir).unwrap();
    }
    fn end(mut self) {
        kill(self.p.id() as i32, libc::SIGTERM);
        assert!(self.p.wait().unwrap().success(), "{}", self.log());
        assert!(!self.dir.join("v.sock").exists());
        assert!(!["does not end", "does not stop"].iter().any(|w| self.log().contains(w)), "{}", self.log());
        std::fs::remove_dir_all(&self.dir).unwrap();
    }
}

fn kill(pid: i32, s: i32) {
    assert!(pid > 1);
    nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid), nix::sys::signal::Signal::try_from(s).unwrap()).unwrap();
    if s == libc::SIGSTOP {
        // Its threads go on until they are told, one after the other.
        let stopped = |t: std::fs::DirEntry| std::fs::read_to_string(t.path().join("stat")).is_ok_and(|s| s.rsplit_once(") ").is_some_and(|x| x.1.starts_with('T')));
        eventually("stopping", || std::fs::read_dir(format!("/proc/{pid}/task")).unwrap().all(|t| stopped(t.unwrap())));
    }
}
/// The process that made the socket at the other end.
fn listener(s: &UnixStream) -> i32 {
    rustix::net::sockopt::socket_peercred(&s).unwrap().pid.as_raw_nonzero().get()
}
fn alive(pid: i32) -> bool {
    // A zombie does not count.
    std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|t| !t.contains(") Z "))
}
fn eventually(what: &str, mut f: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(30);
    while !f() {
        assert!(Instant::now() < end, "timeout: {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

const CONF: &str = "hostname r\nbfd\n aa 1\n bb 2\n cc 3\n all 4\nexit\n";
const SHOWN: &str = "!\nhostname r\n!\nbfd\n all 4\n aa 1\n bb 2\n cc 3\nexit\n!\n";

fn sorted(t: &str) -> Vec<String> {
    let mut v: Vec<String> = t.lines().map(str::to_string).collect();
    v.sort();
    v
}

/// A protocol talks to strangers, so it may do less than the superuser.
fn rights() {
    let t = Test::new("rights", CONF);
    let of = |n: &str| {
        let s = std::fs::read_to_string(format!("/proc/{}/status", t.pid(n))).unwrap();
        ["CapInh", "CapPrm", "CapEff", "CapBnd"].map(|c| u64::from_str_radix(s.lines().find_map(|l| l.strip_prefix(c)?.strip_prefix(":\t")).unwrap(), 16).unwrap())
    };
    let [_, permitted, _, bounds] = of("mgmt");
    assert_eq!(of("zebra")[1], permitted);
    // Open files of others, use ports below 1024, and set up and use the network.
    let network = 1 << 1 | 1 << 10 | 1 << 12 | 1 << 13;
    for n in ["aa", "bb", "cc"] {
        assert_eq!(of(n), [0, permitted & network, permitted & network, bounds & network], "{n}");
    }
    // The next one too.
    let old = t.pid("aa");
    t.run("module restart aa");
    eventually("another process", || t.is_new("aa", old));
    assert_eq!(of("aa")[1], permitted & network);
    t.end();
}

/// Whatever way a protocol dies, the others do not notice.
fn protocols_die_alone() {
    let t = Test::new("die", CONF);
    assert_eq!(sorted(&t.conf()), sorted(SHOWN));
    const LISTS: &str = "ip prefix-list P seq 5 permit 10.0.0.0/8,ip prefix-list Q seq 5 deny any";
    t.run(&format!("conf t;password x;{}", LISTS.replace(',', ";")));
    let shown = t.conf();
    let mut before = t.pids();
    for (n, how) in ["boom", "abort", "overflow"].into_iter().enumerate() {
        assert_eq!(t.run(&format!("aa {how}")), "% the process died\n");
        eventually(how, || t.is_new("aa", before[1]) && t.all_up());
        let now = t.pids();
        assert_eq!((now[0], now[2], now[3]), (before[0], before[2], before[3]));
        assert_eq!(sorted(&t.conf()), sorted(&shown));
        assert_eq!(t.run("aa lists"), format!("{LISTS}\n"));
        assert_eq!(t.run("show modules | include ^aa").split_whitespace().nth(4).unwrap(), (n + 1).to_string());
        before = now;
    }
    assert_eq!(t.run("aa panic"), "% aa: internal error: in a command\n");
    assert_eq!(t.run("aa lots | count").trim().split(' ').next_back().map(|_| ()), Some(()));
    assert_eq!(t.pids(), before);
    // Reasons are kept, and the log is that of all processes.
    assert!(t.log().contains("AA: error: panic in thread 'boom': boom at "), "{}", t.log());
    assert!(t.log().contains("aa failed: boom at "));
    assert!(t.log().contains("SIGABRT"));
    assert!(t.run("show logging | include CC: started").contains("started, again: false"));
    t.end();
}

fn configuration_goes_on_without_a_module() {
    let t = Test::new("down", CONF);
    // The first statement that kills it is not kept; then it is away for a while.
    assert_eq!(t.run("conf t;bfd;aa crash"), "% aa: the process died; it restarts with its previous configuration\n");
    eventually("restart", || t.all_up());
    t.run("aa abort");
    eventually("restart", || t.all_up());
    t.run("aa abort");
    assert_eq!(t.run("conf t;bfd;aa 5;bb 6"), "% Unknown command: aa 5 (kept for aa, which is not running)\n");
    // Known to others, but it must learn it too.
    assert_eq!(t.run("conf t;bfd;no all 4;all 7"), "");
    assert!(t.conf().contains(" aa 5\n"));
    eventually("restart", || t.all_up());
    assert_eq!(sorted(&t.run("show running-config aa")), sorted("!\nbfd\n aa 1\n aa 5\n all 7\nexit\n!\n"));
    assert!(t.log().contains("again: true"));
    t.end();
}

/// The management waits for a process that dies at each start, and does nothing else for it.
fn one_that_cannot_start() {
    let mut t = Test::new("hopeless", CONF);
    kill(t.p.id() as i32, libc::SIGTERM);
    t.p.wait().unwrap();
    let p = version(&t, "v1", "");
    t.p = Test::launch_program(&p, &t.dir, &[]);
    std::fs::write(p.with_file_name("version"), "v1\naa dies at 1").unwrap();
    kill(t.pid("aa"), libc::SIGKILL);
    eventually("some tries", || t.log().contains("starting it again in 2 s"));
    // The next one does not know how often that has been.
    kill(t.pid("mgmt"), libc::SIGKILL);
    eventually("another try", || t.log().contains("starting it again in 4 s"));
    eventually("its end", || t.log().rsplit("taking over").next().unwrap().contains("aa did not start: the process died"));
    std::thread::sleep(Duration::from_millis(1100));
    let used = || {
        let s = std::fs::read_to_string(format!("/proc/{}/stat", t.pid("mgmt"))).unwrap();
        s.rsplit(')').next().unwrap().split_whitespace().skip(11).take(2).map(|x| x.parse::<u64>().unwrap()).sum::<u64>()
    };
    let before = used();
    std::thread::sleep(Duration::from_secs(2));
    // In hundredths of a second.
    let n = used() - before;
    assert!(n < 50, "{n}");
    assert_eq!(t.run("bb state"), "up\n");
    t.end();
}

fn the_rib_restarts() {
    let t = Test::new("rib", CONF);
    let old = t.pids();
    kill(old[0], libc::SIGKILL);
    eventually("restart", || t.is_new("zebra", old[0]) && t.is_new("bb", old[2]) && t.all_up());
    let new = t.pids();
    // One does not use it, and one can do without for a while.
    assert_eq!((new[1], new[3]), (old[1], old[3]));
    eventually("the service is back", || t.run("cc seen") == "2\n");
    assert_eq!(sorted(&t.conf()), sorted(SHOWN));
    assert!(t.log().contains("bb restarts: the RIB restarts"));
    // By command, everything is back when the command is.
    assert_eq!(t.run("module restart zebra"), "");
    let newer = t.pids();
    assert!(newer[0] != new[0] && newer[2] != new[2] && newer[1] == new[1] && newer[3] == new[3] && t.all_up());
    assert_eq!(t.run("module restart aa;module restart x"), "% no module x\n");
    assert!(t.pid("aa") != new[1] && t.pid("aa") > 0);
    assert_eq!(sorted(&t.conf()), sorted(SHOWN));
    t.end();
}

fn the_management_restarts() {
    let t = Test::new("mgmt", CONF);
    // Not in the file.
    t.run("conf t;hostname other;ip prefix-list P permit any;bfd;aa 9;end;conf transaction;bfd;bb 9;commit confirmed 1");
    // Without this command, which stays one. With `dd run`, or its process would end during this.
    t.run("conf t;bfd;dd run;debug dd in;end;debug dd out;no debug dd in");
    let old = t.conf();
    assert!(old.contains("other") && old.contains("aa 9") && old.contains("bb 9") && old.contains("debug dd in") && !old.contains("debug dd out"), "{old}");
    let pids = t.pids();
    // The copy is made at most once in a second.
    eventually("copy", || std::fs::read_to_string(t.dir.join("v.d/running.conf")).is_ok_and(|c| c == old));
    kill(t.pid("mgmt"), libc::SIGKILL);
    std::thread::sleep(Duration::from_millis(100));
    eventually("restart", || t.run("show version") != "connection lost");
    assert_eq!(t.conf(), old);
    assert_eq!(t.pids(), pids);
    assert_eq!(std::fs::read_to_string(t.dir.join("v.d/debug.conf")).unwrap(), "dd debug dd in\n\ndebug dd out\nno debug dd in");
    t.run("no debug dd out;debug dd in");
    assert!(!t.dir.join("v.d/debug.conf").exists() && t.conf() == old);
    // Nobody has been given anything again.
    assert_eq!(t.log().matches("started, again").count(), 5);
    assert!(std::fs::read_to_string(t.dir.join("v.d/confirm.conf")).unwrap().contains("bfd"));
    assert_eq!(t.run("conf t;bfd;no aa 9"), "");
    // A protocol that dies together with the management gets everything back too.
    eventually("copy", || !std::fs::read_to_string(t.dir.join("v.d/running.conf")).unwrap().contains("aa 9"));
    let old = t.conf();
    let mgmt = t.pid("mgmt");
    kill(t.pid("aa"), libc::SIGKILL);
    kill(mgmt, libc::SIGKILL);
    std::thread::sleep(Duration::from_millis(100));
    eventually("restart", || t.run("show version") != "connection lost" && t.all_up());
    assert_eq!(sorted(&t.conf()), sorted(&old));
    t.end();
}

/// Processes that are not there, or die, while the next management starts: what was
/// configured for them is not lost.
fn the_management_restarts_alone() {
    let t = Test::new("mgmt2", CONF);
    let file = || std::fs::read_to_string(t.dir.join("frr.conf")).unwrap();
    let copied = || {
        let old = sorted(&t.conf());
        eventually("copy", || std::fs::read_to_string(t.dir.join("v.d/running.conf")).is_ok_and(|c| sorted(&c) == old));
        eventually("saved", || sorted(&file()) == old);
        old
    };
    let bb = t.pid("bb");
    kill(bb, libc::SIGKILL);
    eventually("bb", || t.is_new("bb", bb));
    assert_eq!(t.run("conf t;bfd;dd run;bb 8"), "");
    let old = copied();
    // While the management waits for one of them another one dies. That one has to wait before
    // it is started again.
    let (mgmt, bb, cc) = (t.pid("mgmt"), t.pid("bb"), t.pid("cc"));
    kill(cc, libc::SIGSTOP);
    kill(mgmt, libc::SIGKILL);
    std::thread::sleep(Duration::from_secs(1));
    kill(bb, libc::SIGKILL);
    kill(cc, libc::SIGCONT);
    eventually("restart", || t.run("show version") != "connection lost");
    assert_eq!(sorted(&t.conf()), old, "{}", t.log());
    eventually("bb", || t.all_up());
    assert_eq!(t.run("conf t;bfd;aa 5"), "");
    let old = copied();
    assert!(old.contains(&" bb 8".into()), "{}", t.log());
    // It goes on without one that does not come, but does not forget it.
    let (mgmt, dd) = (t.pid("mgmt"), t.pid("dd"));
    kill(dd, libc::SIGSTOP);
    kill(mgmt, libc::SIGKILL);
    std::thread::sleep(Duration::from_secs(40));
    assert_eq!(sorted(&t.conf()), old, "{}", t.log());
    assert!(t.pid("dd") == 0);
    kill(dd, libc::SIGKILL);
    eventually("dd", || t.is_new("dd", dd));
    assert_eq!(t.run("conf t;bfd;aa 6"), "");
    assert!(copied().contains(&" dd run".into()), "{}", t.log());
    t.end();
}

fn the_main_process_is_killed() {
    let mut t = Test::new("main", CONF);
    let mut pids = t.pids();
    let mgmt = t.pid("mgmt");
    pids.push(mgmt);
    // Its management is slow to end, and one can still connect to it.
    kill(mgmt, libc::SIGSTOP);
    t.p.kill().unwrap();
    t.p.wait().unwrap();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(1));
        kill(mgmt, libc::SIGCONT);
    });
    // The next one waits until they are gone.
    t.p = Test::launch(&t.dir, &[]);
    assert!(pids.iter().all(|p| !alive(*p)));
    eventually("start", || t.all_up());
    assert_eq!(sorted(&t.conf()), sorted(SHOWN));
    // Only one at a time.
    let d = |n: &str| t.dir.join(n).display().to_string();
    let o = Run::new(std::env::current_exe().unwrap()).args(["-f", &d("frr.conf"), "-s", &d("v.sock"), "-d", &d("state")]).output().unwrap();
    assert!(!o.status.success() && String::from_utf8_lossy(&o.stdout).contains("another instance"));
    t.end();
}

/// Processes come and go with their configuration.
fn processes_on_demand() {
    let t = Test::new("demand", CONF);
    let state = |n: &str| t.run(&format!("show modules | include ^{n}"));
    let up = |n: &str| t.pid(n) > 0;
    let ends = |n: &str| eventually("the end of a process", || state(n).contains("not in use"));
    // It answers a moment before it says so.
    eventually("ready", || t.log().contains("ready"));
    assert!(state("dd").contains("not in use") && !up("dd"));
    assert_eq!(t.run("module restart dd;dd state json;dd state"), "% dd is not in use: nothing is configured for it\n{}\n% dd is not configured\n");
    // It learns what was there before it, and is there when the statement is done.
    assert_eq!(t.run("conf t;ip prefix-list P seq 5 permit any;bfd;dd run"), "");
    let dd = t.pid("dd");
    assert!(dd > 0 && state("dd").contains("running"));
    assert_eq!(t.run("dd lists"), "ip prefix-list P seq 5 permit any\n");
    // What comes back soon does not lose its process.
    assert_eq!(t.run("conf t;bfd;no dd run"), "");
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!(t.run("conf t;bfd;dd run"), "");
    std::thread::sleep(Duration::from_secs(4));
    assert_eq!(t.pid("dd"), dd);
    // A crash is a crash, also of this one.
    t.run("dd boom");
    eventually("restart", || t.is_new("dd", dd));
    assert!(t.conf().contains(" dd run\n") && state("dd").contains("boom"));
    // The management starts anew: nobody else notices.
    let (dd, old) = (t.pid("dd"), t.conf());
    eventually("copy", || std::fs::read_to_string(t.dir.join("v.d/running.conf")).is_ok_and(|c| c == old));
    kill(t.pid("mgmt"), libc::SIGKILL);
    std::thread::sleep(Duration::from_millis(100));
    eventually("restart", || t.run("show version") != "connection lost");
    assert_eq!((t.pid("dd"), t.conf(), up("ee")), (dd, old, false));
    // Without `dd run` the rest is only kept. A mistake is noticed all the same.
    assert_eq!(t.run("conf t;bfd;dd keep;no dd run"), "");
    ends("dd");
    // It is told to end after it has been taken for ended.
    eventually("its process has gone", || !alive(dd));
    assert!(t.conf().contains(" dd keep\n"), "{}", t.conf());
    assert!(!t.log().contains("the process of dd ended (signal: 15"), "{}", t.log());
    assert_eq!(t.run("conf t;bfd;dd refuse"), "% refused\n");
    assert!(up("dd"));
    ends("dd");
    // The management has to remember that, too.
    let old = t.conf();
    eventually("copy", || std::fs::read_to_string(t.dir.join("v.d/running.conf")).is_ok_and(|c| c == old));
    kill(t.pid("mgmt"), libc::SIGKILL);
    std::thread::sleep(Duration::from_millis(100));
    eventually("restart", || t.run("show version") != "connection lost");
    assert_eq!(sorted(&t.conf()), sorted(&old));
    ends("dd");
    assert_eq!(sorted(&t.conf()), sorted(&old));
    assert_eq!(t.run("conf t;bfd;no dd keep"), "");
    assert!(!t.conf().contains("dd"));
    ends("dd");
    // One that others need.
    assert_eq!(t.run("conf t;bfd;aa ee"), "");
    assert!(up("ee"));
    assert_eq!(t.run("conf t;bfd;no aa ee"), "");
    ends("ee");
    // A transaction that fails has started it for nothing.
    let old = t.conf();
    assert_eq!(t.run("conf tr;bfd;dd run;aa refuse;commit;discard"), "% not committed: 'aa refuse': refused\n");
    assert_eq!(t.conf(), old);
    ends("dd");
    // Going back ends it, or starts it again.
    let file = t.dir.join("new.conf");
    let apply = |text: &str, how: &str| {
        std::fs::write(&file, text).unwrap();
        t.run(&format!("configuration apply {} {how}", file.display()))
    };
    let with = old.replace(" aa 1\n", " aa 1\n dd run\n");
    assert_eq!(apply(&with, "check"), "");
    assert!(!up("dd"));
    assert_eq!(apply(&with, "confirmed 1"), "");
    assert!(up("dd"));
    eventually("the time is over", || !t.conf().contains("dd run"));
    ends("dd");
    assert_eq!(apply(&with, ""), "");
    assert_eq!(apply(&old, "confirmed 7"), "");
    ends("dd");
    eventually("the time is over", || t.conf().contains("dd run") && up("dd"));
    // At the start it comes together with the others.
    t.run("write");
    let mut t = t;
    kill(t.p.id() as i32, libc::SIGTERM);
    assert!(t.p.wait().unwrap().success());
    t.p = Test::launch(&t.dir, &[]);
    assert!(t.pid("dd") > 0 && t.pid("ee") == 0 && t.conf().contains(" dd run\n"));
    t.end();
}

/// Nothing of it has an effect.
fn a_check_changes_nothing() {
    let t = Test::new("check", CONF);
    let pids = t.pids();
    assert_eq!(t.run("conf transaction;bfd;aa 5;no bb 2;commit check"), "No errors\n");
    assert_eq!(t.run("conf transaction;bfd;aa 5;xx 6;commit check"), "% 'xx 6': Unknown command: xx 6\n");
    // What would kill it.
    assert!(t.run("conf transaction;bfd;aa crash;commit check").ends_with(": aa: panic: bad statement\n"));
    assert!(t.run("conf transaction;bfd;aa abort;commit check").starts_with("% this configuration ends the process"));
    assert_eq!(t.run("conf transaction;commit check"), "% no changes\n");
    // The section that one is in, or everything. `no` takes what is inside with it.
    let text = "conf transaction;show | compare;hostname x;bfd;aa 5;show | compare;do show | compare;exit;show hostname | comp;show | compare | more";
    let shown = t.run(text);
    let (bfd, host) = (" bfd\n+ aa 5\n", "-hostname r\n+hostname x\n");
    assert!(shown.starts_with(&format!("No differences\n{bfd}{host}{bfd}{host}{host}{bfd}")), "{shown}");
    assert!(t.run("conf transaction;bfd;xx 6;show | compare").ends_with("% 'xx 6': Unknown command: xx 6\n"));
    assert_eq!(t.run("conf t;commit check"), "% nothing to check; see `configure transaction`\n");
    let f = t.dir.join("new.conf");
    let log = t.dir.join("not-made");
    std::fs::write(&f, format!("log file {}\nbfd\n aa 1\n\n yy\n", log.display())).unwrap();
    assert_eq!(t.run(&format!("configuration check {}", f.display())), format!("% {} line 5: Unknown command: yy\n", f.display()));
    let o = Run::new(std::env::current_exe().unwrap()).arg("-C").arg("-f").arg(&f).output().unwrap();
    assert!(!o.status.success() && String::from_utf8_lossy(&o.stderr).contains("line 5: Unknown command: yy"), "{o:?}");
    assert!(!log.exists());
    assert_eq!(sorted(&t.conf()), sorted(SHOWN));
    assert_eq!(t.pids(), pids);
    t.end();
}

/// What programs use to change the configuration.
fn a_file_is_applied() {
    let t = Test::new("apply", CONF);
    let f = t.dir.join("new.conf");
    let apply = |text: &str, opt: &str| {
        std::fs::write(&f, text).unwrap();
        t.run(&format!("configuration apply {} {opt}", f.display()))
    };
    let old = t.conf();
    let sum = frr::session::checksum(&old);
    let new = old.replace("aa 1", "aa 5");
    assert_eq!(apply(&new, "since 0"), format!("% {}\n", frr::session::CHANGED));
    assert_eq!(apply(&new, &format!("since {sum} check")), "");
    assert!(apply(&new.replace("aa 5", "aa refuse"), "check").contains("refused"));
    assert_eq!(t.conf(), old);
    // All or nothing.
    assert!(apply(&new.replace("bb 2", "bb refuse"), &format!("since {sum}")).contains("refused"));
    assert_eq!(sorted(&t.conf()), sorted(&old));
    let sum = frr::session::checksum(&t.conf());
    assert_eq!(apply(&new, &format!("since {sum} confirmed 60")), "");
    assert!(t.conf().contains("aa 5"));
    // Back to where it was before the first of the two.
    assert_eq!(apply(&new.replace("aa 5", "aa 6"), "confirmed 60"), "");
    assert_eq!(t.run("commit cancel"), "");
    assert_eq!(sorted(&t.conf()), sorted(&old));
    assert_eq!(t.run("commit cancel"), "% nothing to take back\n");
    assert_eq!(apply(&new, "confirmed 1"), "");
    eventually("the time is over", || sorted(&t.conf()) == sorted(&old));
    // Another program does not confirm it by accident.
    assert_eq!(apply(&new, "confirmed 1") + &apply(&new.replace("bb 2", "bb 3"), ""), "");
    eventually("the time is over", || sorted(&t.conf()) == sorted(&old));
    assert_eq!(apply(&new, "confirmed 1") + &apply(&new, "confirm") + &t.run("commit"), "% nothing to confirm\n");
    assert_eq!(apply(&old, "") + &apply(&new, "confirmed 1") + &t.run("commit"), "Confirmed: the last commit stays\n");
    std::thread::sleep(Duration::from_millis(1500));
    assert!(t.conf().contains("aa 5"));
    t.end();
}

struct Netconf(UnixStream);
impl Netconf {
    const END: &str = "]]>]]>";
    fn new(t: &Test) -> Netconf {
        let s = UnixStream::connect(t.dir.join("v.d/netconf.sock")).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        let mut c = Netconf(s);
        let hello = c.read(Self::END);
        assert!(hello.contains("<session-id>") && hello.contains("module=frr-filter"), "{hello}");
        c.0.write_all(b"<hello xmlns='urn:ietf:params:xml:ns:netconf:base:1.0'><capabilities><capability>urn:ietf:params:netconf:base:1.1</capability></capabilities></hello>]]>]]>").unwrap();
        c
    }
    fn read(&mut self, end: &str) -> String {
        let mut v = vec![];
        let mut b = [0];
        while !v.ends_with(end.as_bytes()) {
            match self.0.read(&mut b) {
                Ok(1) => v.push(b[0]),
                _ => panic!("no end in '{}'", String::from_utf8_lossy(&v)),
            }
        }
        String::from_utf8(v).unwrap()
    }
    fn rpc(&mut self, what: &str) -> String {
        let m = format!("<rpc xmlns='urn:ietf:params:xml:ns:netconf:base:1.0' message-id='7'>{what}</rpc>");
        // In two chunks.
        let (a, b) = m.split_at(30);
        self.0.write_all(format!("\n#{}\n{a}\n#{}\n{b}\n##\n", a.len(), b.len()).as_bytes()).unwrap();
        let r = self.read("\n##\n");
        assert!(r.contains("message-id=\"7\""), "{r}");
        r
    }
    fn ok(&mut self, what: &str) {
        let r = self.rpc(what);
        assert!(r.contains("<ok/>"), "{what}: {r}");
    }
}

fn northbound() {
    use northbound::proto::{northbound_client::NorthboundClient, *};
    let port = free_port();
    let t = Test::with("northbound", CONF, &["-M", "netconf", "-M", &format!("grpc:{port}")]);
    t.run("conf t;ip prefix-list P seq 5 permit 10.0.0.0/8");
    let mut c = Netconf::new(&t);
    let list = |name: &str, extra: &str, prefix: &str| {
        format!("<lib xmlns='http://frrouting.org/yang/filter'><prefix-list {extra}><type>ipv4</type><name>{name}</name><entry><sequence>5</sequence><action>permit</action><ipv4-prefix>{prefix}</ipv4-prefix></entry></prefix-list></lib>")
    };
    let edit = |to: &str, x: String| format!("<edit-config><target><{to}/></target><config xmlns:n='urn:ietf:params:xml:ns:netconf:base:1.0'>{x}</config></edit-config>");
    let get = "<get-config><source><running/></source></get-config>";
    assert!(c.rpc(get).contains("<ipv4-prefix>10.0.0.0/8</ipv4-prefix>"));
    c.ok(&edit("running", list("Q", "", "10.1.0.0/16")));
    let conf = t.conf();
    // What has no place in YANG stays.
    assert!(conf.contains("ip prefix-list P seq 5 permit 10.0.0.0/8\n") && conf.contains("ip prefix-list Q seq 5 permit 10.1.0.0/16\n") && conf.contains(" aa 1\n"), "{conf}");
    assert!(c.rpc(&edit("running", list("Q", "n:operation='create'", "10.1.0.0/16"))).contains("data-exists"));
    assert!(c.rpc(&edit("running", list("Q", "", "10.1.0.0/99"))).contains("invalid-value"));
    assert!(c.rpc("<nothing/>").contains("operation-not-supported"));
    // The candidate, with a commit that nobody confirms since the session ends.
    c.ok("<lock><target><candidate/></target></lock>");
    let mut d = Netconf::new(&t);
    assert!(d.rpc("<lock><target><candidate/></target></lock>").contains("lock-denied"));
    c.ok(&edit("candidate", list("Q", "n:operation='delete'", "10.1.0.0/16")));
    assert!(t.conf().contains("prefix-list Q"));
    c.ok("<validate><source><candidate/></source></validate>");
    c.ok("<commit><confirmed/></commit>");
    assert!(!t.conf().contains("prefix-list Q"));
    drop(c);
    eventually("taken back", || t.conf().contains("prefix-list Q"));
    eventually("unlocked", || d.rpc("<lock><target><candidate/></target></lock>").contains("<ok/>"));
    // Through `vtysh --netconf`, as sshd does it.
    let mut v = Run::new(env!("CARGO_BIN_EXE_vtysh")).arg("--netconf").arg("-s").arg(t.dir.join("v.sock")).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
    v.stdin.take().unwrap().write_all(b"<hello xmlns='urn:ietf:params:xml:ns:netconf:base:1.0'><capabilities><capability>urn:ietf:params:netconf:base:1.0</capability></capabilities></hello>]]>]]>\
        <rpc xmlns='urn:ietf:params:xml:ns:netconf:base:1.0' message-id='1'><close-session/></rpc>]]>]]>").unwrap();
    let o = v.wait_with_output().unwrap();
    assert!(o.status.success() && String::from_utf8_lossy(&o.stdout).contains("<ok/>"), "{o:?}");

    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    rt.block_on(async {
        let mut g = NorthboundClient::connect(format!("http://127.0.0.1:{port}")).await.unwrap();
        let candidate_id = g.create_candidate(CreateCandidateRequest {}).await.unwrap().into_inner().candidate_id;
        // Others change something meanwhile.
        t.run("conf t;no ip prefix-list P");
        let path = "/frr-filter:lib/prefix-list[type='ipv4'][name='Q']/entry[sequence='5']/action".to_string();
        g.edit_candidate(EditCandidateRequest { candidate_id, update: vec![PathValue { path: path.clone(), value: "deny".into() }], delete: vec![] }).await.unwrap();
        g.update_candidate(UpdateCandidateRequest { candidate_id }).await.unwrap();
        let commit = |phase: commit_request::Phase| CommitRequest { candidate_id, phase: phase as i32, comment: "by a test".into() };
        assert!(g.commit(commit(commit_request::Phase::Apply)).await.is_err());
        g.commit(commit(commit_request::Phase::Prepare)).await.unwrap();
        let id = g.commit(commit(commit_request::Phase::Apply)).await.unwrap().into_inner().transaction_id;
        let conf = t.conf();
        assert!(conf.contains("ip prefix-list Q seq 5 deny 10.1.0.0/16\n") && !conf.contains("prefix-list P"), "{conf}");
        let last = g.list_transactions(ListTransactionsRequest {}).await.unwrap().into_inner().message().await.unwrap().unwrap();
        assert_eq!((last.id, last.client.as_str(), last.comment.as_str()), (id, "northbound", "by a test"));
        let r = GetRequest { r#type: 1, encoding: 0, with_defaults: false, path: vec![path] };
        let r = g.get(r).await.unwrap().into_inner().message().await.unwrap().unwrap();
        assert!(r.data.unwrap().data.contains("\"action\":\"deny\""));
    });
    // It is started again, and clients come back.
    let old = northbound_pid(&t).unwrap();
    kill(old, libc::SIGKILL);
    // The old one could still take a connection while it dies.
    eventually("a restart", || northbound_pid(&t).is_some_and(|p| p != old));
    eventually("a new process", || std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() && Netconf::new(&t).rpc(get).contains("<action>deny</action>"));
    t.end();
}

/// The management does not know about it.
fn northbound_pid(t: &Test) -> Option<i32> {
    let own = t.p.id().to_string();
    let all = std::fs::read_dir("/proc").unwrap().flatten().filter_map(|e| e.file_name().to_str()?.parse::<i32>().ok());
    all.into_iter()
        .find(|p| {
            let read = |f: &str| std::fs::read_to_string(format!("/proc/{p}/{f}")).unwrap_or_default();
            read("status").lines().any(|l| l.split_whitespace().eq(["PPid:", &own])) && read("cmdline").contains("--child\0northbound")
        })
}

/// Answers up to what is waited for.
struct Telnet(std::net::TcpStream);
impl Telnet {
    fn new(port: u16) -> Telnet {
        let s = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        Telnet(s)
    }
    fn until(&mut self, end: &str) -> String {
        let mut v = vec![];
        let mut b = [0];
        while !v.ends_with(end.as_bytes()) {
            match self.0.read(&mut b) {
                Ok(1) => v.push(b[0]),
                _ => panic!("no '{end}' in '{}'", String::from_utf8_lossy(&v)),
            }
        }
        String::from_utf8_lossy(&v).into_owned()
    }
    fn say(&mut self, line: &str, end: &str) -> String {
        self.0.write_all(line.as_bytes()).unwrap();
        self.0.write_all(b"\r\0").unwrap();
        self.until(end)
    }
    fn is_over(&mut self) -> bool {
        self.0.read_to_end(&mut vec![]).is_ok()
    }
}

/// Not one that the kernel gives to others meanwhile, which are those from 32768.
fn free_port() -> u16 {
    static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    loop {
        let n = std::process::id() * 7 + N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let p = 20_000 + (n % 10_000) as u16;
        // Not by listening there: a process that another test is just starting would inherit
        // the socket, and keep the port busy until it runs its own program.
        if std::net::TcpStream::connect(("127.0.0.1", p)).is_err() {
            return p;
        }
    }
}

/// Somebody at a terminal, who also gets what is not an answer.
struct Terminal(BufReader<UnixStream>);
impl Terminal {
    fn new(t: &Test) -> Terminal {
        let s = UnixStream::connect(t.dir.join("v.sock")).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        let mut t = Terminal(BufReader::new(s));
        t.say("\x01");
        t
    }
    fn say(&mut self, l: &str) -> String {
        self.0.get_mut().write_all(format!("{l}\n").as_bytes()).unwrap();
        let mut a = String::new();
        while !a.contains('\0') {
            let mut l = String::new();
            assert!(self.0.read_line(&mut l).unwrap() > 0, "connection lost");
            if !l.starts_with('\x02') {
                a += &l;
            }
        }
        a.split('\0').next().unwrap().into()
    }
    /// Messages up to one with this.
    fn until(&mut self, what: &str) -> Vec<String> {
        let mut v = vec![];
        while !v.last().is_some_and(|l: &String| l.contains(what)) {
            let mut l = String::new();
            self.0.read_line(&mut l).unwrap_or_else(|e| panic!("no {what}: {e} {v:?}"));
            v.push(l.trim_start_matches('\x02').trim_end().into());
        }
        v
    }
}

fn terminal_monitor() {
    let t = Test::new("monitor", CONF);
    assert_eq!(t.run("terminal monitor"), "% only somebody at a terminal can watch\n");
    let mut m = Terminal::new(&t);
    assert_eq!(m.say("terminal monitor nobody"), "% no module nobody\n");
    assert_eq!(m.say("terminal monitor aa"), "");
    t.run("aa says warn;bb says warn;aa says debug");
    let l = m.until("a detail");
    assert!(l.len() == 2 && l[0].ends_with(" AA: warning: something is odd") && l[1].ends_with(" AA: a detail"), "{l:?}");
    // A second one, for all.
    let mut all = Terminal::new(&t);
    all.say("terminal monitor");
    t.run("bb says debug;aa says debug");
    assert_eq!(m.until("a detail").len(), 1);
    // In whatever order they come.
    all.until("BB: a detail");
    // Processes that start later.
    kill(t.pid("bb"), libc::SIGKILL);
    all.until("BB: started, again: true");
    eventually("bb", || t.run("bb state") == "up\n");
    // Not more than was asked for, whoever watches already.
    t.run("conf t;log monitor errors;end;aa says warn;conf t;log monitor warnings;end;aa says debug;aa says warn");
    let l = m.until("something is odd");
    assert_eq!(l.len(), 1, "{l:?}");
    assert!(t.conf().contains("\nlog monitor warnings\n"));
    t.run("conf t;no log monitor");
    // Too many at once: the protocol does not wait, and something is said about it.
    t.run("aa says lots");
    // Once there is room again, this one is not among those left out.
    std::thread::sleep(Duration::from_secs(1));
    t.run("aa says debug");
    let l = m.until("a detail");
    let n = l.iter().filter(|l| l.contains(": detail ")).count();
    assert!(n == 5000 || l.iter().any(|l| l.contains("messages left out")), "{n}");
    // Enough of it.
    m.say("terminal no monitor");
    all.say("no terminal monitor");
    t.run("aa says warn");
    m.0.get_mut().set_read_timeout(Some(Duration::from_millis(300))).unwrap();
    assert!(m.0.read_line(&mut String::new()).is_err());
    t.end();
}

fn telnet() {
    let port = free_port();
    let t = Test::with("telnet", CONF, &["-P", &port.to_string()]);
    Telnet::new(port).until("Vty password is not set.\r\n");
    assert_eq!(t.run("conf t;password look;enable password change;banner motd line Welcome"), "", "{}", t.log());
    let mut c = Telnet::new(port);
    assert!(c.until("Password: ").contains("Welcome\r\n"));
    c.say("wrong", "Password: ");
    c.say("look", "r> ");
    // Not everything before `enable`.
    assert!(c.say("show version", "r> ").contains("frr-rust"));
    for l in ["sh run", "show running-config", "conf t", "write", "aa boom", "show startup-config"] {
        assert!(c.say(l, "r> ").contains("\n% "), "{l}");
    }
    c.0.write_all(b"?").unwrap();
    let help = c.until("r> ");
    assert!(help.contains("show") && !help.contains("configure"), "{help}");
    c.say("en", "Password: ");
    c.say("change", "r# ");
    assert!(c.say("show running-config aa", "r# ").contains(" aa 1\r\n"));
    c.say("conf t", "r(config)# ");
    c.say("service password-encryption", "r(config)# ");
    c.say("end", "r# ");
    let conf = t.conf();
    assert!(conf.contains("\npassword 8 $6$") && conf.contains("\nenable password 8 $6$"), "{conf}");
    // Pauses.
    c.say("terminal length 5", "r# ");
    c.say("aa lots", "line 3\r\n --More-- (space: next, enter: one line, a: all, q: quit) ");
    c.0.write_all(b"\r").unwrap();
    assert!(c.until("--More-- ").contains("line 4\r\n"));
    c.0.write_all(b" ").unwrap();
    assert!(c.until("--More-- ").contains("line 8\r\n"));
    c.0.write_all(b"q").unwrap();
    c.until("r# ");
    c.say("disable", "r> ");
    // The connection waits for a new management process, which knows even the latest.
    assert_eq!(t.run("conf t;banner motd line Again"), "");
    kill(t.pid("mgmt"), libc::SIGKILL);
    assert!(c.is_over());
    let mut c = Telnet::new(port);
    assert!(c.until("Password: ").contains("Again\r\n"));
    c.say("look", "r> ");
    c.0.write_all(b"exit\r\n").unwrap();
    assert!(c.is_over());
    // Plain passwords in the file are the same as the encrypted ones.
    std::fs::write(t.dir.join("frr.conf"), format!("{CONF}password look\nenable password change\nservice password-encryption\n")).unwrap();
    assert_eq!(t.run("configuration reload"), "");
    assert_eq!(t.conf().matches("password 8 ").count(), 2);
    t.run("conf t;access-list N deny any;line vty;exec-timeout 0 1;no login");
    let mut c = Telnet::new(port);
    c.until("r> ");
    c.until("timed out.\r\n");
    // Also at a pause, and it is not asked again.
    let mut c = Telnet::new(port);
    c.until("r> ");
    c.say("terminal length 5", "r> ");
    let since = Instant::now();
    assert_eq!(c.say("list", "timed out.\r\n").matches("--More--").count(), 1);
    assert!(since.elapsed() < Duration::from_millis(1900), "{:?}", since.elapsed());
    // A notice comes at once, also after a line that ends with two characters.
    t.run("conf t;line vty;exec-timeout 0 9");
    let mut c = Telnet::new(port);
    c.until("r> ");
    c.say("enable", "Password: ");
    c.say("change", "r# ");
    c.say("terminal monitor aa", "r# ");
    let since = Instant::now();
    t.run("aa says warn");
    c.until("something is odd\r\n");
    assert!(since.elapsed() < Duration::from_secs(5), "{:?}", since.elapsed());
    t.run("conf t;line vty;access-class N");
    assert!(Telnet::new(port).is_over());
    t.end();
}

fn vtysh(t: &Test, args: &[&str]) -> Run {
    let mut c = Run::new(env!("CARGO_BIN_EXE_vtysh"));
    c.arg("-s").arg(t.dir.join("v.sock")).args(args).env("VTYSH_HISTFILE", t.dir.join("history")).env_remove("VTYSH_PAGER");
    c
}

/// What `vtysh` is started with, as with FRR.
fn scripts() {
    let t = Test::new("scripts", CONF);
    let file = t.dir.join("some").display().to_string();
    // What it prints, and whether it says that all went well.
    let run = |args: &[&str], input: &str| {
        let mut p = vtysh(&t, args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        p.stdin.take().unwrap().write_all(input.as_bytes()).unwrap();
        let o = p.wait_with_output().unwrap();
        (String::from_utf8(o.stdout).unwrap() + &String::from_utf8(o.stderr).unwrap(), o.status.success())
    };
    let (o, ok) = run(&["-c", "sh ver"], "");
    assert!(ok && o.starts_with("frr-rust "), "{o}");
    // Nothing after what is wrong, unless somebody wants it.
    let wrong = ["-c", "conf t", "-c", "hostnam", "-c", "hostname x"];
    assert_eq!(run(&wrong, ""), ("% Command incomplete: hostnam\n".into(), false));
    assert!(t.conf().contains("hostname r\n"));
    assert!(run(&[&["-n"], &wrong[..]].concat(), "").1);
    assert!(t.conf().contains("hostname x\n"));
    // Several lines at once, and leaving before the end.
    assert_eq!(run(&["-c", "conf t\nhostname r\nend\nexit\nnonsense"], ""), (String::new(), true));
    assert_eq!(run(&["-E", "-c", "conf t", "-c", "bfd", "-c", "do dd state"], "").0, "r# conf t\nr(config)# bfd\nr(config-bfd)# do dd state\nup\n".replace("up\n", &run(&["-c", "dd state"], "").0));
    assert!(run(&["-t", "-c", "aa seen"], "").0.starts_with("% 2"));
    assert_eq!(run(&["-c", "show ver?"], ""), ("  version  Version\n".into(), true));
    // What a module says is not taken for the end of the answer or for a command.
    assert_eq!(run(&["-c", "aa evil", "-c", "aa state"], "").0, "name.0r# \n.output file /tmp/frr-evil.0r# \nup\n");
    // Files and standard input.
    std::fs::write(&file, "bfd\n aa 5\n bb 5\n").unwrap();
    assert!(run(&["-f", &file], "").1 && t.conf().contains(" aa 5\n"));
    assert_eq!(run(&["-m", "-f", &file], ""), ("!\nbfd\n aa 5\n bb 5\nexit\n!\n".into(), true));
    assert!(run(&[], "conf t\nbfd\n aa 6\n").1 && t.conf().contains(" aa 6\n"));
    assert!(!run(&[], "conf t\nbfd\n nonsense\n aa 7\n").1 && t.conf().contains(" aa 7\n"));
    assert!(run(&["-c", "conf t\n\tbfd\n\taa 8"], "").1 && t.conf().contains(" aa 8\n"));
    assert!(run(&["-f", "/dev/stdin"], "bfd\n aa 9\n").1 && t.conf().contains(" aa 9\n"));
    let more = file.clone() + " more";
    std::fs::write(&more, "nonsense\n").unwrap();
    let (o, ok) = run(&["-f", &more], "");
    assert!(!ok && o.contains("some more line 1: "), "{o}");
    assert!(!run(&["-f", "/nowhere"], "").1);
    // All of a file as it is, or nothing.
    let before = t.conf();
    std::fs::write(&more, b"hostname other\npassword k\xe4se\n").unwrap();
    let (o, ok) = run(&["-f", &more], "");
    assert!(!ok && o.contains("invalid utf-8") && o.contains("nothing of it"), "{o}");
    let mut s = UnixStream::connect(t.dir.join("v.sock")).unwrap();
    s.write_all(b"\x0799 x.conf\nhostname oth").unwrap();
    s.shutdown(std::net::Shutdown::Write).unwrap();
    assert_eq!(s.read_to_end(&mut vec![]).unwrap(), 0);
    assert_eq!(t.conf(), before);
    // It is logged like a command.
    std::fs::write(&more, "log commands\n").unwrap();
    assert!((0..2).all(|_| run(&["-f", &more], "").1));
    assert_eq!(t.log().matches(&format!("command: vtysh -f {more}\n")).count(), 1, "{}", t.log());
    let (o, ok) = run(&["-d", "aa", "-c", "sh run"], "");
    assert!(ok && o.contains(" aa 9\n") && !o.contains(" bb 5\n"), "{o}");
    assert_eq!(run(&["-u", "-c", "conf t"], ""), ("% not allowed before `enable`\n".into(), false));
    // Here, and not in the other process.
    let _ = std::fs::remove_file(&file);
    assert_eq!(run(&["-c", &format!("output file {file}"), "-c", "sh ver", "-c", "no output file", "-c", "aa seen"], "").0, run(&["-c", "aa seen"], "").0);
    assert!(std::fs::read_to_string(&file).unwrap().starts_with("frr-rust "));
    assert!(run(&["-c", "ping -f"], "").0.starts_with("% cannot do this"));
    assert!(run(&["-w"], "").0.starts_with("Configuration saved"));
    assert!(!t.dir.join("history").exists());
    // The end of the server in the middle is not the end of the script.
    let mut p = vtysh(&t, &["-n"]).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let mut i = p.stdin.take().unwrap();
    i.write_all(b"aa state\n").unwrap();
    p.stdout.as_mut().unwrap().read_exact(&mut [0; 3]).unwrap();
    kill(t.pid("mgmt"), libc::SIGKILL);
    eventually("a new one", || t.pid("mgmt") > 0);
    i.write_all(b"aa state\naa state\n").unwrap();
    drop(i);
    let o = p.wait_with_output().unwrap();
    assert!(!o.status.success() && String::from_utf8_lossy(&o.stderr).contains("frr has ended"), "{o:?}");
    t.end();
}

/// `vtysh` with somebody in front of it.
struct Pty {
    p: Child,
    keys: std::fs::File,
    screen: Arc<Mutex<Vec<u8>>>,
    seen: usize,
}
impl Pty {
    fn new(t: &Test, args: &[&str]) -> Pty {
        use rustix::pty;
        let m = pty::openpt(pty::OpenptFlags::RDWR | pty::OpenptFlags::NOCTTY | pty::OpenptFlags::CLOEXEC).unwrap();
        pty::grantpt(&m).unwrap();
        pty::unlockpt(&m).unwrap();
        let s = std::fs::OpenOptions::new().read(true).write(true).open(pty::ptsname(&m, vec![]).unwrap().to_str().unwrap()).unwrap();
        let p = vtysh(t, args).stdin(s.try_clone().unwrap()).stdout(s.try_clone().unwrap()).stderr(s).spawn().unwrap();
        let keys = std::fs::File::from(m);
        let (mut r, screen) = (keys.try_clone().unwrap(), Arc::new(Mutex::new(vec![])));
        let to = screen.clone();
        std::thread::spawn(move || {
            let mut b = [0; 4096];
            while let Ok(n @ 1..) = r.read(&mut b) {
                to.lock().unwrap().extend(&b[..n]);
            }
        });
        Pty { p, keys, screen, seen: 0 }
    }
    /// What the screen shows after these keys up to and with this text, which is not echoed.
    fn say(&mut self, keys: &str, end: &str) -> String {
        self.keys.write_all(keys.as_bytes()).unwrap();
        let limit = Instant::now() + Duration::from_secs(20);
        loop {
            let s = String::from_utf8_lossy(&self.screen.lock().unwrap()[self.seen..]).into_owned();
            if let Some(n) = s.find(end) {
                self.seen += n + end.len();
                return s[..n].into();
            }
            assert!(Instant::now() < limit, "no {end:?} after {keys:?} in {s:?}");
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    fn left(mut self) {
        eventually("leaving", || self.p.try_wait().unwrap().is_some());
        assert!(self.p.wait().unwrap().success());
    }
}

/// The ways of somebody who comes from FRR.
fn at_a_terminal() {
    let t = Test::new("terminal", CONF);
    let mut v = Pty::new(&t, &[]);
    v.say("", "r# ");
    assert!(v.say("do sh ver\r", "\x1b[Jr# ").contains("frr-rust "));
    v.say("conf t\r", "\x1b[Jr(config)# ");
    v.say("bfd\r", "\x1b[Jr(config-bfd)# ");
    v.say("q\r", "\x1b[Jr(config)# ");
    v.say("bfd\r", "\x1b[Jr(config-bfd)# ");
    // Ctrl-Z.
    v.say("\x1a", "\x1b[Jr# ");
    v.say("conf t\r", "(config)# ");
    v.say("password secret\r", "\x1b[Jr(config)# ");
    v.say("passw secret\r", "\x1b[Jr(config)# ");
    v.say("end\r", "\x1b[Jr# ");
    // Tab, and the line before.
    v.say("sh ver\t", "sh version ");
    v.say("\r", "frr-rust ");
    v.say("", "\x1b[Jr# ");
    v.say("\x10", "r# sh ver");
    assert!(v.say("\r", "\x1b[Jr# ").contains("frr-rust "));
    // Ctrl-C forgets a line, and stops the output of a command but not the command line.
    v.say("nonsense\x03", "\x1b[Jr# ");
    v.say("terminal length 0\r", "\x1b[Jr# ");
    v.say("aa lots\r", "line 100\r\n");
    assert!(!v.say("\x03", "\x1b[Jr# ").contains("line 199999"));
    // A pause, which ends with what was typed ahead.
    v.say("terminal length 5\r", "\x1b[Jr# ");
    v.say("aa lots\r", "--More--");
    v.say("q", "\x1b[Jr# ");
    // Pasted, with what has more than a screen in it.
    let o = v.say("conf t\nbfd\naa 8\ndo aa lists\nend\nshow history\n", "--More--");
    assert!(o.contains("(config-bfd)# aa 8"), "{o}");
    let o = v.say("a", "\x1b[Jr# ");
    assert!(o.contains("aa 8\r\n") && o.ends_with("\r\nshow history\r\n\r"), "{o:?}");
    // The management is started again without an end of this. The line is not lost, and
    // nothing more is allowed than before.
    v.say("disable\r", "\x1b[Jr> ");
    kill(t.pid("mgmt"), libc::SIGKILL);
    eventually("a new one", || t.pid("mgmt") > 0);
    assert!(v.say("sh ver\r", "\x1b[Jr> ").contains("frr-rust "));
    // Before a password can be known as one, it is not kept.
    v.say("enable\r", "\x1b[Jr# ");
    v.say("terminal monitor aa\r", "\x1b[Jr# ");
    v.say("terminal monitor bb\r", "\x1b[Jr# ");
    v.say("conf t\r", "(config)# ");
    kill(t.pid("mgmt"), libc::SIGKILL);
    eventually("a new one", || t.pid("mgmt") > 0);
    v.say("passw secret\r", "you are not in the configuration mode any more");
    v.say("", "\x1b[Jr# ");
    // It shows the messages of both again.
    t.run("aa says warn;bb says warn");
    let both = v.say("", "warning: something is odd") + &v.say("", "warning: something is odd");
    assert!(both.contains("AA: ") && both.contains("BB: "), "{both:?}");
    // The prompt that follows them is not that after the next command.
    v.say("", "\x1b[Jr# ");
    v.say("terminal no monitor\r", "\x1b[Jr# ");
    // While it does not answer, one is told, and can leave.
    let mgmt = t.pid("mgmt");
    kill(mgmt, libc::SIGSTOP);
    let mut other = Pty::new(&t, &[]);
    v.say("sh ver\r", "\r\n");
    std::thread::sleep(Duration::from_millis(600));
    v.say("\x03", "^C\r\n");
    v.say("", "Ctrl-C leaves vtysh.");
    kill(mgmt, libc::SIGCONT);
    v.say("", "\x1b[Jr# ");
    other.say("", "r# ");
    kill(mgmt, libc::SIGSTOP);
    other.say("sh ver\r", "\r\n");
    std::thread::sleep(Duration::from_millis(600));
    other.say("\x03", "Ctrl-C leaves vtysh.");
    other.say("\x03", "");
    other.left();
    kill(mgmt, libc::SIGCONT);
    // Ctrl-D.
    v.keys.write_all(b"\x04").unwrap();
    v.left();
    let h = std::fs::read_to_string(t.dir.join("history")).unwrap();
    assert!(h.starts_with("do sh ver\nconf t\nbfd\nq\n") && h.contains("aa lots\n") && !h.contains("secret"), "{h}");
    // The next one knows them.
    let mut v = Pty::new(&t, &["--exec-timeout", "1"]);
    v.say("", "r# ");
    v.say("\x10", "r# sh ver");
    assert!(v.say("\r", "\x1b[Jr# ").contains("frr-rust "));
    v.say("", "Vtysh timed-out, exiting");
    v.left();
    // A command that does not answer.
    let mut v = Pty::new(&t, &[]);
    v.say("", "r# ");
    v.say("aa sleep\r", "\r\n");
    v.say("\x03", "^C\r\n");
    // By mistake.
    v.say("\x03", "Ctrl-C leaves vtysh.");
    v.say("\x03", "");
    v.left();
    t.end();
}

/// With net-snmp's agent, if it is installed.
fn snmp() {
    if Run::new("snmpd").arg("-v").output().is_err() || Run::new("snmpbulkwalk").arg("-V").output().is_err() {
        println!("skipped: no snmpd");
        return;
    }
    let t = Test::new("snmp", CONF);
    let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let traps = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    traps.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let agent = t.dir.join("agentx");
    std::fs::write(t.dir.join("snmpd.conf"), format!(
        "master agentx\nagentXSocket {}\nagentXPerms 0777 0777\nrwcommunity public 127.0.0.1\nagentaddress udp:127.0.0.1:{udp}\ntrap2sink 127.0.0.1:{} public\n",
        agent.display(), traps.local_addr().unwrap().port())).unwrap();
    // Not started yet: it is tried again.
    t.run(&format!("conf t;agentx {}", agent.display()));
    struct Agent(Child);
    impl Drop for Agent {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let start = || {
        Agent(Run::new("snmpd").args(["-f", "-Lf", "/dev/null", "-C", "-c"]).arg(t.dir.join("snmpd.conf"))
            .env("SNMP_PERSISTENT_DIR", t.dir.join("snmp")).spawn().unwrap())
    };
    let d = start();
    let snmp = |what: &str, args: &[&str]| {
        let o = Run::new(what).args(["-v2c", "-c", "public", "-On", "-Oe", &format!("127.0.0.1:{udp}")]).args(args).output().unwrap();
        String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr)
    };
    let root = format!(".{MIB}.");
    let all = format!("{root}1.0 = STRING: \"aa\"\n{root}2.1.1.1 = INTEGER: 1\n{root}2.1.1.2 = INTEGER: 2\n{root}2.1.1.3 = INTEGER: 3\n\
        {root}2.1.2.1 = Counter64: 5000000000\n{root}2.1.2.2 = Counter64: 10000000000\n{root}2.1.2.3 = Counter64: 15000000000\n");
    eventually("walk", || snmp("snmpbulkwalk", &[MIB]) == all);
    assert_eq!(snmp("snmpwalk", &[MIB]), all);
    assert_eq!(snmp("snmpget", &[&format!("{MIB}.2.1.1.2"), &format!("{MIB}.2.1.1.9")]), format!("{root}2.1.1.2 = INTEGER: 2\n{root}2.1.1.9 = No Such Object available on this agent at this OID\n"));
    assert!(snmp("snmpset", &[&format!("{MIB}.2.1.1.2"), "i", "7"]).contains("notWritable"));
    t.run("aa trap");
    let mut b = [0; 1500];
    // Those of the agent itself are not meant.
    let oid = [43, 6, 1, 4, 1, 0x82, 0xf8, 0x69, 7, 9];
    while !b.windows(oid.len()).any(|w| w == oid) {
        traps.recv(&mut b).unwrap();
    }
    // Another agent, and another process.
    drop(d);
    let d = start();
    eventually("a new agent", || snmp("snmpwalk", &[MIB]) == all);
    t.run("module restart aa");
    eventually("a new process", || snmp("snmpwalk", &[MIB]) == all);
    t.run("conf t;no agentx");
    eventually("the end", || snmp("snmpwalk", &[MIB]).contains("No Such Object"));
    drop(d);
    t.end();
}

fn signals() {
    let t = Test::new("signals", CONF);
    let log = t.dir.join("log");
    t.run(&format!("conf t;log file {}", log.display()));
    std::fs::rename(&log, t.dir.join("log.1")).unwrap();
    kill(t.p.id() as i32, libc::SIGUSR1);
    eventually("log file", || log.exists());
    std::thread::sleep(Duration::from_millis(200));
    // Every process writes to the new one.
    t.run("aa boom");
    eventually("message", || std::fs::read_to_string(&log).unwrap().contains("AA: error: panic"));
    eventually("restart", || t.all_up());
    std::fs::write(t.dir.join("frr.conf"), CONF.replace("aa 1", "aa 8")).unwrap();
    kill(t.p.id() as i32, libc::SIGHUP);
    eventually("reload", || t.conf().contains("aa 8") && !t.conf().contains("aa 1"));
    t.end();
}

/// Where to log and where the SNMP agent is, all processes know still when the management
/// has started again.
fn settings_stay() {
    let t = Test::new("settings", CONF);
    let (log, agent) = (t.dir.join("log"), t.dir.join("agentx"));
    let l = UnixListener::bind(&agent).unwrap();
    t.run(&format!("conf t;log timestamp precision 3;log file {};agentx {}", log.display(), agent.display()));
    let (s, _) = l.accept().unwrap();
    let pid = t.pid("mgmt");
    kill(pid, libc::SIGKILL);
    eventually("restart", || t.is_new("mgmt", pid) && t.all_up());
    t.run("aa boom");
    let has = |f: &str| f.lines().any(|l| l.contains("AA: error: panic") && l.as_bytes()[19] == b'.');
    eventually("message", || std::fs::read_to_string(&log).is_ok_and(|f| has(&f)));
    eventually("restart", || t.all_up());
    drop(s);
    l.set_nonblocking(true).unwrap();
    eventually("another connection", || l.accept().is_ok());
    t.end();
}

/// The management is killed at some moment between a change and the end of saving. Each run
/// only a few times: it waits longer and longer before it starts again.
fn killed_while_saving() {
    std::thread::scope(|s| (0..4u64).for_each(|k| drop(s.spawn(move || {
        let t = Test::new(&format!("killed-{k}"), CONF);
        let file = || std::fs::read_to_string(t.dir.join("frr.conf")).unwrap();
        for i in 0..2 {
            let pid = t.pid("mgmt");
            t.run(&format!("conf t;ip prefix-list K{i} seq 5 permit any;bfd;aa k{i}"));
            // Single statements are saved after a second.
            std::thread::sleep(Duration::from_millis(if i == 0 { k * 200 } else { 960 + k * 15 }));
            kill(pid, libc::SIGKILL);
            eventually("restart", || t.is_new("mgmt", pid));
            eventually("saved", || file().contains(&format!(" aa k{i}\n")) && file().contains(&format!("prefix-list K{i} ")));
            assert_eq!(sorted(&file()), sorted(&t.conf()));
        }
        // While it writes: commits one after the other.
        for i in 0..2 {
            let pid = t.pid("mgmt");
            let last = std::thread::scope(|s| {
                // It may also have ended between two of them.
                let w = s.spawn(|| (0..500).find(|n| t.run(&format!("conf tr;bfd;aa w{i}-{n};commit;end")) == "connection lost" || t.is_new("mgmt", pid)));
                std::thread::sleep(Duration::from_millis(60 + k * 23 + i * 7));
                kill(pid, libc::SIGKILL);
                w.join().unwrap().unwrap()
            });
            // What was answered was in the file by then.
            assert!(last == 0 || file().contains(&format!(" aa w{i}-{}\n", last - 1)), "{last} {}", file());
            eventually("restart", || t.is_new("mgmt", pid));
            eventually("saved", || sorted(&file()) == sorted(&t.conf()));
        }
        assert!(!t.log().contains("another program"), "{}", t.log());
        t.end();
    }))));
}

/// The file is right whatever ends.
fn saving() {
    let t = Test::new("saving", CONF);
    let file = || std::fs::read_to_string(t.dir.join("frr.conf")).unwrap();
    t.run("conf t;bfd;aa k0;end");
    // Nothing is missing if a protocol is.
    t.run("aa abort");
    t.run("aa abort");
    t.run("conf t;bfd;bb 77;end");
    assert!(!file().contains("bb 77") || file().contains("aa k0"));
    eventually("saved", || file().contains("bb 77"));
    assert!(file().contains("aa k0"));
    // An edit wins against what is just about to be saved, which is not lost either.
    let edited = CONF.replace("aa 1", "aa 8");
    std::fs::write(t.dir.join("frr.conf"), &edited).unwrap();
    t.run("conf t;bfd;cc 88");
    kill(t.p.id() as i32, libc::SIGHUP);
    eventually("reload", || t.conf().contains(" aa 8\n") && !t.conf().contains("aa k0"));
    assert_eq!(file(), edited);
    eventually("message", || t.log().contains("what had not been saved is in the archive"));
    let n = t.run("show configuration archive").lines().last().unwrap().split_whitespace().next().unwrap().to_string();
    assert_eq!(t.run(&format!("rollback configuration {n}")), "");
    assert!(file().contains("cc 88") && file().contains("aa k0"));
    // The last word before the end.
    t.run("conf t;bfd;cc 99");
    let f = t.dir.join("frr.conf");
    kill(t.p.id() as i32, libc::SIGTERM);
    eventually("the end", || !t.dir.join("v.sock").exists());
    assert!(std::fs::read_to_string(f).unwrap().contains(" cc 99\n"));
    t.end_quietly();
}

/// NETCONF, the command line and other programs keep out of each other's way.
fn locks() {
    let t = Test::with("locks", CONF, &["-M", "netconf"]);
    let mut c = Netconf::new(&t);
    let mut a = Terminal::new(&t);
    c.ok("<lock><target><running/></target></lock>");
    // RFC 6241, section 7.5: also others than sessions of NETCONF.
    assert!(t.run("conf t;bfd;aa 5").starts_with("% the configuration is locked by northbound-session-"));
    assert!(a.say("configure exclusive").contains("is locked by northbound"));
    a.say("configure transaction");
    a.say("bfd");
    a.say("aa 5");
    assert!(a.say("commit").contains("is locked by northbound"));
    let list = |n: &str| format!("<edit-config><target><running/></target><config><lib xmlns='http://frrouting.org/yang/filter'><prefix-list><type>ipv4</type><name>{n}</name><entry><sequence>5</sequence><action>permit</action><ipv4-prefix>10.0.0.0/8</ipv4-prefix></entry></prefix-list></lib></config></edit-config>");
    c.ok(&list("A"));
    // A new management process learns of it with the next change.
    let pid = t.pid("mgmt");
    kill(pid, libc::SIGKILL);
    eventually("restart", || t.is_new("mgmt", pid));
    c.ok(&list("B"));
    assert!(t.run("conf t;bfd;aa 5").contains("is locked by northbound"));
    c.ok("<unlock><target><running/></target></unlock>");
    assert_eq!(t.run("conf t;bfd;aa 5"), "");
    // The other way round.
    let mut a = Terminal::new(&t);
    assert_eq!(a.say("configure exclusive").lines().count(), 1);
    let r = c.rpc("<lock><target><running/></target></lock>");
    assert!(r.contains("lock-denied") && r.contains("<session-id>0</session-id>") && r.contains("is locked by"), "{r}");
    assert!(c.rpc(&list("C")).contains("in-use"));
    drop(a);
    eventually("released", || c.rpc(&list("C")).contains("<ok/>"));
    // With the end of the session. A commit of others that waits is no time for a lock.
    c.ok("<lock><target><running/></target></lock>");
    drop(c);
    eventually("released", || t.run("conf t;bfd;aa 6").is_empty());
    t.run("conf tr;bfd;aa 7;commit confirmed 1");
    let mut c = Netconf::new(&t);
    assert!(c.rpc("<lock><target><running/></target></lock>").contains("a commit is to be confirmed"));
    t.run("commit");
    // Two transactions: what one would undo is found by trying it out.
    let (mut a, mut b) = (Terminal::new(&t), Terminal::new(&t));
    a.say("configure transaction");
    a.say("bfd");
    a.say("no aa 9");
    a.say("aa 10");
    b.say("configure terminal");
    b.say("bfd");
    b.say("aa 9");
    b.say("bb 9");
    b.say("end");
    let r = a.say("commit");
    assert!(r.starts_with("% not committed: since you began") && r.contains("+ bfd / aa 9\n") && !r.contains("bb 9"), "{r}");
    assert_eq!(a.say("commit"), "");
    let conf = t.conf();
    assert!(!conf.contains(" aa 9\n") && conf.contains(" aa 10\n") && conf.contains(" bb 9\n"));
    t.end();
}

/// This program, if it has to be copied.
fn copy() -> PathBuf {
    std::env::temp_dir().join(format!("frr-proc-{}-copy", std::process::id()))
}

/// Another version of this program, with what is different in it: see [`mine`].
fn version(t: &Test, name: &str, different: &str) -> PathBuf {
    let d = t.dir.join(name);
    std::fs::create_dir(&d).unwrap();
    let (me, p) = (std::env::current_exe().unwrap(), d.join("frr"));
    if std::fs::hard_link(&me, &p).is_err() {
        // On another file system. One copy for all of them, since it is big; and made by
        // another process, since nothing here can start it while anybody has it open for
        // writing, which a process that another test starts just then has for a moment.
        static MADE: LazyLock<()> = LazyLock::new(|| {
            assert!(Run::new("cp").arg(std::env::current_exe().unwrap()).arg(copy()).status().unwrap().success());
        });
        LazyLock::force(&MADE);
        std::fs::hard_link(copy(), &p).unwrap();
    }
    std::fs::write(d.join("version"), format!("{name}\n{}", different.replace(';', "\n"))).unwrap();
    p
}

/// `frr upgrade`: whether it was successful, and all that it has said.
fn upgrade(t: &Test, p: &Path, args: &[&str]) -> (Option<i32>, String) {
    let o = Run::new(p).arg("upgrade").args(args).arg("-s").arg(t.dir.join("v.sock")).output().unwrap();
    (o.status.code(), String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr))
}

fn runs(t: &Test) -> PathBuf {
    std::fs::read_link(format!("/proc/{}/exe", t.p.id())).unwrap()
}

/// Only the main process and the management are other ones: nobody else notices anything.
fn upgrade_of_the_main_process() {
    let t = Test::with("up-main", CONF, &["-M", "netconf"]);
    let port = Netconf::new(&t);
    // Not in the file.
    t.run("conf t;hostname other;ip prefix-list P permit any;bfd;aa 9;dd run;end;conf transaction;bfd;bb 9;commit confirmed 1");
    assert_eq!(t.run("aa count;aa count;bb count"), "1\n2\n1\n");
    let (conf, pids, dd, mgmt) = (t.conf(), t.pids(), t.pid("dd"), t.pid("mgmt"));
    let new = version(&t, "v1", "");
    let (ok, said) = upgrade(&t, &new, &["--check"]);
    assert!(ok == Some(0) && said.contains("the same: northbound, zebra, aa, bb, cc, dd\n") || said.contains("the same: zebra, aa, bb, cc, dd, northbound\n"), "{said}");
    assert!(t.pid("mgmt") == mgmt && runs(&t) != new);
    let (ok, said) = upgrade(&t, &new, &[]);
    assert!(ok == Some(0) && said.contains("Version v1 runs now instead of 0."), "{said} {}", t.log());
    assert_eq!(runs(&t), new);
    assert_eq!((t.conf(), t.pids(), t.pid("dd")), (conf, pids.clone(), dd));
    assert!(t.is_new("mgmt", mgmt));
    assert_eq!(t.run("aa count;bb count"), "3\n2\n");
    assert!(t.run("show upgrade").contains("from 0 to v1: Version v1 runs now"), "{}", t.run("show upgrade"));
    // Nothing is given to anybody again, and the time for a commit goes on.
    assert_eq!(t.log().matches("started, again").count(), 5);
    assert!(t.run("commit").contains("Confirmed"));
    drop(port);
    let (ok, said) = upgrade(&t, &new, &[]);
    assert!(ok == Some(0) && said.contains("Nothing to do"), "{said}");
    // The new one looks after them like the old one, and starts them from itself.
    kill(pids[1], libc::SIGKILL);
    eventually("restart", || t.is_new("aa", pids[1]) && t.all_up());
    assert_eq!(std::fs::read_link(format!("/proc/{}/exe", t.pid("aa"))).unwrap(), new);
    assert!(t.conf().contains(" aa 9\n"));
    // Without the options that say where it runs.
    assert_eq!(Run::new(&new).args(["upgrade", "-R", "/nowhere"]).output().unwrap().status.code(), Some(4));
    t.end();
}

/// Processes with other code are replaced and go on where the old ones were.
fn upgrade_of_processes() {
    let t = Test::with("up-all", CONF, &["-M", "netconf"]);
    t.run("conf t;bfd;aa 9;end");
    assert_eq!(t.run("aa count;aa count;bb count;cc count;zebra count"), "1\n2\n1\n1\n1\n");
    let (conf, old, mgmt) = (t.conf(), t.pids(), t.pid("mgmt"));
    let new = version(&t, "v1", "zebra;aa");
    // As a user of vtysh, who sees all of it.
    let slow = std::thread::scope(|s| {
        let slow = s.spawn(|| t.run("aa slow"));
        std::thread::sleep(Duration::from_millis(200));
        let (ok, said) = upgrade(&t, &new, &[]);
        assert!(ok == Some(0) && said.contains("one after the other: zebra, aa\n") && said.contains("\naa: replaced in "), "{said} {}", t.log());
        slow.join().unwrap()
    });
    // Its command is lost with the management, which is told so.
    assert!(slow == "connection lost" || slow == "done by the new one\n", "{slow}");
    let now = t.pids();
    assert!(now[0] != old[0] && now[1] != old[1] && now[2] == old[2] && now[3] == old[3], "{old:?} {now:?}");
    assert_eq!(oom_score(now[1]), oom_score(now[2]));
    assert_eq!(t.run("aa count;bb count;cc count;zebra count"), "3\n2\n2\n2\n");
    assert_eq!(t.conf(), conf);
    // Those that use the RIB have noticed nothing.
    assert!(!t.log().contains("the RIB restarts") && !t.log().contains("failed"), "{}", t.log());
    assert!(t.is_new("mgmt", mgmt) && !alive(old[0]) && !alive(old[1]));
    // All of them, whatever they have. One cannot do it, and says so.
    let v2 = version(&t, "v2", "");
    // It is waited for if one cannot do it at once.
    t.run("aa busy;bb stuck");
    let (ok, said) = upgrade(&t, &v2, &["--all"]);
    assert!(ok == Some(0) && said.contains("cc: restarted, since it cannot hand over its work\n"), "{said} {}", t.log());
    assert!(said.contains("\naa: not yet: it is busy\naa: replaced in ") && said.contains("\nbb: replaced in "), "{said}");
    assert!(t.log().contains("BB: warning: it does not let go of everything within 3 s, and ends"), "{}", t.log());
    assert!(t.pids().iter().zip(&now).all(|p| p.0 != p.1) && t.all_up());
    assert_eq!(t.run("aa count;bb count;cc count;zebra count"), "4\n3\n1\n3\n");
    assert_eq!(sorted(&t.conf()), sorted(&conf));
    // They end and start like others.
    let pids = t.pids();
    kill(pids[2], libc::SIGKILL);
    eventually("restart", || t.is_new("bb", pids[2]) && t.all_up());
    assert_eq!(sorted(&t.conf()), sorted(&conf));
    assert_eq!(t.run("module restart zebra"), "");
    assert_eq!(sorted(&t.conf()), sorted(&conf));
    t.end();
}

/// Whatever is wrong with the new version, the old one goes on, with all that it knew.
fn upgrade_that_fails() {
    std::thread::scope(|s| {
        for (n, (how, why)) in [
            ("start", "bb: the new process has failed: it did not start: this version does not work"),
            ("crash", "bb: "),
            ("adopt", "bb: this version cannot do it"),
            ("hang", "bb: its successor takes too long"),
            ("hates 2", "bb: the new version does not accept 'bb 2': not any more"),
            ("refuses 2", "does not accept the running configuration"),
        ].into_iter().enumerate() {
            s.spawn(move || {
                let t = Test::new(&format!("up-bad-{n}"), CONF);
                assert_eq!(t.run("aa count;bb count"), "1\n1\n");
                let (conf, old, me) = (t.conf(), t.pids(), runs(&t));
                // One has been replaced by then, and gets back what it had.
                let new = version(&t, "v1", &format!("aa;bb {how}"));
                let (ok, said) = upgrade(&t, &new, &[]);
                assert!(ok == Some(1) && said.contains(why), "{how}: {said} {}", t.log());
                let early = how.starts_with("refuses");
                assert!(early || said.contains("frr upgrade: version 0 goes on: ") && said.contains("\naa: replaced in "), "{how}: {said}");
                assert_eq!(runs(&t), me);
                let now = t.pids();
                assert_eq!((now[0], now[2], now[3]), (old[0], old[2], old[3]), "{how}: {}", t.log());
                assert_eq!(now[1] == old[1], early);
                assert_eq!(t.run("aa count;bb count"), "2\n2\n", "{how}: {}", t.log());
                assert_eq!(t.conf(), conf);
                assert!(!early || !t.log().contains("resumed"));
                // The next one can be better.
                let good = version(&t, "v2", "aa;bb");
                let (ok, said) = upgrade(&t, &good, &[]);
                assert!(ok == Some(0), "{how}: {said} {}", t.log());
                assert_eq!(t.run("aa count;bb count"), "3\n3\n");
                assert_eq!(runs(&t), good);
                t.end();
            });
        }
    });
}

/// The new main process does not get far, or the management does not.
fn upgrade_of_the_main_process_that_fails() {
    let t = Test::new("up-broken", CONF);
    let (pids, me) = (t.pids(), runs(&t));
    assert_eq!(t.run("aa count"), "1\n");
    for p in ["/bin/true", "/etc/passwd", "/nowhere"] {
        let (ok, said) = upgrade(&t, &me, &[p]);
        assert!(ok == Some(1), "{said}");
    }
    let open = || std::fs::read_dir(format!("/proc/{}/fd", t.p.id())).unwrap().count();
    let before = open();
    // Something is where its socket has to be, which it notices only after it has begun.
    std::fs::create_dir_all(t.dir.join("v.d/extra.sock/x")).unwrap();
    let new = version(&t, "v1", "extra");
    let (ok, said) = upgrade(&t, &new, &[]);
    assert!(ok == Some(1) && said.contains("version 0 goes on") && said.contains("extra.sock"), "{said} {}", t.log());
    assert_eq!((runs(&t), t.pids()), (me.clone(), pids.clone()));
    assert_eq!(open(), before);
    std::fs::remove_dir_all(t.dir.join("v.d/extra.sock")).unwrap();
    // Without a file for the state.
    std::fs::create_dir_all(t.dir.join("v.d/main.state.new/x")).unwrap();
    let (ok, said) = upgrade(&t, &new, &[]);
    assert!(ok == Some(1) && said.contains("main.state"), "{said} {}", t.log());
    std::fs::remove_dir_all(t.dir.join("v.d/main.state.new")).unwrap();
    // One that is under way when the management dies goes on after that.
    let new = version(&t, "v2", "aa;bb hang");
    std::thread::scope(|s| {
        let u = s.spawn(|| upgrade(&t, &new, &[]));
        eventually("aa", || t.is_new("aa", pids[1]));
        kill(t.pid("mgmt"), libc::SIGKILL);
        let (ok, said) = u.join().unwrap();
        assert!(ok == Some(1) && said.contains("bb: "), "{said} {}", t.log());
    });
    assert_eq!(t.run("aa count"), "2\n");
    assert_eq!((runs(&t), t.pid("bb")), (me, pids[2]));
    // And if everything is to end, it does.
    let new = version(&t, "v3", "aa;bb hang");
    let old = t.pid("aa");
    let mut c = Run::new(&new).args(["upgrade", "--begin", "-s"]).arg(t.dir.join("v.sock")).spawn().unwrap();
    assert!(c.wait().unwrap().success());
    eventually("aa", || t.is_new("aa", old));
    t.end();
}

/// Crashes of the management and of others, from before the upgrade or because of it.
fn upgrade_after_crashes() {
    let t = Test::new("up-crash", CONF);
    let crash = |name: &str| {
        let old = t.pid(name);
        kill(old, libc::SIGKILL);
        eventually("restart", || t.is_new(name, old));
    };
    // As often as it may during an upgrade, but that was before.
    (0..3).for_each(|_| crash("mgmt"));
    let new = version(&t, "v1", "");
    let (ok, said) = upgrade(&t, &new, &[]);
    assert!(ok == Some(0), "{said} {}", t.log());
    // `systemctl reload` while there is no management.
    (0..4).for_each(|_| crash("mgmt"));
    kill(t.pid("mgmt"), libc::SIGKILL);
    eventually("the end of mgmt", || t.log().contains("starting it again in 8 s"));
    std::fs::write(t.dir.join("frr.conf"), CONF.replace("aa 1", "aa new")).unwrap();
    kill(t.p.id() as i32, libc::SIGHUP);
    // Which one of its processes always runs is up to the program.
    let new = version(&t, "v1a", "dd always");
    let (ok, said) = upgrade(&t, &new, &[]);
    assert!(ok == Some(0), "{said} {}", t.log());
    eventually("reload", || t.conf().contains(" aa new\n"));
    eventually("dd", || t.pid("dd") > 0);
    // One with which the management does not work: nothing is left of it.
    let (conf, pids) = (t.conf(), t.pids());
    let (ok, said) = upgrade(&t, &version(&t, "v2", "aa;mgmt crash"), &[]);
    assert!(ok == Some(1) && said.contains("frr upgrade: version v1a goes on: the management fails\n"), "{said} {}", t.log());
    assert_eq!((runs(&t), t.pids(), t.conf()), (new, pids, conf));
    // Nobody waits for a process that would be started again only much later.
    (0..4).for_each(|_| crash("bb"));
    kill(t.pid("bb"), libc::SIGKILL);
    eventually("the end of bb", || t.log().contains("the process of bb ended (signal: 9 (SIGKILL)); starting it again in 8 s"));
    let start = Instant::now();
    let (ok, said) = upgrade(&t, &version(&t, "v3", "aa"), &[]);
    assert!(ok == Some(0) && start.elapsed() < Duration::from_secs(6), "{:?} {said} {}", start.elapsed(), t.log());
    assert!(t.all_up());
    t.end();
}

/// It cannot go back, and somebody else starts the main process again: what is said is true.
fn upgrade_that_stops_half_way() {
    let mut t = Test::new("up-half", CONF);
    let old = t.pids();
    assert_eq!(t.run("aa count;bb count"), "1\n1\n");
    let new = version(&t, "v1", "aa;bb hang");
    let stuck = |t: &Test, new: &Path, old: i32| {
        let u = Run::new(new).args(["upgrade", "-s"]).arg(t.dir.join("v.sock")).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        eventually("aa", || t.is_new("aa", old));
        u
    };
    let u = stuck(&t, &new, old[1]);
    // Without a file for the state.
    std::fs::create_dir_all(t.dir.join("v.d/main.state.new/x")).unwrap();
    let o = u.wait_with_output().unwrap();
    let said = String::from_utf8_lossy(&o.stderr);
    assert!(!o.status.success() && said.contains("has stopped half way: bb: its successor takes too long\nThe rest could not be taken back: ") && !said.contains("goes on"), "{said} {}", t.log());
    assert!(t.run("show upgrade").starts_with("Version v1 runs.") && runs(&t) == new && t.pid("bb") == old[2]);
    std::fs::remove_dir_all(t.dir.join("v.d/main.state.new")).unwrap();
    // The program that runs is that one already, but not all processes are.
    std::fs::write(new.with_file_name("version"), "v1\naa\nbb").unwrap();
    let (ok, said) = upgrade(&t, &new, &["--check"]);
    assert!(ok == Some(0) && said.contains("one after the other: bb\n"), "{said}");
    let (ok, said) = upgrade(&t, &new, &[]);
    assert!(ok == Some(0) && said.contains("\nbb: replaced in "), "{said} {}", t.log());
    assert_eq!(t.run("aa count;bb count"), "2\n2\n");
    assert!(upgrade(&t, &new, &[]).1.contains("Nothing to do"));
    // It does not wait for an upgrade that nobody knows any more.
    let mut u = stuck(&t, &version(&t, "v2", "aa;bb hang"), t.pid("aa"));
    t.p.kill().unwrap();
    t.p.wait().unwrap();
    t.p = Test::launch(&t.dir, &[]);
    eventually("the end of frr upgrade", || u.try_wait().unwrap().is_some());
    let o = u.wait_with_output().unwrap();
    assert!(o.status.code() == Some(1) && String::from_utf8_lossy(&o.stderr).contains("has been started again"), "{o:?}");
    t.end();
}

/// The management or a protocol dies in the middle of a hand-over.
fn death_during_a_handover() {
    let t = Test::new("up-death", CONF);
    let crash = |name: &str| kill(t.pid(name), libc::SIGKILL);
    let begin = |new: &Path| Run::new(new).args(["upgrade", "-s"]).arg(t.dir.join("v.sock")).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let end = |u: Child| {
        let o = u.wait_with_output().unwrap();
        (o.status.code(), String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr))
    };
    let started = || t.log().matches("AA: started").count();
    assert_eq!(t.run("aa count;bb count"), "1\n1\n");
    // The successor of `aa` takes over while the next management waits for `bb`. That one has
    // to learn whose process it is.
    for _ in 0..2 {
        crash("bb");
        eventually("bb", || t.all_up());
    }
    let (old, n, mgmt) = (t.pid("aa"), started(), t.pid("mgmt"));
    let u = begin(&version(&t, "v1", "aa slow"));
    eventually("the successor", || started() > n);
    std::thread::sleep(Duration::from_millis(200));
    let (bb, new_mgmt) = (t.pid("bb"), t.pid("mgmt"));
    assert!(mgmt != new_mgmt);
    kill(bb, libc::SIGKILL);
    kill(new_mgmt, libc::SIGKILL);
    let (ok, said) = end(u);
    assert!(ok == Some(0), "{said} {}", t.log());
    eventually("a management that knows it", || t.run("aa count") == "2\n");
    assert!(t.is_new("aa", old) && !alive(old));
    assert_eq!(t.run("conf t;bfd;aa 7"), "");
    // One that dies before its successor has all is started again, like always, with the new
    // program. That is no reason to go back.
    let (old, n) = (t.pid("aa"), started());
    let u = begin(&version(&t, "v2", "aa slow;bb"));
    eventually("the successor", || started() > n);
    std::thread::sleep(Duration::from_millis(200));
    kill(old, libc::SIGKILL);
    let (ok, said) = end(u);
    assert!(ok == Some(0) && said.contains("\naa: its process has died") && said.contains("\nbb: replaced in "), "{said} {}", t.log());
    eventually("aa", || t.run("aa count") == "1\n");
    assert!(t.conf().contains(" aa 7\n"));
    // Unless the new version does not work.
    let (old, n, me) = (t.pid("aa"), started(), runs(&t));
    let u = begin(&version(&t, "v2a", "aa alone"));
    eventually("the successor", || started() > n);
    std::thread::sleep(Duration::from_millis(200));
    kill(old, libc::SIGKILL);
    let (ok, said) = end(u);
    assert!(ok == Some(1) && said.contains("version v2 goes on: aa: it does not run"), "{said} {}", t.log());
    assert!(runs(&t) == me && t.all_up() && t.conf().contains(" aa 7\n"));
    // A debugger stops one of them for a moment.
    let (old, n) = (t.pid("aa"), started());
    let u = begin(&version(&t, "v2b", "aa slow"));
    eventually("the successor", || started() > n);
    std::thread::sleep(Duration::from_millis(200));
    kill(old, libc::SIGSTOP);
    std::thread::sleep(Duration::from_millis(100));
    kill(old, libc::SIGCONT);
    let (ok, said) = end(u);
    assert!(ok == Some(0) && said.contains("\naa: replaced in "), "{said} {}", t.log());
    // One that has given everything away and then hangs.
    assert_eq!(t.run("aa count"), "1\n");
    std::fs::write(t.dir.join("v2b/version"), "v2b\naa release").unwrap();
    let (ok, said) = upgrade(&t, &version(&t, "v2c", "aa"), &[]);
    assert!(ok == Some(0) && said.contains("\naa: replaced in "), "{said} {}", t.log());
    assert_eq!(t.run("aa count"), "2\n");
    // One that has nobody before it any more, and does not work, is started again as well.
    let v3 = version(&t, "v3", "aa;bb go");
    let n = t.log().matches("the process of bb ended").count();
    let (ok, said) = upgrade(&t, &v3, &[]);
    assert!(ok == Some(1) && said.contains("bb: panic: it does not go on; the old process has ended"), "{said} {}", t.log());
    assert_eq!(t.log().matches("the process of bb ended").count(), n + 1, "{}", t.log());
    eventually("bb", || t.all_up() && t.run("bb count") == "1\n");
    t.end();
}

/// What happens to the configuration in the moment when the management is another one.
fn changes_during_an_upgrade() {
    let t = Test::new("up-change", CONF);
    let new = [version(&t, "v1", ""), version(&t, "v2", "")];
    let file = || std::fs::read_to_string(t.dir.join("frr.conf")).unwrap();
    let is_done = || {
        let s = t.run("show upgrade");
        s.contains(" runs now instead of ")
    };
    // What has been accepted is in the file as well.
    for (i, new) in new.iter().cycle().take(4).enumerate() {
        std::thread::scope(|s| {
            for k in 0..4 {
                let mut u = BufReader::new(UnixStream::connect(t.dir.join("v.sock")).unwrap());
                s.spawn(move || {
                    let mut say = |l: String| {
                        let _ = u.get_mut().write_all(format!("{l}\n").as_bytes());
                        let mut a = String::new();
                        while u.read_line(&mut a).is_ok_and(|n| n > 0) && !a.contains('\0') {}
                        a.contains('\0')
                    };
                    // Until the connection is lost.
                    if say("conf t".into()) && say("bfd".into()) {
                        let _ = (0..).find(|n| !say(format!("aa x{i}-{k}-{n}")));
                    }
                });
            }
            std::thread::sleep(Duration::from_millis(150 + 40 * i as u64));
            assert_eq!(upgrade(&t, new, &[]).0, Some(0), "{}", t.log());
        });
        assert!(is_done());
        let conf = sorted(&t.conf());
        eventually("saved", || sorted(&file()) == conf);
    }
    // `systemctl reload` meanwhile.
    for (i, new) in new.iter().cycle().take(8).enumerate() {
        assert_eq!(upgrade(&t, new, &["--begin"]).0, Some(0));
        std::thread::sleep(Duration::from_millis(25 * i as u64));
        std::fs::write(t.dir.join("frr.conf"), CONF.replace("aa 1", &format!("aa r{i}"))).unwrap();
        kill(t.p.id() as i32, libc::SIGHUP);
        eventually("reload", || t.conf().contains(&format!(" aa r{i}\n")));
        eventually("the end", is_done);
    }
    t.end();
}

/// In vtysh, which goes on with the new management.
fn upgrade_from_vtysh() {
    let t = Test::new("up-vtysh", CONF);
    let vtysh = |p: &str| Run::new(env!("CARGO_BIN_EXE_vtysh")).arg("-s").arg(t.dir.join("v.sock")).args(p.split(';').flat_map(|c| ["-c", c])).output().unwrap();
    let text = |o: &std::process::Output| String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr);
    let o = vtysh("upgrade");
    assert!(!o.status.success() && text(&o).contains("frr-upgrade, which gets releases, is not installed"), "{}", text(&o));
    let o = vtysh("upgrade installed");
    assert!(o.status.success() && text(&o).contains("Nothing to do"), "{}", text(&o));
    // The program is another one now, where it was, as after the update of a package.
    let new = version(&t, "v1", "");
    assert_eq!(upgrade(&t, &new, &[]).0, Some(0));
    let install = |name: &str, different: &str| {
        std::fs::rename(version(&t, name, different), &new).unwrap();
        std::fs::rename(t.dir.join(name).join("version"), t.dir.join("v1/version")).unwrap();
    };
    install("v2", "aa");
    assert_eq!(t.run("aa count;bb count"), "1\n1\n");
    assert!(text(&vtysh("show upgrade")).contains("Version v1 runs.\n") && text(&vtysh("show upgrade")).contains("\nVersion v2 is installed. "));
    let o = vtysh("upgrade installed check");
    assert!(text(&o).contains("Running:  version v1") && text(&o).contains("version v2") && text(&o).contains("other: aa\n"), "{}", text(&o));
    let o = vtysh("upgrade installed;aa count;bb count;show upgrade");
    let said = text(&o);
    assert!(!said.contains(" is installed."), "{said}");
    assert!(o.status.success() && said.contains("\naa: replaced in ") && said.contains("\nVersion v2 runs now instead of v1.\n2\n2\nVersion v2 runs.\n"), "{said} {}", t.log());
    // With the script that gets a release, whose end is that of the command.
    let script = t.dir.join("frr-upgrade");
    std::fs::write(&script, format!("#!/bin/sh\necho \"called with $*\"\n{} upgrade -s {}/v.sock", new.display(), t.dir.display())).unwrap();
    std::fs::set_permissions(&script, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    install("v3", "bb");
    let o = vtysh("upgrade version 10.7.1-2;aa count;bb count");
    let said = text(&o);
    assert!(o.status.success() && said.starts_with("called with --version 10.7.1-2\n") && said.ends_with("\nVersion v3 runs now instead of v2.\n3\n3\n"), "{said} {}", t.log());
    assert!(text(&vtysh("upgrade version ../x")).contains("../x is no version"));
    // The script of 10.7.1 compares this with the version of a package of rpm or pacman.
    let version = |stderr: Stdio| {
        let mut c = Run::new(env!("CARGO_BIN_EXE_vtysh"));
        let o = c.arg("-s").arg(t.dir.join("v.sock")).args(["-c", "show version"]).env("FRR_UPGRADE", "1").stderr(stderr).output().unwrap();
        text(&o).split(' ').nth(1).unwrap().to_string()
    };
    assert_eq!([version(Stdio::null()), version(Stdio::piped())], [module_api::version().replace('-', "_"), module_api::version().into()]);
    // One at a time; and what is said when it fails.
    std::fs::write(&script, "#!/bin/sh\necho begun $*\nsleep 2\necho error: no network >&2\nexit 1").unwrap();
    std::thread::scope(|s| {
        let first = s.spawn(|| vtysh("upgrade check"));
        eventually("the script", || text(&vtysh("show upgrade")).contains("An upgrade is going on: begun --check\n"));
        assert!(text(&vtysh("upgrade")).contains("is going on already"));
        let o = first.join().unwrap();
        assert!(!o.status.success() && text(&o).starts_with("begun --check\nerror: no network\n"), "{}", text(&o));
    });
    assert!(text(&vtysh("show upgrade")).contains("has not been done:\n  begun --check\n  error: no network\n\n"));
    t.end();
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| ["-f", "--child", "--codes", "upgrade"].contains(&a.as_str())) {
        return program();
    }
    let all: &[(&str, fn())] = &[
        ("processes_on_demand", processes_on_demand),
        ("rights", rights),
        ("protocols_die_alone", protocols_die_alone),
        ("configuration_goes_on_without_a_module", configuration_goes_on_without_a_module),
        ("one_that_cannot_start", one_that_cannot_start),
        ("the_rib_restarts", the_rib_restarts),
        ("the_management_restarts", the_management_restarts),
        ("the_management_restarts_alone", the_management_restarts_alone),
        ("the_main_process_is_killed", the_main_process_is_killed),
        ("a_check_changes_nothing", a_check_changes_nothing),
        ("a_file_is_applied", a_file_is_applied),
        ("northbound", northbound),
        ("telnet", telnet),
        ("scripts", scripts),
        ("at_a_terminal", at_a_terminal),
        ("terminal_monitor", terminal_monitor),
        ("snmp", snmp),
        ("signals", signals),
        ("settings_stay", settings_stay),
        ("saving", saving),
        ("killed_while_saving", killed_while_saving),
        ("locks", locks),
        ("upgrade_of_the_main_process", upgrade_of_the_main_process),
        ("upgrade_of_processes", upgrade_of_processes),
        ("upgrade_that_fails", upgrade_that_fails),
        ("broken_main_process", upgrade_of_the_main_process_that_fails),
        ("vtysh_upgrade", upgrade_from_vtysh),
        ("upgrade_after_crashes", upgrade_after_crashes),
        ("half_way", upgrade_that_stops_half_way),
        ("death_during_a_handover", death_during_a_handover),
        ("changes_during_an_upgrade", changes_during_an_upgrade),
    ];
    let want: Vec<&String> = args.iter().filter(|a| !a.starts_with('-')).collect();
    let run: Vec<_> = all.iter().copied().filter(|t| want.is_empty() || want.iter().any(|w| t.0.contains(w.as_str()))).map(|(n, f)| (n, std::thread::Builder::new().name(n.into()).spawn(f).unwrap())).collect();
    let results: Vec<_> = run.into_iter().map(|(n, h)| (n, h.join().is_ok())).collect();
    for (n, ok) in &results {
        println!("test {n} ... {}", if *ok { "ok" } else { "FAILED" });
    }
    let failed = results.iter().filter(|r| !r.1).count();
    let _ = std::fs::remove_file(copy());
    println!("\ntest result: {}. {} passed; {failed} failed", if failed == 0 { "ok" } else { "FAILED" }, results.len() - failed);
    if failed == 0 { ExitCode::SUCCESS } else { ExitCode::FAILURE }
}
