//! The host with modules made for testing.

use frr::host::{Host, Options};
use frr::session::Session;
use module_api::*;
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc::{channel, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Keeps `NAME ...` statements. `NAME value` replaces `NAME value`, `NAME list` adds.
struct Fake {
    name: &'static str,
    starts: Arc<AtomicU32>,
}
struct Live {
    name: &'static str,
    ctx: Context,
    lines: Mutex<Vec<ConfigLine>>,
    /// All that it has ever been told.
    log: Mutex<Vec<String>>,
    tx: Mutex<Option<Sender<()>>>,
}

impl Module for Fake {
    fn name(&self) -> &'static str {
        self.name
    }
    fn commands(&self) -> &'static [Command] {
        const C: &[Command] = &[Command::config(Section::Bfd, "aa value (1-99)", ""), Command::exec("show common", ""), Command::config(Section::Top, "debug aa <one|two [more]|all>", "")];
        if self.name == "aa" { C } else { &[] }
    }
    fn start(&self, ctx: Context) -> Result<Arc<dyn Instance>, String> {
        self.starts.fetch_add(1, Ordering::SeqCst);
        let (tx, rx) = channel::<()>();
        ctx.spawn(self.name, move || {
            if rx.recv().is_ok() {
                panic!("boom");
            }
        })
        .unwrap();
        Ok(Arc::new(Live { name: self.name, ctx, lines: Mutex::default(), log: Mutex::default(), tx: Mutex::new(Some(tx)) }))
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
                if l.path.is_empty() && w.starts_with(&["debug", self.name]) {
                    let what = w.join(" ");
                    let n = g.len();
                    if w[2] == "three" {
                        return Err(CmdError::Unknown);
                    }
                    // `all` is what it is shown as then, instead of the others.
                    let all = "debug aa all";
                    if no || !g.iter().any(|o| o.line == all) {
                        g.retain(|o| o.line != what && !(o.path.is_empty() && what == all));
                    }
                    if !no && !g.iter().any(|o| o.line == all) {
                        g.push(ConfigLine { line: what, ..l.clone() });
                    }
                    return if no && g.len() == n { Err("not there".into()) } else { Ok(()) };
                }
                if l.section() != Section::Bfd || w[0] != self.name {
                    return Err(CmdError::Unknown);
                }
                self.log.lock().unwrap().push(l.line.clone());
                match w[1] {
                    "crash" => panic!("bad statement"),
                    "later" => self.ctx.fail("as asked"),
                    "refuse" => return Err("refused".into()),
                    "value" => g.retain(|o| !o.line.contains(" value ")),
                    _ => g.retain(|o| o.line != w.join(" ")),
                }
                if !no {
                    // However many zeros precede a number.
                    let line = l.line.replace(" value 0", " value ");
                    g.push(ConfigLine { line, ..l.clone() });
                    g.sort_by(|a, b| b.line.cmp(&a.line));
                }
                Ok(())
            })
            .collect()
    }
    fn running_config(&self) -> String {
        let g = self.lines.lock().unwrap();
        if g.is_empty() {
            return String::new();
        }
        let (debug, rest): (Vec<_>, Vec<_>) = g.iter().partition(|l| l.path.is_empty());
        let lines = |v: Vec<&ConfigLine>, i| v.iter().map(|l| format!("{:i$}{}\n", "", l.line)).collect::<String>();
        lines(debug, 0) + &if rest.is_empty() { String::new() } else { format!("bfd\n{}exit\n", lines(rest, 1)) }
    }
    fn command(&self, line: &str, out: &mut dyn Write) -> Result<(), CmdError> {
        match line.strip_prefix(self.name) {
            Some(" boom") => {
                self.tx.lock().unwrap().as_ref().unwrap().send(()).unwrap();
                Ok(())
            }
            Some(" panic") => panic!("in a command"),
            Some(" log") => Ok(writeln!(out, "{}", self.log.lock().unwrap().join(","))?),
            _ if line == "show common" => Ok(writeln!(out, "from {}", self.name)?),
            _ => Err(CmdError::Unknown),
        }
    }
    fn stop(&self, _: Stop) {
        self.tx.lock().unwrap_or_else(|e| e.into_inner()).take();
    }
}

struct Test {
    host: Arc<Host>,
    s: Session,
    starts: Vec<Arc<AtomicU32>>,
    dir: PathBuf,
}

impl Test {
    fn new(names: &[&'static str]) -> Test {
        Test::with(names, None)
    }
    fn with(names: &[&'static str], config: Option<&str>) -> Test {
        static N: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!("frr-host-{}-{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
        std::fs::create_dir_all(&dir).unwrap();
        config.into_iter().for_each(|c| std::fs::write(dir.join("frr.conf"), c).unwrap());
        let starts: Vec<_> = names.iter().map(|_| Arc::new(AtomicU32::new(0))).collect();
        let modules = names.iter().zip(&starts).map(|(n, s)| Box::new(Fake { name: n, starts: s.clone() }) as Box<dyn Module>).collect();
        let (host, _) = Host::start(modules, Options { config: dir.join("frr.conf"), state_dir: dir.clone() }, None).unwrap();
        Test { s: Session::new(host.clone()), host, starts, dir }
    }
    fn run(&mut self, lines: &str) -> String {
        let mut o = vec![];
        for l in lines.split(';') {
            self.s.execute(l, &mut o).unwrap();
        }
        String::from_utf8(o).unwrap()
    }
    /// Another user, on this or another thread.
    fn user(&self) -> User {
        User(Session::new(self.host.clone()))
    }
    fn file(&self) -> String {
        std::fs::read_to_string(self.dir.join("frr.conf")).unwrap_or_default()
    }
    fn eventually(&self, what: &str, f: impl Fn(&Test) -> bool) {
        let end = Instant::now() + Duration::from_secs(20);
        while !f(self) {
            assert!(Instant::now() < end, "{what}: {}", self.file());
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    fn starts(&self) -> Vec<u32> {
        self.starts.iter().map(|s| s.load(Ordering::SeqCst)).collect()
    }
    fn wait(&self, starts: &[u32]) {
        let t = Instant::now();
        while self.starts() != starts || self.host.modules().iter().any(|m| m.up.is_none()) {
            assert!(t.elapsed() < Duration::from_secs(20), "{:?}", self.starts());
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}
struct User(Session);
impl User {
    fn run(&mut self, lines: &str) -> String {
        let mut o = vec![];
        lines.split(';').for_each(|l| assert!(self.0.execute(l, &mut o).is_ok()));
        String::from_utf8(o).unwrap()
    }
}
impl Drop for Test {
    fn drop(&mut self) {
        self.host.stop();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn a_crash_restarts_one_module_with_its_configuration() {
    let mut t = Test::new(&["aa", "bb"]);
    assert_eq!(t.run("conf t;bfd;aa value 1;bb value 2;end"), "");
    let before = t.run("show run");
    assert_eq!(before, "!\nbfd\n aa value 1\n bb value 2\nexit\n!\n");
    t.run("aa boom");
    t.wait(&[2, 1]);
    assert_eq!(t.run("show run"), before);
    assert!(t.host.modules()[0].last_failure.as_ref().unwrap().starts_with("boom at "));
    // The second time in a row, it waits before the restart.
    t.run("aa boom");
    t.wait(&[3, 1]);
    assert_eq!(t.run("show run"), before);
}

#[test]
fn everything_restarts_with_the_rib() {
    let mut t = Test::new(&["aa", "zebra", "bb"]);
    t.run("conf t;bfd;bb value 2;end;zebra boom");
    // Those that start before it do not depend on it.
    t.wait(&[1, 2, 2]);
    assert!(t.run("show run").contains("bb value 2"));
}

#[test]
fn configuration_of_a_module_that_is_down_is_kept() {
    let mut t = Test::new(&["aa", "bb"]);
    t.run("conf t;bfd;aa value 1");
    // The third time in a row leaves a pause.
    for n in 2..4 {
        t.run("do aa boom");
        t.wait(&[n, 1]);
    }
    t.run("do aa boom");
    while t.host.modules()[0].up.is_some() {
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(t.run("aa value 2;bb value 3"), "% Unknown command: aa value 2 (kept for aa, which is not running)\n");
    assert!(t.run("do show run").contains("aa value 2"));
    t.wait(&[4, 1]);
    assert_eq!(t.run("do show run"), "!\nbfd\n aa value 2\n bb value 3\nexit\n!\n");
}

#[test]
fn a_statement_that_crashes_is_not_kept() {
    let mut t = Test::new(&["aa", "bb"]);
    t.run("conf t;bfd;aa value 1");
    assert_eq!(t.run("aa crash"), "% aa: panic: bad statement; it restarts with its previous configuration\n");
    t.wait(&[2, 1]);
    assert_eq!(t.run("do show run"), "!\nbfd\n aa value 1\nexit\n!\n");
    // And one that makes a thread fail while it is applied.
    assert!(t.run("aa later").contains("previous configuration"));
    t.wait(&[3, 1]);
}

#[test]
fn a_panicking_command_harms_nobody() {
    let mut t = Test::new(&["aa"]);
    assert_eq!(t.run("aa panic"), "% aa: internal error: in a command\n");
    assert_eq!(t.run("show common"), "from aa\n");
    assert_eq!(t.starts(), [1]);
}

#[test]
fn restart_by_command() {
    let mut t = Test::new(&["aa", "bb"]);
    t.run("conf t;bfd;bb value 1;end");
    assert_eq!(t.run("module restart bb;module restart x"), "% no module x\n");
    t.wait(&[1, 2]);
    assert!(t.run("show run").contains("bb value 1"));
}

#[test]
fn sections_are_left_when_needed() {
    let mut t = Test::new(&["aa"]);
    // `bfd` is reached from inside an interface; `aa` is not known in `peer`.
    assert_eq!(t.run("conf t;bfd;peer 10.0.0.1;aa value 1;nonsense"), "% Unknown command: peer 10.0.0.1\n% Unknown command: nonsense\n");
    assert_eq!(t.run("do sh ru"), "!\nbfd\n aa value 1\nexit\n!\n");
    // Abbreviated, and ambiguous only until another section is looked at.
    assert_eq!(t.run("a v 5;do sh ru | i value"), " aa value 5\n");
}

#[test]
fn collected_changes_are_all_or_nothing() {
    let mut t = Test::new(&["aa", "bb"]);
    t.run("conf t;bfd;aa value 1;aa list x;end");
    let old = t.run("show run");
    t.run("configure transaction;bfd;aa value 2;no aa list x;bb refuse");
    assert_eq!(t.run("do show run"), old);
    assert_eq!(t.run("commit"), "% not committed: 'bb refuse': refused\n");
    assert_eq!(t.run("do show run"), old);
    assert_eq!(t.run("end"), "% there are changes: `commit` or `discard` them first\n");
    assert_eq!(t.run("discard;bfd;aa value 3;commit;end;show run | i value"), " aa value 3\n");
    // 1 is what there was at the start: nothing.
    assert_eq!(t.run("show configuration compare 2"), "bfd / no aa value 1\nbfd / aa value 3\n");
    assert_eq!(t.run("rollback configuration 2;show run"), old);
}

#[test]
fn files() {
    let mut t = Test::new(&["aa", "bb"]);
    t.run("conf t;bfd;aa value 1;aa list x;bb list a;end;write");
    let old = t.run("show run");
    assert_eq!(t.run("show startup-config"), old);
    t.run("conf t;bfd;aa value 7;aa list y;no bb list a;end");
    assert_eq!(t.run("show startup-config"), t.run("show run"));
    std::fs::write(t.dir.join("frr.conf"), &old).unwrap();
    assert_eq!(t.run("configuration reload;show run"), old);
    assert_eq!(t.starts(), [1, 1]);
    let f = t.dir.join("bad");
    std::fs::write(&f, "bfd\n aa value 4\n!\n what\n").unwrap();
    assert_eq!(t.run(&format!("configuration load merge {0};show run | i value", f.display())), format!("% {} line 4: Unknown command: what\n aa value 4\n", f.display()));
}

#[test]
fn unconfirmed_commit_is_taken_back() {
    let mut t = Test::new(&["aa"]);
    t.run("conf t;bfd;aa value 1;end");
    let old = t.run("show run");
    t.run("conf t;bfd;aa value 2;end");
    t.host.set_confirm(Some((Duration::from_millis(10), old.clone().into())));
    let end = Instant::now() + Duration::from_secs(20);
    while t.run("show run") != old {
        assert!(Instant::now() < end);
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Everybody at a terminal is reminded in time, and told when it has happened.
#[test]
fn reminders_before_going_back() {
    let mut t = Test::new(&["aa"]);
    t.run("conf t;bfd;aa value 1;end");
    let old = t.run("show run");
    t.run("conf t;bfd;aa value 2;end");
    let (a, b) = (t.host.listen().unwrap(), t.host.listen().unwrap());
    let next = |n: &frr::notices::Notices| {
        let end = Instant::now() + Duration::from_secs(20);
        loop {
            if let Some(t) = n.pop() {
                return t;
            }
            assert!(Instant::now() < end, "nothing is said");
            std::thread::sleep(Duration::from_millis(20));
        }
    };
    t.host.set_confirm(Some((Duration::from_millis(10_200), old.clone().into())));
    assert_eq!(t.run("commit cancel;commit cancel"), "% nothing to take back\n");
    for n in [&a, &b] {
        assert_eq!(next(n), "the last commit has been taken back by `commit cancel`");
    }
    t.run("conf t;bfd;aa value 2;end");
    t.host.set_confirm(Some((Duration::from_millis(10_200), old.clone().into())));
    for n in [&a, &b] {
        assert_eq!(next(n), "the last commit, with all changes since, is taken back in 10 seconds unless you enter `commit`");
    }
    assert_eq!(t.run("commit;commit"), "Confirmed: the last commit stays\n% nothing to confirm\n");
    drop(b);
    t.host.set_confirm(Some((Duration::from_millis(50), old.clone().into())));
    assert_eq!(next(&a), "the last commit was not confirmed and has been taken back");
    assert_eq!(t.run("show run"), old);
    assert!(a.pop().is_none());
}

#[test]
fn modes_of_configuration() {
    let mut t = Test::new(&["aa"]);
    assert_eq!(t.run("configure private"), "% Unknown command: configure private\n");
    // As in FRR, at once unless one asks for something else.
    for c in ["configure", "conf t", "configure terminal", "conf imm"] {
        assert_eq!(t.run(&format!("{c};bfd;aa value 1;do show run | i value;no aa value 1;end;show run | i value")), " aa value 1\n", "{c}");
    }
    t.run("configure;bfd;aa value 1;end");
    assert_eq!(t.run("conf tr;bfd;aa value 2;do show run | i value"), " aa value 1\n");
    // What is wrong with `commit` does not cost the changes.
    assert_eq!(t.run("commit confirmed 0;commit confirmed x;commit now").matches("% expected: commit").count(), 3);
    assert_eq!(t.run("commit confirmed"), "In effect, but not saved. It is taken back in 10 minutes unless you enter `commit`\n");
    assert_eq!(t.run("do show run | i value"), " aa value 2\n");
    // More changes, and with them the first ones are confirmed.
    assert_eq!(t.run("bfd;aa value 3;commit;commit;end"), "Confirmed: the last commit stays\n% no changes\n");
    // At a terminal it says which one it is, and repeats that something is to be confirmed.
    t.s.interactive = true;
    assert_eq!(t.run("conf t;end"), "Each statement takes effect at once and is saved, a route map when you leave it; `configure transaction` collects them for `commit`\n");
    assert_eq!(t.run("conf tr;end"), "Changes take effect and are saved with `commit`; `show | compare` shows them\n");
    assert_eq!(t.s.reminder("bfd"), None);
    t.run("conf tr;bfd;aa value 4;commit confirmed 5");
    assert_eq!(t.s.reminder("bfd").as_deref(), Some("# the last commit, with all changes since, is taken back in 5 minutes unless you enter `commit`"));
    assert_eq!(t.s.reminder("commit confirmed 5"), None);
    t.run("end");
    assert_eq!(t.s.reminder("bfd"), None);
}

/// Changes, commits and other statements while a commit is still to be confirmed.
#[test]
fn between_commit_and_confirmation() {
    let mut t = Test::new(&["aa"]);
    t.run("conf t;bfd;aa value 1;end;write");
    let old = t.run("show run");
    let left = |t: &Test| t.host.to_confirm().map(|d| d.as_secs_f64() / 60.0);
    let about = |t: &Test, m: f64| assert!(left(t).is_some_and(|l| (m - 0.5..=m).contains(&l)), "{:?}", left(t));
    let value = |t: &mut Test| t.run("show run | i value");

    assert_eq!(t.run("commit confirmed;commit confirmed 3"), "% nothing to confirm\n".repeat(2));
    assert_eq!(t.run("conf tr;bfd;aa value 2;commit confirmed 5"), "In effect, but not saved. It is taken back in 5 minutes unless you enter `commit`\n");
    // Without changes only the time is new, in every mode, and also if it is shorter.
    assert_eq!(t.run("commit confirmed 20"), "No new changes. What is not confirmed is taken back in 20 minutes unless you enter `commit`\n");
    about(&t, 20.0);
    t.run("end;commit confirmed 8");
    about(&t, 8.0);
    t.run("conf t;commit conf");
    about(&t, 10.0);
    // One with changes does not confirm the first one; all goes back to before that.
    assert_eq!(t.run("end;conf tr;bfd;aa value 3;commit confirmed 2"),
        "In effect, but not saved. It is taken back, with the changes before that are not confirmed, in 2 minutes unless you enter `commit`\n");
    about(&t, 2.0);
    // One that fails changes nothing, not even the time.
    let r = t.run("bfd;aa value 4;aa refuse;commit confirmed 30");
    assert!(r.contains("not committed") && r.contains("is taken back in 2 minutes"), "{r}");
    about(&t, 2.0);
    t.run("discard;end");
    assert_eq!(value(&mut t), " aa value 3\n");
    // Not to come back at the next start.
    assert_eq!(t.run("write"), "% not saved: the last commit is not confirmed yet (2 minutes left); enter `commit` or `commit cancel` first\n");
    assert_eq!(t.run("show startup-config"), old);
    // What was entered meanwhile goes as well, but it is in the archive. Changes that
    // are not committed stay.
    t.run("conf t;bfd;aa value 5;end;conf tr;bfd;aa value 6");
    assert_eq!(t.run("commit cancel"), "");
    assert_eq!(t.run("do show run"), old);
    assert_eq!(t.run("commit cancel;show configuration candidate"), "% nothing to take back\nbfd\n aa value 6\n");
    let n: u32 = t.run("do show configuration archive").lines().last().unwrap().split_whitespace().next().unwrap().parse().unwrap();
    t.run(&format!("discard;end;rollback configuration {n}"));
    assert_eq!(value(&mut t), " aa value 5\n");

    // More changes and `commit`: all of it stays, and can be saved.
    t.run("conf tr;bfd;aa value 7;commit confirmed;bfd;aa value 8");
    assert_eq!(t.run("comm"), "Confirmed: the last commit stays\n");
    assert_eq!(left(&t), None);
    assert_eq!(t.run("end;commit;commit cancel"), "% nothing to confirm\n% nothing to take back\n");
    assert_eq!(value(&mut t), " aa value 8\n");
    assert!(t.run("write").starts_with("Configuration saved"));
}

/// Time that runs out during a commit does not take that one along.
#[test]
fn confirmation_at_the_last_moment() {
    let mut t = Test::new(&["aa"]);
    t.run("conf t;bfd;aa value 1;end");
    let old = t.run("show run");
    t.run("conf t;bfd;aa value 2;end");
    let c = t.host.committing();
    t.host.set_confirm(Some((Duration::from_millis(20), old.into())));
    std::thread::sleep(Duration::from_millis(200));
    assert!(t.host.to_confirm().is_some_and(|d| d.is_zero()));
    t.host.set_confirm(None);
    drop(c);
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(t.run("show run | i value"), " aa value 2\n");
}

#[test]
fn completion() {
    let mut t = Test::new(&["aa"]);
    assert_eq!(t.s.complete("show ver"), ["version\tVersion"]);
    assert_eq!(t.s.complete("show common "), [" <cr>\t"]);
    t.run("conf t;bfd");
    assert_eq!(t.s.complete("aa value "), [" (1-99)\t"]);
    assert_eq!(t.s.complete("do show comm"), ["common\t"]);
    assert_eq!(t.s.prompt().split_once('(').unwrap().1, "config-bfd)# ");
}

/// Ways of FRR in every mode. The abbreviations themselves are in `habits.rs`.
#[test]
fn habits() {
    let mut t = Test::new(&["aa"]);
    assert_eq!(t.run("sh com"), t.run("do sh com"));
    assert_eq!(t.run("do"), "% Command incomplete: do\n");
    t.run("conf t;bfd");
    assert_eq!(t.run("do sh com"), "from aa\n");
    // To the section around it, to the top, and out.
    assert_eq!(t.run("aa val 7;bfd;aa value 8;q;q"), "");
    assert!(t.s.prompt().ends_with("# ") && !t.s.prompt().contains("("));
    assert_eq!(t.run("conf t;bfd;end;sh run | i value"), " aa value 8\n");
    assert_eq!(t.run("conf t;bfd;q;ex"), "");
    assert!(t.s.prompt().ends_with("# ") && !t.s.prompt().contains("("));
    t.run("disable");
    assert!(t.s.prompt().ends_with("> "));
    assert_eq!(t.run("conf t;sh run"), "% not allowed before `enable`\n".repeat(2));
    assert_eq!(t.run("sh com"), "from aa\n");
    // `list` knows what can be entered here, and `find` where.
    assert!(t.run("li").contains("\n    show common\n") && !t.run("list").contains("configure"));
    assert!(t.run("find show comm.n").contains("  (Exec)  show common\n"));
    // Without them there is no configuration mode.
    t.s.trusted = true;
    t.run("en;conf t;bfd;do disable");
    assert!(t.s.prompt().ends_with("> ") && !t.s.prompt().contains('('));
    t.s.trusted = false;
    assert_eq!(t.run("| more;sh com | more"), "from aa\n");
    // There is no way back for somebody whom nobody has asked for a password.
    assert_eq!(t.run("en"), "");
    assert!(t.s.prompt().ends_with(if t.s.trusted { "# " } else { "> " }));
    t.s.trusted = true;
    assert_eq!(t.run("en;q"), "");
    assert!(t.s.closed);
}

/// `debug` as a command is in effect, but not in the configuration.
#[test]
fn debug_as_a_command() {
    let mut t = Test::new(&["aa"]);
    let shown = |t: &Test| t.host.running().render().lines().filter(|l| l.starts_with("debug")).collect::<Vec<_>>().join(",");
    let now = |t: &Test| (shown(t), t.host.debugged());
    assert_eq!(t.run("deb aa o;debug aa two more"), "");
    assert_eq!(now(&t), (String::new(), 2));
    // In the configuration as well, of which it stays a part.
    t.run("conf t;debug aa one;end");
    assert_eq!(now(&t), ("debug aa one".into(), 2));
    assert!(t.file().contains("debug aa one\n") && !t.file().contains("two"), "{}", t.file());
    // The beginning is enough. What is in the configuration stays there.
    assert_eq!(t.run("no deb aa two;no deb aa one"), "");
    assert_eq!(now(&t), ("debug aa one".into(), 0));
    assert_eq!(t.run("deb aa two;conf t;no debug aa one;end"), "");
    assert_eq!(now(&t), (String::new(), 1));
    // After the module has been started again it still is what it was.
    t.run("aa boom");
    t.wait(&[2]);
    assert_eq!(now(&t), (String::new(), 1));
    // What fails in the configuration changes nothing, and what is said in a section counts.
    assert!(t.run("conf t;debug aa three").contains("Unknown command"));
    assert_eq!(now(&t), (String::new(), 1));
    assert_eq!(t.run("bfd;debug aa two;end"), "");
    assert_eq!(now(&t), ("debug aa two".into(), 1));
    // The module can show several as one.
    assert_eq!(t.run("deb aa all"), "");
    assert_eq!(now(&t), ("debug aa two".into(), 1));
    assert_eq!(t.run("conf t;no debug aa two;debug aa one;end"), "");
    assert_eq!(now(&t), ("debug aa one".into(), 1));
    assert_eq!(t.run("no debug all"), "");
    assert_eq!(now(&t), ("debug aa one".into(), 0));
    t.run("conf t;no debug aa one;end");
    assert_eq!(now(&t), (String::new(), 0));
    assert!(!t.file().contains("debug"), "{}", t.file());
    // There is nothing to log about this.
    assert_eq!(t.run("debug ospf event"), "No effect: there is no such debugging output\n");
    assert_eq!(t.run("no debug ospf6 mess unk;debug ospf6 message unknown"), "No effect: there are no such messages\n".repeat(2));
    assert!(!t.host.running().render().contains("debug"));
    // A commit that is taken back takes nothing else with it.
    let commit = |t: &mut Test, l: &str| t.run(&format!("conf tr;{l};end"));
    t.run("debug aa one");
    assert!(commit(&mut t, "debug aa one;debug aa two;bfd;aa refuse;commit").contains("% not committed: 'aa refuse'"));
    assert_eq!(now(&t), (String::new(), 1));
    t.run("discard;end");
    commit(&mut t, "debug aa one;debug aa two;commit confirmed 5");
    assert_eq!(now(&t), ("debug aa one,debug aa two".into(), 2));
    t.run("commit cancel");
    assert_eq!(now(&t), (String::new(), 1));
    // While the module is down.
    let mut starts = t.starts()[0];
    while t.host.modules()[0].up.is_some() {
        t.run("aa boom");
        starts += 1;
        let end = Instant::now() + Duration::from_millis(500);
        while Instant::now() < end && t.starts()[0] < starts {
            std::thread::sleep(Duration::from_millis(1));
        }
    }
    assert!(t.run("conf t;debug aa two;end").contains("kept for aa"));
    assert_eq!(now(&t).0, "debug aa two");
    t.wait(&[starts]);
    assert_eq!(now(&t), ("debug aa two".into(), 2));
    t.run("no debug aa one");
    assert_eq!(now(&t), ("debug aa two".into(), 1));
}

/// A module can show a statement in another way than it was written.
#[test]
fn other_spellings() {
    let mut t = Test::with(&["aa", "bb"], Some("bfd\n aa value 07\n bb list 1\nexit\n"));
    assert!(t.host.running().render().contains(" aa value 7\n"));
    assert_eq!(t.run("configuration reload"), "");
    std::fs::write(t.dir.join("frr.conf"), "bfd\n aa value 08\n bb list 2\nexit\n").unwrap();
    assert_eq!(t.run("configuration reload"), "");
    assert_eq!(t.host.running().render(), "!\nbfd\n aa value 8\n bb list 2\nexit\n!\n");
    // What is not accepted is still said.
    std::fs::write(t.dir.join("frr.conf"), "bfd\n aa value 09\n bb refuse\nexit\n").unwrap();
    assert!(t.run("configuration reload").contains("'bb refuse': refused"));
}

/// The file follows without a word, but not for each statement.
#[test]
fn changes_are_saved() {
    let mut t = Test::new(&["aa"]);
    // Not if nobody changes anything.
    std::thread::sleep(Duration::from_millis(1500));
    assert!(!t.dir.join("frr.conf").exists());
    assert_eq!(t.run("show configuration status").matches("is saved in").count(), 1);
    t.run("conf t;bfd;aa value 1");
    assert_eq!(t.file(), "");
    t.eventually("saved", |t| t.file().contains("aa value 1"));
    // At once at the end of the configuration.
    t.run("aa value 2;end");
    assert_eq!(t.file(), t.run("show run"));
    // Many statements are one entry of the archive: at the start, and what goes on.
    t.run("conf t;bfd");
    (0..300).for_each(|n| drop(t.run(&format!("aa list {n}"))));
    t.run("end");
    assert_eq!(t.host.archived().len(), 2);
    assert_eq!(t.run("show | compare"), "Everything is saved\n");
    // A commit is saved before it answers, and is an entry of its own.
    assert_eq!(t.run("conf tr;bfd;aa value 3;commit"), "");
    assert!(t.file().contains("aa value 3"));
    assert_eq!(t.host.archived().len(), 3);
    t.run("end;conf t;bfd;aa value 4;end");
    assert_eq!(t.host.archived().len(), 4);
    assert!(t.run("write").starts_with("Configuration saved"));
}

/// The file is what is confirmed, whoever changes something meanwhile.
#[test]
fn unconfirmed_changes_are_not_saved() {
    let mut t = Test::new(&["aa"]);
    // What is still to be saved is, before the commit.
    t.run("conf t;bfd;aa value 1");
    let mut u = t.user();
    u.run("conf tr;bfd;aa value 2;commit confirmed 5");
    assert!(t.file().contains("aa value 1"));
    t.run("aa list x;end");
    std::thread::sleep(Duration::from_millis(1500));
    assert!(t.file().contains("aa value 1") && !t.file().contains("list"), "{}", t.file());
    assert!(t.run("show configuration status").contains("not confirmed yet"));
    let before = t.file();
    assert_eq!(u.run("commit cancel"), "");
    std::thread::sleep(Duration::from_millis(1500));
    assert_eq!((t.file(), t.run("show run")), (before.clone(), before.clone()));
    // Confirmed by hand, by the next commit, or not at all.
    u.run("bfd;aa value 3;commit confirmed;commit");
    assert!(t.file().contains("aa value 3"));
    u.run("bfd;aa value 4;commit confirmed");
    let old = t.file();
    u.run("bfd;aa list y;commit");
    assert!(old.contains("aa value 3") && t.file().contains("aa value 4") && t.file().contains("aa list y"));
}

/// Somebody else has written to the file.
#[test]
fn a_file_of_others() {
    const HAND: &str = "! by hand\nbfd\n aa refuse\n aa value 1\n";
    let mut t = Test::with(&["aa"], Some(HAND));
    let p = t.dir.join("frr.conf");
    let orig = t.dir.join("frr.conf.orig");
    let n = t.host.listen().unwrap();
    assert_eq!(t.run("show | compare"), "Everything is saved\n");
    t.run("conf t;bfd;aa value 1;end");
    assert_eq!(t.file(), HAND);
    // The first time, what only the file has is kept.
    t.run("conf t;bfd;aa value 2;end");
    assert_eq!((t.file(), std::fs::read_to_string(&orig).unwrap()), (t.run("show run"), HAND.into()));
    t.run("conf t;bfd;aa value 3;end");
    assert_eq!(std::fs::read_to_string(&orig).unwrap(), HAND);
    // Theirs stays until somebody decides. Said once at all terminals, and to each who commits.
    const THEIRS: &str = "bfd\n aa value 50\n";
    std::fs::write(&p, THEIRS).unwrap();
    for i in 4..6 {
        let r = t.run(&format!("conf tr;bfd;aa value {i};commit;end"));
        assert!(r.starts_with("Attention: in effect, but not saved: ") && r.contains("changed by another program"), "{r}");
    }
    t.run("conf t;bfd;aa value 6;end");
    assert_eq!(t.file(), THEIRS);
    assert!(n.pop().is_some_and(|m| m.contains("changed by another program")) && n.pop().is_none());
    assert!(t.run("show configuration status").contains("changed by another program"));
    // Either theirs, and ours is in the archive:
    assert_eq!(t.run("configuration reload;show run | i value"), " aa value 50\n");
    let m = n.pop().unwrap();
    let k = m.rsplit_once("rollback configuration ").unwrap().1.trim_end_matches('`').to_string();
    assert_eq!(t.run(&format!("rollback configuration {k};show run | i value")), " aa value 6\n");
    assert!(t.file().contains("aa value 6"));
    // or ours, and theirs is kept.
    std::fs::write(&p, THEIRS).unwrap();
    assert!(t.run("conf t;bfd;aa value 7;end;write").ends_with("frr.conf\n"));
    assert!(t.file().contains("aa value 7"));
    assert_eq!(std::fs::read_to_string(&orig).unwrap(), THEIRS);
}

#[test]
fn a_file_that_cannot_be_written() {
    let mut t = Test::new(&["aa"]);
    let n = t.host.listen().unwrap();
    // As root, nothing else would fail.
    std::fs::create_dir_all(t.dir.join("frr.conf.new/x")).unwrap();
    for i in 1..3 {
        let r = t.run(&format!("conf tr;bfd;aa value {i};commit;end"));
        assert!(r.contains("Attention: in effect, but not saved: "), "{r}");
    }
    assert!(n.pop().is_some_and(|m| m.contains("not saved")) && n.pop().is_none());
    assert!(t.run("show run").contains("aa value 2"));
    t.s.interactive = true;
    assert!(t.run("conf t;end").contains("Attention: the configuration is not saved"));
    std::fs::remove_dir_all(t.dir.join("frr.conf.new")).unwrap();
    let r = t.run("conf t;bfd;aa value 3;end");
    assert!(!r.contains("in effect, but"), "{r}");
    assert!(t.file().contains("aa value 3") && n.pop().is_some_and(|m| m.contains("saved again")));
}

/// Several at the same time: nothing is lost, and the file is the last state.
#[test]
fn many_users() {
    let mut t = Test::new(&["aa", "bb"]);
    t.run("conf t;bfd;bb value 1;end");
    std::thread::scope(|s| {
        for i in 0..4 {
            let mut u = t.user();
            s.spawn(move || {
                u.run("conf t;bfd");
                (0..60).for_each(|n| assert_eq!(u.run(&format!("aa list {i}-{n}")), ""));
            });
        }
        for i in 0..2 {
            let mut u = t.user();
            s.spawn(move || (0..20).for_each(|n| assert_eq!(u.run(&format!("conf tr;bfd;bb list {i}-{n};commit;end")), "")));
        }
        // A program that replaces everything, as long as it knows the latest.
        let (mut u, f) = (t.user(), t.dir.join("new"));
        s.spawn(move || {
            let mut done = 0;
            while done < 10 {
                let old = u.run("show run");
                std::fs::write(&f, old.replace("exit\n", &format!(" aa list p{done}\nexit\n"))).unwrap();
                match u.run(&format!("configuration apply {} since {}", f.display(), frr::session::checksum(&old))).as_str() {
                    "" => done += 1,
                    e => assert!(e.contains(frr::session::CHANGED), "{e}"),
                }
            }
        });
    });
    let r = t.run("show run");
    assert_eq!((r.matches("aa list ").count(), r.matches("bb list ").count()), (4 * 60 + 10, 40), "{r}");
    t.host.finish();
    assert_eq!(t.file(), r);
}

/// Replacing takes several rounds. What others enter comes before or after all of them.
#[test]
fn nothing_gets_in_between() {
    for i in 0..20 {
        let mut t = Test::new(&["aa"]);
        t.run("conf t;bfd;aa list x;end");
        // `list y` looks like another value for `list x`, but does not replace it.
        std::fs::write(t.dir.join("new"), "bfd\n aa list y\n").unwrap();
        let mut u = t.user();
        let o = std::thread::spawn(move || {
            u.run("conf t;bfd");
            (0..40).for_each(|n| drop(u.run(&format!("aa list z{n}"))));
        });
        std::thread::sleep(Duration::from_micros(300 * i));
        assert_eq!(t.run(&format!("configuration load replace {}", t.dir.join("new").display())), "");
        o.join().unwrap();
        let log = t.run("aa log");
        let l: Vec<&str> = log.trim().split(',').collect();
        let (a, b) = (l.iter().position(|l| *l == "aa list y").unwrap(), l.iter().rposition(|l| l.starts_with("no ")).unwrap());
        assert!(l[a + 1..=b].iter().all(|l| l.starts_with("no ")), "{log}");
    }
}

/// Two who change the same: the second one is told, once.
#[test]
fn overtaken_transactions() {
    let mut t = Test::new(&["aa", "bb"]);
    t.run("conf t;bfd;aa value 1;end;conf tr;bfd;aa value 2;bb list a");
    let mut u = t.user();
    u.run("conf tr;bfd;bb value 7;aa value 3;commit;end");
    let r = t.run("commit");
    assert!(r.starts_with("% not committed: since you began") && r.contains("+ bfd / aa value 3") && r.contains("- bfd / aa value 1") && !r.contains("bb value"), "{r}");
    assert!(t.run("do show run | i value").contains("aa value 3"));
    assert_eq!(t.run("commit;end;show run | i aa"), " aa value 2\n");
    // Elsewhere, and what was there before one began, is no matter.
    t.run("conf tr;bfd;aa value 5");
    u.run("conf t;bfd;bb value 8;end");
    assert_eq!(t.run("commit;end;show run | i value"), " aa value 5\n bb value 8\n");
}

/// Only one may change anything.
#[test]
fn exclusive() {
    let mut t = Test::new(&["aa"]);
    let mut u = t.user();
    u.0.name = "alice".into();
    t.run("conf t;bfd;aa value 1");
    assert_eq!(u.run("configure exclusive"), "");
    for l in ["aa value 2", "end;conf tr;bfd;aa value 2;commit;discard;end", "rollback configuration 1", "configuration reload", "configure exclusive", "configuration lock"] {
        assert!(t.run(l).contains("% the configuration is locked by alice since "), "{l}");
    }
    assert!(t.run("show configuration status").contains("locked by alice"));
    assert_eq!(u.run("bfd;aa value 3"), "");
    // At the end of the configuration, or of the session, or by an administrator.
    u.run("end");
    assert_eq!(t.run("conf t;bfd;aa value 4;end"), "");
    u.run("configure transaction exclusive;bfd;aa value 5");
    assert_eq!(t.run("clear configuration lock;clear configuration lock;conf t;bfd;aa value 6;end"), "% the configuration is not locked\n");
    u.run("discard;end;configure exclusive");
    drop(u);
    assert_eq!(t.run("conf t;bfd;aa value 7;end"), "");
    // A commit is taken back whoever has a lock, but nobody gets one meanwhile.
    let mut u = t.user();
    u.run("conf tr exclusive;bfd;aa value 8;commit confirmed;end");
    assert_eq!(t.run("configure exclusive"), "% a commit is still to be confirmed\n");
    assert_eq!(t.run("configuration lock x confirming"), "");
    let old = t.file();
    t.host.set_confirm(Some((Duration::from_millis(10), String::new().into())));
    t.eventually("taken back", |t| t.host.running().render() == old);
}
