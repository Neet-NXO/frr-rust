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
    tx: Mutex<Option<Sender<()>>>,
}

impl Module for Fake {
    fn name(&self) -> &'static str {
        self.name
    }
    fn commands(&self) -> &'static [Command] {
        const C: &[Command] = &[Command::config(Section::Bfd, "aa value (1-99)", ""), Command::exec("show common", "")];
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
        Ok(Arc::new(Live { name: self.name, ctx, lines: Mutex::default(), tx: Mutex::new(Some(tx)) }))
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
                if l.section() != Section::Bfd || w[0] != self.name {
                    return Err(CmdError::Unknown);
                }
                match w[1] {
                    "crash" => panic!("bad statement"),
                    "later" => self.ctx.fail("as asked"),
                    "refuse" => return Err("refused".into()),
                    "value" => g.retain(|o| !o.line.contains(" value ")),
                    _ => g.retain(|o| o.line != w.join(" ")),
                }
                if !no {
                    g.push(l.clone());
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
        format!("bfd\n{}exit\n", g.iter().map(|l| format!(" {}\n", l.line)).collect::<String>())
    }
    fn command(&self, line: &str, out: &mut dyn Write) -> Result<(), CmdError> {
        match line.strip_prefix(self.name) {
            Some(" boom") => {
                self.tx.lock().unwrap().as_ref().unwrap().send(()).unwrap();
                Ok(())
            }
            Some(" panic") => panic!("in a command"),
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
        static N: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!("frr-host-{}-{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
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
    assert_eq!(t.run("show configuration compare 1"), "bfd / no aa value 1\nbfd / aa value 3\n");
    assert_eq!(t.run("rollback configuration 1;show run"), old);
}

#[test]
fn files() {
    let mut t = Test::new(&["aa", "bb"]);
    t.run("conf t;bfd;aa value 1;aa list x;bb list a;end;write");
    let old = t.run("show run");
    assert_eq!(t.run("show startup-config"), old);
    t.run("conf t;bfd;aa value 7;aa list y;no bb list a;end");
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
    t.host.set_confirm(Some((Duration::from_millis(10), old.clone())));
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
    t.host.set_confirm(Some((Duration::from_millis(10_200), old.clone())));
    assert_eq!(t.run("commit cancel;commit cancel"), "% nothing to take back\n");
    for n in [&a, &b] {
        assert_eq!(next(n), "the last commit has been taken back by `commit cancel`");
    }
    t.run("conf t;bfd;aa value 2;end");
    t.host.set_confirm(Some((Duration::from_millis(10_200), old.clone())));
    for n in [&a, &b] {
        assert_eq!(next(n), "the last commit, with all changes since, is taken back in 10 seconds unless you enter `commit`");
    }
    assert_eq!(t.run("commit;commit"), "Confirmed: the last commit stays\n% nothing to confirm\n");
    drop(b);
    t.host.set_confirm(Some((Duration::from_millis(50), old.clone())));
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
    assert_eq!(t.run("commit confirmed"), "In effect. It is taken back in 10 minutes unless you enter `commit`\n");
    assert_eq!(t.run("do show run | i value"), " aa value 2\n");
    // More changes, and with them the first ones are confirmed.
    assert_eq!(t.run("bfd;aa value 3;commit;commit;end"), "Confirmed: the last commit stays\n% no changes\n");
    // At a terminal it says which one it is, and repeats that something is to be confirmed.
    t.s.interactive = true;
    assert_eq!(t.run("conf t;end"), "Each statement takes effect at once; `configure transaction` collects them for `commit`\n");
    assert_eq!(t.run("conf tr;end"), "Changes take effect with `commit`; `show | compare` shows them\n");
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
    assert_eq!(t.run("conf tr;bfd;aa value 2;commit confirmed 5"), "In effect. It is taken back in 5 minutes unless you enter `commit`\n");
    // Without changes only the time is new, in every mode, and also if it is shorter.
    assert_eq!(t.run("commit confirmed 20"), "No new changes. What is not confirmed is taken back in 20 minutes unless you enter `commit`\n");
    about(&t, 20.0);
    t.run("end;commit confirmed 8");
    about(&t, 8.0);
    t.run("conf t;commit conf");
    about(&t, 10.0);
    // One with changes does not confirm the first one; all goes back to before that.
    assert_eq!(t.run("end;conf tr;bfd;aa value 3;commit confirmed 2"),
        "In effect. It is taken back, with the changes before that are not confirmed, in 2 minutes unless you enter `commit`\n");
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
    t.host.set_confirm(Some((Duration::from_millis(20), old)));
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
