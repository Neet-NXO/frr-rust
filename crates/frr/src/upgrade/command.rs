//! `frr upgrade`, and the same on the command line of vtysh.

use super::{ask, status, Process, Report, State, Status};
use crate::code::{self, Codes};
use crate::guard::{CONTROL, MGMT};
use crate::host::SNAPSHOT;
use crate::logging::local_time;
use lexopt::prelude::*;
use std::collections::BTreeSet;
use std::io::{self, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::{Duration, Instant};

const USAGE: &str = "\
Usage: frr upgrade [options] [PROGRAM]
Goes over to another version of the program while the protocols work: neighbours
keep their sessions, and packets are forwarded all the time. PROGRAM is the new one
(default: the one that you call). Only processes whose code has changed are replaced,
one after the other, and each hands over its connections and all that it knows. If
anything fails, the old version goes on.

  --check    only say what would be done
  --all      replace processes with the same code too
  --begin    do not wait for the end; `show upgrade` in vtysh tells how it goes
  -s PATH    socket for vtysh, if the service runs with this option
  -R DIR     directory for sockets, likewise

Exit status: 0 done, 1 failed and the old version goes on, 2 wrong usage, 3 the version
that runs is too old for this and has to be restarted, 4 nothing runs.";

const FAILED: u8 = 1;
const TOO_OLD: u8 = 3;
const NOT_RUNNING: u8 = 4;
/// How long the main process may be away while it becomes another program.
const AWAY: Duration = Duration::from_secs(60);

/// Processes of which nobody outside knows anything.
const INNER: [&str; 1] = [MGMT];

/// `frr --codes`: what this program has, for one that is to replace it or to be replaced.
pub fn print_codes(codes: Codes) {
    println!("version {}", code::version(codes));
    codes.iter().filter(|c| c.0 != "version").for_each(|c| println!("{} {}", c.0, c.1));
}

/// Another program, and what it has.
struct Program {
    path: PathBuf,
    version: String,
    codes: Vec<(String, String)>,
}

impl Program {
    fn new(path: PathBuf) -> Result<Program, String> {
        let e = |e: String| format!("{}: {e}", path.display());
        let o = Command::new(&path).arg("--codes").stdin(Stdio::null()).output().map_err(|x| e(x.to_string()))?;
        let t = String::from_utf8_lossy(&o.stdout);
        let mut codes: Vec<(String, String)> = t.lines().filter_map(|l| l.split_once(' ')).map(|(n, c)| (n.into(), c.into())).collect();
        let v = codes.iter().position(|c| c.0 == "version").filter(|_| o.status.success());
        let version = codes.remove(v.ok_or_else(|| e("this program knows nothing of upgrades".into()))?).1;
        Ok(Program { path, version, codes })
    }

    fn code(&self, name: &str) -> &str {
        self.codes.iter().find(|c| c.0 == name).map_or("", |c| &c.1)
    }

    /// Whether it would replace this process, or leave it alone.
    fn replaces(&self, p: &Process, all: bool) -> bool {
        all || p.code.is_empty() || p.code != self.code(&p.name)
    }

    /// The same code with another version is still a program to go over to: otherwise the old
    /// version is shown from then on. So is the one that runs if an upgrade has stopped half way.
    fn runs_already(&self, s: &Status) -> bool {
        self.code(MGMT) == s.code && self.version == s.version && !s.processes.iter().any(|p| self.replaces(p, false))
    }

    fn plan(&self, s: &Status, all: bool) -> String {
        let of = |on: bool| s.processes.iter().filter(|p| !INNER.contains(&&*p.name) && self.replaces(p, all) == on).map(|p| p.name.as_str()).collect::<Vec<_>>().join(", ");
        let mut t = format!("Running:  version {}\nProgram:  version {}, {}\n", s.version, self.version, self.path.display());
        if self.runs_already(s) && !all {
            return t + "Nothing to do: this is the program that runs.\n";
        }
        t += "The main process becomes the new program, and the management starts again.\n";
        for (what, names) in [("Replaced one after the other", of(true)), ("Left alone, since their code is the same", of(false))] {
            if !names.is_empty() {
                t += &format!("{what}: {names}\n");
            }
        }
        t
    }

    /// Whether it knows all that is configured. What the old one refuses here as well says
    /// nothing about this one.
    fn check(&self, run_dir: &Path) -> Result<(), String> {
        let conf = run_dir.join(SNAPSHOT);
        if !conf.exists() {
            return Err("frr has only just been started; try again when it is ready".into());
        }
        let try_out = |p: &Path| -> io::Result<BTreeSet<String>> {
            let o = Command::new(p).arg("-C").arg("-f").arg(&conf).stdin(Stdio::null()).output()?;
            let t = String::from_utf8_lossy(&o.stderr);
            Ok(if o.status.success() { BTreeSet::new() } else { t.lines().filter(|l| !l.is_empty()).map(str::to_string).collect() })
        };
        let mut bad = try_out(&self.path).map_err(|e| format!("{}: {e}", self.path.display()))?;
        if bad.is_empty() {
            return Ok(());
        }
        let old = UnixStream::connect(run_dir.join(format!("{CONTROL}.sock"))).ok().and_then(|s| rustix::net::sockopt::socket_peercred(&s).ok());
        if let Some(old) = old.and_then(|c| try_out(Path::new(&format!("/proc/{}/exe", c.pid))).ok()) {
            bad.retain(|l| !old.contains(l));
        }
        if bad.is_empty() { Ok(()) } else { Err(format!("version {} does not accept the running configuration:\n  {}", self.version, bad.into_iter().collect::<Vec<_>>().join("\n  "))) }
    }
}

struct Args {
    check: bool,
    all: bool,
    begin: bool,
    socket: Option<PathBuf>,
    run_dir: Option<PathBuf>,
    program: Option<PathBuf>,
}

fn parse(args: Vec<String>) -> Result<Args, lexopt::Error> {
    let mut a = Args { check: false, all: false, begin: false, socket: None, run_dir: None, program: None };
    let mut p = lexopt::Parser::from_args(args);
    while let Some(o) = p.next()? {
        match o {
            Long("check") => a.check = true,
            Long("all") => a.all = true,
            Long("begin") => a.begin = true,
            Short('s') => a.socket = Some(p.value()?.into()),
            Short('R') => a.run_dir = Some(p.value()?.into()),
            Value(v) if a.program.is_none() => a.program = Some(v.into()),
            Short('h') | Long("help") => return Err("".into()),
            o => return Err(o.unexpected()),
        }
    }
    Ok(a)
}

/// `args`: those after `upgrade`.
pub fn run(args: Vec<String>) -> ExitCode {
    let a = match parse(args) {
        Ok(a) => a,
        Err(e) => {
            let e = e.to_string();
            eprintln!("{}{USAGE}", if e.is_empty() { e.clone() } else { format!("frr upgrade: {e}\n\n") });
            return ExitCode::from(if e.is_empty() { 0 } else { 2 });
        }
    };
    let (vtysh, run_dir) = crate::app::directories(a.socket.clone(), a.run_dir.clone());
    // Whoever reads this may go away, as the management does that has been asked for it.
    let say = |t: &str| drop(writeln!(io::stdout(), "{}", t.trim_end()));
    let status = match status(&run_dir) {
        Ok(s) => s,
        Err(e) if UnixStream::connect(run_dir.join(format!("{CONTROL}.sock"))).is_ok() => return failed(&e),
        // 1.0.0, which has no such socket. install.sh does not show this line.
        Err(_) if UnixStream::connect(&vtysh).is_ok() => {
            eprintln!("The version that runs is too old to hand over to another one. Restart it once, which interrupts the protocols: systemctl restart frr");
            return ExitCode::from(TOO_OLD);
        }
        Err(e) => {
            eprintln!("frr upgrade: frr does not run: {e}");
            return ExitCode::from(NOT_RUNNING);
        }
    };
    let r = begin(&a, &run_dir, &status, &say);
    match r {
        Ok(false) => ExitCode::SUCCESS,
        Ok(true) => match follow(&run_dir, &say) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => failed(&e),
        },
        Err(e) => failed(&e),
    }
}

fn failed(e: &str) -> ExitCode {
    let _ = writeln!(io::stderr(), "frr upgrade: {e}");
    ExitCode::from(FAILED)
}

/// Returns whether there is something to wait for.
fn begin(a: &Args, run_dir: &Path, status: &Status, say: &dyn Fn(&str)) -> Result<bool, String> {
    let path = match &a.program {
        Some(p) => std::path::absolute(p).map_err(|e| e.to_string())?,
        None => std::env::current_exe().map_err(|e| e.to_string())?,
    };
    let program = Program::new(path)?;
    say(&program.plan(status, a.all));
    if program.runs_already(status) && !a.all {
        return Ok(false);
    }
    program.check(run_dir)?;
    if a.check {
        say("The running configuration is accepted.");
        return Ok(false);
    }
    ask(run_dir, &format!("upgrade {}{}", if a.all { "all " } else { "" }, program.path.display()))?;
    Ok(!a.begin)
}

fn follow(run_dir: &Path, say: &dyn Fn(&str)) -> Result<(), String> {
    let mut said = 0;
    let mut there = Instant::now();
    loop {
        std::thread::sleep(Duration::from_millis(50));
        let s = match status(run_dir) {
            Ok(s) => s,
            Err(e) if there.elapsed() > AWAY => return Err(e),
            Err(_) => continue,
        };
        there = Instant::now();
        let r = s.upgrade.ok_or("frr has been started again meanwhile; `show upgrade` in vtysh tells which version runs")?;
        r.steps.iter().skip(said).for_each(|l| say(l));
        said = r.steps.len();
        match r.state {
            State::Checking | State::Running => {}
            State::Done => return Ok(say(&outcome(&r))),
            State::Failed => return Err(outcome(&r)),
        }
    }
}

fn outcome(r: &Report) -> String {
    match r.state {
        State::Checking => "The new program is being checked.".into(),
        State::Running if r.back.is_empty() => format!("Going from version {} to {}.", r.from, r.to),
        State::Running => format!("Going back to version {}: {}", r.from, r.back),
        State::Done => format!("Version {} runs now instead of {}.", r.to, r.from),
        State::Failed if r.left.is_empty() => format!("version {} goes on: {}", r.from, r.back),
        State::Failed => format!("the upgrade to version {} has stopped half way: {}\nThe rest could not be taken back: {}\nProcesses of both versions work together; `frr upgrade` tries it again", r.to, r.back, r.left),
    }
}

// ---- in vtysh ----

/// The program that is installed, which can be another one than this.
fn installed() -> Result<PathBuf, String> {
    let p = std::fs::read_link("/proc/self/exe").map_err(|e| e.to_string())?;
    let p = p.to_str().map_or(p.clone(), |p| p.strip_suffix(" (deleted)").unwrap_or(p).into());
    if p.exists() { Ok(p) } else { Err(format!("{} does not exist", p.display())) }
}

/// The script of the packages that gets a release and installs it; see install.sh.
const SCRIPT: &str = "frr-upgrade";
/// What it says, or `frr upgrade`, after a start from vtysh. The last line is `exit STATUS`.
const LOG: &str = "upgrade.log";
/// Locked while it runs. Who asks how it goes has the lock for a moment too: so wait.
const JOB: &str = r#"exec 9>>"$0" && flock 9 || exit 1
exec >>"$0" 2>&1 </dev/null
"$@" 9>&-
echo "exit $?""#;

fn script() -> Result<PathBuf, String> {
    let path = std::env::var_os("PATH").unwrap_or_else(|| "/usr/sbin:/usr/bin".into());
    let found = std::env::split_paths(&path).map(|d| d.join(SCRIPT)).find(|p| p.exists());
    found.ok_or_else(|| format!("{SCRIPT}, which gets releases, is not installed: it comes with the packages. Without them, install the new program where this one is, and then `upgrade installed`"))
}

/// The log of an upgrade from vtysh, and whether it still goes on.
fn job(run_dir: &Path) -> io::Result<(String, bool)> {
    use rustix::fs::{flock, FlockOperation::NonBlockingLockExclusive};
    let f = std::fs::File::open(run_dir.join(LOG))?;
    // In this order, so that all is there if it has ended.
    let on = flock(&f, NonBlockingLockExclusive).is_err() || f.metadata()?.modified()?.elapsed().is_ok_and(|d| d < Duration::from_secs(5));
    let t = io::read_to_string(&f)?;
    let ended = t.ends_with('\n') && t.lines().last().is_some_and(|l| l.starts_with("exit "));
    Ok((t, on && !ended))
}

/// `upgrade ...` begins something that outlasts this process, which is replaced on the way.
pub fn from_vtysh(run_dir: &Path, how: &[&str]) -> Result<(), String> {
    let e = |e: io::Error| e.to_string();
    let mut words: Vec<std::ffi::OsString> = vec![];
    match how {
        ["installed", how @ ..] => {
            words.extend([installed()?.into(), "upgrade".into(), "-R".into(), run_dir.into()]);
            words.extend(how.iter().map(|w| format!("--{w}").into()));
        }
        ["version", v] if !v.starts_with(|c: char| c.is_ascii_digit()) || !v.chars().all(|c| c.is_ascii_digit() || ".-".contains(c)) => return Err(format!("{v} is no version")),
        ["version", v] => words.extend([script()?.into(), "--version".into(), v.into()]),
        how => {
            words.push(script()?.into());
            words.extend(how.iter().map(|w| format!("--{w}").into()));
        }
    }
    if job(run_dir).is_ok_and(|j| j.1) {
        return Err("an upgrade is going on already: `show upgrade`".into());
    }
    let log = run_dir.join(LOG);
    // Only for root: it can have statements of the configuration, with passwords.
    std::os::unix::fs::OpenOptionsExt::mode(std::fs::File::options().write(true).create(true).truncate(true), 0o600).open(&log).map_err(e)?;
    // Outside of the service, because the package manager must survive its end.
    let service = std::env::var_os("INVOCATION_ID").is_some() && Path::new("/run/systemd/system").exists();
    let mut c = Command::new(if service { "systemd-run" } else { "sh" });
    if service {
        // One that was killed is still there.
        let _ = Command::new("systemctl").args(["reset-failed", "frr-upgrade.service"]).stdin(Stdio::null()).output();
        c.args(["--quiet", "--unit=frr-upgrade", "--description=Upgrade of frr-rust", "sh"]);
    }
    c.args(["-c", JOB]).arg(&log).args(words).stdin(Stdio::null());
    if service {
        let o = c.output().map_err(e)?;
        return if o.status.success() { Ok(()) } else { Err(String::from_utf8_lossy(&o.stderr).trim_end().into()) };
    }
    let mut c = std::os::unix::process::CommandExt::process_group(&mut c, 0).stdout(Stdio::null()).stderr(Stdio::null()).spawn().map_err(e)?;
    std::thread::spawn(move || c.wait());
    Ok(())
}

/// What it has said after so many lines; `None` if there is more to come.
pub fn steps(run_dir: &Path, after: usize, out: &mut dyn Write) -> io::Result<Option<Result<(), String>>> {
    let (t, on) = match job(run_dir) {
        Ok(j) => j,
        Err(e) => return Ok(Some(Err(e.to_string()))),
    };
    let mut end = None;
    for l in t.split_inclusive('\n').skip(after).filter(|l| l.ends_with('\n')) {
        match l.strip_prefix("exit ") {
            Some(s) if !on => end = Some(s.trim_end() == "0"),
            _ => out.write_all(l.as_bytes())?,
        }
    }
    Ok(match end {
        Some(true) => Some(Ok(())),
        None if on => None,
        Some(false) => Some(Err("this has not been done".into())),
        None => Some(Err("this has been broken off; `show upgrade` tells which version runs".into())),
    })
}

/// `show upgrade`
pub fn show(run_dir: &Path, out: &mut dyn Write) -> Result<(), String> {
    let s = status(run_dir)?;
    let mut t = format!("Version {} runs.\n", s.version);
    if let Some(r) = &s.upgrade {
        let began = local_time(std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(r.began));
        t += &format!("Last upgrade, {began}, from {} to {}{}: {}\n", r.from, if r.to.is_empty() { "?" } else { &r.to }, if r.all { ", all processes" } else { "" }, outcome(r));
        r.steps.iter().for_each(|l| t += &format!("  {l}\n"));
    }
    match job(run_dir) {
        Ok((l, true)) => t += &format!("An upgrade is going on: {}\n", l.lines().last().unwrap_or("")),
        Ok((l, false)) if !l.is_empty() && !l.ends_with("exit 0\n") => {
            t += "The last one that was asked for in vtysh has not been done:\n";
            let l: Vec<&str> = l.lines().filter(|l| !l.starts_with("exit ")).collect();
            l[l.len().saturating_sub(8)..].iter().for_each(|l| t += &format!("  {l}\n"));
        }
        _ => {}
    }
    // The scripts of a package say it only to who installs it, if anybody reads that.
    if let Some(p) = installed().ok().and_then(|p| Program::new(p).ok()).filter(|p| !p.runs_already(&s)) {
        t += &format!("Version {} is installed. It will run after the next start of the service, or with `upgrade installed`.\n", p.version);
    }
    t += &format!("\n{:<12}{:>8}  Started by version\n", "Process", "PID");
    s.processes.iter().for_each(|p| t += &format!("{:<12}{:>8}  {}\n", p.name, p.pid, p.version));
    out.write_all(t.as_bytes()).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_replaced() {
        let p = |name: &str, code: &str| Process { name: name.into(), code: code.into(), ..Default::default() };
        let s = Status { version: "1".into(), code: "m1".into(), processes: vec![p(MGMT, "m1"), p("aa", "a1"), p("bb", "b1"), p("cc", "")], ..Default::default() };
        let of = |codes: &[(&str, &str)]| Program { path: "/x".into(), version: "2".into(), codes: codes.iter().map(|c| (c.0.into(), c.1.into())).collect() };
        let new = of(&[(MGMT, "m2"), ("aa", "a1"), ("bb", "b2"), ("cc", "c1")]);
        let t = new.plan(&s, false);
        assert!(t.contains("one after the other: bb, cc\n") && t.contains("the same: aa\n"), "{t}");
        assert!(new.plan(&s, true).contains(": aa, bb, cc\n"));
        assert!(!of(&[(MGMT, "m1")]).plan(&s, false).contains("Nothing to do"));
        // The program that runs: all processes have to be of it.
        let same = Program { version: "1".into(), ..of(&[(MGMT, "m1"), ("aa", "a1"), ("bb", "b1")]) };
        assert!(same.plan(&s, false).contains("after the other: cc\n"));
        assert!(same.plan(&Status { processes: s.processes[..3].to_vec(), ..s }, false).contains("Nothing to do"));
    }

    /// Whoever asks how it goes does not keep it from beginning.
    #[test]
    fn asked_while_it_begins() {
        let d = std::env::temp_dir().join(format!("frr-job-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        for _ in 0..20 {
            std::fs::File::create(d.join(LOG)).unwrap();
            let mut c = Command::new("sh").args(["-c", JOB]).arg(d.join(LOG)).args(["echo", "done"]).spawn().unwrap();
            while c.try_wait().unwrap().is_none() {
                assert!(job(&d).unwrap().0.len() < 100);
            }
            assert_eq!(job(&d).unwrap(), ("done\nexit 0\n".into(), false));
        }
        std::fs::remove_dir_all(&d).unwrap();
    }
}
