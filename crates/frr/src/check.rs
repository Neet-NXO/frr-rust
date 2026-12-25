//! Trying a configuration out without touching anything: `commit check`,
//! `configuration check FILE` and `frr -C`.
//!
//! A process of its own runs all modules, in a network namespace where there is
//! nothing but a loopback interface, and gives them the configuration. So every
//! statement is judged by the code that would execute it, and what it does to
//! interfaces, routes and neighbours is gone with the process.

use crate::guard;
use nix::sched::{unshare, CloneFlags};
use crate::host::{Host, Options, RESTARTS};
use crate::remote::{pack, unpack, Packed};
use crate::grammar::{Grammar, Match};
use crate::tree::Tree;
use crate::{capabilities, kept, logging, tree};
use module_api::rib_api::wire;
use module_api::{ConfigLine, Module, Section};
use std::io::{self, Read, Write};
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// How long it may take.
const LIMIT: Duration = Duration::from_secs(300);

/// Statements by index, and what is wrong with them.
pub type Problems = Vec<(usize, String)>;

/// What statements would do.
#[derive(serde::Serialize, serde::Deserialize, Default)]
pub struct Outcome {
    pub problems: Problems,
    /// The configuration before and after them, as the modules report it there.
    pub before: String,
    pub after: String,
    /// What else there is to know: what this kernel cannot do, if that is no error, or that
    /// not all could be checked.
    pub note: String,
}

/// Try statements on top of a configuration. `Err` if that could not be done.
pub fn run(base: &str, lines: &[ConfigLine]) -> Result<Outcome, String> {
    ask(base, lines, false)
}

/// `file`: leave out what this kernel cannot do.
fn ask(base: &str, lines: &[ConfigLine], file: bool) -> Result<Outcome, String> {
    let failed = |e: io::Error| format!("cannot check: {e}");
    let mut c = Command::new("/proc/self/exe");
    // The same modules as here; the options that say who we are do not matter.
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    c.arg0("frr-check").args(&args).arg("--check");
    c.env(module_api::kernel::LACKS, module_api::kernel::for_child());
    c.env_remove("NOTIFY_SOCKET").stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null());
    c.env(guard::PARENT, std::process::id().to_string());
    let mut p = c.spawn().map_err(failed)?;
    let mut request = vec![];
    wire::put(&(base, pack(lines), file), &mut request);
    let (mut to, mut from) = (p.stdin.take().expect("piped"), p.stdout.take().expect("piped"));
    let (tx, rx) = std::sync::mpsc::channel();
    let reader = std::thread::Builder::new().name("check".into()).spawn(move || {
        let mut b = vec![];
        let r = to.write_all(&request).and_then(|_| {
            drop(to);
            from.read_to_end(&mut b)
        });
        let _ = tx.send(r.map(|_| b));
    });
    let answer = match reader {
        Ok(_) => rx.recv_timeout(LIMIT).map_err(|_| "cannot check: it takes too long".to_string()),
        Err(e) => Err(failed(e)),
    };
    let _ = p.kill();
    let status = p.wait().map_err(failed)?;
    // It may not have come to that.
    let _ = std::fs::remove_dir_all(state_dir(p.id()));
    let answer = answer?.map_err(failed)?;
    wire::get(&answer).ok_or_else(|| format!("this configuration ends the process that tries it ({status})"))?
}

fn state_dir(pid: u32) -> std::path::PathBuf {
    std::env::temp_dir().join(format!("frr-check-{pid}"))
}

/// A network of our own. Without the right to that, first users of our own.
fn isolate() -> Result<(), String> {
    if std::env::var(module_api::kernel::TEST_LACKS).is_ok_and(|v| v.contains("namespaces")) {
        return Err("no separate network: as a test".into());
    }
    let new = |f: CloneFlags| unshare(f | CloneFlags::CLONE_NEWNET);
    new(CloneFlags::empty()).or_else(|_| new(CloneFlags::CLONE_NEWUSER)).map_err(|e| format!("no separate network: {e}"))
}

fn note(s: &capabilities::Skipped, lines: &[ConfigLine], file: bool) -> String {
    let skipped = if s.is_empty() { String::new() } else { s.to_string() };
    let kept = if file { kept::note(lines) } else { String::new() };
    [skipped, kept].iter().filter(|n| !n.is_empty()).cloned().collect::<Vec<_>>().join("; ")
}

/// Without a network of our own no module may run. Then only the words can be checked, and
/// what the statements replace is a guess.
fn by_words(modules: &[Box<dyn Module>], base: &str, lines: Vec<ConfigLine>, file: bool, why: &str) -> Result<Outcome, String> {
    let g = Grammar::of(modules)?;
    let n = lines.len();
    let (lines, at, skipped) = if file { capabilities::screen_lines(&g, lines) } else { (lines, (0..n).collect(), Default::default()) };
    let mut problems = capabilities::refused(&g, &lines);
    let mut t = Tree::parse(base);
    let before = t.render();
    for (n, l) in lines.iter().enumerate() {
        let (no, w) = l.words();
        // Statements about IPv4 can be outside of the address family.
        let bgp = l.section() == Section::Bgp;
        let known = l.path.iter().rev().map(|p| p.0).chain([Section::Top]).chain(bgp.then_some(Section::BgpAf)).any(|s| matches!(g.resolve(s, &w, no), Match::Complete(..)));
        if !known && !problems.iter().any(|p| p.0 == n) {
            problems.push((n, format!("Unknown command: {}", l.line)));
        }
        if no { t.remove(l) } else { t.add(l) }
    }
    problems.iter_mut().for_each(|e| e.0 = at[e.0]);
    let note = [note(&skipped, &lines, file), format!("only the syntax was checked ({why})")];
    Ok(Outcome { problems, before, after: t.render(), note: note.iter().filter(|n| !n.is_empty()).cloned().collect::<Vec<_>>().join("; ") })
}

/// Give the statements to the modules, all in this process.
fn attempt(modules: Vec<Box<dyn Module>>, base: &str, lines: Vec<ConfigLine>, file: bool) -> Result<Outcome, String> {
    if let Err(e) = isolate() {
        return by_words(&modules, base, lines, file, &e);
    }
    logging::dry_run();
    module_api::context::set_dry_run();
    let dir = state_dir(std::process::id());
    std::fs::create_dir(&dir).map_err(|e| format!("cannot check: {}: {e}", dir.display()))?;
    // The configuration comes from us.
    let opt = Options { config: "/dev/null".into(), state_dir: dir.clone() };
    let r = Host::start(modules, opt, None).map(|(host, _)| {
        host.configure(&tree::numbered(base).0);
        let before = host.running().render();
        let n = lines.len();
        let (mut lines, at, skipped) = if file { capabilities::screen_lines(&host.grammar, lines) } else { (lines, (0..n).collect(), Default::default()) };
        if file {
            // As at the start. BGP would look for each of very many rules in the section before.
            lines.iter_mut().for_each(|l| host.lift(l));
        }
        let mut problems = host.configure(&lines).errors;
        problems.iter_mut().for_each(|e| *e = (at[e.0], e.1.replace(RESTARTS, "")));
        Outcome { problems, note: note(&skipped, &lines, file), before, after: host.running().render() }
    });
    let _ = std::fs::remove_dir_all(&dir);
    r
}

/// The process that `run` starts.
pub fn child(modules: Vec<Box<dyn Module>>) -> ! {
    if !guard::end_with_parent(rustix::process::Signal::KILL) {
        sys::exit_now(1);
    }
    // What modules print is not the answer.
    let own = rustix::io::fcntl_dupfd_cloexec(io::stdout(), 3).and_then(|fd| rustix::stdio::dup2_stdout(io::stderr()).map(|_| fd));
    let Ok(own) = own else { sys::exit_now(1) };
    let mut out = std::fs::File::from(own);
    let mut b = vec![];
    let r = io::stdin().read_to_end(&mut b).map_err(|e| e.to_string()).and_then(|_| {
        let (base, lines, file): (String, Packed, bool) = wire::get(&b).ok_or("bad request")?;
        attempt(modules, &base, unpack(lines).ok_or("bad request")?, file)
    });
    let mut a = vec![];
    wire::put(&r, &mut a);
    let _ = out.write_all(&a);
    // Nothing that the modules do at the end matters.
    sys::exit_now(0)
}

/// `text` as a complete configuration: what is wrong, with line numbers, and a remark on
/// what this kernel cannot do.
pub fn text(name: &str, text: &str) -> Result<(Vec<String>, String), String> {
    let (lines, at) = tree::numbered(text);
    let start = Instant::now();
    let r = ask("", &lines, true)?;
    module_api::debug!("{name} checked in {} ms", start.elapsed().as_millis());
    Ok((r.problems.into_iter().map(|(n, e)| format!("{name} line {}: {e}", at[n])).collect(), r.note))
}
