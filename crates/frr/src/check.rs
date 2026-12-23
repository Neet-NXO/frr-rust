//! Trying a configuration out without touching anything: `commit check`,
//! `configuration check FILE` and `frr -C`.
//!
//! A process of its own runs all modules, in a network namespace where there is
//! nothing but a loopback interface, and gives them the configuration. So every
//! statement is judged by the code that would execute it, and what it does to
//! interfaces, routes and neighbours is gone with the process.

use crate::host::{Host, Options, RESTARTS};
use crate::remote::{decode_lines, encode_lines, put, Parser};
use crate::{logging, tree};
use module_api::{ConfigLine, Module};
use std::io::{self, Read, Write};
use std::os::fd::FromRawFd;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// How long it may take.
const LIMIT: Duration = Duration::from_secs(300);

/// Statements by index, and what is wrong with them.
pub type Problems = Vec<(usize, String)>;

/// Try statements on top of a configuration. `Err` if that could not be done.
pub fn run(base: &str, lines: &[ConfigLine]) -> Result<Problems, String> {
    let failed = |e: io::Error| format!("cannot check: {e}");
    let mut c = Command::new("/proc/self/exe");
    // The same modules as here; the options that say who we are do not matter.
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    c.arg0("frr-check").args(&args).arg("--check");
    c.env_remove("NOTIFY_SOCKET").stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null());
    // SAFETY: only a system call.
    unsafe {
        c.pre_exec(|| {
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
            Ok(())
        });
    }
    let mut p = c.spawn().map_err(failed)?;
    let mut request = vec![];
    put(&mut request, base);
    encode_lines(&mut request, lines);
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
    decode(&answer).ok_or_else(|| format!("this configuration ends the process that tries it ({status})"))?
}

fn decode(b: &[u8]) -> Option<Result<Problems, String>> {
    let mut p = Parser(b);
    if p.u8()? == b'!' {
        return Some(Err(p.str()?.into()));
    }
    let mut v = vec![];
    loop {
        match p.str()? {
            // Complete answers end like this.
            "" => return Some(Ok(v)),
            n => v.push((n.parse().ok()?, p.str()?.into())),
        }
    }
}

fn state_dir(pid: u32) -> std::path::PathBuf {
    std::env::temp_dir().join(format!("frr-check-{pid}"))
}

/// A network of our own. Without the right to that, first users of our own.
fn isolate() -> Result<(), String> {
    unsafe {
        if libc::unshare(libc::CLONE_NEWNET) == 0 || libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNET) == 0 {
            return Ok(());
        }
    }
    Err(format!("cannot check: no separate network: {}", io::Error::last_os_error()))
}

/// Give the statements to the modules, all in this process.
fn attempt(modules: Vec<Box<dyn Module>>, base: &str, lines: &[ConfigLine]) -> Result<Problems, String> {
    isolate()?;
    logging::dry_run();
    let dir = state_dir(std::process::id());
    std::fs::create_dir(&dir).map_err(|e| format!("cannot check: {}: {e}", dir.display()))?;
    // The configuration comes from us.
    let opt = Options { config: "/dev/null".into(), state_dir: dir.clone() };
    let r = Host::start(modules, opt, None).map(|(host, _)| {
        host.configure(&tree::numbered(base).0);
        let mut e = host.configure(lines).errors;
        e.iter_mut().for_each(|e| e.1 = e.1.replace(RESTARTS, ""));
        e
    });
    let _ = std::fs::remove_dir_all(&dir);
    r
}

/// The process that `run` starts.
pub fn child(modules: Vec<Box<dyn Module>>) -> ! {
    // What modules print is not the answer.
    // SAFETY: descriptor 1 is a pipe that nobody else uses yet.
    let mut out = unsafe {
        let fd = libc::fcntl(1, libc::F_DUPFD_CLOEXEC, 3);
        libc::dup2(2, 1);
        std::fs::File::from_raw_fd(fd)
    };
    let mut b = vec![];
    let r = io::stdin().read_to_end(&mut b).map_err(|e| e.to_string()).and_then(|_| {
        let mut p = Parser(&b);
        let base = p.str().ok_or("bad request")?;
        attempt(modules, base, &decode_lines(p).ok_or("bad request")?)
    });
    let mut a = vec![];
    match r {
        Ok(v) => {
            a.push(b'.');
            for (n, e) in v {
                put(&mut a, &n.to_string());
                put(&mut a, &e);
            }
            put(&mut a, "");
        }
        Err(e) => {
            a.push(b'!');
            put(&mut a, &e);
        }
    }
    let _ = out.write_all(&a);
    // Nothing that the modules do at the end matters.
    unsafe { libc::_exit(0) }
}

/// `text` as a complete configuration: what is wrong, with line numbers.
pub fn text(name: &str, text: &str) -> Result<Vec<String>, String> {
    let (lines, at) = tree::numbered(text);
    let start = Instant::now();
    let r = run("", &lines)?;
    module_api::debug!("{name} checked in {} ms", start.elapsed().as_millis());
    Ok(r.into_iter().map(|(n, e)| format!("{name} line {}: {e}", at[n])).collect())
}
