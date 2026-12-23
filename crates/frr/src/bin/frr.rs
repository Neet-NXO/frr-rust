//! All of FRR in one process.

use frr::host::{notify, Options};
use frr::{core, logging, server, Host};
use module_api::{error, info, Module};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

#[global_allocator]
static ALLOC: mimalloc::MiMalloc = mimalloc::MiMalloc;

const USAGE: &str = "\
Usage: frr [options]
Runs all routing protocols in one process. Command line: vtysh

  -f FILE    configuration (default /etc/frr/frr.conf)
  -s PATH    socket for vtysh (default /run/frr/vtysh.sock)
  -d DIR     state that survives restarts (default /var/lib/frr)
  -g SECS    keep the routes of the previous run for this long while protocols
             start; those not announced again by then are removed (default 0)
  -r         leave the routes in the kernel at exit
  -x NAME    do not start this module; can be repeated
  -l         list the modules

SIGHUP makes the configuration file the running configuration, SIGUSR1 opens the
log file again.";

struct Args {
    host: Options,
    socket: PathBuf,
    graceful: u64,
    retain: bool,
    without: Vec<String>,
    list: bool,
}

fn args() -> Result<Args, String> {
    let mut a = Args {
        host: Options { config: "/etc/frr/frr.conf".into(), state_dir: "/var/lib/frr".into() },
        socket: "/run/frr/vtysh.sock".into(),
        graceful: 0,
        retain: false,
        without: vec![],
        list: false,
    };
    let mut it = std::env::args().skip(1);
    while let Some(o) = it.next() {
        let mut v = || it.next().ok_or(format!("{o} needs a value"));
        match o.as_str() {
            "-f" => a.host.config = v()?.into(),
            "-s" => a.socket = v()?.into(),
            "-d" => a.host.state_dir = v()?.into(),
            "-g" => a.graceful = v()?.parse().map_err(|_| "-g needs a number of seconds")?,
            "-r" => a.retain = true,
            "-x" => a.without.push(v()?),
            "-l" => a.list = true,
            "-h" | "--help" => return Err(String::new()),
            _ => return Err(format!("unknown option {o}")),
        }
    }
    Ok(a)
}

/// Every protocol, in the order in which they start.
fn modules(a: &Args) -> Vec<Box<dyn Module>> {
    vec![
        Box::new(core::Core),
        Box::new(zebra::module::ZebraModule { graceful: Duration::from_secs(a.graceful), retain: a.retain }),
        Box::new(bfd::MODULE),
        Box::new(ldp::MODULE),
    ]
}

fn main() -> ExitCode {
    let a = match args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("{}{USAGE}", if e.is_empty() { e.clone() } else { format!("frr: {e}\n\n") });
            return ExitCode::from(if e.is_empty() { 0 } else { 2 });
        }
    };
    let all = modules(&a);
    if a.list {
        all.iter().for_each(|m| println!("{}", m.name()));
        return ExitCode::SUCCESS;
    }
    logging::init();
    match run(a, all) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            error!("{e}");
            ExitCode::FAILURE
        }
    }
}

fn run(a: Args, mut all: Vec<Box<dyn Module>>) -> Result<(), String> {
    if let Some(x) = a.without.iter().find(|x| !all.iter().any(|m| m.name() == **x)) {
        return Err(format!("no module {x}; see frr -l"));
    }
    all.retain(|m| !a.without.iter().any(|x| x == m.name()));
    // Blocked before threads start, so that all inherit it.
    let set = unsafe {
        let mut set = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        for s in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP, libc::SIGUSR1] {
            libc::sigaddset(&mut set, s);
        }
        libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
        set
    };
    // First of all: two instances must not touch the same system.
    let listener = server::bind(&a.socket)?;
    let (host, supervisor) = Host::start(all, a.host)?;
    host.load_startup()?;
    server::serve(listener, host.clone()).map_err(|e| e.to_string())?;
    info!("ready");
    notify("READY=1");
    loop {
        let mut sig = 0;
        unsafe { libc::sigwait(&set, &mut sig) };
        match sig {
            libc::SIGHUP => match std::fs::read_to_string(&host.opt.config) {
                Ok(t) => {
                    host.archive(&host.running().render());
                    let e = host.replace(&t);
                    e.iter().for_each(|e| error!("reload: {e}"));
                    info!("reloaded {}", host.opt.config.display());
                }
                Err(e) => error!("{}: {e}", host.opt.config.display()),
            },
            libc::SIGUSR1 => logging::reopen(),
            _ => break,
        }
    }
    info!("stopping");
    notify("STOPPING=1");
    let _ = std::fs::remove_file(&a.socket);
    host.stop();
    let _ = supervisor.join();
    // Not by returning: threads that hang must not keep the process.
    std::process::exit(0);
}
