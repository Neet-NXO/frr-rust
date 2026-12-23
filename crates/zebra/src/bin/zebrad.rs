use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;
use zebra::{cli, Options, Zebra};

const USAGE: &str = "\
Usage: zebrad [options]
Manages interfaces, addresses, VRFs and routes of the current network namespace.

  -f FILE   configuration file (default /etc/frr-rust/zebra.conf)
  -s PATH   control socket (default /run/zebra-rs.sock)
  -g SECS   keep the routes of the previous run for this long while protocols
            start; those not announced again by then are removed (default 0)
  -r        leave our routes in the kernel at exit";

fn main() -> ExitCode {
    zebra::use_one_heap();
    let mut opt = Options { config: Some("/etc/frr-rust/zebra.conf".into()), ..Default::default() };
    let mut socket = PathBuf::from("/run/zebra-rs.sock");
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match (a.as_str(), if matches!(a.as_str(), "-f" | "-s" | "-g") { args.next() } else { None }) {
            ("-f", Some(v)) => opt.config = Some(v.into()),
            ("-s", Some(v)) => socket = v.into(),
            ("-g", Some(v)) if v.parse::<u64>().is_ok() => opt.graceful = Duration::from_secs(v.parse().unwrap_or(0)),
            ("-r", _) => opt.retain = true,
            _ => {
                eprintln!("{USAGE}");
                return ExitCode::from(if a == "-h" || a == "--help" { 0 } else { 2 });
            }
        }
    }
    match run(opt, &socket) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            zebra::log!("{e}");
            ExitCode::FAILURE
        }
    }
}

fn run(opt: Options, socket: &Path) -> std::io::Result<()> {
    // Blocked before threads start, so that all inherit it.
    let set = unsafe {
        let mut set = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGTERM);
        libc::sigaddset(&mut set, libc::SIGINT);
        libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
        set
    };
    let zebra = Zebra::start(opt)?;
    cli::listen(socket, zebra.handle())?;
    zebra::log!("ready");
    let mut sig = 0;
    unsafe { libc::sigwait(&set, &mut sig) };
    let _ = std::fs::remove_file(socket);
    drop(zebra);
    Ok(())
}
