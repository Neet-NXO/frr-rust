use lexopt::prelude::*;
use sys::signal::Kind;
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

/// `Err(None)`: only help is wanted.
fn parse(opt: &mut Options, socket: &mut PathBuf) -> Result<(), Option<lexopt::Error>> {
    let mut p = lexopt::Parser::from_env();
    while let Some(o) = p.next()? {
        match o {
            Short('f') => opt.config = Some(p.value()?.into()),
            Short('s') => *socket = p.value()?.into(),
            Short('g') => opt.graceful = Duration::from_secs(p.value()?.parse()?),
            Short('r') => opt.retain = true,
            Short('h') | Long("help") => return Err(None),
            o => return Err(Some(o.unexpected())),
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    zebra::use_one_heap();
    let mut opt = Options { config: Some("/etc/frr-rust/zebra.conf".into()), ..Default::default() };
    let mut socket = PathBuf::from("/run/zebra-rs.sock");
    if let Err(e) = parse(&mut opt, &mut socket) {
        let help = e.is_none();
        eprintln!("{}{USAGE}", e.map_or(String::new(), |e| format!("zebrad: {e}\n\n")));
        return ExitCode::from(if help { 0 } else { 2 });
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
    let signals = sys::signal::Signals::new(&[Kind::SIGTERM, Kind::SIGINT])?;
    let zebra = Zebra::start(opt)?;
    cli::listen(socket, zebra.handle())?;
    zebra::log!("ready");
    while signals.next(None).is_none() {}
    let _ = std::fs::remove_file(socket);
    drop(zebra);
    Ok(())
}
