//! The command line options, and what each kind of process does.

use sys::signal::Kind as Signal;
use crate::child::{self, ServiceDef};
use crate::guard::{self, Env, Guard, Listen, MGMT, RIB_OWNER};
use crate::host::{notify, Options, Processes};
use crate::code::Codes;
use crate::{check, core, logging, server, telnet, upgrade, Host};
use module_api::{error, info, Module};
use std::ffi::OsString;
use std::net::{IpAddr, SocketAddr, TcpListener};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use lexopt::prelude::*;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

/// The process that speaks NETCONF and gRPC.
pub(crate) const NORTHBOUND: &str = "northbound";

const USAGE: &str = "\
Usage: frr [options]
       frr upgrade [--check] [PROGRAM]
Runs the routing protocols that are configured, each in a process of its own that
is started again if it dies. Command line: vtysh. `frr upgrade` goes over to another
version without interrupting the protocols; see its --help.

  -f FILE    configuration (default /etc/frr/frr.conf)
  -s PATH    socket for vtysh (default /run/frr/vtysh.sock)
  -R DIR     sockets between the processes (default: that of -s, with \".d\" for
             `.sock`, or /run/frr)
  -d DIR     state that survives restarts (default /var/lib/frr)
  -g SECS    keep the routes of the previous run while protocols start, until
             they are complete, for at most this long or the restart time that is
             configured for BGP or OSPF; 0 (default): withdraw them as soon as
             the filters and policy routing of this run are complete
  -r         leave routes and filters in the kernel at exit, for the next run to
             replace
  -x NAME    do not start this module; can be repeated
  -P PORTS   offer the command line to telnet on these ports, for example
             2600,2601; `frr` stands for those of all of FRR's daemons
  -A ADDR    address for -P (default 127.0.0.1)
  -M WHAT    offer an interface to other programs; can be repeated:
             `netconf`, for `vtysh --netconf`, and `grpc[:[ADDR:]PORT]` (default
             127.0.0.1:50051): configuration and state as YANG data;
             `ospfapi[:[ADDR:]PORT]` (default 127.0.0.1:2607): the database of
             OSPFv2, for clients of FRR's OSPF API. Only netconf asks who they are
  -l         list the modules
  -v         tell the version
  -C         check the configuration file, change nothing, and exit

SIGHUP makes the configuration file the running configuration, SIGUSR1 opens the
log files again.";

pub struct Args {
    pub config: PathBuf,
    pub state_dir: PathBuf,
    pub socket: PathBuf,
    pub run_dir: PathBuf,
    pub graceful: u64,
    pub retain: bool,
    without: Vec<String>,
    /// Where the command line answers to telnet.
    pub telnet: Vec<SocketAddr>,
    netconf: bool,
    grpc: Option<SocketAddr>,
    /// Where to offer the OSPF API.
    pub ospf_api: Option<SocketAddr>,
    list: bool,
    version: bool,
    check: bool,
    /// Try what comes on standard input.
    check_child: bool,
    /// Which child this process is.
    child: Option<String>,
}

fn text(e: lexopt::Error) -> String {
    e.to_string()
}

fn value(p: &mut lexopt::Parser) -> Result<String, String> {
    p.value().and_then(|v| v.string()).map_err(text)
}

fn parse(args: Vec<String>) -> Result<Args, String> {
    let mut a = Args {
        config: "/etc/frr/frr.conf".into(),
        state_dir: "/var/lib/frr".into(),
        socket: PathBuf::new(),
        run_dir: PathBuf::new(),
        graceful: 0,
        retain: false,
        without: vec![],
        telnet: vec![],
        netconf: false,
        grpc: None,
        ospf_api: None,
        list: false,
        version: false,
        check: false,
        check_child: false,
        child: None,
    };
    let (mut socket, mut run_dir) = (None, None);
    let (mut ports, mut addr) = (vec![], IpAddr::from([127, 0, 0, 1]));
    let mut p = lexopt::Parser::from_args(args);
    while let Some(o) = p.next().map_err(text)? {
        match o {
            Short('f') => a.config = value(&mut p)?.into(),
            Short('s') => socket = Some(PathBuf::from(value(&mut p)?)),
            Short('R') => run_dir = Some(PathBuf::from(value(&mut p)?)),
            Short('d') => a.state_dir = value(&mut p)?.into(),
            Short('g') => a.graceful = value(&mut p)?.parse().map_err(|_| "-g needs a number of seconds")?,
            Short('r') => a.retain = true,
            Short('x') => a.without.push(value(&mut p)?),
            Short('P') => ports = telnet::ports(&value(&mut p)?)?,
            Short('A') => addr = value(&mut p)?.parse().map_err(|_| "-A needs an IP address")?,
            Short('M') => match value(&mut p)?.as_str() {
                "netconf" => a.netconf = true,
                w if w.starts_with("ospfapi") => a.ospf_api = Some(address(w, "ospfapi", 2607)?),
                w => a.grpc = Some(address(w, "grpc", 50051)?),
            },
            Short('l') => a.list = true,
            Short('v') | Long("version") => a.version = true,
            Short('C') | Long("dryrun") => a.check = true,
            Long("check") => a.check_child = true,
            Long("child") => a.child = Some(value(&mut p)?),
            Short('h') | Long("help") => return Err(String::new()),
            o => return Err(text(o.unexpected())),
        }
    }
    a.telnet = ports.into_iter().map(|p| SocketAddr::new(addr, p)).collect();
    (a.socket, a.run_dir) = directories(socket, run_dir);
    Ok(a)
}

/// The socket for vtysh and the directory for the others, by the options `-s` and `-R`.
pub fn directories(socket: Option<PathBuf>, run_dir: Option<PathBuf>) -> (PathBuf, PathBuf) {
    match (socket, run_dir) {
        (Some(s), Some(d)) => (s, d),
        (Some(s), None) => (s.clone(), s.with_extension("d")),
        (None, d) => {
            let d = d.unwrap_or_else(|| "/run/frr".into());
            (d.join("vtysh.sock"), d)
        }
    }
}

/// The address in `NAME[:[ADDR:]PORT]`.
fn address(w: &str, name: &str, port: u16) -> Result<SocketAddr, String> {
    let local = |port| SocketAddr::from(([127, 0, 0, 1], port));
    let at = match w.strip_prefix(name) {
        Some("") => Some(local(port)),
        Some(r) => r.strip_prefix(':').and_then(|r| r.parse().map(local).or_else(|_| r.parse()).ok()),
        None => None,
    };
    at.filter(|a| a.port() != 0).ok_or_else(|| "-M needs netconf, grpc[:[ADDR:]PORT] or ospfapi[:[ADDR:]PORT]".into())
}

/// The whole program. `modules` in the order in which they start, `core` first; `codes`:
/// [`crate::code::CODES`].
pub fn main(modules: impl Fn(&Args) -> Vec<Box<dyn Module>>, services: &'static [ServiceDef], codes: Codes) -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("upgrade") => return upgrade::command::run(args[1..].to_vec()),
        Some("--codes") => {
            upgrade::command::print_codes(codes);
            return ExitCode::SUCCESS;
        }
        _ => {}
    }
    let a = match parse(args) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("{}{USAGE}", if e.is_empty() { e.clone() } else { format!("frr: {e}\n\n") });
            return ExitCode::from(if e.is_empty() { 0 } else { 2 });
        }
    };
    let mut all = modules(&a);
    if a.version {
        println!("{}", module_api::about());
        return ExitCode::SUCCESS;
    }
    if a.list {
        all.iter().for_each(|m| println!("{}", m.name()));
        return ExitCode::SUCCESS;
    }
    if let Some(x) = a.without.iter().find(|x| !all.iter().any(|m| m.name() == **x)) {
        eprintln!("frr: no module {x}; see frr -l");
        return ExitCode::from(2);
    }
    all.retain(|m| !a.without.iter().any(|x| x == m.name()));
    if a.check_child {
        check::child(all);
    }
    // The others are told.
    if a.child.is_none() {
        let all = std::env::var(module_api::kernel::TEST_LACKS).is_ok_and(|v| v == "nothing");
        module_api::kernel::declare(if all { vec![] } else { zebra::probe::missing() });
    }
    if a.check {
        return check_file(&a.config);
    }
    if let Err(e) = guard::block_signals() {
        error!("signals: {e}");
        return ExitCode::FAILURE;
    }
    guard::set_retain(a.retain);
    module_api::context::set_graceful(a.graceful != 0);
    logging::init();
    let r = match a.child.clone() {
        None => run_guard(&a, &all, services, codes),
        Some(name) => {
            // If the main process is killed, end in good order.
            if !guard::end_with_parent(rustix::process::Signal::TERM) {
                return ExitCode::FAILURE;
            }
            guard::offer_to_oom_killer(100);
            let env = Env::new(a.run_dir.clone(), a.state_dir.clone());
            title(&name);
            // The management tries out configurations in a network of its own, and names the
            // machine; the owner of the RIB loads modules of the kernel.
            if name != MGMT && name != RIB_OWNER {
                guard::only_the_network();
            }
            if name == MGMT {
                module_api::context::set_process_name("mgmt");
                run_management(&a, all, env)
            } else if name == NORTHBOUND {
                module_api::context::set_process_name(NORTHBOUND);
                run_northbound(&a, env)
            } else if let Some(m) = all.into_iter().find(|m| m.name() == name) {
                module_api::context::set_process_name(m.name());
                child::run(m, env, services)
            } else {
                Err(format!("no module {name}"))
            }
        }
    };
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            error!("{e}");
            ExitCode::FAILURE
        }
    }
}

fn check_file(p: &std::path::Path) -> ExitCode {
    let name = p.display().to_string();
    let r = std::fs::read_to_string(p).map_err(|e| format!("{name}: {e}")).and_then(|t| check::text(&name, &t));
    let (errors, skipped) = r.unwrap_or_else(|e| (vec![e], String::new()));
    if !skipped.is_empty() {
        eprintln!("{name}: {skipped}");
    }
    errors.iter().for_each(|e| eprintln!("{e}"));
    if errors.is_empty() { ExitCode::SUCCESS } else { ExitCode::FAILURE }
}

/// As `ps` and `top` show it.
fn title(name: &str) {
    if let Ok(n) = std::ffi::CString::new(format!("frr-{name}")) {
        let _ = rustix::thread::set_name(&n);
    }
}

fn run_guard(a: &Args, all: &[Box<dyn Module>], services: &[ServiceDef], codes: Codes) -> Result<(), String> {
    let mut modules: Vec<String> = all.iter().map(|m| m.name()).filter(|n| *n != core::NAME).map(str::to_string).collect();
    let services = services.iter().filter(|s| modules.iter().any(|m| m == s.owner)).map(|s| (s.name.into(), s.owner.into())).collect();
    let mut sockets = vec![];
    for (i, t) in a.telnet.iter().enumerate() {
        sockets.push((MGMT, telnet::socket(i), Listen::Tcp(*t)));
    }
    if a.netconf {
        sockets.push((NORTHBOUND, "netconf".into(), Listen::Users));
    }
    if let Some(g) = a.grpc {
        sockets.push((NORTHBOUND, "grpc".into(), Listen::Tcp(g)));
    }
    if a.netconf || a.grpc.is_some() {
        modules.push(NORTHBOUND.into());
    }
    let optional = all.iter().filter(|m| m.demand().is_some()).map(|m| m.name().to_string()).collect();
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    Guard { run_dir: a.run_dir.clone(), args, vtysh: a.socket.clone(), sockets, modules, optional, services, codes }.run()
}

/// It has nothing that others depend on: it asks the management for everything, and
/// clients connect again if it restarts.
fn run_northbound(a: &Args, env: Env) -> Result<(), String> {
    let e = |e: std::io::Error| e.to_string();
    let store = std::sync::Arc::new(northbound::store::Store::new(northbound::store::Settings {
        vtysh: a.socket.clone(),
        state_dir: env.state_dir.clone(),
        startup: a.config.clone(),
        run_dir: env.run_dir.clone(),
    }));
    if let Some(l) = env.listener("netconf") {
        northbound::netconf::serve(l, store.clone()).map_err(e)?;
    }
    if let Some(l) = env.listener("grpc") {
        northbound::grpc::serve(l, store, module_api::version()).map_err(e)?;
    }
    loop {
        match guard::next_signal(None) {
            Some(Signal::SIGUSR1) => logging::reopen(),
            Some(Signal::SIGTERM) => sys::exit_now(0),
            _ => {}
        }
    }
}

fn run_management(a: &Args, all: Vec<Box<dyn Module>>, env: Env) -> Result<(), String> {
    let vtysh: UnixListener = env.listener("vtysh").ok_or("not started by the main process")?;
    let telnet: Vec<TcpListener> = (0..a.telnet.len()).filter_map(|i| env.listener(&telnet::socket(i))).collect();
    let listener = env.listener(MGMT).ok_or("not started by the main process")?;
    let processes = Processes { listener, run_dir: env.run_dir, local: vec![core::NAME], resume: env.restarted };
    let opt = Options { config: a.config.clone(), state_dir: a.state_dir.clone() };
    // The start can take long, and the main process may want to stop meanwhile.
    let (tx, rx) = std::sync::mpsc::channel();
    let run_dir = a.run_dir.clone();
    // To be done as soon as there is a host.
    static RELOAD: AtomicBool = AtomicBool::new(false);
    std::thread::Builder::new()
        .name("start".into())
        .spawn(move || {
            let r = Host::start(all, opt, Some(processes)).and_then(|(host, _)| {
                server::serve(vtysh, host.clone()).map_err(|e| e.to_string())?;
                telnet.into_iter().try_for_each(|l| telnet::serve(l, host.clone())).map_err(|e| e.to_string())?;
                Ok(host)
            });
            if r.is_ok() {
                info!("ready");
                notify("READY=1");
            }
            let host = r.as_ref().ok().cloned();
            let _ = tx.send(r);
            if RELOAD.load(Ordering::Acquire) {
                guard::kill(std::process::id() as i32, Signal::SIGHUP);
            }
            match host {
                Some(h) => upgrade::go_on(&h, &run_dir),
                None => guard::kill(std::process::id() as i32, Signal::SIGTERM),
            }
        })
        .map_err(|e| e.to_string())?;
    let mut host: Option<std::sync::Arc<Host>> = None;
    loop {
        match guard::next_signal(None) {
            Some(Signal::SIGHUP) => {
                RELOAD.store(true, Ordering::Release);
                if host.is_none() {
                    host = rx.try_recv().ok().and_then(Result::ok);
                }
                let Some(h) = &host else { continue };
                match h.reload(0) {
                    Ok(errors) => {
                        errors.iter().for_each(|e| error!("reload: {e}"));
                        info!("reloaded {}", h.opt.config.display());
                    }
                    Err(e) => {
                        error!("not reloaded: {e}");
                        h.announce(&format!("not reloaded: {e}"));
                    }
                }
            }
            Some(Signal::SIGUSR1) => logging::reopen(),
            Some(Signal::SIGTERM) => break,
            _ => {}
        }
    }
    // Who has asked for this, perhaps by `upgrade`, gets an answer.
    server::finish(Duration::from_secs(1));
    if host.is_none() {
        host = rx.try_recv().ok().and_then(Result::ok);
    }
    if let Some(h) = &host {
        h.finish();
    }
    match rx.try_recv() {
        Ok(Err(e)) => Err(e),
        // Not by returning: threads that hang must not keep the process.
        _ => sys::exit_now(0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn directories() {
        let p = |a: &str| {
            let a = parse(a.split_whitespace().map(str::to_string).collect()).unwrap();
            (a.socket.display().to_string(), a.run_dir.display().to_string())
        };
        assert_eq!(p(""), ("/run/frr/vtysh.sock".into(), "/run/frr".into()));
        assert_eq!(p("-s /tmp/a.sock"), ("/tmp/a.sock".into(), "/tmp/a.d".into()));
        assert_eq!(p("-R /x"), ("/x/vtysh.sock".into(), "/x".into()));
        assert_eq!(p("-R /x -s /y"), ("/y".into(), "/x".into()));
        let t = |a: &str| parse(a.split(' ').map(str::to_string).collect()).map(|a| a.telnet);
        assert_eq!(t("-P 2601,2605 -A ::1").unwrap(), ["[::1]:2601".parse().unwrap(), "[::1]:2605".parse().unwrap()]);
        assert!(t("-P frr").unwrap().contains(&"127.0.0.1:2605".parse().unwrap()));
        let m = |a: &str| parse(a.split(' ').map(str::to_string).collect()).map(|a| (a.netconf, a.grpc.map(|a| a.to_string())));
        assert_eq!(m("-M netconf -M grpc").unwrap(), (true, Some("127.0.0.1:50051".into())));
        let o = |a: &str| parse(a.split(' ').map(str::to_string).collect()).map(|a| a.ospf_api.map(|a| a.to_string()));
        assert_eq!(o("-M ospfapi").unwrap(), Some("127.0.0.1:2607".into()));
        assert_eq!(o("-M ospfapi:10.0.0.1:99").unwrap(), Some("10.0.0.1:99".into()));
        assert!(o("-M ospfapi:x").is_err() && o("-M ospfapix").is_err());
        assert_eq!(m("-M grpc:99").unwrap(), (false, Some("127.0.0.1:99".into())));
        assert_eq!(m("-M grpc:[::1]:99").unwrap(), (false, Some("[::1]:99".into())));
        assert!(m("-M grpc:0").is_err() && m("-M x").is_err() && m("-M grpcx").is_err());
        assert!(t("-P 0").is_err() && t("-P x").is_err());
        assert!(parse(vec!["-g".to_string()]).is_err());
    }
}
