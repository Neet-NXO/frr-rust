//! Command line client. All knowledge about commands is in the server.

mod client;
mod history;
mod shell;
mod terminal;

use client::{Client, Status};
use frr::edit;
use frr::server::FINISH;
use frr::tree::Tree;
use lexopt::prelude::*;
use nix::unistd::{getegid, getgroups, getuid, Group, User};
use shell::Shell;
use std::fs::OpenOptions;
use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::Duration;

const USAGE: &str = "\
Usage: vtysh [options]

  -c COMMAND, --command    run commands one after the other, then exit; one that
                           is wrong is the last. With `?` at the end: what can
                           follow
  -f FILE, --inputfile     apply a file of configuration statements together
  -b, --boot               the same with the startup configuration
  -w, --writeconfig        save the configuration
  -C, --dryrun             check a file (-f, or the startup configuration)
                           without the running program
  -m, --mark               print a file (-f) with the end of each section
  -E, --echo               print each command of -c before its output
  -t, --timestamp          print the time before the output of each command
  -n, --noerror            with -c, go on after what is wrong; exit code 0
  -u, --user               only look, until `enable`
  -d MODULE, --daemon      show only the configuration of this protocol
  -s SOCKET                default /run/frr/vtysh.sock
  --vty_socket DIR         directory of the socket
  -N NAME, --pathspace     /run/frr/NAME/vtysh.sock and /etc/frr/NAME/frr.conf
  --config_dir DIR         directory of frr.conf
  -H FILE, --histfile      lines that were entered; default ~/.history_frr
  --exec-timeout SECS      leave when nobody has typed anything for so long
  -v, --version            print the version
  --netconf                connect standard input and output to NETCONF, for
                           sshd_config: Subsystem netconf /usr/bin/vtysh --netconf

Without -c, -f, -b or -w, commands are read from the terminal or standard input.
`configure` puts each statement into effect at once; `configure
transaction` collects them for `commit`, and `show | compare` shows what is different.

Tab completes, ? shows what can follow, and the other keys are those of readline.
On a terminal long output stops after 50 lines: space goes on, q ends it.
`terminal length N` changes that, 0 is for no pauses, and `| no-more` after a
command as well.

Environment: VTYSH_PAGER (a program for long output), VTYSH_HISTFILE,
VTYSH_TIMEOUT, VTYSH_LOG (a file where commands are noted).";

#[derive(Default)]
struct Args {
    socket: Option<String>,
    dir: Option<String>,
    space: Option<String>,
    config: Option<String>,
    commands: Vec<String>,
    file: Option<String>,
    boot: bool,
    save: bool,
    check: bool,
    mark: bool,
    echo: bool,
    stamp: bool,
    lenient: bool,
    look: bool,
    module: Option<String>,
    history: Option<String>,
    timeout: Option<u64>,
    netconf: bool,
    version: bool,
    help: bool,
}

impl Args {
    fn parse() -> Result<Args, lexopt::Error> {
        let mut a = Args { timeout: std::env::var("VTYSH_TIMEOUT").ok().and_then(|t| t.parse().ok()), ..Args::default() };
        let mut p = lexopt::Parser::from_env();
        while let Some(o) = p.next()? {
            match o {
                Short('s') => a.socket = Some(p.value()?.string()?),
                Long("vty_socket") => a.dir = Some(p.value()?.string()?),
                // As in FRR, one -c can hold several lines.
                Short('c' | 'e') | Long("command" | "eval") => a.commands.extend(p.value()?.string()?.lines().map(str::to_string)),
                Short('f') | Long("inputfile") => a.file = Some(p.value()?.string()?),
                Short('b') | Long("boot") => a.boot = true,
                Short('w') | Long("writeconfig") => a.save = true,
                Short('C') | Long("dryrun") => a.check = true,
                Short('m') | Long("mark" | "markfile") => a.mark = true,
                Short('E') | Long("echo") => a.echo = true,
                Short('t') | Long("timestamp") => a.stamp = true,
                Short('n') | Long("noerror") => a.lenient = true,
                Short('u') | Long("user") => a.look = true,
                Short('d') | Long("daemon") => a.module = Some(p.value()?.string()?),
                Short('N') | Long("pathspace") => a.space = Some(p.value()?.string()?).filter(|n| !n.contains(['/', '.'])).ok_or("no slashes or dots in the name for -N")?.into(),
                Long("config_dir") => a.config = Some(p.value()?.string()?),
                Short('H') | Long("histfile") => a.history = Some(p.value()?.string()?),
                Long("exec-timeout") => a.timeout = Some(p.value()?.string()?.parse().map_err(|_| "--exec-timeout needs seconds")?),
                // There is one connection anyway.
                Long("no-fork") => {}
                Long("netconf") => a.netconf = true,
                Short('v') | Long("version") => a.version = true,
                Short('h') | Long("help") => a.help = true,
                o => return Err(o.unexpected()),
            }
        }
        if a.boot as u8 + a.save as u8 + a.check as u8 + a.mark as u8 > 1 {
            return Err("only one of -b, -w, -C and -m".into());
        }
        if a.check && !a.commands.is_empty() {
            return Err("-C checks a file, not commands".into());
        }
        if a.mark && a.file.is_none() {
            return Err("-m needs -f".into());
        }
        Ok(a)
    }

    fn within(&self, dir: &Option<String>, usual: &str, name: &str) -> String {
        let mut p = PathBuf::from(dir.as_deref().unwrap_or(usual));
        p.extend(&self.space);
        p.join(name).display().to_string()
    }
    fn socket(&self) -> String {
        self.socket.clone().unwrap_or_else(|| self.within(&self.dir, "/run/frr", "vtysh.sock"))
    }
    fn startup(&self) -> String {
        self.within(&self.config, "/etc/frr", "frr.conf")
    }
}

fn main() -> ExitCode {
    let a = match Args::parse() {
        Ok(a) if a.help => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Ok(a) if a.version => {
            println!("{}", module_api::about());
            return ExitCode::SUCCESS;
        }
        Ok(a) => a,
        Err(e) => {
            eprintln!("vtysh: {e}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    if a.check {
        return check(a.file.as_ref().unwrap_or(&a.startup()));
    }
    if let (true, Some(f)) = (a.mark, &a.file) {
        return mark(f);
    }
    let socket = a.socket();
    let refused = |p: &Path| UnixStream::connect(p).is_err_and(|e| e.kind() == io::ErrorKind::PermissionDenied);
    if refused(Path::new(&socket)) {
        // Does not return if it works.
        let why = enter_group();
        eprintln!("vtysh: {socket}: {why}");
        return ExitCode::FAILURE;
    }
    if a.netconf {
        let p = netconf_socket(&socket);
        return match bridge(&p) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("vtysh: {}: {e}; frr has to run with -M netconf", p.display());
                ExitCode::FAILURE
            }
        };
    }
    match run(&a, &socket) {
        Ok(ok) if ok || a.lenient => ExitCode::SUCCESS,
        Ok(_) => ExitCode::FAILURE,
        // As when piped into head.
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("vtysh: {socket}: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(a: &Args, socket: &str) -> io::Result<bool> {
    let scripted = a.boot || a.save || a.file.is_some() || !a.commands.is_empty();
    let terminal = !scripted && io::stdin().is_terminal() && io::stdout().is_terminal();
    let mut s = Shell::new(if terminal { Client::at_terminal(socket)? } else { Client::new(socket)? });
    s.stamp = a.stamp;
    if let Some(m) = &a.module {
        if !s.client.only(m, &mut io::stderr())? {
            return Ok(false);
        }
    }
    if a.look {
        s.execute("disable")?;
    }
    if a.save {
        return Ok(s.execute("write")? == Status::Done);
    }
    let file = a.file.clone().or((a.boot && (a.config.is_some() || a.space.is_some())).then(|| a.startup()));
    if let Some(f) = file {
        // Here, since it can be a pipe or something that only this user can read.
        let text = if f == "-" { read_all(&mut io::stdin()) } else { std::fs::File::open(&f).and_then(|mut f| read_all(&mut f)) };
        return match text {
            Ok(t) => Ok(s.client.load(&f, &t, &mut io::stdout())? == Status::Done),
            Err(e) => {
                eprintln!("vtysh: {f}: {e}");
                Ok(false)
            }
        };
    }
    if a.boot {
        return Ok(s.execute("configuration reload")? == Status::Done);
    }
    if let Some(p) = std::env::var_os("VTYSH_LOG") {
        let e = |e: io::Error| io::Error::new(e.kind(), format!("{}: {e}", Path::new(&p).display()));
        s.log = Some(OpenOptions::new().append(true).create(true).open(&p).map_err(e)?);
    }
    let history = history::File::new(a.history.clone());
    s.editor = edit::Editor::with_history(history.load());
    if let Some(v) = package_version(a) {
        let mut text = vec![];
        let r = s.client.ask(&a.commands[0], &mut text)?;
        print!("{}", String::from_utf8_lossy(&text).replacen(module_api::version(), &v, 1));
        return Ok(r.status == Status::Done);
    }
    if !a.commands.is_empty() {
        return commands(&mut s, a);
    }
    if terminal {
        // For programs that we start, and for Ctrl-C while the terminal is theirs.
        sys::signal::catch(&[sys::signal::Kind::SIGINT, sys::signal::Kind::SIGQUIT])?;
        let r = s.interactive(&history, a.timeout.filter(|t| *t > 0).map(Duration::from_secs));
        history.trim();
        return r.map(|_| true);
    }
    lines(&mut s, io::stdin().lock().lines())
}

fn read_all(f: &mut dyn Read) -> io::Result<Vec<u8>> {
    let mut v = vec![];
    f.read_to_end(&mut v).map(|_| v)
}

/// Our version as packages of rpm and pacman have it, which allow no hyphen, for the
/// `frr-upgrade` of 10.7.1. That one compares it with the version that runs, and would say at
/// its end that this is another one. It has this variable and no stderr when it does so, but
/// has it when it shows the answer to users. Later ones clear the variable.
fn package_version(a: &Args) -> Option<String> {
    let asks = a.commands == ["show version"] && std::env::var_os("FRR_UPGRADE").is_some_and(|v| v == "1") && std::fs::read_link("/proc/self/fd/2").is_ok_and(|f| f == Path::new("/dev/null"));
    (asks && !Path::new("/var/lib/dpkg/info/frr-rust.list").exists()).then(|| module_api::version().replace('-', "_"))
}

/// Those of `-c`. After one that is wrong the others would do something else than was meant.
fn commands(s: &mut Shell, a: &Args) -> io::Result<bool> {
    if a.echo {
        // The first prompt.
        s.client.ask("", &mut io::sink())?;
    }
    for l in &a.commands {
        if a.echo {
            println!("{}{l}", s.client.prompt);
        }
        match l.strip_suffix('?') {
            Some(before) if !before.contains('?') => {
                let c = s.client.complete(before)?;
                s.out()?.write_all(edit::choices(&c, 0).as_bytes())?;
            }
            _ => match s.execute(l)? {
                Status::Left => return Ok(true),
                Status::Failed if !a.lenient => return Ok(false),
                _ => {}
            },
        }
    }
    Ok(s.client.ask(FINISH, &mut *s.out()?)?.status == Status::Done)
}

/// Those of standard input, one after the other.
fn lines(s: &mut Shell, lines: impl Iterator<Item = io::Result<String>>) -> io::Result<bool> {
    let mut ok = true;
    for l in lines {
        match s.execute(&l?)? {
            Status::Left => return Ok(ok),
            r => ok &= r == Status::Done,
        }
    }
    let r = s.client.ask(FINISH, &mut *s.out()?)?;
    Ok(r.status == Status::Done && ok)
}

/// The program itself can do that, whether it runs or not.
fn check(file: &str) -> ExitCode {
    let beside = std::env::current_exe().ok().map(|p| p.with_file_name("frr"));
    let all = beside.into_iter().chain([PathBuf::from("/usr/sbin/frr")]).filter(|p| p.is_file());
    let e = Command::new(all.chain([PathBuf::from("frr")]).next().unwrap_or_default()).args(["-C", "-f", file]).exec();
    eprintln!("vtysh: cannot start frr: {e}");
    ExitCode::FAILURE
}

fn mark(file: &str) -> ExitCode {
    let text = if file == "-" { io::read_to_string(io::stdin()) } else { std::fs::read_to_string(file) };
    match text {
        Ok(t) => print!("{}", Tree::parse(&t).render()),
        Err(e) => {
            eprintln!("vtysh: {file}: {e}");
            return ExitCode::FAILURE;
        }
    }
    ExitCode::SUCCESS
}

/// Who has just been added to the group would have to log in again. Instead, start once
/// more as a member. Returns why that is not possible.
fn enter_group() -> String {
    const GROUP: &str = "frrvty";
    const AGAIN: &str = "VTYSH_GROUP";
    let refused = || format!("permission denied: only root and members of the group {GROUP} may connect");
    let group = Group::from_name(GROUP).ok().flatten();
    let user = User::from_uid(getuid()).ok().flatten();
    let (Some(group), Some(user)) = (group, user) else { return refused() };
    let own = getegid() == group.gid || getgroups().is_ok_and(|g| g.contains(&group.gid));
    if own || !group.mem.contains(&user.name) || std::env::var_os(AGAIN).is_some() {
        return refused();
    }
    let Ok(me) = std::env::current_exe() else { return refused() };
    let mut line = "exec".to_string();
    for a in [me.into_os_string()].into_iter().chain(std::env::args_os().skip(1)) {
        let Ok(a) = a.into_string() else { return refused() };
        line += &format!(" {}", quoted(&a));
    }
    let mut e = Command::new("sg").args([GROUP, "-c", &line]).env(AGAIN, "1").exec();
    if e.kind() == io::ErrorKind::NotFound {
        // Arch Linux has newgrp of util-linux, which can do the same, and no sg.
        let other = Command::new("newgrp").args(["-c", &line, GROUP]).env(AGAIN, "1").exec();
        if other.kind() != io::ErrorKind::NotFound {
            e = other;
        }
    }
    format!("permission denied until {} logs in again as a member of the group {GROUP} (sg: {e})", user.name)
}

/// For any shell.
fn quoted(a: &str) -> String {
    format!("'{}'", a.replace('\'', r"'\''"))
}

/// In the directory that `frr` uses with the same `-s`, or next to the socket.
fn netconf_socket(vtysh: &str) -> PathBuf {
    let p = Path::new(vtysh);
    let own = p.with_extension("d").join("netconf.sock");
    if own.exists() { own } else { p.with_file_name("netconf.sock") }
}

/// Until the server ends the connection. The end of the input ends it too.
fn bridge(p: &Path) -> io::Result<()> {
    let s = UnixStream::connect(p)?;
    let mut to = s.try_clone()?;
    std::thread::spawn(move || {
        let _ = io::copy(&mut io::stdin().lock(), &mut to);
        let _ = to.shutdown(std::net::Shutdown::Write);
    });
    let mut s = &s;
    let mut out = io::stdout().lock();
    let mut b = vec![0; 1 << 16];
    loop {
        match s.read(&mut b)? {
            0 => return Ok(()),
            // At once, since a message does not end with a line.
            n => out.write_all(&b[..n]).and_then(|_| out.flush())?,
        }
    }
}
