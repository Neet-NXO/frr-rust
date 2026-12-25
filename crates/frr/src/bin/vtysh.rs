//! Command line client. All knowledge about commands is in the server.

use nix::unistd::{getegid, getgroups, getuid, Group, User};
use std::os::unix::process::CommandExt;
use rustix::termios::{tcgetattr, tcsetattr, InputModes, LocalModes, OptionalActions, Termios};
use frr::edit::{Editor, Key};
use frr::server::{FINISH, FOLLOW, NOTICE, TERMINAL};
use std::cell::RefCell;
use std::collections::VecDeque;
use frr::pager::{self, Pager};
use lexopt::prelude::*;
use std::io::{self, BufRead, BufReader, IsTerminal, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::{Duration, Instant};

const USAGE: &str = "\
Usage: vtysh [-s SOCKET] [-c COMMAND]... [-f FILE] [-b]
       vtysh [-s SOCKET] --netconf

  -c COMMAND  run commands one after the other, then exit
  -f FILE     apply a file of configuration statements together, then exit
  -b          the same with the startup configuration
  -s SOCKET   default /run/frr/vtysh.sock
  -v          tell the version
  --netconf   connect standard input and output to NETCONF, for sshd_config:
              Subsystem netconf /usr/bin/vtysh --netconf

Without -c, -f or -b, commands are read from the terminal or standard input.
`configure` puts each statement into effect at once; `configure
transaction` collects them for `commit`, and `show | compare` shows what is different.

Tab completes, ? shows what can follow. On a terminal long output stops after 50
lines: space goes on, q ends it. `terminal length N` changes that, 0 is for no
pauses, and `| no-more` after a command as well.";

/// How long the server may be away while another one takes its place.
const AWAY: Duration = Duration::from_secs(60);

struct Server {
    socket: String,
    /// Somebody sits at the terminal.
    interactive: bool,
    tx: UnixStream,
    rx: BufReader<UnixStream>,
    prompt: String,
    /// What the server has said without being asked.
    notices: VecDeque<String>,
}

impl Server {
    fn new(socket: &str) -> io::Result<Server> {
        let tx = UnixStream::connect(socket)?;
        Ok(Server { socket: socket.into(), interactive: false, rx: BufReader::with_capacity(1 << 16, tx.try_clone()?), tx, prompt: String::new(), notices: VecDeque::new() })
    }

    fn at_terminal(&mut self) -> io::Result<bool> {
        self.interactive = true;
        self.ask(TERMINAL, &mut io::sink())
    }

    /// Connect to the one that has taken the place of ours.
    fn again(&mut self) -> io::Result<()> {
        let end = Instant::now() + AWAY;
        loop {
            // The socket is there all the time, so this waits. The old one can still be about
            // to end.
            let r = Server::new(&self.socket).and_then(|mut s| {
                if self.interactive { s.at_terminal()? } else { s.ask("", &mut io::sink())? };
                Ok(s)
            });
            match r {
                Ok(mut s) => {
                    self.notices.append(&mut s.notices);
                    s.notices = std::mem::take(&mut self.notices);
                    *self = s;
                    return Ok(());
                }
                Err(e) if Instant::now() > end => return Err(e),
                Err(_) => std::thread::sleep(Duration::from_millis(100)),
            }
        }
    }

    /// Tell how something goes on that has begun, across the end of this server.
    fn follow(&mut self) -> io::Result<bool> {
        let mut said = 0;
        loop {
            let mut text = vec![];
            let r = self.send(&format!("upgrade follow {said}")).and_then(|()| self.answer(&mut text));
            match r {
                Ok(how) => {
                    io::stdout().write_all(&text)?;
                    said += text.iter().filter(|c| **c == b'\n').count();
                    if how != FOLLOW {
                        return Ok(how == b'0');
                    }
                    std::thread::sleep(Duration::from_millis(200));
                }
                Err(_) => self.again()?,
            }
        }
    }

    /// One line that is not part of an answer.
    fn notice(&mut self) -> io::Result<()> {
        let mut l = String::new();
        self.rx.read_line(&mut l)?;
        self.notices.push_back(l.trim_matches(|c| c == NOTICE as char || c == '\n').into());
        Ok(())
    }

    /// Ask; notices can come before the answer.
    fn send(&mut self, line: &str) -> io::Result<()> {
        self.tx.write_all(format!("{}\n", line.replace('\n', " ")).as_bytes())?;
        while self.rx.fill_buf()?.first() == Some(&NOTICE) {
            self.notice()?;
        }
        Ok(())
    }

    /// Wait for a key or a notice.
    fn key(&mut self) -> io::Result<Option<Key>> {
        // If the server has ended, the next command will tell.
        let mut there = true;
        loop {
            if let Some(n) = self.notices.pop_front() {
                return Ok(Some(Key::Notice(n)));
            }
            let mut fds = [sys::watch(&io::stdin(), false), sys::watch(&self.tx, false)];
            if self.rx.buffer().is_empty() {
                sys::poll(if there { &mut fds } else { &mut fds[..1] }, None);
            }
            if there && (fds[1].revents != 0 || !self.rx.buffer().is_empty()) {
                there = !self.rx.fill_buf()?.is_empty();
                if there {
                    self.notice()?;
                }
            } else if fds[0].revents != 0 {
                return Ok(byte()?.map(Key::Byte));
            }
        }
    }

    /// Copies the answer to `out`. False if the command failed; an error if the
    /// connection ended, which `exit` does too.
    fn ask(&mut self, line: &str, out: &mut dyn Write) -> io::Result<bool> {
        self.send(line)?;
        let how = self.answer(out)?;
        self.done(how)
    }

    fn done(&mut self, how: u8) -> io::Result<bool> {
        if how == FOLLOW { self.follow() } else { Ok(how == b'0') }
    }

    fn answer(&mut self, out: &mut dyn Write) -> io::Result<u8> {
        loop {
            let b = self.rx.fill_buf()?;
            if b.is_empty() {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            let end = b.iter().position(|c| *c == 0);
            let n = end.unwrap_or(b.len());
            out.write_all(&b[..n])?;
            self.rx.consume(n);
            if end.is_some() {
                break;
            }
        }
        self.status(out)
    }

    /// The same a screen at a time. The answer is read meanwhile, whether the user goes on
    /// or not: what writes it must not have to wait.
    fn ask_paged(&mut self, line: &str, height: usize) -> io::Result<bool> {
        if height == 0 {
            return self.ask(line, &mut io::stdout());
        }
        self.send(line)?;
        let rx = &mut self.rx;
        std::thread::scope(|s| {
            let (tx, chunks) = std::sync::mpsc::channel::<Vec<u8>>();
            let reader = s.spawn(move || -> io::Result<()> {
                loop {
                    let b = rx.fill_buf()?;
                    if b.is_empty() {
                        return Err(io::ErrorKind::UnexpectedEof.into());
                    }
                    let end = b.iter().position(|c| *c == 0);
                    let n = end.unwrap_or(b.len());
                    // Nobody listens any more after `quit`.
                    let _ = tx.send(b[..n].to_vec());
                    rx.consume(n);
                    if end.is_some() {
                        return Ok(());
                    }
                }
            });
            let mut out = io::stdout();
            let mut key = || Raw::new().and_then(|_raw| byte());
            let mut p = Pager::new(&mut out, &mut key, height);
            for c in chunks {
                match p.write_all(&c) {
                    Err(_) if p.quit => break,
                    r => r?,
                }
            }
            reader.join().unwrap_or_else(|_| Err(io::ErrorKind::Other.into()))
        })?;
        let how = self.status(&mut io::stdout())?;
        self.done(how)
    }

    /// What follows the text of an answer.
    fn status(&mut self, out: &mut dyn Write) -> io::Result<u8> {
        let mut status = [0; 2];
        self.rx.read_exact(&mut status)?;
        self.prompt.clear();
        self.rx.read_line(&mut self.prompt)?;
        self.prompt.pop();
        out.flush()?;
        Ok(status[1])
    }
}

#[derive(Default)]
struct Args {
    socket: Option<String>,
    commands: Vec<String>,
    file: Option<String>,
    boot: bool,
    netconf: bool,
    version: bool,
    help: bool,
}

fn parse() -> Result<Args, lexopt::Error> {
    let mut a = Args::default();
    let mut p = lexopt::Parser::from_env();
    while let Some(o) = p.next()? {
        match o {
            Short('s') => a.socket = Some(p.value()?.string()?),
            // As in FRR, one -c can hold several lines.
            Short('c') => a.commands.extend(p.value()?.string()?.lines().map(str::to_string)),
            Short('f') => a.file = Some(p.value()?.string()?),
            Short('b') => a.boot = true,
            Short('v') | Long("version") => a.version = true,
            Long("netconf") => a.netconf = true,
            Short('h') | Long("help") => a.help = true,
            o => return Err(o.unexpected()),
        }
    }
    Ok(a)
}

fn main() -> ExitCode {
    let Args { socket, commands, file, boot, netconf, .. } = match parse() {
        Ok(Args { version: true, .. }) => {
            println!("{}", module_api::about());
            return ExitCode::SUCCESS;
        }
        Ok(Args { help: true, .. }) => {
            eprintln!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Ok(a) => a,
        Err(e) => {
            eprintln!("vtysh: {e}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    let socket = socket.unwrap_or_else(|| "/run/frr/vtysh.sock".into());
    let refused = |p: &Path| UnixStream::connect(p).is_err_and(|e| e.kind() == io::ErrorKind::PermissionDenied);
    if refused(Path::new(&socket)) {
        // Does not return if it works.
        let why = enter_group();
        eprintln!("vtysh: {socket}: {why}");
        return ExitCode::FAILURE;
    }
    if netconf {
        let p = netconf_socket(&socket);
        return match bridge(&p) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("vtysh: {}: {e}; frr has to run with -M netconf", p.display());
                ExitCode::FAILURE
            }
        };
    }
    let run = || -> io::Result<bool> {
        let mut s = Server::new(&socket)?;
        if boot {
            return s.ask("configuration reload", &mut io::stdout());
        }
        if let Some(f) = &file {
            let f = std::path::absolute(f)?;
            return s.ask(&format!("configuration load merge {}", f.display()), &mut io::stdout());
        }
        if !commands.is_empty() {
            return each(&mut s, commands.iter().map(|c| Ok(c.clone())));
        }
        if io::stdin().is_terminal() && io::stdout().is_terminal() {
            return interactive(&mut s).map(|_| true);
        }
        each(&mut s, io::stdin().lock().lines())
    };
    match run() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        // As when piped into head.
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("vtysh: {socket}: {e}");
            ExitCode::FAILURE
        }
    }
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

/// `exit` or `quit`, whether abbreviated or not.
fn leaves(l: &str) -> bool {
    !l.trim().is_empty() && ["exit", "quit"].iter().any(|w| w.starts_with(l.trim()))
}

fn each(s: &mut Server, lines: impl Iterator<Item = io::Result<String>>) -> io::Result<bool> {
    let mut ok = true;
    for l in lines {
        let l = l?;
        match s.ask(&l, &mut io::stdout()) {
            Ok(r) => ok &= r,
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof && leaves(&l) => return Ok(ok),
            Err(e) => return Err(e),
        }
    }
    Ok(s.ask(FINISH, &mut io::stdout())? && ok)
}

// ---- terminal ----

/// Raw mode while a line is edited.
struct Raw(Termios);
impl Raw {
    fn new() -> io::Result<Raw> {
        let t = tcgetattr(io::stdin())?;
        let mut r = t.clone();
        r.local_modes -= LocalModes::ICANON | LocalModes::ECHO | LocalModes::ISIG;
        r.input_modes -= InputModes::IXON | InputModes::ICRNL;
        tcsetattr(io::stdin(), OptionalActions::Drain, &r)?;
        Ok(Raw(t))
    }
}
impl Drop for Raw {
    fn drop(&mut self) {
        let _ = tcsetattr(io::stdin(), OptionalActions::Drain, &self.0);
    }
}

fn byte() -> io::Result<Option<u8>> {
    // Not through the buffer of the standard library, whose content `poll` does not know.
    let mut b = [0];
    Ok((rustix::io::retry_on_intr(|| rustix::io::read(io::stdin(), &mut b))? == 1).then_some(b[0]))
}

fn interactive(s: &mut Server) -> io::Result<()> {
    s.at_terminal()?;
    let s = RefCell::new(s);
    let mut editor = Editor::default();
    let mut lines = pager::LINES;
    loop {
        let line = {
            let _raw = Raw::new()?;
            let prompt = s.borrow().prompt.clone();
            let mut complete = |before: &str| {
                let mut a = vec![];
                // If the server has ended, the next command will tell.
                let _ = s.borrow_mut().ask(&format!("\t{before}"), &mut a);
                Ok(String::from_utf8_lossy(&a).lines().map(str::to_string).collect())
            };
            editor.read(&prompt, &mut || s.borrow_mut().key(), &mut io::stdout(), &mut complete)?
        };
        let Some(l) = line else { return Ok(()) };
        match s.borrow_mut().ask_paged(&l, pager::length(&l, &mut lines)) {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::BrokenPipe || e.kind() == io::ErrorKind::ConnectionReset || e.kind() == io::ErrorKind::UnexpectedEof => {
                if leaves(&l) {
                    return Ok(());
                }
                // Not a second time: it may have been this command.
                s.borrow_mut().again()?;
                println!("% the server has started again; '{l}' may not have been executed");
            }
            Err(e) => return Err(e),
        }
    }
}
