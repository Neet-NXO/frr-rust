//! Command line client. All knowledge about commands is in the server.

use frr::edit::Editor;
use frr::pager::{self, Pager};
use lexopt::prelude::*;
use std::io::{self, BufRead, BufReader, IsTerminal, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const USAGE: &str = "\
Usage: vtysh [-s SOCKET] [-c COMMAND]... [-f FILE] [-b]
       vtysh [-s SOCKET] --netconf

  -c COMMAND  run commands one after the other, then exit
  -f FILE     apply a file of configuration statements together, then exit
  -b          the same with the startup configuration
  -s SOCKET   default /run/frr/vtysh.sock
  --netconf   connect standard input and output to NETCONF, for sshd_config:
              Subsystem netconf /usr/bin/vtysh --netconf

Without -c, -f or -b, commands are read from the terminal or standard input.
Tab completes, ? shows what can follow. On a terminal long output stops after 50
lines: space goes on, q ends it. `terminal length N` changes that, 0 is for no
pauses, and `| no-more` after a command as well.";

struct Server {
    tx: UnixStream,
    rx: BufReader<UnixStream>,
    prompt: String,
}

impl Server {
    /// Copies the answer to `out`. False if the command failed; an error if the
    /// connection ended, which `exit` does too.
    fn ask(&mut self, line: &str, out: &mut dyn Write) -> io::Result<bool> {
        self.tx.write_all(format!("{}\n", line.replace('\n', " ")).as_bytes())?;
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
        self.tx.write_all(format!("{}\n", line.replace('\n', " ")).as_bytes())?;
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
        self.status(&mut io::stdout())
    }

    /// What follows the text of an answer.
    fn status(&mut self, out: &mut dyn Write) -> io::Result<bool> {
        let mut status = [0; 2];
        self.rx.read_exact(&mut status)?;
        self.prompt.clear();
        self.rx.read_line(&mut self.prompt)?;
        self.prompt.pop();
        out.flush()?;
        Ok(status[1] == b'0')
    }
}

#[derive(Default)]
struct Args {
    socket: Option<String>,
    commands: Vec<String>,
    file: Option<String>,
    boot: bool,
    netconf: bool,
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
            Long("netconf") => a.netconf = true,
            Short('h') | Long("help") => a.help = true,
            o => return Err(o.unexpected()),
        }
    }
    Ok(a)
}

fn main() -> ExitCode {
    let Args { socket, commands, file, boot, netconf, .. } = match parse() {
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
        let tx = UnixStream::connect(&socket)?;
        let mut s = Server { rx: BufReader::with_capacity(1 << 16, tx.try_clone()?), tx, prompt: String::new() };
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

fn each(s: &mut Server, lines: impl Iterator<Item = io::Result<String>>) -> io::Result<bool> {
    let mut ok = true;
    for l in lines {
        let l = l?;
        match s.ask(&l, &mut io::stdout()) {
            Ok(r) => ok &= r,
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof && !l.trim().is_empty() && ["exit", "quit"].iter().any(|w| w.starts_with(l.trim())) => break,
            Err(e) => return Err(e),
        }
    }
    Ok(ok)
}

// ---- terminal ----

/// Raw mode while a line is edited.
struct Raw(libc::termios);
impl Raw {
    fn new() -> io::Result<Raw> {
        unsafe {
            let mut t = std::mem::zeroed();
            if libc::tcgetattr(0, &mut t) != 0 {
                return Err(io::Error::last_os_error());
            }
            let mut r = t;
            r.c_lflag &= !(libc::ICANON | libc::ECHO | libc::ISIG);
            r.c_iflag &= !(libc::IXON | libc::ICRNL);
            libc::tcsetattr(0, libc::TCSADRAIN, &r);
            Ok(Raw(t))
        }
    }
}
impl Drop for Raw {
    fn drop(&mut self) {
        unsafe { libc::tcsetattr(0, libc::TCSADRAIN, &self.0) };
    }
}

fn byte() -> io::Result<Option<u8>> {
    let mut b = [0];
    Ok((io::stdin().lock().read(&mut b)? == 1).then_some(b[0]))
}

fn interactive(s: &mut Server) -> io::Result<()> {
    s.ask("", &mut io::sink())?;
    let mut editor = Editor::default();
    let mut lines = pager::LINES;
    loop {
        let line = {
            let _raw = Raw::new()?;
            let prompt = s.prompt.clone();
            let mut complete = |before: &str| {
                let mut a = vec![];
                s.ask(&format!("\t{before}"), &mut a)?;
                Ok(String::from_utf8_lossy(&a).lines().map(str::to_string).collect())
            };
            editor.read(&prompt, &mut byte, &mut io::stdout(), &mut complete)?
        };
        let Some(l) = line else { return Ok(()) };
        match s.ask_paged(&l, pager::length(&l, &mut lines)) {
            Ok(_) => {}
            // `exit`, whether abbreviated or not.
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) => return Err(e),
        }
    }
}
