//! The command line for telnet (`frr -P`), as FRR's daemons have it: with a
//! password, two levels of rights, and pauses in long output.

use crate::edit::Editor;
use crate::host::Host;
use crate::password;
use crate::session::{Level, Session};
use filter::Filters;
use module_api::{config, info, rib_api::Prefix, warn};
use std::cell::RefCell;
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::net::{IpAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// zebra to mgmtd. All give the same command line here.
const DAEMONS: std::ops::RangeInclusive<u16> = 2601..=2623;
const USERS: usize = 100;
const TRIES: usize = 3;
/// Between a wrong password and the next try.
const PENALTY: Duration = Duration::from_secs(1);
/// How long somebody may take to log in.
const LOGIN: Duration = Duration::from_secs(60);
/// How long the other side may take nothing of the output.
const STUCK: Duration = Duration::from_secs(300);

const IAC: u8 = 255;
const SB: u8 = 250;
const NAWS: u8 = 31;
/// We echo and send single characters; tell us the size of the window.
const HELLO: [u8; 12] = [IAC, 251, 1, IAC, 251, 3, IAC, 254, 34, IAC, 253, NAWS];

/// Name of the n-th listening socket.
pub fn socket(n: usize) -> String {
    format!("telnet{n}")
}

/// The argument of `-P`.
pub fn ports(s: &str) -> Result<Vec<u16>, String> {
    if s == "frr" {
        return Ok(DAEMONS.collect());
    }
    s.split(',').map(|p| p.parse().ok().filter(|p| *p > 0).ok_or(format!("-P: '{p}' is not a port"))).collect()
}

/// Accept connections in the background.
pub fn serve(l: TcpListener, host: Arc<Host>) -> io::Result<()> {
    static NOW: AtomicUsize = AtomicUsize::new(0);
    std::thread::Builder::new().name("telnet".into()).spawn(move || {
        for s in l.incoming() {
            let r = s.and_then(|s| {
                if NOW.fetch_add(1, Ordering::Relaxed) >= USERS {
                    NOW.fetch_sub(1, Ordering::Relaxed);
                    return Ok(());
                }
                let h = host.clone();
                let t = std::thread::Builder::new().name("telnet-client".into()).spawn(move || {
                    let _ = client(s, h);
                    NOW.fetch_sub(1, Ordering::Relaxed);
                });
                if t.is_err() {
                    NOW.fetch_sub(1, Ordering::Relaxed);
                }
                t.map(drop)
            });
            if let Err(e) = r {
                warn!("cannot serve a telnet user: {e}");
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    })?;
    Ok(())
}

/// The statements that are about us.
struct Settings {
    password: Option<String>,
    enable: Option<String>,
    login: bool,
    timeout: Option<Duration>,
    length: Option<usize>,
    access: [Option<String>; 2],
    banner: String,
}

impl Settings {
    fn read(conf: &str) -> Settings {
        let mut s = Settings {
            password: None,
            enable: None,
            login: true,
            timeout: Some(Duration::from_secs(600)),
            length: None,
            access: [None, None],
            banner: format!("\nHello, this is frr-rust {}.\n\n", env!("CARGO_PKG_VERSION")),
        };
        for l in conf.lines() {
            let w: Vec<&str> = l.split_whitespace().collect();
            match w[..] {
                ["password", ..] => s.password = Some(l.into()),
                ["enable", "password", ..] => s.enable = Some(l.into()),
                ["no", "login"] => s.login = false,
                ["exec-timeout", m, ref sec @ ..] => {
                    let t = m.parse::<u64>().unwrap_or(10) * 60 + sec.first().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
                    s.timeout = (t > 0).then(|| Duration::from_secs(t));
                }
                ["service", "terminal-length", n] => s.length = n.parse().ok(),
                ["access-class", n] => s.access[0] = Some(n.into()),
                ["ipv6", "access-class", n] => s.access[1] = Some(n.into()),
                ["no", "banner", "motd"] => s.banner.clear(),
                ["banner", "motd", "line", ..] => s.banner = l.split_once("line ").map_or("", |x| x.1).to_string() + "\n",
                ["banner", "motd", "file", f] => s.banner = std::fs::read_to_string(f).unwrap_or_default(),
                _ => {}
            }
        }
        s
    }

    /// A list that does not exist permits everybody, as in FRR.
    fn admits(&self, a: IpAddr, conf: &str) -> bool {
        let Some(name) = &self.access[a.is_ipv6() as usize] else { return true };
        let (f, _) = Filters::parse(&config::parse(conf));
        let p = Prefix::new(a, if a.is_ipv6() { 128 } else { 32 });
        f.access_list(name, &p).unwrap_or(true)
    }
}

/// What is typed, without telnet's own messages.
struct Input {
    s: BufReader<TcpStream>,
    height: Option<usize>,
    cr: bool,
}

impl Input {
    fn raw(&mut self) -> io::Result<Option<u8>> {
        let mut b = [0];
        Ok((self.s.read(&mut b)? == 1).then_some(b[0]))
    }

    fn byte(&mut self) -> io::Result<Option<u8>> {
        loop {
            let Some(b) = self.raw()? else { return Ok(None) };
            // A line ends with CR and either LF or NUL.
            if std::mem::replace(&mut self.cr, b == b'\r') && (b == b'\n' || b == 0) {
                continue;
            }
            if b != IAC {
                return Ok(Some(b));
            }
            match self.raw()? {
                Some(IAC) => return Ok(Some(IAC)),
                Some(251..=254) => drop(self.raw()?),
                Some(SB) => self.option()?,
                // Interrupt Process
                Some(244) => return Ok(Some(3)),
                Some(_) => {}
                None => return Ok(None),
            }
        }
    }

    fn option(&mut self) -> io::Result<()> {
        let mut v = vec![];
        while let Some(b) = self.raw()? {
            if b == IAC {
                match self.raw()? {
                    Some(IAC) => {}
                    _ => break,
                }
            }
            if v.len() < 64 {
                v.push(b);
            }
        }
        if let [NAWS, _, _, h, l] = v[..] {
            self.height = Some(u16::from_be_bytes([h, l]) as usize).filter(|h| *h > 0);
        }
        Ok(())
    }

    /// Whether more than the end of the last line is there.
    fn waiting(&self) -> bool {
        match self.s.buffer() {
            [b'\n' | 0, rest @ ..] if self.cr => !rest.is_empty(),
            b => !b.is_empty(),
        }
    }
}

/// Newlines and escapes as telnet wants them.
struct Output(BufWriter<TcpStream>);
impl Write for Output {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        for l in b.split_inclusive(|c| *c == b'\n' || *c == IAC) {
            match l.split_last() {
                Some((b'\n', l)) => {
                    self.0.write_all(l.strip_suffix(b"\r").unwrap_or(l))?;
                    self.0.write_all(b"\r\n")?;
                }
                Some((&IAC, l)) => {
                    self.0.write_all(l)?;
                    self.0.write_all(&[IAC, IAC])?;
                }
                _ => self.0.write_all(l)?,
            }
        }
        Ok(b.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

/// Stops after each screen.
struct Pager<'a> {
    out: &'a mut Output,
    input: &'a RefCell<Input>,
    /// Lines of the screen, 0 for no pauses.
    height: usize,
    left: usize,
    /// The user has seen enough.
    quit: bool,
}

impl Pager<'_> {
    fn pause(&mut self) -> io::Result<()> {
        self.out.write_all(b" --More-- ")?;
        self.out.flush()?;
        let b = self.input.borrow_mut().byte()?;
        self.out.write_all(b"\r          \r")?;
        match b {
            None => return Err(io::ErrorKind::UnexpectedEof.into()),
            Some(b'q' | b'Q' | 3) => self.quit = true,
            Some(b'\r' | b'\n') => self.left = 1,
            Some(b'c' | b'G') => self.height = 0,
            Some(_) => self.left = self.height - 1,
        }
        Ok(())
    }
}

impl Write for Pager<'_> {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        for l in b.split_inclusive(|c| *c == b'\n') {
            if self.height > 1 && self.left == 0 && !self.quit {
                self.pause()?;
            }
            if self.quit {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            self.out.write_all(l)?;
            if l.ends_with(b"\n") {
                self.left = self.left.saturating_sub(1);
            }
        }
        Ok(b.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }
}

/// Without echo. `None` at the end of input.
fn ask_password(input: &RefCell<Input>, out: &mut Output) -> io::Result<Option<String>> {
    out.write_all(b"Password: ")?;
    out.flush()?;
    let mut v = vec![];
    loop {
        match input.borrow_mut().byte()? {
            None | Some(4) => return Ok(None),
            Some(b'\r' | b'\n') => break,
            Some(8 | 127) => drop(v.pop()),
            Some(21) => v.clear(),
            Some(b) if v.len() < 512 => v.push(b),
            Some(_) => {}
        }
    }
    out.write_all(b"\n")?;
    Ok(Some(String::from_utf8_lossy(&v).into_owned()))
}

/// Three tries.
fn authenticate(input: &RefCell<Input>, out: &mut Output, statement: &str) -> io::Result<bool> {
    for _ in 0..TRIES {
        let Some(p) = ask_password(input, out)? else { return Ok(false) };
        if password::fits(statement, &p) {
            return Ok(true);
        }
        std::thread::sleep(PENALTY);
    }
    Ok(false)
}

fn client(s: TcpStream, host: Arc<Host>) -> io::Result<()> {
    let from = s.peer_addr()?.ip().to_canonical();
    let conf = host.core_config();
    let set = Settings::read(&conf);
    if !set.admits(from, &conf) {
        info!("telnet: {from} is refused by the access list");
        return Ok(());
    }
    drop(conf);
    s.set_nodelay(true)?;
    s.set_write_timeout(Some(STUCK))?;
    s.set_read_timeout(Some(LOGIN))?;
    let mut out = Output(BufWriter::with_capacity(1 << 14, s.try_clone()?));
    out.0.write_all(&HELLO)?;
    let input = RefCell::new(Input { s: BufReader::new(s.try_clone()?), height: None, cr: false });
    if set.login {
        let Some(p) = &set.password else {
            // The other side has something to say too; without reading it, closing would lose this.
            out.write_all(b"Vty password is not set.\n")?;
            out.flush()?;
            s.shutdown(std::net::Shutdown::Write)?;
            s.set_read_timeout(Some(Duration::from_secs(1)))?;
            while input.borrow_mut().raw()?.is_some() {}
            return Ok(());
        };
        out.write_all(set.banner.as_bytes())?;
        out.write_all(b"\nUser Access Verification\n\n")?;
        if !authenticate(&input, &mut out, p)? {
            warn!("telnet: {from} did not know the password");
            out.write_all(b"% Bad passwords, too many failures!\n")?;
            return out.flush();
        }
    } else {
        out.write_all(set.banner.as_bytes())?;
    }
    info!("telnet: {from} logged in");
    s.set_read_timeout(set.timeout)?;
    let r = converse(&input, &mut out, host);
    if r.as_ref().is_err_and(|e| matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut)) {
        out.write_all(b"\nVty connection is timed out.\n")?;
        out.flush()?;
    }
    info!("telnet: {from} left");
    r
}

fn converse(input: &RefCell<Input>, out: &mut Output, host: Arc<Host>) -> io::Result<()> {
    let session = RefCell::new(Session::new(host.clone()));
    session.borrow_mut().level = Level::View;
    let mut length: Option<usize> = None;
    let mut editor = Editor::default();
    while !session.borrow().closed {
        let prompt = session.borrow().prompt();
        let line = editor.read(&prompt, &mut || input.borrow_mut().byte(), out, &mut |b| Ok(session.borrow_mut().complete(b)))?;
        let Some(line) = line else { break };
        let set = Settings::read(&host.core_config());
        let mut session = session.borrow_mut();
        match session.resolved(&line).split(' ').collect::<Vec<_>>()[..] {
            ["enable"] if session.level == Level::View => {
                if set.enable.is_none_or(|p| authenticate(input, out, &p).unwrap_or(false)) {
                    session.level = Level::Enabled;
                } else {
                    out.write_all(b"% Bad enable passwords, too many failures!\n")?;
                }
                continue;
            }
            ["disable"] => {
                session.level = Level::View;
                continue;
            }
            ["terminal", "length", n] => {
                length = n.parse().ok();
                continue;
            }
            ["terminal", "no", "length"] => {
                length = None;
                continue;
            }
            _ => {}
        }
        // Somebody who sends the next line already is a script or does not want to wait.
        let typed = input.borrow().waiting();
        let height = length.or(set.length).or(input.borrow().height).filter(|_| !typed).unwrap_or(0);
        let mut p = Pager { out, input, height, left: height.saturating_sub(1), quit: false };
        let r = session.execute(&line, &mut p);
        let quit = p.quit;
        if !quit {
            r?;
        }
        out.flush()?;
    }
    out.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings() {
        let c = "password a\nenable password b c\nservice terminal-length 7\nno banner motd\naccess-list L permit 10.0.0.0/8\nline vty\n exec-timeout 1 5\n access-class L\nexit\n";
        let s = Settings::read(c);
        assert_eq!((s.password.as_deref(), s.enable.as_deref(), s.login, s.length, &*s.banner), (Some("password a"), Some("enable password b c"), true, Some(7), ""));
        assert_eq!(s.timeout, Some(Duration::from_secs(65)));
        let a = |x: &str| s.admits(x.parse().unwrap(), c);
        assert!(a("10.1.1.1") && !a("11.1.1.1") && a("::1"));
        assert_eq!(Settings::read("line vty\n exec-timeout 0 0\n no login\n").timeout, None);
        assert!(ports("1,x").is_err());
    }
}
