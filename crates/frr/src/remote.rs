//! How the management process talks to a module in another process.
//!
//! The module's process connects and says who it is. After that, every request
//! gets a socket of its own, which is sent over the connection, so that a slow
//! reader of one answer holds nothing else up. The end of the connection is the
//! end of the process. Both sides are always the same executable.

use crate::host::lock;
use module_api::*;
use std::io::{self, BufReader, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// How long a process may take to stop before it is killed.
const STOP: Duration = Duration::from_secs(8);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Op {
    Configure = 1,
    Config,
    Command,
    /// Where to log to.
    Log,
    /// Where the SNMP agent is; empty for none.
    Snmp,
    /// The latest log messages.
    Recent,
    /// The module has all its configuration.
    Ready,
    /// End the process, to be started again.
    Restart,
}

impl Op {
    fn from(b: u8) -> Option<Op> {
        use Op::*;
        [Configure, Config, Command, Log, Snmp, Recent, Ready, Restart].into_iter().find(|o| *o as u8 == b)
    }
}

// ---- encoding ----

pub fn put(b: &mut Vec<u8>, s: &str) {
    b.extend((s.len() as u32).to_le_bytes());
    b.extend(s.as_bytes());
}

pub struct Parser<'a>(pub &'a [u8]);
impl<'a> Parser<'a> {
    pub fn u8(&mut self) -> Option<u8> {
        let (a, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(*a)
    }
    pub fn str(&mut self) -> Option<&'a str> {
        let (n, rest) = self.0.split_first_chunk::<4>()?;
        let (s, rest) = rest.split_at_checked(u32::from_le_bytes(*n) as usize)?;
        self.0 = rest;
        std::str::from_utf8(s).ok()
    }
}

pub fn encode_lines(b: &mut Vec<u8>, lines: &[ConfigLine]) {
    let mut last: Option<&ConfigLine> = None;
    for l in lines {
        if last.is_some_and(|o| Arc::ptr_eq(&o.path, &l.path) || o.path == l.path) {
            b.push(u8::MAX);
        } else {
            b.push(l.path.len() as u8);
            l.path.iter().for_each(|p| put(b, &p.1));
        }
        put(b, &l.line);
        last = Some(l);
    }
}

pub fn decode_lines(mut p: Parser) -> Option<Vec<ConfigLine>> {
    let mut v = vec![];
    let mut path: Arc<[_]> = [].into();
    while !p.0.is_empty() {
        match p.u8()? {
            u8::MAX => {}
            n => {
                let open: Vec<&str> = (0..n).map(|_| p.str()).collect::<Option<_>>()?;
                path = config::path(open)?;
            }
        }
        v.push(ConfigLine { path: path.clone(), line: p.str()?.into() });
    }
    Some(v)
}

pub fn put_result(b: &mut Vec<u8>, r: &Result<(), CmdError>) {
    match r {
        Ok(()) => b.push(0),
        Err(CmdError::Unknown) => b.push(1),
        Err(CmdError::Failed(e)) => {
            b.push(2);
            put(b, e);
        }
    }
}

fn get_result(p: &mut Parser) -> Option<Result<(), CmdError>> {
    Some(match p.u8()? {
        0 => Ok(()),
        1 => Err(CmdError::Unknown),
        _ => Err(CmdError::Failed(p.str()?.into())),
    })
}

// ---- passing sockets ----

#[repr(align(8))]
struct Control([u8; 64]);

fn message(iov: &mut libc::iovec, c: &mut Control) -> libc::msghdr {
    let mut m: libc::msghdr = unsafe { std::mem::zeroed() };
    m.msg_iov = iov;
    m.msg_iovlen = 1;
    m.msg_control = c.0.as_mut_ptr().cast();
    m.msg_controllen = unsafe { libc::CMSG_SPACE(4) } as _;
    m
}

fn send_fd(s: &UnixStream, fd: &impl AsRawFd) -> io::Result<()> {
    let mut byte = 0u8;
    let mut iov = libc::iovec { iov_base: (&raw mut byte).cast(), iov_len: 1 };
    let mut c = Control([0; 64]);
    let m = message(&mut iov, &mut c);
    // SAFETY: the control buffer is aligned and has room for one header and one descriptor.
    unsafe {
        let h = libc::CMSG_FIRSTHDR(&m);
        (*h).cmsg_level = libc::SOL_SOCKET;
        (*h).cmsg_type = libc::SCM_RIGHTS;
        (*h).cmsg_len = libc::CMSG_LEN(4) as _;
        libc::CMSG_DATA(h).cast::<i32>().write_unaligned(fd.as_raw_fd());
        loop {
            if libc::sendmsg(s.as_raw_fd(), &m, libc::MSG_NOSIGNAL) == 1 {
                return Ok(());
            }
            let e = io::Error::last_os_error();
            if e.kind() != io::ErrorKind::Interrupted {
                return Err(e);
            }
        }
    }
}

/// The next request. `None` at the end of the connection.
pub fn recv_fd(s: &UnixStream) -> io::Result<Option<UnixStream>> {
    let mut byte = 0u8;
    let mut iov = libc::iovec { iov_base: (&raw mut byte).cast(), iov_len: 1 };
    let mut c = Control([0; 64]);
    let mut m = message(&mut iov, &mut c);
    // SAFETY: as above; the kernel wrote a valid descriptor that nobody else owns.
    unsafe {
        loop {
            match libc::recvmsg(s.as_raw_fd(), &mut m, libc::MSG_CMSG_CLOEXEC) {
                0 => return Ok(None),
                n if n > 0 => break,
                _ => {
                    let e = io::Error::last_os_error();
                    if e.kind() != io::ErrorKind::Interrupted {
                        return Err(e);
                    }
                }
            }
        }
        let h = libc::CMSG_FIRSTHDR(&m);
        if h.is_null() || (*h).cmsg_type != libc::SCM_RIGHTS {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(Some(UnixStream::from(OwnedFd::from_raw_fd(libc::CMSG_DATA(h).cast::<i32>().read_unaligned()))))
    }
}

/// The other side of a request.
pub fn read_request(s: &mut UnixStream) -> io::Result<(Op, Vec<u8>)> {
    let mut b = vec![];
    s.read_to_end(&mut b)?;
    let op = b.first().and_then(|o| Op::from(*o)).ok_or(io::ErrorKind::InvalidData)?;
    b.remove(0);
    Ok((op, b))
}

/// Output of a command: pieces with their length, then 0 and the result.
pub struct Pieces<'a>(pub &'a mut UnixStream);
impl Write for Pieces<'_> {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        if !b.is_empty() {
            let n = b.len().min(1 << 20);
            self.0.write_all(&(n as u32).to_le_bytes())?;
            self.0.write_all(&b[..n])?;
            return Ok(n);
        }
        Ok(0)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

// ---- the management side ----

/// A process that has just connected.
pub struct Conn {
    pub name: String,
    pub pid: i32,
    /// It has its configuration already; it is the management that is new.
    pub ready: bool,
    s: UnixStream,
}

impl Conn {
    pub fn accept(s: UnixStream) -> io::Result<Conn> {
        // Byte by byte: what follows is not for us.
        let mut line = vec![];
        let mut one = [0];
        s.set_read_timeout(Some(Duration::from_secs(5)))?;
        while line.len() < 200 {
            (&s).read_exact(&mut one)?;
            if one[0] == b'\n' {
                break;
            }
            line.push(one[0]);
        }
        s.set_read_timeout(None)?;
        let t = String::from_utf8_lossy(&line);
        let w: Vec<&str> = t.split(' ').collect();
        let [name, pid, ready] = w[..] else { return Err(io::ErrorKind::InvalidData.into()) };
        Ok(Conn { name: name.into(), pid: pid.parse().map_err(|_| io::ErrorKind::InvalidData)?, ready: ready == "1", s })
    }

    pub fn hello(s: &mut UnixStream, name: &str, ready: bool) -> io::Result<()> {
        s.write_all(format!("{name} {} {}\n", std::process::id(), ready as u8).as_bytes())
    }
}

/// How a process ended.
pub enum End {
    Failed(String),
    /// It wants to be started again, for example because the RIB was.
    Restart(String),
}

/// An instance in another process.
pub struct Remote {
    s: UnixStream,
    sending: Mutex<()>,
    pub pid: i32,
    ended: Arc<AtomicBool>,
}

impl Remote {
    /// `end` is called once, when the process has ended.
    pub fn new(c: Conn, end: impl FnOnce(End) + Send + 'static) -> io::Result<Remote> {
        let ended = Arc::new(AtomicBool::new(false));
        let (r, e) = (c.s.try_clone()?, ended.clone());
        std::thread::Builder::new().name(format!("{}-watch", c.name)).spawn(move || {
            let mut t = String::new();
            let _ = BufReader::new(r).read_to_string(&mut t);
            e.store(true, Ordering::Release);
            let line = t.lines().next().unwrap_or("");
            end(match line.split_at_checked(1) {
                Some(("R", why)) => End::Restart(why.into()),
                Some((_, why)) => End::Failed(why.into()),
                None => End::Failed("the process died".into()),
            });
        })?;
        Ok(Remote { s: c.s, sending: Mutex::default(), pid: c.pid, ended })
    }

    pub fn has_ended(&self) -> bool {
        self.ended.load(Ordering::Acquire)
    }

    fn request(&self, op: Op, body: &[u8]) -> io::Result<UnixStream> {
        let (mut mine, theirs) = UnixStream::pair()?;
        {
            let _g = lock(&self.sending);
            send_fd(&self.s, &theirs)?;
        }
        drop(theirs);
        mine.write_all(&[op as u8])?;
        mine.write_all(body)?;
        mine.shutdown(std::net::Shutdown::Write)?;
        Ok(mine)
    }

    /// The whole answer; `None` if the process died over it.
    pub fn ask(&self, op: Op, body: &[u8]) -> Option<Vec<u8>> {
        let mut v = vec![];
        self.request(op, body).ok()?.read_to_end(&mut v).ok()?;
        // Complete answers end like this.
        (v.pop() == Some(b'.')).then_some(v)
    }

    /// `None` if the process died.
    pub fn config(&self) -> Option<String> {
        String::from_utf8(self.ask(Op::Config, &[])?).ok()
    }

    pub fn configure_all(&self, lines: &[ConfigLine]) -> Option<(Vec<Result<(), CmdError>>, String)> {
        let mut b = vec![];
        encode_lines(&mut b, lines);
        let a = self.ask(Op::Configure, &b)?;
        let mut p = Parser(&a);
        let r = lines.iter().map(|_| get_result(&mut p)).collect::<Option<_>>()?;
        Some((r, p.str()?.into()))
    }
}

impl Instance for Remote {
    fn configure(&self, lines: &[ConfigLine]) -> Vec<Result<(), CmdError>> {
        self.configure_all(lines).map_or(vec![Err(CmdError::Unknown); lines.len()], |r| r.0)
    }

    fn running_config(&self) -> String {
        self.config().unwrap_or_default()
    }

    fn command(&self, line: &str, out: &mut dyn Write) -> Result<(), CmdError> {
        // Said only once everybody can see it, so that what follows finds it gone.
        let died = |_: io::Error| {
            let end = Instant::now() + Duration::from_secs(1);
            while !self.has_ended() && Instant::now() < end {
                std::thread::sleep(Duration::from_millis(1));
            }
            CmdError::from("the process died")
        };
        let mut s = BufReader::with_capacity(1 << 16, self.request(Op::Command, line.as_bytes()).map_err(died)?);
        loop {
            let mut n = [0; 4];
            s.read_exact(&mut n).map_err(died)?;
            let n = u32::from_le_bytes(n) as u64;
            if n == 0 {
                let mut b = vec![];
                s.read_to_end(&mut b)?;
                return get_result(&mut Parser(&b)).unwrap_or_else(|| Err(died(io::ErrorKind::UnexpectedEof.into())));
            }
            if io::copy(&mut (&mut s).take(n), out)? != n {
                return Err(died(io::ErrorKind::UnexpectedEof.into()));
            }
        }
    }

    /// Always for a restart; to shut down is up to the main process.
    fn stop(&self, _: Stop) {
        let end = Instant::now() + STOP;
        let _r = self.request(Op::Restart, &[]);
        while !self.has_ended() {
            if Instant::now() > end {
                warn!("process {} does not stop; killing it", self.pid);
                // It has the connection open, so the number is still its own.
                unsafe { libc::kill(self.pid, libc::SIGKILL) };
                return;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines() {
        let l = config::parse("hostname a\nrouter bgp 1\n neighbor 1.1.1.1 remote-as 2\n address-family ipv4 unicast\n  network 1.0.0.0/8\n exit\n x\nsegment-routing\n srv6\n  locators\n   locator L\n    prefix 2001:db8::/48\n");
        let mut b = vec![];
        encode_lines(&mut b, &l);
        assert_eq!(decode_lines(Parser(&b)).unwrap(), l);
        assert!(decode_lines(Parser(&b[..b.len() - 1])).is_none());
    }

    #[test]
    fn sockets_can_be_sent() {
        let (a, b) = UnixStream::pair().unwrap();
        let (mut x, y) = UnixStream::pair().unwrap();
        send_fd(&a, &y).unwrap();
        drop((a, y));
        recv_fd(&b).unwrap().unwrap().write_all(b"hi").unwrap();
        let mut t = String::new();
        x.read_to_string(&mut t).unwrap();
        assert_eq!(t, "hi");
        assert!(recv_fd(&b).unwrap().is_none());
    }
}
