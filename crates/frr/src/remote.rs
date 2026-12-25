//! How the management process talks to a module in another process.
//!
//! The module's process connects and says who it is. After that, every request
//! gets a socket of its own, which is sent over the connection, so that a slow
//! reader of one answer holds nothing else up. The end of the connection is the
//! end of the process. Both sides are always the same executable.

use crate::host::lock;
use module_api::rib_api::wire;
use module_api::log::Level;
use module_api::*;
use rustix::io::retry_on_intr;
use rustix::net::{recvmsg, sendmsg, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, SendAncillaryBuffer, SendAncillaryMessage, SendFlags};
use std::io::{self, BufReader, IoSlice, IoSliceMut, Read, Write};
use std::mem::MaybeUninit;
use std::os::fd::AsFd;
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
    /// The module has all its configuration; with a byte that is 1, so have the others.
    Ready,
    /// End the process, to be started again.
    Restart,
    /// Log messages as they come, up to a level, until the other side hangs up; perhaps
    /// first those that there have been.
    Monitor,
}

impl Op {
    fn from(b: u8) -> Option<Op> {
        use Op::*;
        [Configure, Config, Command, Log, Snmp, Recent, Ready, Restart, Monitor].into_iter().find(|o| *o as u8 == b)
    }
}

// ---- encoding ----

/// Statements for [`wire`]: the path of each, if it is not that of the one before, and
/// the text.
pub fn pack(lines: &[ConfigLine]) -> Vec<(Option<Vec<&str>>, &str)> {
    let mut last: Option<&ConfigLine> = None;
    let mut all = vec![];
    for l in lines {
        let same = last.replace(l).is_some_and(|o| Arc::ptr_eq(&o.path, &l.path) || o.path == l.path);
        all.push(((!same).then(|| l.path.iter().map(|p| &*p.1).collect()), &*l.line));
    }
    all
}

pub type Packed = Vec<(Option<Vec<String>>, String)>;

pub fn unpack(v: Packed) -> Option<Vec<ConfigLine>> {
    let mut path: Arc<[_]> = [].into();
    let mut one = |(new, line): (Option<Vec<String>>, String)| {
        if let Some(n) = new {
            path = config::path(n.iter().map(String::as_str))?;
        }
        Some(ConfigLine { path: path.clone(), line: line.into() })
    };
    v.into_iter().map(&mut one).collect()
}

// ---- passing sockets ----

fn send_fd(s: &UnixStream, fd: &impl AsFd) -> io::Result<()> {
    let fds = [fd.as_fd()];
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut c = SendAncillaryBuffer::new(&mut space);
    c.push(SendAncillaryMessage::ScmRights(&fds));
    retry_on_intr(|| sendmsg(s, &[IoSlice::new(&[0])], &mut c, SendFlags::NOSIGNAL))?;
    Ok(())
}

/// The next request. `None` at the end of the connection.
pub fn recv_fd(s: &UnixStream) -> io::Result<Option<UnixStream>> {
    let mut byte = [0];
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut c = RecvAncillaryBuffer::new(&mut space);
    let r = retry_on_intr(|| recvmsg(s, &mut [IoSliceMut::new(&mut byte)], &mut c, RecvFlags::CMSG_CLOEXEC))?;
    if r.bytes == 0 {
        return Ok(None);
    }
    let fd = c.drain().find_map(|m| if let RecvAncillaryMessage::ScmRights(mut f) = m { f.next() } else { None });
    fd.map(|f| Some(f.into())).ok_or(io::ErrorKind::InvalidData.into())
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

    /// What is said after the return arrives, unless the process is so busy that it does not
    /// answer in a second.
    pub fn monitor(&self, l: Level, all: bool) -> io::Result<UnixStream> {
        let mut s = self.request(Op::Monitor, &[l as u8, all as u8])?;
        s.set_read_timeout(Some(Duration::from_secs(1)))?;
        // If the dot comes later, it is in front of the first message.
        let _ = s.read_exact(&mut [0]);
        s.set_read_timeout(None)?;
        Ok(s)
    }

    /// `None` if the process died.
    pub fn config(&self) -> Option<String> {
        String::from_utf8(self.ask(Op::Config, &[])?).ok()
    }

    pub fn configure_all(&self, lines: &[ConfigLine]) -> Option<(Vec<Result<(), CmdError>>, String)> {
        let mut b = vec![];
        wire::put(&pack(lines), &mut b);
        wire::get(&self.ask(Op::Configure, &b)?)
    }
}

impl Instance for Remote {
    fn configure(&self, lines: &[ConfigLine]) -> Vec<Result<(), CmdError>> {
        self.configure_all(lines).map_or(vec![Err(CmdError::Unknown); lines.len()], |r| r.0)
    }

    fn loaded(&self, all: bool) {
        let _ = self.ask(Op::Ready, &[all as u8]);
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
                return wire::get(&b).unwrap_or_else(|| Err(died(io::ErrorKind::UnexpectedEof.into())));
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
                crate::guard::kill(self.pid, sys::signal::Kind::SIGKILL);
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
        wire::put(&pack(&l), &mut b);
        assert_eq!(unpack(wire::get(&b).unwrap()).unwrap(), l);
        assert!(wire::get::<Packed>(&b[..b.len() - 1]).is_none());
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
