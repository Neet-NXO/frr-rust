//! How the management process talks to a module in another process.
//!
//! The module's process connects and says who it is. After that, every request
//! gets a socket of its own, which is sent over the connection, so that a slow
//! reader of one answer holds nothing else up. The end of the connection is the
//! end of the process.
//!
//! During an upgrade the two are of different versions, in either direction. So what is said
//! here can only be extended: requests keep their numbers and the form of what follows them,
//! and one that is not known is not answered.

use crate::lock;
use module_api::rib_api::wire;
use module_api::log::Level;
use module_api::*;
use rustix::io::retry_on_intr;
use rustix::net::{recvmsg, sendmsg, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, SendAncillaryBuffer, SendAncillaryMessage, SendFlags};
use std::io::{self, BufRead, BufReader, IoSlice, IoSliceMut, Read, Write};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::channel;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// How long a process may take to stop before it is killed.
const STOP: Duration = Duration::from_secs(8);
/// How long it may take until a new process works in the place of an old one. More than each
/// of them waits for the other, see [`Module::handover_limit`].
const REPLACE: Duration = Duration::from_secs(150);
/// How long to wait for what one of them has to say, once the other one has said that it has
/// not worked.
const LAST_WORD: Duration = Duration::from_millis(500);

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
    /// With a socket to the successor: give it everything, see `module_api::handover`. What
    /// follows is the format that the successor reads.
    Export,
    /// With a socket to the process whose place this one takes.
    Adopt,
}

impl Op {
    fn from(b: u8) -> Option<Op> {
        use Op::*;
        [Configure, Config, Command, Log, Snmp, Recent, Ready, Restart, Monitor, Export, Adopt].into_iter().find(|o| *o as u8 == b)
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

fn send_fds(s: &UnixStream, fds: &[BorrowedFd<'_>]) -> io::Result<()> {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(2))];
    let mut c = SendAncillaryBuffer::new(&mut space);
    c.push(SendAncillaryMessage::ScmRights(fds));
    retry_on_intr(|| sendmsg(s, &[IoSlice::new(&[0])], &mut c, SendFlags::NOSIGNAL))?;
    Ok(())
}

/// The next request, perhaps with another socket. `None` at the end of the connection.
pub fn next_request(s: &UnixStream) -> io::Result<Option<(UnixStream, Option<UnixStream>)>> {
    let mut byte = [0];
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(2))];
    let mut c = RecvAncillaryBuffer::new(&mut space);
    let r = retry_on_intr(|| recvmsg(s, &mut [IoSliceMut::new(&mut byte)], &mut c, RecvFlags::CMSG_CLOEXEC))?;
    if r.bytes == 0 {
        return Ok(None);
    }
    let mut fds = c.drain().filter_map(|m| if let RecvAncillaryMessage::ScmRights(f) = m { Some(f) } else { None }).flatten();
    let one = fds.next().ok_or(io::ErrorKind::InvalidData)?;
    Ok(Some((one.into(), fds.next().map(UnixStream::from))))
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
    /// It is to take the place of another process of the module.
    pub takes_over: bool,
    /// See [`Module::handover_format`].
    pub format: u32,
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
        let [name, pid, ready, ref more @ ..] = w[..] else { return Err(io::ErrorKind::InvalidData.into()) };
        let format = more.iter().find_map(|w| w.strip_prefix("format=")?.parse().ok()).unwrap_or(0);
        Ok(Conn { name: name.into(), pid: pid.parse().map_err(|_| io::ErrorKind::InvalidData)?, ready: ready == "1", takes_over: more.contains(&"successor"), format, s })
    }

    /// Words that the other side does not know are not looked at.
    pub fn hello(s: &mut UnixStream, name: &str, ready: bool, takes_over: bool, format: u32) -> io::Result<()> {
        let more = if takes_over { " successor" } else { "" };
        s.write_all(format!("{name} {} {} format={format}{more}\n", std::process::id(), ready as u8).as_bytes())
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
    /// See [`Module::handover_format`].
    pub format: u32,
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
        Ok(Remote { s: c.s, sending: Mutex::default(), pid: c.pid, format: c.format, ended })
    }

    pub fn has_ended(&self) -> bool {
        self.ended.load(Ordering::Acquire)
    }

    /// The same after something has not been answered: everybody sees the end a moment later.
    pub fn ends(&self) -> bool {
        let end = Instant::now() + Duration::from_secs(1);
        while !self.has_ended() && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(1));
        }
        self.has_ended()
    }

    fn request(&self, op: Op, body: &[u8], more: Option<&UnixStream>) -> io::Result<UnixStream> {
        let (mut mine, theirs) = UnixStream::pair()?;
        {
            let fds: Vec<_> = [&theirs].into_iter().chain(more).map(|s| s.as_fd()).collect();
            let _g = lock(&self.sending);
            send_fds(&self.s, &fds)?;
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
        self.request(op, body, None).ok()?.read_to_end(&mut v).ok()?;
        // Complete answers end like this.
        (v.pop() == Some(b'.')).then_some(v)
    }

    /// What is said after the return arrives, unless the process is so busy that it does not
    /// answer in a second.
    pub fn monitor(&self, l: Level, all: bool) -> io::Result<UnixStream> {
        let mut s = self.request(Op::Monitor, &[l as u8, all as u8], None)?;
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

/// Before the reason if the old process has said at once that it cannot hand anything over now.
pub(crate) const REFUSES: char = '?';

/// The successor could not take over.
pub struct NotReplaced {
    pub why: String,
    pub old: Old,
}

/// What has become of the old process.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Old {
    /// It works as if nothing had happened.
    GoesOn,
    /// The same, because it cannot hand its work over at the moment, such as soon after a crash.
    Refuses,
    /// It has given everything away, and has ended.
    HandedOver,
    /// By itself, before that.
    Died,
}

impl From<String> for NotReplaced {
    fn from(why: String) -> NotReplaced {
        NotReplaced { why, old: Old::GoesOn }
    }
}

/// Let `new` take the place of `old`, whose process then ends with [`crate::run::REPLACED`].
/// Returns when the new one works.
pub fn replace(old: &Remote, new: &Remote) -> Result<(), NotReplaced> {
    let failed = |e: io::Error| NotReplaced::from(e.to_string());
    let (a, b) = UnixStream::pair().map_err(failed)?;
    // First the one that has to wait.
    let to_new = new.request(Op::Adopt, &[], Some(&b)).map_err(failed)?;
    drop(b);
    let to_old = old.request(Op::Export, &new.format.min(old.format).to_le_bytes(), Some(&a)).map_err(failed)?;
    drop(a);
    // Either says a dot, or why not. Nothing if it has died.
    let (tx, rx) = channel();
    for (is_new, mut s) in [(true, to_new), (false, to_old)] {
        let tx = tx.clone();
        std::thread::Builder::new().name("replace".into()).spawn(move || {
            let mut t = String::new();
            let _ = s.set_read_timeout(Some(REPLACE));
            if s.read_to_string(&mut t).is_err() {
                t = "it does not answer".into();
            }
            let _ = tx.send((is_new, t));
        }).map_err(failed)?;
    }
    drop(tx);
    let (mut from_new, mut from_old) = (None, None);
    let mut wait = REPLACE + LAST_WORD;
    while let Ok((is_new, t)) = rx.recv_timeout(wait) {
        if is_new && t == "." {
            return Ok(());
        }
        // The other one follows, unless it is the reason. If the old one has ended as it should,
        // the new one has still to begin.
        if is_new || t != "." {
            wait = LAST_WORD;
        }
        *(if is_new { &mut from_new } else { &mut from_old }) = Some(t);
    }
    let old = match from_old.as_deref() {
        Some(".") => Old::HandedOver,
        // The new one has been told why. It has another reason if it has failed itself.
        Some(t) if t.strip_prefix(REFUSES).is_some_and(|why| from_new.as_deref().is_some_and(|n| n.contains(why))) => Old::Refuses,
        // It says nothing either if it hangs, or cannot take the socket.
        _ if old.ends() => Old::Died,
        _ => Old::GoesOn,
    };
    // The new one knows best, but may have died without a word, or hang.
    let why = [from_new, from_old].into_iter().flatten().map(|t| t.trim_start_matches(REFUSES).to_string()).find(|t| !t.is_empty() && t != ".");
    Err(NotReplaced { why: why.unwrap_or_else(|| "the new process has ended".into()), old })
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
            self.ends();
            CmdError::from("the process died")
        };
        let mut s = BufReader::with_capacity(1 << 16, self.request(Op::Command, line.as_bytes(), None).map_err(died)?);
        loop {
            let mut n = [0; 4];
            s.read_exact(&mut n).map_err(died)?;
            let mut n = u32::from_le_bytes(n) as usize;
            if n == 0 {
                let mut b = vec![];
                s.read_to_end(&mut b)?;
                return wire::get(&b).unwrap_or_else(|| Err(died(io::ErrorKind::UnexpectedEof.into())));
            }
            while n > 0 {
                let b = match s.fill_buf() {
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    b => b?,
                };
                if b.is_empty() {
                    return Err(died(io::ErrorKind::UnexpectedEof.into()));
                }
                let k = b.len().min(n);
                out.write_all(&b[..k])?;
                s.consume(k);
                n -= k;
            }
        }
    }

    /// Always for a restart; to shut down is up to the main process.
    fn stop(&self, _: Stop) {
        let end = Instant::now() + STOP;
        let _r = self.request(Op::Restart, &[], None);
        while !self.has_ended() {
            if Instant::now() > end {
                warn!("process {} does not stop; killing it", self.pid);
                // It has the connection open, so the number is still its own.
                crate::run::kill(self.pid, sys::signal::Kind::SIGKILL);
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

    /// The other end may be of another version. New requests get other numbers, and what is
    /// added to one that there is must not disturb who does not know it.
    #[test]
    fn same_as_in_the_last_release() {
        let hex = |v: &[u8]| v.iter().map(|b| format!("{b:02x}")).collect::<String>();
        let put = |v: &dyn Fn(&mut Vec<u8>)| {
            let mut b = vec![];
            v(&mut b);
            hex(&b)
        };
        use Op::*;
        let all = [Configure, Config, Command, Log, Snmp, Recent, Ready, Restart, Monitor, Export, Adopt];
        assert_eq!(all.map(|o| o as u8), [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]);
        let (a, mut b) = UnixStream::pair().unwrap();
        Conn::hello(&mut b, "bgp", false, true, 3).unwrap();
        b.write_all(b"bfd 7 1 format=0 something=new\nospf 8 0 x\n").unwrap();
        let mut c = Conn::accept(a.try_clone().unwrap()).unwrap();
        assert_eq!((c.name.as_str(), c.pid, c.ready, c.takes_over, c.format), ("bgp", std::process::id() as i32, false, true, 3));
        c = Conn::accept(a.try_clone().unwrap()).unwrap();
        assert_eq!((c.name.as_str(), c.pid, c.ready, c.takes_over, c.format), ("bfd", 7, true, false, 0));
        assert!(Conn::accept(a).is_ok_and(|c| c.pid == 8 && !c.takes_over && c.format == 0));

        let l = config::parse("hostname a\nrouter bgp 1\n no neighbor 1.1.1.1\n");
        assert_eq!(put(&|b| wire::put(&pack(&l), b)), "0301000a686f73746e616d652061000c726f7574657220626770203101010c726f75746572206267702031136e6f206e65696768626f7220312e312e312e31");
        let r = vec![Ok(()), Err(CmdError::Unknown), Err(CmdError::Failed("a".into())), Err(CmdError::Absent("b".into()))];
        assert_eq!(put(&|b| wire::put(&(&r, "c"), b)), "0400010001010161010201620163");
        assert_eq!(put(&|b| wire::put(&vec!["a".to_string()], b)), "010161");
        assert_eq!(Level::ALL.map(|l| l as u8), [0, 1, 2, 3]);
    }

    /// A process that answers nothing can be alive, which makes a difference for an upgrade.
    #[test]
    fn who_is_dead() {
        let process = |says: &'static str, ends: bool| {
            let (a, b) = UnixStream::pair().unwrap();
            std::thread::spawn(move || {
                let (mut s, _) = next_request(&b).unwrap().unwrap();
                read_request(&mut s).unwrap();
                let _ = s.write_all(says.as_bytes());
                drop(s);
                if !ends {
                    std::thread::sleep(Duration::from_secs(10));
                }
            });
            Remote::new(Conn { name: "x".into(), pid: 1, ready: true, takes_over: false, format: 1, s: a }, |_| {}).unwrap()
        };
        for (old, new, what) in [
            (("", false), ("", true), Old::GoesOn),
            (("its successor has failed", false), ("", true), Old::GoesOn),
            (("", true), ("", false), Old::Died),
            ((".", true), ("no", true), Old::HandedOver),
        ] {
            let r = replace(&process(old.0, old.1), &process(new.0, new.1));
            assert!(r.is_err_and(|e| e.old == what), "{old:?} {new:?}");
        }
        assert!(replace(&process(".", true), &process(".", false)).is_ok());
    }

    #[test]
    fn sockets_can_be_sent() {
        let (a, b) = UnixStream::pair().unwrap();
        let (mut x, y) = UnixStream::pair().unwrap();
        send_fds(&a, &[y.as_fd()]).unwrap();
        send_fds(&a, &[a.as_fd(), y.as_fd()]).unwrap();
        drop((a, y));
        let (mut one, none) = next_request(&b).unwrap().unwrap();
        assert!(none.is_none());
        one.write_all(b"h").unwrap();
        next_request(&b).unwrap().unwrap().1.unwrap().write_all(b"i").unwrap();
        let mut t = String::new();
        drop(one);
        x.read_to_string(&mut t).unwrap();
        assert_eq!(t, "hi");
        assert!(next_request(&b).unwrap().is_none());
    }
}
