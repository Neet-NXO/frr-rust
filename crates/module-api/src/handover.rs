//! Giving the work of an instance to a new process, so that nobody outside notices.
//!
//! An upgrade starts a second process of a module beside the first, its successor. It gets
//! the whole configuration, but as [`Context::takes_over`](crate::Context::takes_over) says
//! it opens no sockets of its protocol and sends nothing. Then, within one connection
//! between the two:
//!
//! 1. The old instance stops where it is and writes down all that its successor needs, with
//!    its sockets: [`Instance::export`](crate::Instance::export).
//! 2. The successor builds the same from it, still without sending anything:
//!    [`Instance::adopt`](crate::Instance::adopt).
//! 3. The old one stops what it has gone on with until then, such as keepalives:
//!    [`Instance::release`](crate::Instance::release). Its process ends without a goodbye.
//! 4. The successor goes on: [`Instance::go`](crate::Instance::go).
//!
//! If anything fails before the third step, the old one goes on instead:
//! [`Instance::resume`](crate::Instance::resume).
//!
//! From the first step to the fourth neighbours get nothing but what the old one goes on
//! with, and that is all the time there may be between the two:
//! [`Module::handover_limit`](crate::Module::handover_limit).
//!
//! What is written consists of records, each with its kind, a value and perhaps
//! descriptors. The two programs are of different versions. So values are encoded with the
//! names of their fields: one that is new needs `#[serde(default)]`, one that is not known
//! is skipped. The same holds for kinds of records: see [`Record::unknown`]. For large
//! things the formats of the protocols are better than structures of ours: they do not
//! change. What cannot be done like this needs a new
//! [`Module::handover_format`](crate::Module::handover_format).

use rustix::io::retry_on_intr;
use rustix::net::{recvmsg, sendmsg, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags, SendAncillaryBuffer, SendAncillaryMessage, SendFlags};
use serde::de::DeserializeOwned;
use serde::Serialize;
use std::collections::VecDeque;
use std::io::{self, IoSlice, IoSliceMut, Read, Write};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

/// Descriptors that one record can have.
pub const MAX_FDS: usize = 16;
const MAX_RECORD: usize = 1 << 30;
/// How much is sent at once.
const PIECE: usize = 1 << 18;
/// The last record, and the one that says that there will be no more.
const END: &str = "end";
const GIVEN_UP: &str = "given up";

/// Where the old instance writes to.
pub struct Out {
    to: To,
    buf: Vec<u8>,
    format: u32,
}

enum To {
    Socket(UnixStream),
    /// Another thread writes it.
    Thread(Sender<Piece>),
}

/// Bytes, and the descriptors that go with the first of them.
pub struct Piece(Vec<u8>, Vec<OwnedFd>);

/// Where the successor reads from.
pub struct In {
    /// `None` after [`In::take`].
    s: Option<UnixStream>,
    buf: Vec<u8>,
    at: usize,
    /// Behind what has been received into it.
    end: usize,
    fds: VecDeque<OwnedFd>,
    format: u32,
    /// Read already, but not yet given to anybody.
    ahead: Option<Record>,
    ended: bool,
}

pub struct Record {
    kind: String,
    data: Vec<u8>,
    /// Those that were given with it, in the same order.
    pub fds: Vec<OwnedFd>,
}

fn invalid(e: impl ToString) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e.to_string())
}

impl Out {
    /// `format`: what both can do of [`Module::handover_format`](crate::Module::handover_format).
    pub fn new(s: UnixStream, format: u32) -> io::Result<Out> {
        let mut o = Out { to: To::Socket(s), buf: vec![], format };
        o.put("format", &format)?;
        Ok(o)
    }

    /// One for a thread that must not wait until the successor has read what it writes, as
    /// it has something to do meanwhile. Another thread passes it on: [`Out::pass_on`].
    pub fn detached(&self) -> (Out, Receiver<Piece>) {
        let (tx, rx) = channel();
        (Out { to: To::Thread(tx), buf: vec![], format: self.format }, rx)
    }

    /// Write what comes from a [detached](Out::detached) one, until that is dropped.
    pub fn pass_on(&mut self, from: Receiver<Piece>) -> io::Result<()> {
        self.flush()?;
        for Piece(b, fds) in from {
            self.buf = b;
            self.send(&fds.iter().map(AsFd::as_fd).collect::<Vec<_>>())?;
        }
        Ok(())
    }

    /// The format to write.
    pub fn format(&self) -> u32 {
        self.format
    }

    pub fn put(&mut self, kind: &str, v: &impl Serialize) -> io::Result<()> {
        self.put_with(kind, v, &[])
    }

    /// With descriptors, at most [`MAX_FDS`]. The successor gets copies of them.
    pub fn put_with(&mut self, kind: &str, v: &impl Serialize, fds: &[BorrowedFd<'_>]) -> io::Result<()> {
        assert!(fds.len() <= MAX_FDS && kind.len() < 256, "a record of {kind} that is too large");
        if !fds.is_empty() {
            self.flush()?;
        }
        let at = self.buf.len();
        self.buf.extend([0; 4]);
        self.buf.extend([fds.len() as u8, kind.len() as u8]);
        self.buf.extend(kind.as_bytes());
        v.serialize(&mut rmp_serde::Serializer::new(&mut self.buf).with_struct_map()).map_err(invalid)?;
        let n = self.buf.len() - at - 4;
        self.buf[at..at + 4].copy_from_slice(&u32::try_from(n).ok().filter(|n| *n as usize <= MAX_RECORD).ok_or_else(|| invalid("too large"))?.to_le_bytes());
        if !fds.is_empty() || self.buf.len() >= PIECE {
            self.send(fds)?;
        }
        Ok(())
    }

    fn send(&mut self, fds: &[BorrowedFd<'_>]) -> io::Result<()> {
        match &mut self.to {
            To::Socket(s) if fds.is_empty() => s.write_all(&self.buf)?,
            To::Socket(s) => {
                // They go with the first byte.
                let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(MAX_FDS))];
                let mut c = SendAncillaryBuffer::new(&mut space);
                c.push(SendAncillaryMessage::ScmRights(fds));
                let n = retry_on_intr(|| sendmsg(&*s, &[IoSlice::new(&self.buf)], &mut c, SendFlags::NOSIGNAL))?;
                s.write_all(&self.buf[n..])?;
            }
            To::Thread(t) => {
                let fds = fds.iter().map(|f| f.try_clone_to_owned()).collect::<io::Result<_>>()?;
                t.send(Piece(std::mem::take(&mut self.buf), fds)).map_err(|_| io::ErrorKind::BrokenPipe)?;
            }
        }
        self.buf.clear();
        Ok(())
    }

    /// To be called at the end by whoever has got a [detached](Out::detached) one.
    pub fn flush(&mut self) -> io::Result<()> {
        if self.buf.is_empty() { Ok(()) } else { self.send(&[]) }
    }

    /// For the host: that was all.
    pub fn finish(mut self) -> io::Result<UnixStream> {
        self.put(END, &())?;
        self.flush()?;
        match self.to {
            To::Socket(s) => Ok(s),
            To::Thread(_) => Err(io::ErrorKind::Unsupported.into()),
        }
    }

    /// For the host: there will be no more, and why.
    pub fn give_up(mut self, why: &str) {
        let _ = self.put(GIVEN_UP, &why).and_then(|()| self.flush());
    }
}

impl In {
    pub fn new(s: UnixStream) -> io::Result<In> {
        let mut i = In { s: Some(s), buf: vec![], at: 0, end: 0, fds: VecDeque::new(), format: 0, ahead: None, ended: false };
        let r = i.next()?.ok_or(io::ErrorKind::UnexpectedEof)?;
        i.format = r.get()?;
        Ok(i)
    }

    /// The format that is written.
    pub fn format(&self) -> u32 {
        self.format
    }

    /// The next record. `None`: that was all. An error if the old one has given up.
    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> io::Result<Option<Record>> {
        match self.ahead.take() {
            Some(r) => Ok(Some(r)),
            None if self.ended => Ok(None),
            None => self.read(),
        }
    }

    /// Are there no more records?
    pub fn is_empty(&mut self) -> io::Result<bool> {
        if self.ahead.is_none() {
            self.ahead = self.next()?;
        }
        Ok(self.ahead.is_none())
    }

    /// All of it, to be read by another thread. To be put back in the end.
    pub fn take(&mut self) -> In {
        let nothing = In { s: None, buf: vec![], at: 0, end: 0, fds: VecDeque::new(), format: self.format, ahead: None, ended: true };
        std::mem::replace(self, nothing)
    }

    fn read(&mut self) -> io::Result<Option<Record>> {
        let head = self.bytes(6)?;
        let n = u32::from_le_bytes([head[0], head[1], head[2], head[3]]) as usize;
        let (fds, kind) = (head[4] as usize, head[5] as usize);
        let n = n.checked_sub(2 + kind).filter(|_| n <= MAX_RECORD).ok_or_else(|| invalid("not a record"))?;
        let kind = String::from_utf8(self.bytes(kind)?).map_err(invalid)?;
        let data = self.bytes(n)?;
        if self.fds.len() < fds {
            return Err(invalid(format!("{kind}: descriptors are missing")));
        }
        let r = Record { kind, data, fds: self.fds.drain(..fds).collect() };
        match r.kind.as_str() {
            END => {
                self.ended = true;
                Ok(None)
            }
            GIVEN_UP => Err(io::Error::other(r.get::<String>()?)),
            _ => Ok(Some(r)),
        }
    }

    fn bytes(&mut self, n: usize) -> io::Result<Vec<u8>> {
        let mut v = Vec::with_capacity(n);
        while v.len() < n {
            if self.at == self.end {
                self.fill()?;
            }
            let m = (n - v.len()).min(self.end - self.at);
            v.extend_from_slice(&self.buf[self.at..self.at + m]);
            self.at += m;
        }
        Ok(v)
    }

    /// Descriptors would be lost with anything but `recvmsg`.
    fn fill(&mut self) -> io::Result<()> {
        let s = self.s.as_ref().ok_or(io::ErrorKind::UnexpectedEof)?;
        (self.at, self.end) = (0, 0);
        if self.buf.is_empty() {
            self.buf = vec![0; PIECE];
        }
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(MAX_FDS))];
        let mut c = RecvAncillaryBuffer::new(&mut space);
        let r = retry_on_intr(|| recvmsg(s, &mut [IoSliceMut::new(&mut self.buf)], &mut c, RecvFlags::CMSG_CLOEXEC));
        let r = r?;
        let n = r.bytes;
        self.end = n;
        for m in c.drain() {
            if let RecvAncillaryMessage::ScmRights(f) = m {
                self.fds.extend(f);
            }
        }
        if r.flags.contains(ReturnFlags::CTRUNC) {
            return Err(invalid("descriptors have been lost"));
        }
        if n == 0 { Err(io::ErrorKind::UnexpectedEof.into()) } else { Ok(()) }
    }

    /// For the host: the connection, after the last record. It is an error if there are others
    /// that nobody has looked at.
    pub fn finish(mut self) -> io::Result<UnixStream> {
        while let Some(r) = self.next()? {
            r.unknown()?;
        }
        self.s.ok_or(io::ErrorKind::UnexpectedEof.into())
    }
}

impl Record {
    pub fn kind(&self) -> &str {
        &self.kind
    }
    pub fn get<T: DeserializeOwned>(&self) -> io::Result<T> {
        rmp_serde::from_slice(&self.data).map_err(|e| invalid(format!("{}: {e}", self.kind)))
    }
    /// For the only descriptor of a record.
    pub fn fd(&mut self) -> io::Result<OwnedFd> {
        self.fds.pop().ok_or_else(|| invalid(format!("{}: without a descriptor", self.kind)))
    }
    /// What to do with a kind that is not known: `Ok` if it begins with `?`, which says that
    /// one can do without. Otherwise the old instance has to go on.
    pub fn unknown(&self) -> io::Result<()> {
        if self.kind.starts_with('?') { Ok(()) } else { Err(invalid(format!("unknown record '{}'", self.kind))) }
    }
}

/// The two ends of a connection, for tests: what one instance exports another one adopts.
pub fn pair(format: u32) -> io::Result<(Out, impl FnOnce() -> io::Result<In>)> {
    let (a, b) = UnixStream::pair()?;
    Ok((Out::new(a, format)?, move || In::new(b)))
}

/// Read one byte in at most this time. `None`: the other side has gone.
pub fn answer(s: &mut UnixStream, wait: Duration) -> io::Result<Option<u8>> {
    s.set_read_timeout(Some(wait))?;
    let mut b = [0];
    // Unlike `read` this goes on after a debugger, or whatever else has stopped the process.
    match s.read_exact(&mut b) {
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Ok(None),
        r => r.map(|()| Some(b[0])),
    }
}

/// Points of time. [`Instant`] is the same clock in all processes, but does not say its value.
/// With `#[serde(with = "module_api::handover::time")]` it is written as the time since the
/// system started.
pub mod time {
    use super::*;
    use serde::{Deserialize, Deserializer, Serializer};

    /// A point of time in both forms: always the same one, so that nothing is lost by going from
    /// one to the other and back. The best of some, as others may run between the two questions.
    fn known() -> (Instant, Duration) {
        static KNOWN: OnceLock<(Instant, Duration)> = OnceLock::new();
        let ask = |_| {
            let i = Instant::now();
            let t = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
            (i.elapsed(), (i, Duration::new(t.tv_sec as u64, t.tv_nsec as u32)))
        };
        *KNOWN.get_or_init(|| (0..20).map(ask).min().expect("some").1)
    }
    pub fn to_duration(t: Instant) -> Duration {
        let (i, d) = known();
        if t > i { d + (t - i) } else { d.saturating_sub(i - t) }
    }
    pub fn from_duration(t: Duration) -> Instant {
        let (i, d) = known();
        if t > d { i.checked_add(t - d).unwrap_or(i) } else { i.checked_sub(d - t).unwrap_or(i) }
    }
    pub fn serialize<S: Serializer>(t: &Instant, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_u64(to_duration(*t).as_nanos() as u64)
    }
    pub fn deserialize<'a, D: Deserializer<'a>>(d: D) -> Result<Instant, D::Error> {
        Ok(from_duration(Duration::from_nanos(u64::deserialize(d)?)))
    }
}

/// The same for `Option<Instant>`: `#[serde(default, with = "module_api::handover::maybe_time")]`.
pub mod maybe_time {
    use super::*;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(t: &Option<Instant>, s: S) -> Result<S::Ok, S::Error> {
        t.map(|t| time::to_duration(t).as_nanos() as u64).serialize(s)
    }
    pub fn deserialize<'a, D: Deserializer<'a>>(d: D) -> Result<Option<Instant>, D::Error> {
        Ok(Option::<u64>::deserialize(d)?.map(|t| time::from_duration(Duration::from_nanos(t))))
    }
}

/// Byte strings, as such rather than as lists of numbers:
/// `#[serde(with = "module_api::handover::bytes")]` for `Vec<u8>`.
pub mod bytes {
    use serde::de::{SeqAccess, Visitor};
    use serde::{Deserializer, Serializer};

    pub fn serialize<S: Serializer>(b: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(b)
    }
    pub fn deserialize<'a, D: Deserializer<'a>>(d: D) -> Result<Vec<u8>, D::Error> {
        struct V;
        impl<'a> Visitor<'a> for V {
            type Value = Vec<u8>;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("bytes")
            }
            fn visit_bytes<E>(self, b: &[u8]) -> Result<Vec<u8>, E> {
                Ok(b.into())
            }
            fn visit_byte_buf<E>(self, b: Vec<u8>) -> Result<Vec<u8>, E> {
                Ok(b)
            }
            fn visit_seq<A: SeqAccess<'a>>(self, mut a: A) -> Result<Vec<u8>, A::Error> {
                let mut v = vec![];
                while let Some(b) = a.next_element()? {
                    v.push(b);
                }
                Ok(v)
            }
        }
        d.deserialize_byte_buf(V)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;
    use std::collections::BTreeMap;
    use std::net::IpAddr;

    #[derive(Serialize, Deserialize, PartialEq, Debug, Clone)]
    enum Kind {
        One,
        Two(u32, IpAddr),
        Three { a: Option<u128> },
    }
    #[derive(Serialize, Deserialize, PartialEq, Debug, Clone)]
    struct Old {
        gone: u8,
        name: String,
        kinds: Vec<Kind>,
        #[serde(with = "bytes")]
        raw: Vec<u8>,
        map: BTreeMap<IpAddr, (u8, bool)>,
        #[serde(with = "time")]
        at: Instant,
        #[serde(default, with = "maybe_time")]
        never: Option<Instant>,
        #[serde(default, with = "maybe_time")]
        soon: Option<Instant>,
    }
    #[derive(Deserialize)]
    struct New {
        #[serde(default)]
        fresh: Option<u32>,
        kinds: Vec<Kind>,
        name: String,
    }

    #[test]
    fn records() {
        let (mut out, input) = pair(3).unwrap();
        let at = Instant::now();
        let old = Old {
            gone: 1, name: "x".into(), raw: (0..=255).collect(), at, never: None, soon: Some(at + Duration::from_millis(1500)),
            kinds: vec![Kind::One, Kind::Two(1 << 31, "10.0.0.1".parse().unwrap()), Kind::Three { a: Some(u128::MAX) }],
            map: [("::1".parse().unwrap(), (1, true))].into(),
        };
        let (mut p, q) = UnixStream::pair().unwrap();
        let (o, fd) = (old.clone(), q.try_clone().unwrap());
        let big = vec![7u8; 3 << 20];
        let t = std::thread::spawn(move || {
            out.put("one", &o).unwrap();
            // More than fits in the kernel, with descriptors before and after.
            for n in 0..40u32 {
                out.put_with("fd", &n, &[fd.as_fd(), fd.as_fd()]).unwrap();
            }
            out.put_with("big", &big, &[fd.as_fd()]).unwrap();
            out.put("?later", &1).unwrap();
            out.put("later", &1).unwrap();
            out.finish().unwrap();
        });
        let mut i = input().unwrap();
        assert_eq!(i.format(), 3);
        let r = i.next().unwrap().unwrap();
        let v: Old = r.get().unwrap();
        assert_eq!((v.at, time::to_duration(v.at)), (at, time::to_duration(at)));
        assert_eq!(v, old);
        // Another version, which knows other fields.
        let v: New = r.get().unwrap();
        assert_eq!((v.name.as_str(), v.fresh, v.kinds.len()), ("x", None, 3));
        assert!(r.get::<u32>().is_err());
        for n in 0..40 {
            let r = i.next().unwrap().unwrap();
            assert_eq!((r.kind(), r.get::<u32>().unwrap(), r.fds.len()), ("fd", n, 2));
        }
        let mut r = i.next().unwrap().unwrap();
        assert_eq!(r.get::<Vec<u8>>().unwrap().len(), 3 << 20);
        UnixStream::from(r.fd().unwrap()).write_all(b"hi").unwrap();
        let mut b = [0; 2];
        p.read_exact(&mut b).unwrap();
        assert_eq!(&b, b"hi");
        assert!(r.fd().is_err());
        assert!(i.next().unwrap().unwrap().unknown().is_ok());
        assert!(i.next().unwrap().unwrap().unknown().is_err());
        assert!(i.next().unwrap().is_none());
        assert!(i.is_empty().unwrap());
        t.join().unwrap();
    }

    /// How records are written: the other process can be of any other version.
    #[test]
    fn same_as_in_the_last_release() {
        #[derive(Serialize)]
        struct Small {
            a: u32,
            b: Option<&'static str>,
            #[serde(with = "bytes")]
            c: Vec<u8>,
        }
        let (a, mut b) = UnixStream::pair().unwrap();
        let mut o = Out::new(a, 3).unwrap();
        o.put("one", &Small { a: 300, b: Some("x"), c: vec![1, 2] }).unwrap();
        o.finish().unwrap();
        let (c, mut d) = UnixStream::pair().unwrap();
        Out::new(c, 1).unwrap().give_up("no");
        let hex = |s: &mut UnixStream| {
            let mut v = vec![];
            s.read_to_end(&mut v).unwrap();
            v.iter().map(|b| format!("{b:02x}")).collect::<String>()
        };
        assert_eq!(hex(&mut b), "0900000000 06 666f726d6174 03 15000000 00 03 6f6e65 83 a161 cd012c a162 a178 a163 c4020102 06000000 00 03 656e64 c0".replace(' ', ""));
        assert_eq!(hex(&mut d), "0900000000 06 666f726d6174 01 0d000000 00 08 676976656e207570 a26e6f".replace(' ', ""));
    }

    #[test]
    fn threads() {
        let (mut out, input) = pair(2).unwrap();
        let (mut other, pieces) = out.detached();
        let (mut p, q) = UnixStream::pair().unwrap();
        assert_eq!(other.format(), 2);
        // Nobody reads yet.
        for n in 0..100u32 {
            other.put("big", &vec![n; 10_000]).unwrap();
        }
        other.put_with("fd", &(), &[q.as_fd()]).unwrap();
        other.put("last", &()).unwrap();
        other.flush().unwrap();
        drop((other, q));
        let t = std::thread::spawn(move || {
            out.pass_on(pieces).unwrap();
            out.finish().unwrap()
        });
        let mut i = input().unwrap();
        assert!(!i.is_empty().unwrap());
        let mut taken = i.take();
        assert!(i.next().unwrap().is_none());
        i = std::thread::spawn(move || {
            for n in 0..100 {
                assert_eq!(taken.next().unwrap().unwrap().get::<Vec<u32>>().unwrap(), vec![n; 10_000]);
            }
            UnixStream::from(taken.next().unwrap().unwrap().fd().unwrap()).write_all(b"x").unwrap();
            taken
        }).join().unwrap();
        p.read_exact(&mut [0]).unwrap();
        // One that is not known, and that one cannot do without.
        assert_eq!(i.finish().err().unwrap().to_string(), "unknown record 'last'");
        t.join().unwrap();
    }

    #[test]
    fn giving_up() {
        let (mut out, input) = pair(1).unwrap();
        out.put("one", &1).unwrap();
        out.give_up("no reason");
        let mut i = input().unwrap();
        assert_eq!(i.next().unwrap().unwrap().get::<u8>().unwrap(), 1);
        assert_eq!(i.next().err().unwrap().to_string(), "no reason");
        // The other process has died.
        let (out, input) = pair(1).unwrap();
        drop(out);
        assert!(input().is_err());
        let (a, mut b) = UnixStream::pair().unwrap();
        b.write_all(&[2, 0, 0, 0, 0, 200, 1, 1]).unwrap();
        drop(b);
        assert!(In::new(a).is_err());
    }
}
