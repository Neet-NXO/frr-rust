//! A compact binary encoding, and connections between our processes that use it.
//!
//! Everything read is checked: wrong data gives `None`, never a panic. Both ends
//! are the same program, so there is no versioning beyond what the services do
//! in their first message.

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown};
use std::os::fd::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;

use crate::Prefix;

/// What is left to decode.
pub struct Reader<'a>(pub &'a [u8]);

impl<'a> Reader<'a> {
    #[inline]
    pub fn bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        let (a, b) = self.0.split_at_checked(n)?;
        self.0 = b;
        Some(a)
    }
    #[inline]
    pub fn byte(&mut self) -> Option<u8> {
        let (a, b) = self.0.split_first()?;
        self.0 = b;
        Some(*a)
    }
}

pub trait Wire: Sized {
    fn put(&self, out: &mut Vec<u8>);
    fn get(r: &mut Reader) -> Option<Self>;
}

/// Seven bits per byte, the lowest first.
#[inline]
pub fn put_number(mut v: u64, out: &mut Vec<u8>) {
    while v >= 0x80 {
        out.push(v as u8 | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

#[inline]
pub fn get_number(r: &mut Reader) -> Option<u64> {
    let mut v = 0u64;
    for shift in (0..64).step_by(7) {
        let b = r.byte()?;
        v |= ((b & 0x7f) as u64) << shift;
        if b & 0x80 == 0 {
            return Some(v);
        }
    }
    None
}

macro_rules! numbers {
    ($($t:ty)*) => { $(impl Wire for $t {
        #[inline]
        fn put(&self, out: &mut Vec<u8>) {
            put_number(*self as u64, out)
        }
        #[inline]
        fn get(r: &mut Reader) -> Option<$t> {
            get_number(r)?.try_into().ok()
        }
    })* };
}
numbers! { u16 u32 u64 usize }

impl Wire for u8 {
    #[inline]
    fn put(&self, out: &mut Vec<u8>) {
        out.push(*self)
    }
    #[inline]
    fn get(r: &mut Reader) -> Option<u8> {
        r.byte()
    }
}

impl Wire for i32 {
    fn put(&self, out: &mut Vec<u8>) {
        out.extend(self.to_le_bytes())
    }
    fn get(r: &mut Reader) -> Option<i32> {
        r.bytes(4)?.try_into().ok().map(i32::from_le_bytes)
    }
}

impl Wire for bool {
    fn put(&self, out: &mut Vec<u8>) {
        out.push(*self as u8)
    }
    fn get(r: &mut Reader) -> Option<bool> {
        match r.byte()? {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        }
    }
}

impl Wire for String {
    fn put(&self, out: &mut Vec<u8>) {
        self.len().put(out);
        out.extend_from_slice(self.as_bytes());
    }
    fn get(r: &mut Reader) -> Option<String> {
        let n = usize::get(r)?;
        String::from_utf8(r.bytes(n)?.to_vec()).ok()
    }
}

impl<T: Wire> Wire for Option<T> {
    fn put(&self, out: &mut Vec<u8>) {
        self.is_some().put(out);
        if let Some(v) = self {
            v.put(out);
        }
    }
    fn get(r: &mut Reader) -> Option<Option<T>> {
        Some(if bool::get(r)? { Some(T::get(r)?) } else { None })
    }
}

impl<T: Wire> Wire for Vec<T> {
    fn put(&self, out: &mut Vec<u8>) {
        self.len().put(out);
        self.iter().for_each(|v| v.put(out));
    }
    fn get(r: &mut Reader) -> Option<Vec<T>> {
        let n = usize::get(r)?;
        // Each takes a byte at least, so do not reserve more for wrong data.
        let mut v = Vec::with_capacity(n.min(r.0.len()));
        for _ in 0..n {
            v.push(T::get(r)?);
        }
        Some(v)
    }
}

impl<A: Wire, B: Wire> Wire for (A, B) {
    fn put(&self, out: &mut Vec<u8>) {
        self.0.put(out);
        self.1.put(out);
    }
    fn get(r: &mut Reader) -> Option<(A, B)> {
        Some((A::get(r)?, B::get(r)?))
    }
}

/// MAC addresses and the like.
impl<const N: usize> Wire for [u8; N] {
    fn put(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self)
    }
    fn get(r: &mut Reader) -> Option<[u8; N]> {
        r.bytes(N)?.try_into().ok()
    }
}

impl Wire for Ipv4Addr {
    fn put(&self, out: &mut Vec<u8>) {
        self.octets().put(out)
    }
    fn get(r: &mut Reader) -> Option<Ipv4Addr> {
        <[u8; 4]>::get(r).map(Ipv4Addr::from)
    }
}

impl Wire for Ipv6Addr {
    fn put(&self, out: &mut Vec<u8>) {
        self.octets().put(out)
    }
    fn get(r: &mut Reader) -> Option<Ipv6Addr> {
        <[u8; 16]>::get(r).map(Ipv6Addr::from)
    }
}

impl Wire for IpAddr {
    fn put(&self, out: &mut Vec<u8>) {
        self.is_ipv6().put(out);
        match self {
            IpAddr::V4(a) => a.put(out),
            IpAddr::V6(a) => a.put(out),
        }
    }
    fn get(r: &mut Reader) -> Option<IpAddr> {
        Some(if bool::get(r)? { IpAddr::V6(Wire::get(r)?) } else { IpAddr::V4(Wire::get(r)?) })
    }
}

impl Wire for std::time::Duration {
    fn put(&self, out: &mut Vec<u8>) {
        (self.as_micros().min(u64::MAX as u128) as u64).put(out)
    }
    fn get(r: &mut Reader) -> Option<std::time::Duration> {
        u64::get(r).map(std::time::Duration::from_micros)
    }
}

/// The significant bytes of an address.
#[inline]
pub(crate) fn put_address(p: &Prefix, out: &mut Vec<u8>) {
    let n = p.len().div_ceil(8) as usize;
    match p.addr() {
        IpAddr::V4(a) => out.extend_from_slice(&a.octets()[..n]),
        IpAddr::V6(a) => out.extend_from_slice(&a.octets()[..n]),
    }
}

#[inline]
pub(crate) fn get_address(v6: bool, len: u8, r: &mut Reader) -> Option<Prefix> {
    if len > if v6 { 128 } else { 32 } {
        return None;
    }
    let b = r.bytes(len.div_ceil(8) as usize)?;
    if v6 {
        let mut a = [0; 16];
        a[..b.len()].copy_from_slice(b);
        Some(Prefix::v6(u128::from_be_bytes(a), len))
    } else {
        let mut a = [0; 4];
        a[..b.len()].copy_from_slice(b);
        Some(Prefix::v4(u32::from_be_bytes(a), len))
    }
}

impl Wire for Prefix {
    fn put(&self, out: &mut Vec<u8>) {
        self.is_ipv6().put(out);
        self.len().put(out);
        put_address(self, out);
    }
    fn get(r: &mut Reader) -> Option<Prefix> {
        let v6 = bool::get(r)?;
        let len = r.byte()?;
        get_address(v6, len, r)
    }
}

/// Implement [`Wire`] for a struct: `wire_struct! { Name { all, its, fields } }`
#[macro_export]
macro_rules! wire_struct {
    ($($t:ident { $($f:ident),* $(,)? })*) => { $(impl $crate::wire::Wire for $t {
        fn put(&self, out: &mut Vec<u8>) {
            $($crate::wire::Wire::put(&self.$f, out);)*
        }
        fn get(r: &mut $crate::wire::Reader) -> Option<$t> {
            Some($t { $($f: $crate::wire::Wire::get(r)?),* })
        }
    })* };
}

/// Implement [`Wire`] for an enum, with a number and any names for the fields of
/// each variant: `wire_enum! { Name { 0 => Unit, 1 => Tuple(a, b), 2 => Struct { x, y } } }`
#[macro_export]
macro_rules! wire_enum {
    ($($t:ident { $($n:literal => $v:ident $(($($x:ident),*))? $({ $($y:ident),* $(,)? })?),* $(,)? })*) => { $(impl $crate::wire::Wire for $t {
        fn put(&self, out: &mut Vec<u8>) {
            match self {
                $($t::$v $(($($x),*))? $({ $($y),* })? => {
                    out.push($n);
                    $($($crate::wire::Wire::put($x, out);)*)?
                    $($($crate::wire::Wire::put($y, out);)*)?
                })*
            }
        }
        fn get(r: &mut $crate::wire::Reader) -> Option<$t> {
            Some(match r.byte()? {
                $($n => $t::$v $(($({ let $x = $crate::wire::Wire::get(r)?; $x }),*))? $({ $($y: $crate::wire::Wire::get(r)?),* })?,)*
                _ => return None,
            })
        }
    })* };
}

// ---- messages ----

/// No message is longer.
const MAX_MESSAGE: usize = 1 << 28;

/// Append a message: its length in four bytes, and the encoded value.
pub fn put_message(v: &impl Wire, out: &mut Vec<u8>) {
    let at = out.len();
    out.extend([0; 4]);
    v.put(out);
    let n = (out.len() - at - 4) as u32;
    out[at..at + 4].copy_from_slice(&n.to_le_bytes());
}

pub fn wrong_data() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "message not understood")
}

/// The next message. `None`: the other end has closed the connection. `buf` is
/// scratch space, to be used again.
pub fn read_message<T: Wire>(r: &mut impl Read, buf: &mut Vec<u8>) -> io::Result<Option<T>> {
    let mut n = [0; 4];
    match r.read_exact(&mut n) {
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        r => r?,
    }
    let n = u32::from_le_bytes(n) as usize;
    if n > MAX_MESSAGE {
        return Err(wrong_data());
    }
    buf.clear();
    if r.take(n as u64).read_to_end(buf)? < n {
        return Ok(None);
    }
    let mut r = Reader(buf);
    let v = T::get(&mut r).filter(|_| r.0.is_empty());
    // One long message should not cost memory for ever.
    if buf.capacity() > 1 << 20 {
        *buf = Vec::new();
    }
    v.map(Some).ok_or_else(wrong_data)
}

// ---- connections ----

/// First byte from a client that only wants to know when the service ends.
pub const WATCH: u8 = 0;
/// First byte from one that is going to use it. The answer is the same byte in
/// both cases.
pub const USE: u8 = 1;
const WELCOME: u8 = 1;

/// Connect to a service, and wait until it has answered.
pub fn dial(path: &Path, purpose: u8) -> io::Result<UnixStream> {
    let mut s = UnixStream::connect(path)?;
    s.write_all(&[purpose])?;
    let mut b = [0];
    s.read_exact(&mut b)?;
    if b[0] == WELCOME { Ok(s) } else { Err(wrong_data()) }
}

/// To be called first by each new thread.
pub type ThreadStart = Arc<dyn Fn() + Send + Sync>;

pub fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Accepts connections until dropped, which ends all of them.
///
/// The listening socket may be shared with a process that keeps it for the time
/// between two runs of the service; it is not closed there.
pub struct Acceptor {
    wake: UnixStream,
    thread: Option<JoinHandle<()>>,
}

impl Acceptor {
    /// Run `serve` in a thread of its own for each client, except for watching ones.
    pub fn start(name: &str, listener: UnixListener, start: ThreadStart, serve: impl Fn(UnixStream) + Send + Sync + 'static) -> io::Result<Acceptor> {
        let (wake, woken) = UnixStream::pair()?;
        let serve = Arc::new(serve);
        let name = name.to_string();
        let thread = std::thread::Builder::new().name(name.clone()).spawn(move || {
            start();
            let open: Arc<Mutex<HashMap<u64, UnixStream>>> = Default::default();
            let mut threads: Vec<JoinHandle<()>> = vec![];
            for id in 0.. {
                let mut fds = [&listener.as_raw_fd(), &woken.as_raw_fd()].map(|fd| libc::pollfd { fd: *fd, events: libc::POLLIN, revents: 0 });
                unsafe { libc::poll(fds.as_mut_ptr(), 2, -1) };
                if fds[1].revents != 0 {
                    break;
                }
                if fds[0].revents == 0 {
                    continue;
                }
                let c = listener.accept().and_then(|(s, _)| {
                    s.set_nonblocking(false)?;
                    Ok((s.try_clone()?, s))
                });
                let Ok((other, s)) = c else {
                    // Out of file descriptors, probably.
                    std::thread::sleep(std::time::Duration::from_millis(100));
                    continue;
                };
                lock(&open).insert(id, other);
                let (serve, start, open) = (serve.clone(), start.clone(), open.clone());
                let t = std::thread::Builder::new().name(name.clone()).spawn(move || {
                    start();
                    welcome(s, &*serve);
                    lock(&open).remove(&id);
                });
                threads.retain(|t| !t.is_finished());
                threads.extend(t);
            }
            for s in lock(&open).values() {
                let _ = s.shutdown(Shutdown::Both);
            }
            threads.into_iter().for_each(|t| drop(t.join()));
        })?;
        Ok(Acceptor { wake, thread: Some(thread) })
    }
}

fn welcome(mut s: UnixStream, serve: &dyn Fn(UnixStream)) {
    let mut b = [0];
    if s.read_exact(&mut b).is_err() || s.write_all(&[WELCOME]).is_err() {
        return;
    }
    match b[0] {
        USE => serve(s),
        // Until it goes, or we do.
        WATCH => drop(s.read(&mut b)),
        _ => {}
    }
}

impl Drop for Acceptor {
    fn drop(&mut self) {
        let _ = self.wake.write_all(&[0]);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}
