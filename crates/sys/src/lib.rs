//! System calls that no maintained crate offers in a safe form.
//!
//! This is the only crate of the workspace with `unsafe` code; all others forbid it.
//! What `rustix`, `nix`, `socket2` or the standard library have is used from there. The
//! functions here are safe to call with any arguments: memory is passed as slices, or as
//! types without padding that are valid for all values, so that the kernel can neither
//! read nor write beyond them.
#![deny(clippy::undocumented_unsafe_blocks)]

mod addr;
mod wake;

pub mod message;
pub mod signal;

pub use addr::{Addr, Link};
pub use libc::pollfd;
pub use wake::Wake;
pub use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout};

use libc::{c_int, c_long, c_void, socklen_t};
use std::ffi::{CStr, CString};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::sync::Mutex;
use std::time::Duration;

fn check(r: c_int) -> io::Result<c_int> {
    if r < 0 { Err(io::Error::last_os_error()) } else { Ok(r) }
}

/// Descriptor to wait for with [`poll`].
pub fn watch(fd: &impl AsRawFd, write: bool) -> pollfd {
    pollfd { fd: fd.as_raw_fd(), events: libc::POLLIN | if write { libc::POLLOUT } else { 0 }, revents: 0 }
}

/// After [`poll`]: whether the other side has closed the connection, in both directions.
pub fn hung_up(fd: &pollfd) -> bool {
    fd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0
}

/// Wait until something happens. Returns how many descriptors have something; also 0 if a
/// signal came.
pub fn poll(fds: &mut [pollfd], wait: Option<Duration>) -> usize {
    let t = wait.map(|d| libc::timespec { tv_sec: d.as_secs().try_into().unwrap_or(libc::time_t::MAX), tv_nsec: d.subsec_nanos() as _ });
    let t = t.as_ref().map_or(std::ptr::null(), std::ptr::from_ref);
    // SAFETY: the array has as many elements as said, and the time is null or valid.
    let n = unsafe { libc::ppoll(fds.as_mut_ptr(), fds.len() as _, t, std::ptr::null()) };
    n.max(0) as usize
}

/// Set an option of a socket that `socket2` does not have.
pub fn setopt<T: IntoBytes + Immutable + ?Sized>(fd: &impl AsRawFd, level: i32, name: i32, v: &T) -> io::Result<()> {
    let b = v.as_bytes();
    // SAFETY: the kernel reads at most as much as said.
    check(unsafe { libc::setsockopt(fd.as_raw_fd(), level, name, b.as_ptr().cast(), b.len() as socklen_t) }).map(drop)
}

/// `struct tcp_md5sig` from linux/tcp.h.
#[derive(IntoBytes, Immutable)]
#[repr(C)]
struct Md5Sig {
    addr: [u8; 128],
    flags: u8,
    prefixlen: u8,
    keylen: u16,
    ifindex: i32,
    key: [u8; 80],
}

/// Sign and verify the segments of TCP connections with an address (RFC 2385), or with all
/// addresses that have the same first `len` bits, which needs Linux 4.13. The longest prefix
/// counts. An empty key removes the one of exactly this prefix.
///
/// A listening socket has one key per neighbor, and by default there is only room for about
/// 140 of them in kernels before 6.8. The limit is raised when it is reached.
pub fn tcp_md5(fd: &impl AsRawFd, addr: std::net::IpAddr, len: Option<u8>, key: &str) -> io::Result<()> {
    const EXT: i32 = 32; // TCP_MD5SIG_EXT
    let full = if addr.is_ipv4() { 32 } else { 128 };
    let len = len.filter(|l| *l < full);
    let mut m = Md5Sig { addr: Addr::from(addr).storage(), flags: len.is_some() as u8, prefixlen: len.unwrap_or(0), keylen: key.len() as u16, ifindex: 0, key: [0; 80] };
    let Some(room) = m.key.get_mut(..key.len()) else {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "the password is longer than 80 characters"));
    };
    room.copy_from_slice(key.as_bytes());
    loop {
        let r = setopt(fd, libc::IPPROTO_TCP, if len.is_some() { EXT } else { libc::TCP_MD5SIG }, &m);
        let full = r.as_ref().is_err_and(|e| e.raw_os_error() == Some(libc::ENOMEM));
        if !full || key.is_empty() || !more_option_memory() {
            return r;
        }
    }
}

/// Raise what the options of one socket may need. `false`: that is not possible.
fn more_option_memory() -> bool {
    const FILE: &str = "/proc/sys/net/core/optmem_max";
    let now = || std::fs::read_to_string(FILE).ok().and_then(|t| t.trim().parse::<u32>().ok());
    let Some(old) = now() else { return false };
    let next = [1 << 20, 16 << 20].into_iter().find(|n| *n > old);
    next.is_some_and(|n| std::fs::write(FILE, n.to_string()).is_ok()) && now() > Some(old)
}

/// Read an option of a socket. Returns how much of `v` the kernel has filled in.
pub fn getopt<T: IntoBytes + FromBytes + ?Sized>(fd: &impl AsRawFd, level: i32, name: i32, v: &mut T) -> io::Result<usize> {
    let b = v.as_mut_bytes();
    let mut len = b.len() as socklen_t;
    // SAFETY: the kernel writes at most `len` bytes, and any values are valid.
    check(unsafe { libc::getsockopt(fd.as_raw_fd(), level, name, b.as_mut_ptr().cast(), &mut len) })?;
    Ok(len as usize)
}

/// Smoothed round trip time of a TCP connection, in microseconds, and the size of the segments
/// that it sends.
pub fn tcp_rtt_mss(fd: &impl AsRawFd) -> io::Result<(u32, u32)> {
    use std::mem::offset_of;
    let [rtt, mss] = tcp_info(fd, [offset_of!(libc::tcp_info, tcpi_rtt), offset_of!(libc::tcp_info, tcpi_snd_mss)])?;
    Ok((rtt, mss))
}

/// Whether the other side of a TCP connection has got everything that was written.
pub fn tcp_all_arrived(fd: &impl AsRawFd) -> io::Result<bool> {
    use std::mem::offset_of;
    Ok(tcp_info(fd, [offset_of!(libc::tcp_info, tcpi_unacked), offset_of!(libc::tcp_info, tcpi_notsent_bytes)])? == [0; 2])
}

/// Numbers of 32 bits at these places.
fn tcp_info<const N: usize>(fd: &impl AsRawFd, at: [usize; N]) -> io::Result<[u32; N]> {
    let mut b = [0u8; size_of::<libc::tcp_info>()];
    getopt(fd, libc::IPPROTO_TCP, libc::TCP_INFO, &mut b)?;
    Ok(at.map(|at| u32::from_ne_bytes(b[at..at + 4].try_into().expect("4 bytes"))))
}

/// Bind a socket to any kind of address.
pub fn bind(fd: &impl AsRawFd, a: &Addr) -> io::Result<()> {
    let b = a.as_bytes();
    // SAFETY: the kernel reads at most as much as said.
    check(unsafe { libc::bind(fd.as_raw_fd(), b.as_ptr().cast(), b.len() as socklen_t) }).map(drop)
}

/// Bind to a port that a socket for another device, or for none, has as well. Linux before 5.0
/// wants `SO_REUSEPORT` from both. It is set afterwards, so that the first one notices if
/// somebody else has the port.
pub fn bind_beside(fd: &impl AsRawFd, a: &Addr) -> io::Result<()> {
    let reuse = || setopt(fd, libc::SOL_SOCKET, libc::SO_REUSEPORT, &1i32);
    match bind(fd, a) {
        Err(e) if e.raw_os_error() == Some(libc::EADDRINUSE) => {
            reuse()?;
            bind(fd, a)
        }
        r => r.and_then(|()| reuse()),
    }
}

/// Counters of the kernel's multicast routing.
#[derive(Clone, Copy, Debug)]
pub enum Counters {
    /// Of an entry: source and group in, packets, bytes and wrong interfaces out.
    Entry4([u8; 8]),
    Entry6([u8; 56]),
    /// Of an interface: packets in and out, bytes in and out.
    Interface(u16),
}

/// `fd`: the socket for multicast routing. For an entry the fourth value is 0.
pub fn multicast_counters(fd: &impl AsRawFd, what: Counters) -> io::Result<[u64; 4]> {
    // Both address families have the same numbers (linux/mroute.h, linux/mroute6.h).
    const SIOCGETVIFCNT: u32 = 0x89e0;
    const SIOCGETSGCNT: u32 = 0x89e1;
    const LONG: usize = size_of::<c_long>();
    let mut b = [0u8; 128];
    // Structures of the kernel: what is asked for, and then numbers.
    let (request, at, n) = match &what {
        Counters::Entry4(a) => (SIOCGETSGCNT, put(&mut b, a), 3),
        Counters::Entry6(a) => (SIOCGETSGCNT, put(&mut b, a), 3),
        Counters::Interface(i) => (SIOCGETVIFCNT, put(&mut b, &i.to_ne_bytes()).next_multiple_of(LONG), 4),
    };
    // SAFETY: the longest of the three structures has 80 bytes.
    check(unsafe { libc::ioctl(fd.as_raw_fd(), request as _, b.as_mut_ptr().cast::<c_void>()) })?;
    let mut out = [0; 4];
    for (o, v) in out.iter_mut().zip(b[at..].chunks_exact(LONG)).take(n) {
        let mut w = [0; 8];
        // Little or big endian, a shorter number is at its own end.
        if cfg!(target_endian = "little") { w[..LONG].copy_from_slice(v) } else { w[8 - LONG..].copy_from_slice(v) }
        *o = u64::from_ne_bytes(w);
    }
    Ok(out)
}

fn put(b: &mut [u8], v: &[u8]) -> usize {
    b[..v.len()].copy_from_slice(v);
    v.len()
}

/// Speed of an interface in Mbit/s, from the driver.
pub fn link_speed(socket: &impl AsRawFd, name: &str) -> Option<u32> {
    const SIOCETHTOOL: u32 = 0x8946;
    const ETHTOOL_GSET: u32 = 1;
    // struct ethtool_cmd; the speed is split over two halves.
    let mut cmd = [0u32; 11];
    cmd[0] = ETHTOOL_GSET;
    let mut r = libc::ifreq { ifr_name: [0; libc::IFNAMSIZ], ifr_ifru: libc::__c_anonymous_ifr_ifru { ifru_data: cmd.as_mut_ptr().cast() } };
    for (d, s) in r.ifr_name.iter_mut().zip(name.bytes().take(libc::IFNAMSIZ - 1)) {
        *d = s as _;
    }
    // SAFETY: the name ends with 0, and the kernel writes one `ethtool_cmd` of 44 bytes.
    check(unsafe { libc::ioctl(socket.as_raw_fd(), SIOCETHTOOL as _, &mut r) }).ok()?;
    let b = cmd.as_bytes();
    let half = |at: usize| u16::from_ne_bytes([b[at], b[at + 1]]) as u32;
    let speed = half(12) | half(28) << 16;
    (speed != 0 && speed != u32::MAX && speed != 0xffff).then_some(speed)
}

/// `YYYY/MM/DD hh:mm:ss` here, from seconds since 1970.
pub fn local_time(since_1970: u64) -> String {
    // SAFETY: all zeros is a valid value, and the call fills it in or fails.
    let t = unsafe {
        let mut t: libc::tm = std::mem::zeroed();
        libc::localtime_r(&(since_1970 as libc::time_t), &mut t);
        t
    };
    format!("{:04}/{:02}/{:02} {:02}:{:02}:{:02}", t.tm_year + 1900, t.tm_mon + 1, t.tm_mday, t.tm_hour, t.tm_min, t.tm_sec)
}

/// A socket of a type that can only be made from a raw descriptor.
pub fn from_fd<T: FromRawFd>(fd: OwnedFd) -> T {
    // SAFETY: it is open, and nobody else has it.
    unsafe { T::from_raw_fd(fd.into_raw_fd()) }
}

/// Take a descriptor that the parent process has left open for us. Each can be taken once.
pub fn inherited(fd: RawFd) -> io::Result<OwnedFd> {
    static TAKEN: Mutex<Vec<RawFd>> = Mutex::new(vec![]);
    let mut taken = TAKEN.lock().unwrap_or_else(|e| e.into_inner());
    if fd <= 2 || taken.contains(&fd) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    // SAFETY: no memory is involved. It fails if this is no open descriptor.
    let flags = check(unsafe { libc::fcntl(fd, libc::F_GETFD) })?;
    // What we have opened ourselves is not left to others, and has an owner already.
    if flags & libc::FD_CLOEXEC != 0 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    taken.push(fd);
    // SAFETY: open, from outside, and not taken before: nobody else owns it.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    // SAFETY: no memory is involved.
    check(unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) })?;
    Ok(fd)
}

/// `priority`: that of RFC 5424, eight times the facility and the severity. `nix` does not
/// have all facilities.
pub fn syslog(priority: i32, text: &CStr) {
    // SAFETY: both are strings, and the second one is only copied.
    unsafe { libc::syslog(priority, c"%s".as_ptr(), text.as_ptr()) }
}

/// End the process at once, whatever other threads are doing, and without any cleaning up.
pub fn exit_now(code: i32) -> ! {
    // SAFETY: nothing runs afterwards.
    unsafe { libc::_exit(code) }
}

/// Let all threads of the process share one heap. To be called first.
pub fn one_heap() {
    #[cfg(target_env = "gnu")]
    // SAFETY: changes a setting of the allocator, under its own lock.
    unsafe {
        libc::mallopt(libc::M_ARENA_MAX, 1);
    }
}

/// Give free memory back to the system.
pub fn trim_heap() {
    #[cfg(target_env = "gnu")]
    // SAFETY: only touches free memory, under the allocator's own lock.
    unsafe {
        libc::malloc_trim(0);
    }
}

/// The C library's `crypt`, which knows all kinds of encrypted passwords. Not linked, so
/// that programs start without it. `None`: it is missing or does not know this kind.
pub fn crypt(password: &str, salt: &str) -> Option<String> {
    type Crypt = unsafe extern "C" fn(*const libc::c_char, *const libc::c_char) -> *mut libc::c_char;
    // It returns a static buffer.
    static ONE: Mutex<()> = Mutex::new(());
    let _g = ONE.lock().unwrap_or_else(|e| e.into_inner());
    let (p, s) = (CString::new(password).ok()?, CString::new(salt).ok()?);
    // SAFETY: loading the system's library runs nothing of ours; the names are valid strings.
    let f = unsafe {
        let lib = [c"libcrypt.so.1", c"libcrypt.so.2"].iter().map(|n| libc::dlopen(n.as_ptr(), libc::RTLD_NOW)).find(|l| !l.is_null())?;
        libc::dlsym(lib, c"crypt".as_ptr())
    };
    if f.is_null() {
        return None;
    }
    // SAFETY: that is the function's type (crypt(3)). Both strings are valid, and what it
    // returns is null or a string that stays until the next call, which the lock prevents.
    let r = unsafe {
        let r = std::mem::transmute::<*mut c_void, Crypt>(f)(p.as_ptr(), s.as_ptr());
        if r.is_null() {
            return None;
        }
        CStr::from_ptr(r).to_str().ok()?.to_string()
    };
    // It says so like this if it does not know the method.
    (r.len() > 2 && !r.starts_with('*')).then_some(r)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::UdpSocket;

    #[test]
    fn options() {
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        setopt(&s, libc::IPPROTO_IP, libc::IP_TTL, &7i32).unwrap();
        let mut v = 0i32;
        assert_eq!((getopt(&s, libc::IPPROTO_IP, libc::IP_TTL, &mut v).unwrap(), v), (4, 7));
        assert!(setopt(&s, 12345, 1, &0u8).is_err());
        // Less room than the kernel would need.
        let mut b = [0u8; 1];
        let _ = getopt(&s, libc::SOL_SOCKET, libc::SO_LINGER, &mut b);
    }

    #[test]
    fn descriptors_are_taken_once() {
        use std::os::fd::IntoRawFd;
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        // One of our own, which has an owner.
        assert!(inherited(s.as_raw_fd()).is_err());
        assert!(inherited(1).is_err() && inherited(12345).is_err());
        let fd = rustix::io::dup(&s).unwrap().into_raw_fd();
        assert_eq!(inherited(fd).unwrap().as_raw_fd(), fd);
        assert!(inherited(fd).is_err());
    }

    #[test]
    fn polling() {
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut f = [watch(&s, false)];
        assert_eq!(poll(&mut f, Some(Duration::ZERO)), 0);
        s.send_to(b"x", s.local_addr().unwrap()).unwrap();
        assert_eq!((poll(&mut f, None), f[0].revents), (1, libc::POLLIN));
        assert_eq!(poll(&mut [watch(&s, true)], Some(Duration::MAX)), 1);
        // A descriptor that does not exist is reported.
        assert_eq!(poll(&mut [pollfd { fd: 12345, events: 0, revents: 0 }], None), 1);
        let w = Wake::new().unwrap();
        w.wake();
        w.wake();
        assert_eq!(poll(&mut [watch(&w, false)], None), 1);
        w.clear();
        assert_eq!(poll(&mut [watch(&w, false)], Some(Duration::ZERO)), 0);
    }

    #[test]
    fn passwords() {
        let Some(c) = crypt("zebra", "ab") else { return };
        assert_eq!(crypt("zebra", &c), Some(c.clone()));
        assert_ne!(crypt("other", &c), Some(c));
        assert_eq!(crypt("a\0b", "ab"), None);
    }
}
