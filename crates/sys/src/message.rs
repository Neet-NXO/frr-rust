//! Packets with control messages: what the kernel tells about a received one, and what it
//! is told about one to send.

use crate::Addr;
use libc::c_void;
use std::io::{self, IoSlice};
use std::os::fd::AsRawFd;

/// `struct cmsghdr`: a length with its own size, level and type; then the data, and all
/// aligned to the size of a length.
const HEAD: usize = size_of::<libc::cmsghdr>();
const ALIGN: usize = size_of::<usize>();

/// Control messages. `N`: words of 8 bytes.
pub struct Control<const N: usize = 64> {
    b: [u64; N],
    len: usize,
}

impl<const N: usize> Default for Control<N> {
    fn default() -> Self {
        Control { b: [0; N], len: 0 }
    }
}

impl<const N: usize> Control<N> {
    fn bytes(&self) -> &[u8] {
        &zerocopy::IntoBytes::as_bytes(&self.b)[..self.len]
    }

    /// Add one. Fails if there is no room left.
    pub fn push(&mut self, level: i32, ty: i32, data: &[u8]) -> io::Result<()> {
        let at = self.len.next_multiple_of(ALIGN);
        let end = at + HEAD + data.len();
        let b = zerocopy::IntoBytes::as_mut_bytes(&mut self.b);
        let Some(b) = b.get_mut(at..end.next_multiple_of(ALIGN)) else { return Err(io::ErrorKind::StorageFull.into()) };
        b[..ALIGN].copy_from_slice(&(HEAD + data.len()).to_ne_bytes());
        b[ALIGN..ALIGN + 4].copy_from_slice(&level.to_ne_bytes());
        b[ALIGN + 4..ALIGN + 8].copy_from_slice(&ty.to_ne_bytes());
        b[HEAD..HEAD + data.len()].copy_from_slice(data);
        self.len = end.next_multiple_of(ALIGN);
        Ok(())
    }

    /// Level, type and data of each.
    pub fn iter(&self) -> impl Iterator<Item = (i32, i32, &[u8])> {
        let mut rest = self.bytes();
        std::iter::from_fn(move || {
            let head = rest.get(..HEAD)?;
            let len = usize::from_ne_bytes(head[..ALIGN].try_into().ok()?);
            let int = |at: usize| i32::from_ne_bytes(head[at..at + 4].try_into().expect("4 bytes"));
            let one = (int(ALIGN), int(ALIGN + 4), rest.get(HEAD..len)?);
            rest = rest.get(len.next_multiple_of(ALIGN)..).unwrap_or(&[]);
            Some(one)
        })
    }
}

/// Receive one packet: its length, and where it is from.
pub fn receive<const N: usize>(fd: &impl AsRawFd, buf: &mut [u8], ctl: &mut Control<N>) -> io::Result<(usize, Addr)> {
    let mut from = Addr::default();
    let mut iov = libc::iovec { iov_base: buf.as_mut_ptr().cast(), iov_len: buf.len() };
    // SAFETY: made of integers and pointers, for which zero is valid.
    let mut m: libc::msghdr = unsafe { std::mem::zeroed() };
    m.msg_name = from.room().as_mut_ptr().cast();
    m.msg_namelen = from.room().len() as _;
    m.msg_iov = &mut iov;
    m.msg_iovlen = 1;
    m.msg_control = ctl.b.as_mut_ptr().cast();
    m.msg_controllen = size_of_val(&ctl.b) as _;
    // SAFETY: all three areas are as long as said, and nobody else uses them meanwhile.
    let n = unsafe { libc::recvmsg(fd.as_raw_fd(), &mut m, 0) };
    if n < 0 {
        ctl.len = 0;
        return Err(io::Error::last_os_error());
    }
    from.set_len(m.msg_namelen as usize);
    ctl.len = (m.msg_controllen as usize).min(size_of_val(&ctl.b));
    Ok((n as usize, from))
}

/// Send one packet, made of all the parts.
pub fn send<const N: usize>(fd: &impl AsRawFd, to: &Addr, parts: &[IoSlice<'_>], ctl: &Control<N>) -> io::Result<usize> {
    let (name, control) = (to.as_bytes(), ctl.bytes());
    // SAFETY: made of integers and pointers, for which zero is valid.
    let mut m: libc::msghdr = unsafe { std::mem::zeroed() };
    m.msg_name = name.as_ptr() as *mut c_void;
    m.msg_namelen = name.len() as _;
    // `IoSlice` is guaranteed to look like `iovec`.
    m.msg_iov = parts.as_ptr() as *mut libc::iovec;
    m.msg_iovlen = parts.len() as _;
    if !control.is_empty() {
        m.msg_control = control.as_ptr() as *mut c_void;
        m.msg_controllen = control.len() as _;
    }
    // SAFETY: the kernel only reads, and all areas are as long as said.
    let n = unsafe { libc::sendmsg(fd.as_raw_fd(), &m, libc::MSG_NOSIGNAL) };
    if n < 0 { Err(io::Error::last_os_error()) } else { Ok(n as usize) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::UdpSocket;

    #[test]
    fn control_messages() {
        let mut c = Control::<8>::default();
        c.push(1, 2, &[7; 5]).unwrap();
        c.push(3, -4, &[]).unwrap();
        c.push(5, 6, &[8; 8]).unwrap();
        assert_eq!(c.iter().collect::<Vec<_>>(), [(1, 2, &[7u8; 5][..]), (3, -4, &[]), (5, 6, &[8; 8])]);
        assert!(c.push(1, 1, &[0; 8]).is_err());
        // Lengths that cannot be.
        for bad in [0usize, 1, HEAD - 1, usize::MAX, 1000] {
            c.b[0] = bad as u64;
            assert_eq!(c.iter().count(), 0, "{bad}");
        }
    }

    #[test]
    fn over_a_socket() {
        let (a, b) = (UdpSocket::bind("127.0.0.1:0").unwrap(), UdpSocket::bind("127.0.0.1:0").unwrap());
        crate::setopt(&b, libc::IPPROTO_IP, libc::IP_RECVTTL, &1i32).unwrap();
        let mut c = Control::<8>::default();
        c.push(libc::IPPROTO_IP, libc::IP_TTL, &9i32.to_ne_bytes()).unwrap();
        let parts = [IoSlice::new(b"he"), IoSlice::new(b"llo")];
        assert_eq!(send(&a, &b.local_addr().unwrap().into(), &parts, &c).unwrap(), 5);
        let (mut buf, mut got) = ([0; 4], Control::<8>::default());
        let (n, from) = receive(&b, &mut buf, &mut got).unwrap();
        assert_eq!((n, &buf, from.to_socket()), (4, b"hell", Some(a.local_addr().unwrap())));
        assert_eq!(got.iter().collect::<Vec<_>>(), [(libc::IPPROTO_IP, libc::IP_TTL, &9i32.to_ne_bytes()[..])]);
    }
}
