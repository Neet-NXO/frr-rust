//! `Blob`: a thin (one word), atomically ref-counted, immutable byte string.
//!
//! `Arc<[u8]>` is a fat pointer (16 bytes) with a 16 byte header. Attribute
//! sets hold several of these and there can be millions of them, so `Blob`
//! uses one word per reference and an 8 byte header. The empty string does
//! not allocate.

use std::alloc::{alloc, dealloc, handle_alloc_error, Layout};
use std::hash::{Hash, Hasher};
use std::ops::Deref;
use std::ptr::NonNull;
use std::sync::atomic::{fence, AtomicU32, Ordering};

#[repr(C)]
struct Header {
    rc: AtomicU32,
    len: u32,
}

pub struct Blob(Option<NonNull<Header>>);

// SAFETY: the payload is immutable and the count is atomic, as in `Arc<[u8]>`.
unsafe impl Send for Blob {}
unsafe impl Sync for Blob {}

const HDR: usize = std::mem::size_of::<Header>();

fn layout(len: usize) -> Layout {
    Layout::from_size_align(HDR + len, std::mem::align_of::<Header>()).expect("blob layout")
}

impl Blob {
    pub const EMPTY: Blob = Blob(None);

    pub fn new(data: &[u8]) -> Blob {
        if data.is_empty() {
            return Blob(None);
        }
        let len = u32::try_from(data.len()).expect("blob too large");
        let l = layout(data.len());
        // SAFETY: the layout is non-zero sized; header and payload are
        // initialised before the pointer escapes.
        unsafe {
            let p = alloc(l) as *mut Header;
            let Some(nn) = NonNull::new(p) else { handle_alloc_error(l) };
            p.write(Header { rc: AtomicU32::new(1), len });
            std::ptr::copy_nonoverlapping(data.as_ptr(), (p as *mut u8).add(HDR), data.len());
            Blob(Some(nn))
        }
    }

    pub fn ref_count(&self) -> u32 {
        // SAFETY: a live reference keeps the header alive.
        self.0.map_or(0, |p| unsafe { p.as_ref() }.rc.load(Ordering::Acquire))
    }

    pub fn ptr_eq(&self, o: &Blob) -> bool {
        self.0 == o.0
    }

    /// Bytes of heap used by this string.
    pub fn heap_size(&self) -> usize {
        if self.0.is_none() { 0 } else { HDR + self.len() }
    }
}

impl Deref for Blob {
    type Target = [u8];
    #[inline]
    fn deref(&self) -> &[u8] {
        match self.0 {
            None => &[],
            // SAFETY: `len` payload bytes were initialised in `new`.
            Some(p) => unsafe {
                std::slice::from_raw_parts((p.as_ptr() as *const u8).add(HDR), p.as_ref().len as usize)
            },
        }
    }
}

impl Clone for Blob {
    #[inline]
    fn clone(&self) -> Self {
        if let Some(p) = self.0 {
            // SAFETY: a live reference keeps the header alive.
            let old = unsafe { p.as_ref() }.rc.fetch_add(1, Ordering::Relaxed);
            if old > u32::MAX / 2 {
                std::process::abort();
            }
        }
        Blob(self.0)
    }
}

impl Drop for Blob {
    #[inline]
    fn drop(&mut self) {
        if let Some(p) = self.0 {
            // SAFETY: the last reference frees with the layout used in `new`.
            unsafe {
                if p.as_ref().rc.fetch_sub(1, Ordering::Release) == 1 {
                    fence(Ordering::Acquire);
                    let len = p.as_ref().len as usize;
                    dealloc(p.as_ptr() as *mut u8, layout(len));
                }
            }
        }
    }
}

impl Default for Blob {
    fn default() -> Self {
        Blob::EMPTY
    }
}
impl PartialEq for Blob {
    #[inline]
    fn eq(&self, o: &Self) -> bool {
        self.ptr_eq(o) || **self == **o
    }
}
impl Eq for Blob {}
impl Hash for Blob {
    fn hash<H: Hasher>(&self, h: &mut H) {
        (**self).hash(h)
    }
}
impl std::fmt::Debug for Blob {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:02x?}", &**self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn refcount_and_equality() {
        assert_eq!(std::mem::size_of::<Blob>(), 8);
        let a = Blob::new(b"hello");
        let b = a.clone();
        assert_eq!(a.ref_count(), 2);
        assert_eq!(a, Blob::new(b"hello"));
        drop(b);
        assert_eq!(a.ref_count(), 1);
        assert_eq!(Blob::new(b""), Blob::EMPTY);
        assert_eq!(&*Blob::EMPTY, b"");
    }
}
