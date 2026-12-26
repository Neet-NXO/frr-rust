//! `Blob`: a thin (one word), atomically ref-counted, immutable byte string.
//!
//! `Arc<[u8]>` is a fat pointer (16 bytes). Attribute sets hold several of these and there
//! can be millions of them, so `Blob` uses one word per reference. The empty string does
//! not allocate.

use std::hash::{Hash, Hasher};
use std::ops::Deref;
use triomphe::ThinArc;

#[derive(Clone)]
pub struct Blob(Option<ThinArc<(), u8>>);

impl Blob {
    pub const EMPTY: Blob = Blob(None);

    pub fn new(data: &[u8]) -> Blob {
        Blob((!data.is_empty()).then(|| ThinArc::from_header_and_slice((), data)))
    }

    pub fn ref_count(&self) -> usize {
        self.0.as_ref().map_or(0, ThinArc::strong_count)
    }

    pub fn ptr_eq(&self, o: &Blob) -> bool {
        match (&self.0, &o.0) {
            (Some(a), Some(b)) => std::ptr::eq(&a.slice, &b.slice),
            (a, b) => a.is_none() && b.is_none(),
        }
    }

    /// Bytes of heap used by this string: two counts and the bytes.
    pub fn heap_size(&self) -> usize {
        self.0.as_ref().map_or(0, |b| (2 * size_of::<usize>() + b.slice.len()).next_multiple_of(size_of::<usize>()))
    }
}

impl serde::Serialize for Blob {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(self)
    }
}
impl<'a> serde::Deserialize<'a> for Blob {
    fn deserialize<D: serde::Deserializer<'a>>(d: D) -> Result<Blob, D::Error> {
        Ok(Blob::new(&module_api::handover::bytes::deserialize(d)?))
    }
}

impl Deref for Blob {
    type Target = [u8];
    #[inline]
    fn deref(&self) -> &[u8] {
        self.0.as_ref().map_or(&[], |b| &b.slice)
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
