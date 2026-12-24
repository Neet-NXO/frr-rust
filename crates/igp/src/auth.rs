//! Message digests.

pub use proto_rt::auth::{equal as same, Algo};

/// `n` bytes of the Apad pattern of RFC 5709 and RFC 7166.
pub fn apad(n: usize) -> Vec<u8> {
    [0x87, 0x8f, 0xe1, 0xf3].into_iter().cycle().take(n).collect()
}
