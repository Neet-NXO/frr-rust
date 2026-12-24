//! Logging for all modules. The host decides where messages go; without a host
//! they go to standard error.

use std::fmt::{self, Arguments};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::OnceLock;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum Level {
    Error,
    Warn,
    Info,
    Debug,
}

impl Level {
    pub const ALL: [Level; 4] = [Level::Error, Level::Warn, Level::Info, Level::Debug];
}

impl fmt::Display for Level {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(match self {
            Level::Error => "error",
            Level::Warn => "warning",
            Level::Info => "info",
            Level::Debug => "debug",
        })
    }
}

/// Level, module name, number of the place in the program, message.
pub type Sink = Box<dyn Fn(Level, &str, u64, Arguments<'_>) + Send + Sync>;

/// A number for a message, whatever is filled in: from the module and the arguments of
/// the macro as they are written (FNV-1a). It stays the same until these change.
pub const fn id(module: &str, text: &str) -> u64 {
    let (a, b) = (module.as_bytes(), text.as_bytes());
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    let mut i = 0;
    while i < a.len() + b.len() {
        let c = if i < a.len() { a[i] } else { b[i - a.len()] };
        h = (h ^ c as u64).wrapping_mul(0x100_0000_01b3);
        i += 1;
    }
    h
}

/// As FRR writes such numbers: `XXXXX-XXXXX`.
pub fn id_text(id: u64) -> String {
    let c = |i: u32| b"0123456789ABCDEFGHJKMNPQRSTVWXYZ"[(id >> (i * 5) & 31) as usize] as char;
    (0..5).map(c).chain(['-']).chain((5..10).map(c)).collect()
}

static SINK: OnceLock<Sink> = OnceLock::new();
static MAX: AtomicU8 = AtomicU8::new(Level::Info as u8);

/// For the host. Only the first call has an effect.
pub fn set_sink(s: Sink) {
    let _ = SINK.set(s);
}

/// The most detailed level that anything wants to see.
pub fn set_max_level(l: Level) {
    MAX.store(l as u8, Ordering::Relaxed);
}

#[inline]
pub fn enabled(l: Level) -> bool {
    l as u8 <= MAX.load(Ordering::Relaxed)
}

/// Use the macros instead.
pub fn write(l: Level, id: u64, a: Arguments<'_>) {
    let m = crate::context::current_name();
    match SINK.get() {
        Some(s) => s(l, m, id, a),
        None => eprintln!("{m}: {l}: {a}"),
    }
}

/// Arguments are only evaluated if the level is enabled.
#[macro_export]
macro_rules! log_at {
    ($l:expr, $($a:tt)*) => {
        if $crate::log::enabled($l) { $crate::log::write($l, const { $crate::log::id(module_path!(), stringify!($($a)*)) }, format_args!($($a)*)) }
    };
}
#[macro_export]
macro_rules! error { ($($a:tt)*) => { $crate::log_at!($crate::log::Level::Error, $($a)*) }; }
#[macro_export]
macro_rules! warn { ($($a:tt)*) => { $crate::log_at!($crate::log::Level::Warn, $($a)*) }; }
#[macro_export]
macro_rules! info { ($($a:tt)*) => { $crate::log_at!($crate::log::Level::Info, $($a)*) }; }
#[macro_export]
macro_rules! debug { ($($a:tt)*) => { $crate::log_at!($crate::log::Level::Debug, $($a)*) }; }

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_of_messages() {
        let a = id("bgp", "\"peer {}\", x");
        assert_ne!(a, id("bgp", "\"peer {}\", y"));
        assert_ne!(a, id("ospf", "\"peer {}\", x"));
        assert_eq!((id_text(0), id_text(33), id_text(u64::MAX)), ("00000-00000".into(), "11000-00000".into(), "ZZZZZ-ZZZZZ".into()));
    }
}
