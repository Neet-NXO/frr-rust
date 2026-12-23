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

/// Level, module name, message.
pub type Sink = Box<dyn Fn(Level, &str, Arguments<'_>) + Send + Sync>;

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
pub fn write(l: Level, a: Arguments<'_>) {
    let m = crate::context::current_name();
    match SINK.get() {
        Some(s) => s(l, m, a),
        None => eprintln!("{m}: {l}: {a}"),
    }
}

/// Arguments are only evaluated if the level is enabled.
#[macro_export]
macro_rules! log_at {
    ($l:expr, $($a:tt)*) => {
        if $crate::log::enabled($l) { $crate::log::write($l, format_args!($($a)*)) }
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
