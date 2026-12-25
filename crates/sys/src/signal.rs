//! Signals that a program waits for, instead of handling them whenever they come.

use nix::sys::signal::{SigSet, Signal};
use nix::sys::signalfd::{SfdFlags, SignalFd};
use std::io;
use std::time::Duration;

/// Holds the signals back until somebody asks for them.
pub struct Signals(SignalFd);

impl Signals {
    /// To be called before threads start, so that all inherit it.
    pub fn new(which: &[Signal]) -> io::Result<Signals> {
        let set: SigSet = which.iter().copied().collect();
        set.thread_block()?;
        Ok(Signals(SignalFd::with_flags(&set, SfdFlags::SFD_CLOEXEC | SfdFlags::SFD_NONBLOCK)?))
    }

    /// Until there is one, or something from another descriptor, or this time is over.
    pub fn wait(&self, other: &impl std::os::fd::AsRawFd, wait: Duration) {
        use std::os::fd::AsFd;
        crate::poll(&mut [crate::watch(&self.0.as_fd(), false), crate::watch(other, false)], Some(wait));
    }

    /// The next one. `None`: none in this time.
    pub fn next(&self, wait: Option<Duration>) -> Option<Signal> {
        use std::os::fd::AsFd;
        crate::poll(&mut [crate::watch(&self.0.as_fd(), false)], wait);
        let s = self.0.read_signal().ok().flatten()?;
        Signal::try_from(s.ssi_signo as i32).ok()
    }
}

pub use nix::sys::signal::Signal as Kind;
