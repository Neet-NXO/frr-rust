use std::time::Duration;

/// Random numbers for jitter and identifiers. Not for secrets.
#[derive(Clone, Debug)]
pub struct Rng(fastrand::Rng);

impl Rng {
    /// The same seed gives the same numbers.
    pub fn new(seed: u64) -> Rng {
        Rng(fastrand::Rng::with_seed(seed))
    }
    pub fn from_system() -> Rng {
        // The standard library's keys are from the kernel, and it does not wait for them:
        // at boot, kernels before 5.6 can take minutes until they call them random enough,
        // and nobody would talk to the neighbors.
        use std::hash::{BuildHasher, RandomState};
        Rng::new(RandomState::new().hash_one(0u8))
    }
    pub fn u32(&mut self) -> u32 {
        self.0.u32(..)
    }
    pub fn u64(&mut self) -> u64 {
        self.0.u64(..)
    }
    /// From `min` to `max`, inclusive.
    pub fn range(&mut self, min: u64, max: u64) -> u64 {
        self.0.u64(min..=max)
    }
    /// The given percentages of a duration.
    pub fn jitter(&mut self, d: Duration, min_pct: u64, max_pct: u64) -> Duration {
        let us = d.as_micros() as u64;
        Duration::from_micros(self.range(us * min_pct / 100, us * max_pct / 100))
    }
    /// `v` reduced by up to `percent` percent.
    pub fn reduce(&mut self, v: u64, percent: u64) -> u64 {
        v - self.range(0, v * percent / 100)
    }
}
