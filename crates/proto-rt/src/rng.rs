/// Random numbers for jitter and identifiers. Not for secrets.
#[derive(Clone, Debug)]
pub struct Rng(u64);

impl Rng {
    /// The same seed gives the same numbers.
    pub fn new(seed: u64) -> Rng {
        Rng(seed ^ 0x9e37_79b9_7f4a_7c15)
    }
    pub fn from_system() -> Rng {
        let mut b = [0u8; 8];
        unsafe { libc::getrandom(b.as_mut_ptr() as *mut _, 8, 0) };
        Rng::new(u64::from_ne_bytes(b))
    }
    /// splitmix64
    pub fn u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    /// From `min` to `max`, inclusive.
    pub fn range(&mut self, min: u64, max: u64) -> u64 {
        min + self.u64() % (max - min + 1)
    }
    /// The given percentages of a duration.
    pub fn jitter(
        &mut self,
        d: std::time::Duration,
        min_pct: u64,
        max_pct: u64,
    ) -> std::time::Duration {
        let us = d.as_micros() as u64;
        std::time::Duration::from_micros(self.range(us * min_pct / 100, us * max_pct / 100))
    }
}
