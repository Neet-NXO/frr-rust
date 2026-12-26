//! When to run a calculation after a change.

use crate::timer::Ms;
use serde::{Deserialize, Serialize};

/// `timers throttle spf DELAY INITIAL-HOLD MAX-HOLD`: the hold time doubles while
/// changes keep coming.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Throttle {
    hold: Ms,
    last: Option<Ms>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThrottleConf {
    pub delay: Ms,
    pub initial: Ms,
    pub max: Ms,
}

impl Throttle {
    pub fn new() -> Throttle {
        Throttle { hold: 0, last: None }
    }
    /// A change at `now`: when to run.
    pub fn schedule(&mut self, now: Ms, c: &ThrottleConf) -> Ms {
        let Some(last) = self.last else {
            self.hold = c.initial;
            return now + c.delay;
        };
        let since = now.saturating_sub(last);
        if since < self.hold {
            let at = last + self.hold;
            self.hold = (self.hold * 2).min(c.max);
            at.max(now + c.delay)
        } else {
            self.hold = c.initial;
            now + c.delay
        }
    }
    pub fn ran(&mut self, now: Ms) {
        self.last = Some(now);
    }
    pub fn hold(&self) -> Ms {
        self.hold
    }
}

impl Default for Throttle {
    fn default() -> Self {
        Throttle::new()
    }
}

/// `spf-delay-ietf` (RFC 8405).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IetfConf {
    pub init: Ms,
    pub short: Ms,
    pub long: Ms,
    pub holddown: Ms,
    pub learn: Ms,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Ietf {
    first: Ms,
    last: Option<Ms>,
}

impl Ietf {
    pub fn schedule(&mut self, now: Ms, c: &IetfConf) -> Ms {
        let quiet = self.last.is_none_or(|l| now >= l + c.holddown);
        self.last = Some(now);
        if quiet {
            self.first = now;
            return now + c.init;
        }
        now + if now < self.first + c.learn { c.short } else { c.long }
    }
    /// What is left of the hold-down and of the time to learn.
    pub fn remaining(&self, now: Ms, c: &IetfConf) -> (Option<Ms>, Option<Ms>) {
        let left = |end: Ms| end.checked_sub(now).filter(|t| *t > 0);
        match self.last {
            Some(l) if now < l + c.holddown => (left(l + c.holddown), left(self.first + c.learn)),
            _ => (None, None),
        }
    }
    /// The first event since it was quiet, and the last one.
    pub fn events(&self) -> (Option<Ms>, Option<Ms>) {
        (self.last.map(|_| self.first), self.last)
    }
    pub fn state(&self, now: Ms, c: &IetfConf) -> &'static str {
        match self.last {
            Some(l) if now < l + c.holddown => if now < self.first + c.learn { "SHORT_WAIT" } else { "LONG_WAIT" },
            _ => "QUIET",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn doubles_and_recovers() {
        let c = ThrottleConf { delay: 0, initial: 50, max: 150 };
        let mut t = Throttle::new();
        assert_eq!(t.schedule(1000, &c), 1000);
        t.ran(1000);
        assert_eq!(t.schedule(1010, &c), 1050);
        t.ran(1050);
        assert_eq!(t.schedule(1060, &c), 1150);
        t.ran(1150);
        assert_eq!(t.schedule(1160, &c), 1300);
        t.ran(1300);
        assert_eq!(t.schedule(9000, &c), 9000);
    }
    #[test]
    fn ietf() {
        let c = IetfConf { init: 50, short: 200, long: 5000, holddown: 10000, learn: 500 };
        let mut t = Ietf::default();
        assert_eq!(t.schedule(1000, &c), 1050);
        assert_eq!(t.schedule(1100, &c), 1300);
        assert_eq!(t.schedule(2000, &c), 7000);
        assert_eq!(t.schedule(12000, &c), 12050);
    }
}
