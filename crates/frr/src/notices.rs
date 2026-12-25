//! What users of a terminal are told without having asked.

use crate::host::lock;
use crate::plain;
use std::collections::VecDeque;
use std::io;
use std::sync::Mutex;
use std::time::Duration;
use sys::Wake;

/// For one terminal. Whoever serves it waits for `wake`.
pub struct Notices {
    queue: Mutex<Queue>,
    pub wake: Wake,
}

#[derive(Default)]
struct Queue {
    lines: VecDeque<String>,
    /// Lines that had no place.
    lost: usize,
}

const ROOM: usize = 1000;

pub fn lost(n: usize) -> String {
    format!("({n} messages left out: too many at once)")
}

impl Notices {
    pub fn new() -> io::Result<Notices> {
        Ok(Notices { queue: Mutex::default(), wake: Wake::new()? })
    }
    /// Does not wait for anybody.
    pub fn push(&self, text: &str) {
        let mut q = lock(&self.queue);
        // Of somebody who has been away only the latest matters.
        if q.lines.len() == ROOM {
            q.lines.pop_front();
            q.lost += 1;
        }
        q.lines.push_back(plain::line(text));
        self.wake.wake();
    }
    pub fn pop(&self) -> Option<String> {
        self.wake.clear();
        let mut q = lock(&self.queue);
        match std::mem::take(&mut q.lost) {
            0 => q.lines.pop_front(),
            n => Some(lost(n)),
        }
    }
}

/// Before the end of the time for `commit`, users are reminded when so much is left.
const REMIND: [u64; 6] = [600, 300, 120, 60, 30, 10];

/// The next reminder when `left` is left.
pub fn next(left: Duration) -> Option<Duration> {
    REMIND.into_iter().map(Duration::from_secs).find(|r| *r < left)
}

/// In words, rounded up.
pub fn span(d: Duration) -> String {
    let s = d.as_secs() + u64::from(d.subsec_nanos() > 0);
    let n = |n: u64, what: &str| format!("{n} {what}{}", if n == 1 { "" } else { "s" });
    if s < 120 && s != 60 { n(s, "second") } else { n(s.div_ceil(60), "minute") }
}

/// A reminder.
pub fn taken_back(left: Duration) -> String {
    format!("the last commit, with all changes since, is taken back in {} unless you enter `commit`", span(left))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reminders() {
        let all = |s| std::iter::successors(next(Duration::from_secs(s)), |d| next(*d)).map(|d| d.as_secs()).collect::<Vec<_>>();
        assert_eq!(all(600), [300, 120, 60, 30, 10]);
        assert_eq!(all(60), [30, 10]);
        assert_eq!(all(3600), [600, 300, 120, 60, 30, 10]);
        assert_eq!(all(5), [0; 0]);
        let s = |ms| span(Duration::from_millis(ms));
        assert_eq!([s(600_000), s(299_500), s(60_000), s(59_001), s(1000), s(90_000)], ["10 minutes", "5 minutes", "1 minute", "1 minute", "1 second", "90 seconds"]);
    }

    #[test]
    fn queue() {
        let n = Notices::new().unwrap();
        (0..ROOM + 5).for_each(|i| n.push(&i.to_string()));
        let all: Vec<_> = std::iter::from_fn(|| n.pop()).collect();
        assert_eq!((all.len(), &*all[0], &*all[1]), (ROOM + 1, &*lost(5), "5"));
    }
}
