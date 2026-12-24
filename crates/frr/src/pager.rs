//! Long output a screen at a time.

use std::io::{self, Write};

/// Lines at a time if nobody has said otherwise.
pub const LINES: usize = 50;

/// Stops after each screen and waits for a key.
pub struct Pager<'a> {
    out: &'a mut dyn Write,
    /// `None` at the end of input.
    key: &'a mut dyn FnMut() -> io::Result<Option<u8>>,
    /// Lines of the screen, 0 for no pauses.
    height: usize,
    left: usize,
    /// The user has seen enough.
    pub quit: bool,
}

impl<'a> Pager<'a> {
    pub fn new(out: &'a mut dyn Write, key: &'a mut dyn FnMut() -> io::Result<Option<u8>>, height: usize) -> Pager<'a> {
        Pager { out, key, height, left: height, quit: false }
    }

    fn pause(&mut self) -> io::Result<()> {
        const TEXT: &str = " --More-- (space: next, enter: one line, a: all, q: quit) ";
        self.out.write_all(TEXT.as_bytes())?;
        self.out.flush()?;
        let b = (self.key)()?;
        write!(self.out, "\r{}\r", " ".repeat(TEXT.len()))?;
        match b {
            None => return Err(io::ErrorKind::UnexpectedEof.into()),
            Some(b'q' | b'Q' | 3 | 4 | 27) => self.quit = true,
            Some(b'\r' | b'\n') => self.left = 1,
            Some(b'a' | b'c' | b'G') => self.height = 0,
            Some(_) => self.left = self.height,
        }
        Ok(())
    }
}

impl Write for Pager<'_> {
    /// `BrokenPipe` after `quit`.
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        for l in b.split_inclusive(|c| *c == b'\n') {
            // Only when there is something more.
            if self.height > 0 && self.left == 0 && !self.quit {
                self.pause()?;
            }
            if self.quit {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            self.out.write_all(l)?;
            if l.ends_with(b"\n") {
                self.left = self.left.saturating_sub(1);
            }
        }
        Ok(b.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }
}

/// Lines at a time on a screen with so many: one of them is for the question.
pub fn rows(n: usize) -> usize {
    n.saturating_sub(1).max(n.min(1))
}

/// What a line that somebody types says about paging: the lines at a time for this
/// answer, 0 for no pauses. `usual` is changed by `terminal length`.
pub fn length(line: &str, usual: &mut usize) -> usize {
    let w: Vec<&str> = line.split_whitespace().collect();
    let w = w.strip_prefix(&["do"]).unwrap_or(&w);
    let is = |i: usize, word: &str, least: usize| w.get(i).is_some_and(|x| x.len() >= least && word.starts_with(x));
    if is(0, "terminal", 4) {
        if is(1, "no", 2) && is(2, "length", 1) {
            *usual = LINES;
        } else if let (true, Some(n)) = (is(1, "length", 1), w.get(2).and_then(|n| n.parse().ok()).filter(|n| *n <= 512)) {
            *usual = rows(n);
        }
    }
    match line.rsplit_once('|').map(|x| x.1.trim()) {
        Some("more") if *usual == 0 => LINES,
        Some("no-more") => 0,
        _ => *usual,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What is written before each key, and whether all of it was.
    fn page(lines: usize, height: usize, keys: &str) -> (Vec<usize>, bool) {
        let seen = std::cell::RefCell::new(vec![]);
        let shown = std::rc::Rc::new(std::cell::Cell::new(0));
        struct Count(std::rc::Rc<std::cell::Cell<usize>>);
        impl Write for Count {
            fn write(&mut self, b: &[u8]) -> io::Result<usize> {
                self.0.set(self.0.get() + b.iter().filter(|c| **c == b'\n').count());
                Ok(b.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut out = Count(shown.clone());
        let mut keys = keys.bytes();
        let mut key = || {
            seen.borrow_mut().push(shown.get());
            Ok(keys.next())
        };
        let mut p = Pager::new(&mut out, &mut key, height);
        let done = (0..lines).try_for_each(|i| writeln!(p, "{i}")).is_ok();
        (seen.take(), done)
    }

    #[test]
    fn screens() {
        assert_eq!(page(50, 50, ""), (vec![], true));
        assert_eq!(page(120, 50, "  "), (vec![50, 100], true));
        assert_eq!(page(120, 50, " \rq"), (vec![50, 100, 101], false));
        assert_eq!(page(500, 50, "a"), (vec![50], true));
        assert_eq!(page(500, 0, ""), (vec![], true));
        assert_eq!(page(60, 50, ""), (vec![50], false));
    }

    #[test]
    fn lengths() {
        let mut n = LINES;
        assert_eq!((length("show ip bgp", &mut n), length("show ip bgp | no-more", &mut n)), (50, 0));
        assert_eq!((length("term len 20", &mut n), n), (19, 19));
        assert_eq!(length("do terminal length 0", &mut n), 0);
        assert_eq!((length("show ip bgp | include x | more", &mut n), n), (50, 0));
        assert_eq!((length("terminal no length", &mut n), n), (50, 50));
    }
}
