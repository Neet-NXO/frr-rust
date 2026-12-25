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
    /// They have not answered. It is no use to ask again.
    pub failed: Option<io::ErrorKind>,
}

impl<'a> Pager<'a> {
    pub fn new(out: &'a mut dyn Write, key: &'a mut dyn FnMut() -> io::Result<Option<u8>>, height: usize) -> Pager<'a> {
        Pager { out, key, height, left: height, quit: false, failed: None }
    }

    fn pause(&mut self) -> io::Result<()> {
        const TEXT: &str = " --More-- (space: next, enter: one line, a: all, q: quit) ";
        if let Some(e) = self.failed {
            return Err(e.into());
        }
        self.out.write_all(TEXT.as_bytes())?;
        self.out.flush()?;
        let b = (self.key)().inspect_err(|e| self.failed = Some(e.kind()))?;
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

/// What a command says, with its words in full, about the lines at a time: so many, or
/// `Some(None)` for the usual. `None`: it is about something else.
pub fn setting(command: &str) -> Option<Option<usize>> {
    match command.split(' ').collect::<Vec<_>>()[..] {
        ["terminal", "length", n] => Some(Some(rows(n.parse().unwrap_or(0)))),
        ["terminal", "no", "length"] | ["no", "terminal", "length", ..] | ["terminal", "paginate"] => Some(None),
        ["no", "terminal", "paginate"] => Some(Some(0)),
        _ => None,
    }
}

/// Lines at a time for the answer to a line that somebody types, 0 for no pauses.
pub fn length(line: &str, usual: usize) -> usize {
    match line.rsplit_once('|').map(|x| x.1.trim()) {
        Some("more") if usual == 0 => LINES,
        Some("no-more") => 0,
        _ => usual,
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
        assert_eq!((length("show ip bgp", LINES), length("show ip bgp | no-more", LINES)), (50, 0));
        assert_eq!((length("show ip bgp | include x | more", 0), length("show ip bgp", 0)), (50, 0));
        for (l, lines) in [("terminal length 20", Some(19)), ("terminal length 0", Some(0)), ("terminal no length", None), ("no terminal paginate", Some(0)), ("terminal paginate", None), ("terminal length 4294967295", Some(4294967294))] {
            assert_eq!(setting(l), Some(lines), "{l}");
        }
        assert_eq!(setting("show history"), None);
    }
}
