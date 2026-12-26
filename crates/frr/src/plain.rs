//! Text that can come from somewhere else, such as the name of a neighbouring router, has
//! nothing in it that a terminal obeys or that ends an answer (see `server`).

use std::io::{self, Write};

/// Before a control character of two bytes in UTF-8, and others.
const LEAD: u8 = 0xc2;

pub struct Plain<'a> {
    out: &'a mut dyn Write,
    /// `LEAD` was the last byte. What it is depends on the next one.
    held: bool,
}

impl<'a> Plain<'a> {
    pub fn new(out: &'a mut dyn Write) -> Plain<'a> {
        Plain { out, held: false }
    }
}

impl Write for Plain<'_> {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        let harmful = |b: u8| (b < b' ' && b != b'\n' && b != b'\t') || b == 0x7f;
        // Without an end in the middle of a chunk, the compiler can look at many bytes at once.
        let clean = |b: &[u8]| !b.iter().fold(false, |any, b| any | (*b == LEAD) | harmful(*b));
        if !self.held && b.chunks(256).all(clean) {
            self.out.write_all(b)?;
            return Ok(b.len());
        }
        let mut v: Vec<u8> = Vec::with_capacity(b.len() + 1);
        for b in b {
            let second = std::mem::take(&mut self.held);
            if second && (0x80..0xa0).contains(b) {
                v.push(b'.');
                continue;
            }
            if second {
                v.push(LEAD);
            }
            match *b {
                LEAD => self.held = true,
                b if harmful(b) => v.push(b'.'),
                b => v.push(b),
            }
        }
        self.out.write_all(&v)?;
        Ok(b.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }
}

impl Drop for Plain<'_> {
    fn drop(&mut self) {
        if self.held {
            let _ = self.out.write_all(&[LEAD]);
        }
    }
}

/// The same as one line.
pub fn line(s: &str) -> String {
    s.chars().map(|c| if c.is_control() { ' ' } else { c }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn characters() {
        let mut o = vec![];
        write!(Plain::new(&mut o), "a\tb\u{e9}\n").unwrap();
        write!(Plain::new(&mut o), "name\0{}r# \n{}output file x\x1b[2J\r\u{9b}2J", '0', '\x04').unwrap();
        assert_eq!(String::from_utf8(o).unwrap(), "a\tb\u{e9}\nname.0r# \n.output file x.[2J..2J");
        assert_eq!(line("a\nb\x02c"), "a b c");
    }

    /// Also in long text, of which much is looked at at once.
    #[test]
    fn anywhere() {
        for (bad, good) in [("\0", "."), ("\x7f", "."), ("\u{9b}", "."), ("\u{e9}", "\u{e9}"), ("\t\n", "\t\n")] {
            for n in [0, 1, 254, 255, 256, 257, 511, 512, 700] {
                let text = |c| "a ".repeat(400).split_at(n).0.to_string() + c + &"b~".repeat(400);
                let mut o = vec![];
                Plain::new(&mut o).write_all(text(bad).as_bytes()).unwrap();
                assert_eq!(String::from_utf8(o).unwrap(), text(good));
            }
        }
    }

    /// Output arrives in pieces that end anywhere.
    #[test]
    fn pieces() {
        let s = "1 \u{b0}C \u{9b}2J \u{e9}\u{85}\x1b[m \u{2603}\u{80}";
        let cut = |n: usize| {
            let mut o = vec![];
            let mut p = Plain::new(&mut o);
            s.as_bytes().chunks(n).for_each(|b| p.write_all(b).unwrap());
            drop(p);
            String::from_utf8(o).unwrap()
        };
        for n in 1..=s.len() {
            assert_eq!(cut(n), "1 \u{b0}C .2J \u{e9}..[m \u{2603}.", "{n}");
        }
        let mut o = vec![];
        Plain::new(&mut o).write_all(&[b'a', LEAD]).unwrap();
        assert_eq!(o, [b'a', LEAD]);
    }
}
