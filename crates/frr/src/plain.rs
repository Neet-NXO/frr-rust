//! Text that can come from somewhere else, such as the name of a neighbouring router, has
//! nothing in it that a terminal obeys or that ends an answer (see `server`).

use std::io::{self, Write};

/// Control characters, also those behind the byte 0xc2 in UTF-8.
fn harmful(before: u8, b: u8) -> bool {
    (b < b' ' && b != b'\n' && b != b'\t') || b == 0x7f || (before == 0xc2 && b < 0xa0)
}

pub struct Plain<'a>(pub &'a mut dyn Write);

impl Write for Plain<'_> {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        let mut last = 0;
        if !b.iter().any(|b| harmful(std::mem::replace(&mut last, *b), *b)) {
            self.0.write_all(b)?;
        } else {
            let mut v: Vec<u8> = Vec::with_capacity(b.len());
            for b in b {
                let before = v.last().copied().unwrap_or(0);
                if harmful(before, *b) {
                    v.truncate(v.len() - usize::from(before == 0xc2));
                    v.push(b'.');
                } else {
                    v.push(*b);
                }
            }
            self.0.write_all(&v)?;
        }
        Ok(b.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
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
        write!(Plain(&mut o), "a\tb\u{e9}\n").unwrap();
        write!(Plain(&mut o), "name\0{}r# \n{}output file x\x1b[2J\r\u{9b}2J", '0', '\x04').unwrap();
        assert_eq!(String::from_utf8(o).unwrap(), "a\tb\u{e9}\nname.0r# \n.output file x.[2J..2J");
        assert_eq!(line("a\nb\x02c"), "a b c");
    }
}
