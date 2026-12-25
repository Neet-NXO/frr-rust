//! `| include` and the like, which choose lines of the output.

use std::io::{self, Write};

/// `| include RE`, `exclude`, `begin` or `count`.
pub struct Filter<'a> {
    out: &'a mut dyn Write,
    kind: char,
    re: regex::Regex,
    line: Vec<u8>,
    began: bool,
    n: usize,
}

impl<'a> Filter<'a> {
    pub fn new(s: &str, out: &'a mut dyn Write) -> Result<Filter<'a>, String> {
        let (k, re) = s.trim().split_once(' ').unwrap_or((s.trim(), ""));
        let kind = ["include", "exclude", "begin", "count"].iter().find(|w| !k.is_empty() && w.starts_with(k)).ok_or("expected: | include|exclude|begin|count REGEX")?;
        let re = regex::Regex::new(re.trim()).map_err(|_| format!("bad regular expression '{re}'"))?;
        Ok(Filter { out, kind: kind.chars().next().unwrap_or('i'), re, line: vec![], began: false, n: 0 })
    }
    fn line(&mut self) -> io::Result<()> {
        let hit = self.re.is_match(String::from_utf8_lossy(&self.line).trim_end_matches('\n'));
        self.began |= hit;
        self.n += hit as usize;
        let show = match self.kind {
            'i' => hit,
            'e' => !hit,
            'b' => self.began,
            _ => false,
        };
        if show {
            self.out.write_all(&self.line)?;
        }
        self.line.clear();
        Ok(())
    }
    pub fn finish(mut self) -> io::Result<()> {
        if !self.line.is_empty() {
            self.line()?;
        }
        if self.kind == 'c' {
            writeln!(self.out, "{}", self.n)?;
        }
        Ok(())
    }
}

impl Write for Filter<'_> {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        for l in b.split_inclusive(|c| *c == b'\n') {
            self.line.extend_from_slice(l);
            if l.ends_with(b"\n") {
                self.line()?;
            }
        }
        Ok(b.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }
}
