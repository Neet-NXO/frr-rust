//! Editing a line on a terminal, with history and completion.

use std::collections::VecDeque;
use std::io::{self, Write};

const HISTORY: usize = 1000;

/// What comes while a line is edited.
pub enum Key {
    Byte(u8),
    /// Something to tell the user at once.
    Notice(String),
}

/// Where the bytes that are typed come from. `None`: there are no more.
pub type Input<'a> = dyn FnMut() -> io::Result<Option<Key>> + 'a;
/// What can follow a text, as `Session::complete` says it.
pub type Complete<'a> = dyn FnMut(&str) -> io::Result<Vec<String>> + 'a;

#[derive(Default)]
pub struct Editor {
    history: VecDeque<String>,
}

impl Editor {
    fn remember(&mut self, l: &str) {
        if !l.trim().is_empty() && self.history.back().is_none_or(|b| b != l) {
            self.history.push_back(l.into());
            if self.history.len() > HISTORY {
                self.history.pop_front();
            }
        }
    }

    /// Read a line from a terminal that neither echoes nor edits. `None` at the end
    /// of input.
    pub fn read(&mut self, prompt: &str, input: &mut Input, out: &mut dyn Write, complete: &mut Complete) -> io::Result<Option<String>> {
        let (mut l, mut at): (Vec<char>, usize) = (vec![], 0);
        let mut hist = self.history.len();
        loop {
            let text: String = l.iter().collect();
            write!(out, "\r{}{text}\x1b[K", prompt)?;
            if at < l.len() {
                write!(out, "\x1b[{}D", l.len() - at)?;
            }
            out.flush()?;
            let b = match input()? {
                None => return Ok(None),
                Some(Key::Byte(b)) => b,
                Some(Key::Notice(t)) => {
                    show(out, &t)?;
                    continue;
                }
            };
            match b {
                b'\r' | b'\n' => {
                    writeln!(out, "\r")?;
                    self.remember(&text);
                    return Ok(Some(text));
                }
                3 => {
                    writeln!(out, "^C\r")?;
                    return Ok(Some(String::new()));
                }
                26 => {
                    writeln!(out, "\r")?;
                    return Ok(Some("end".into()));
                }
                4 if l.is_empty() => {
                    writeln!(out, "\r")?;
                    return Ok(None);
                }
                1 => at = 0,
                5 => at = l.len(),
                2 => at = at.saturating_sub(1),
                6 => at = (at + 1).min(l.len()),
                11 => l.truncate(at),
                21 => {
                    l.drain(..at);
                    at = 0;
                }
                23 => {
                    let mut i = at;
                    while i > 0 && l[i - 1] == ' ' {
                        i -= 1;
                    }
                    while i > 0 && l[i - 1] != ' ' {
                        i -= 1;
                    }
                    l.drain(i..at);
                    at = i;
                }
                8 | 127 if at > 0 => {
                    at -= 1;
                    l.remove(at);
                }
                4 if at < l.len() => {
                    l.remove(at);
                }
                14 | 16 => recall(&self.history, &mut hist, b == 16, &mut l, &mut at),
                27 => {
                    // ESC [ letter, ESC O letter or ESC [ number ~
                    let Some(b'[' | b'O') = typed(input, out)? else { continue };
                    let (mut n, mut c) = (0u32, typed(input, out)?.unwrap_or(0));
                    while c.is_ascii_digit() || c == b';' {
                        n = n.wrapping_mul(10).wrapping_add((c as u32).wrapping_sub(48));
                        c = typed(input, out)?.unwrap_or(0);
                    }
                    match (c, n) {
                        (b'A' | b'B', _) => recall(&self.history, &mut hist, c == b'A', &mut l, &mut at),
                        (b'C', _) => at = (at + 1).min(l.len()),
                        (b'D', _) => at = at.saturating_sub(1),
                        (b'H', _) | (b'~', 1 | 7) => at = 0,
                        (b'F', _) | (b'~', 4 | 8) => at = l.len(),
                        (b'~', 3) if at < l.len() => {
                            l.remove(at);
                        }
                        _ => {}
                    }
                }
                b'\t' | b'?' => {
                    let before: String = l[..at].iter().collect();
                    let a = complete(&before)?;
                    let all: Vec<(&str, &str)> = a.iter().filter_map(|l| l.split_once('\t')).collect();
                    let words: Vec<&str> = all.iter().map(|w| w.0).filter(|w| !w.starts_with(' ')).collect();
                    if b == b'\t' {
                        let part = before.rsplit(' ').next().unwrap_or("").len();
                        let common = common_prefix(&words);
                        let mut add: String = common.get(part..).unwrap_or("").into();
                        if words.len() == 1 && all.len() == 1 {
                            add.push(' ');
                        }
                        if !add.is_empty() {
                            for c in add.chars() {
                                l.insert(at, c);
                                at += 1;
                            }
                            continue;
                        }
                    }
                    writeln!(out, "{}\r", if b == b'?' { "?" } else { "" })?;
                    if all.is_empty() {
                        writeln!(out, "% There is no matched command.\r")?;
                    }
                    let width = all.iter().map(|w| w.0.trim().len()).max().unwrap_or(0) + 2;
                    for (w, h) in &all {
                        writeln!(out, "  {:<width$}{h}\r", w.trim())?;
                    }
                }
                32..=126 => {
                    l.insert(at, b as char);
                    at += 1;
                }
                // The rest of a UTF-8 character.
                0xc0.. => {
                    let mut v = vec![b];
                    for _ in 0..(b.leading_ones() as usize - 1).min(3) {
                        v.extend(typed(input, out)?);
                    }
                    for c in String::from_utf8_lossy(&v).chars() {
                        l.insert(at, c);
                        at += 1;
                    }
                }
                _ => {}
            }
        }
    }
}

/// Above the line that is being edited.
fn show(out: &mut dyn Write, notice: &str) -> io::Result<()> {
    write!(out, "\r\x1b[J*** {notice}\r\n")
}

fn typed(input: &mut Input, out: &mut dyn Write) -> io::Result<Option<u8>> {
    loop {
        match input()? {
            None => return Ok(None),
            Some(Key::Byte(b)) => return Ok(Some(b)),
            Some(Key::Notice(t)) => show(out, &t)?,
        }
    }
}

fn recall(history: &VecDeque<String>, i: &mut usize, back: bool, l: &mut Vec<char>, at: &mut usize) {
    *i = if back { i.saturating_sub(1) } else { (*i + 1).min(history.len()) };
    *l = history.get(*i).map_or(vec![], |h| h.chars().collect());
    *at = l.len();
}

fn common_prefix<'a>(w: &[&'a str]) -> &'a str {
    let Some(first) = w.first() else { return "" };
    let n = w.iter().map(|x| x.bytes().zip(first.bytes()).take_while(|(a, b)| a == b).count()).min().unwrap_or(0);
    first.get(..n).unwrap_or("")
}
