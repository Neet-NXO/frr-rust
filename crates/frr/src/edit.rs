//! Editing a line on a terminal, with history and completion. The keys are those of
//! readline, which FRR uses.

use std::collections::VecDeque;
use std::io::{self, Write};
use std::time::Duration;

/// Lines that are remembered.
pub const HISTORY: usize = 1000;
/// Longest line. FRR has room for a quarter of it.
const LINE: usize = 1 << 14;
/// How long the bytes of one key can take to arrive.
const ESCAPE: Duration = Duration::from_millis(500);
/// Makes the screen empty.
pub const CLEAR: &[u8] = b"\x1b[H\x1b[2J";
/// Steps that can be taken back, and characters in all of them.
const UNDO: usize = 1000;
const UNDO_TEXT: usize = 1 << 18;

/// What comes while a line is edited.
pub enum Key {
    Byte(u8),
    /// Something to tell the user at once.
    Notice(String),
    /// The terminal is this wide now.
    Columns(usize),
    /// Nothing for the time that was asked for.
    Rest,
}

/// Where the bytes that are typed come from. `None`: there are no more. With a time it is
/// only waited so long.
pub type Input<'a> = dyn FnMut(Option<Duration>) -> io::Result<Option<Key>> + 'a;
/// What can follow a text, as `Session::complete` says it.
pub type Complete<'a> = dyn FnMut(&str) -> io::Result<Vec<String>> + 'a;

#[derive(Default)]
pub struct Editor {
    history: VecDeque<String>,
    /// What was cut last, for Ctrl-Y.
    cut: Vec<char>,
    /// Of the terminal; 0 if nobody knows.
    columns: usize,
    /// There was more in this line than there is room for.
    long: bool,
}

/// A key, however many bytes it sends.
#[derive(Clone, Copy, PartialEq)]
enum Press {
    Char(char),
    /// With its number: 1 is Ctrl-A.
    Ctrl(u8),
    Alt(char),
    Backspace,
    Delete,
    Up,
    Down,
    Left,
    Right,
    Home,
    End,
    WordLeft,
    WordRight,
    Other,
}

/// The text as it is now, and where the cursor is in it.
#[derive(Clone, Default)]
struct Text {
    l: Vec<char>,
    at: usize,
}

impl Text {
    fn new(s: &str) -> Text {
        let l: Vec<char> = s.chars().collect();
        Text { at: l.len(), l }
    }

    /// Beginning of the word before the cursor. For Ctrl-W words end only at spaces.
    fn back(&self, spaces: bool) -> usize {
        let inside = |c: char| if spaces { c != ' ' } else { c.is_alphanumeric() };
        let mut i = self.at;
        while i > 0 && !inside(self.l[i - 1]) {
            i -= 1;
        }
        while i > 0 && inside(self.l[i - 1]) {
            i -= 1;
        }
        i
    }

    fn forward(&self) -> usize {
        let mut i = self.at;
        while i < self.l.len() && !self.l[i].is_alphanumeric() {
            i += 1;
        }
        while i < self.l.len() && self.l[i].is_alphanumeric() {
            i += 1;
        }
        i
    }

    fn insert(&mut self, s: impl IntoIterator<Item = char>) {
        for c in s {
            self.l.insert(self.at, c);
            self.at += 1;
        }
    }

    fn string(&self) -> String {
        self.l.iter().collect()
    }

    fn before(&self) -> String {
        self.l[..self.at].iter().collect()
    }
}

/// Columns that a character takes.
fn width(c: char) -> usize {
    match c as u32 {
        0x300..=0x36f | 0x200b..=0x200f | 0xfe00..=0xfe0f => 0,
        0x1100..=0x115f | 0x2e80..=0xa4cf | 0xac00..=0xd7a3 | 0xf900..=0xfaff | 0xfe30..=0xfe6f | 0xff00..=0xff60 | 0xffe0..=0xffe6 | 0x1f300..=0x1faff | 0x20000..=0x3fffd => 2,
        _ => 1,
    }
}

/// What the terminal shows of the line.
#[derive(Default)]
struct Screen {
    columns: usize,
    /// Of the cursor, below that where the prompt begins.
    row: usize,
}

impl Screen {
    /// Row and column after a text that begins at the left. The column can be that behind
    /// the last one: the next character begins a new row.
    fn end(&self, mut at: (usize, usize), text: impl Iterator<Item = char>) -> (usize, usize) {
        let columns = if self.columns == 0 { usize::MAX } else { self.columns };
        for w in text.map(width) {
            if at.1 + w > columns {
                at = (at.0 + 1, 0);
            }
            at.1 += w;
        }
        at
    }

    fn draw(&mut self, out: &mut dyn Write, prompt: &str, t: &Text) -> io::Result<()> {
        let mut s = String::new();
        if self.row > 0 {
            s += &format!("\x1b[{}A", self.row);
        }
        s += &format!("\r\x1b[J{prompt}{}", t.string());
        let begin = self.end((0, 0), prompt.chars());
        let mut end = self.end(begin, t.l.iter().copied());
        let mut at = self.end(begin, t.l[..t.at].iter().copied());
        for p in [&mut end, &mut at] {
            if p.1 == self.columns && p.1 > 0 {
                *p = (p.0 + 1, 0);
            }
        }
        if end.1 == 0 && end.0 > 0 {
            s += "\r\n";
        }
        if end != at {
            if end.0 > at.0 {
                s += &format!("\x1b[{}A", end.0 - at.0);
            }
            s.push('\r');
            if at.1 > 0 {
                s += &format!("\x1b[{}C", at.1);
            }
        }
        self.row = at.0;
        out.write_all(s.as_bytes())
    }

    /// One more character at the end. False if the whole line must be drawn.
    fn append(&mut self, out: &mut dyn Write, prompt: &str, t: &Text) -> io::Result<bool> {
        let at = self.end((0, 0), prompt.chars().chain(t.l.iter().copied()));
        let simple = t.at == t.l.len() && at.0 == self.row && (self.columns == 0 || at.1 < self.columns);
        if let (true, Some(c)) = (simple, t.l.last()) {
            write!(out, "{c}")?;
        }
        Ok(simple)
    }

    /// Go below the line, for something else to follow.
    fn leave(&mut self, out: &mut dyn Write, prompt: &str, t: &Text, last: &str) -> io::Result<()> {
        let end = Text { at: t.l.len(), l: t.l.clone() };
        if t.at < t.l.len() {
            self.draw(out, prompt, &end)?;
        }
        self.row = 0;
        write!(out, "{last}\r\n")
    }
}

/// Ctrl-R.
struct Search {
    what: String,
    /// The line that is shown.
    i: usize,
    /// What was there before.
    old: Text,
}

impl Editor {
    /// Lines from earlier.
    pub fn with_history(lines: impl IntoIterator<Item = String>) -> Editor {
        let mut e = Editor::default();
        for l in lines {
            e.remember(&l);
        }
        e
    }

    pub fn history(&self) -> impl Iterator<Item = &str> {
        self.history.iter().map(String::as_str)
    }

    /// Unless it is empty or the same as the one before.
    fn remember(&mut self, l: &str) {
        if !l.trim().is_empty() && l.len() <= LINE && self.history.back().is_none_or(|b| b != l) {
            self.history.push_back(l.into());
            if self.history.len() > HISTORY {
                self.history.pop_front();
            }
        }
    }

    /// The next line that has the text in it, from `i` on back or forth.
    fn find(&self, what: &str, i: usize, back: bool) -> Option<usize> {
        let fits = |i: &usize| self.history.get(*i).is_some_and(|l| l.contains(what));
        if back { (0..(i + 1).min(self.history.len())).rev().find(fits) } else { (i..self.history.len()).find(fits) }
    }

    /// Read a line from a terminal that neither echoes nor edits. `None` for Ctrl-D and at
    /// the end of input. The line is remembered.
    pub fn read(&mut self, prompt: &str, input: &mut Input, out: &mut dyn Write, complete: &mut Complete) -> io::Result<Option<String>> {
        let mut screen = Screen { columns: self.columns, row: 0 };
        let mut t = Text::default();
        let mut hist = self.history.len();
        // What was typed before an older line was looked at.
        let mut draft = Text::default();
        let mut undo: Vec<Text> = vec![];
        let mut search: Option<Search> = None;
        let mut last = Press::Other;
        // The word that Alt-. has put there last, and from which line.
        let mut argument: Option<(usize, usize)> = None;
        let mut drawn = false;
        self.long = false;
        loop {
            if !drawn {
                match &search {
                    None => screen.draw(out, prompt, &t)?,
                    Some(s) => {
                        let hit = self.history.get(s.i).filter(|l| l.contains(&s.what));
                        let p = format!("({}reverse-i-search)`{}': ", if hit.is_some() || s.what.is_empty() { "" } else { "failed " }, s.what);
                        screen.draw(out, &p, &t)?;
                    }
                }
            }
            drawn = false;
            out.flush()?;
            let b = match input(None)? {
                None => return Ok(None),
                Some(Key::Rest) => continue,
                Some(Key::Byte(b)) => b,
                Some(Key::Notice(n)) => {
                    show(out, &mut screen, &n)?;
                    continue;
                }
                Some(Key::Columns(n)) => {
                    self.columns = n;
                    screen.columns = n;
                    continue;
                }
            };
            // Alone it ends a search. Whoever uses it for other keys can take their time.
            let mut rest = (b == 27 && search.is_some()).then_some(ESCAPE);
            let mut next = || byte(input, out, &mut screen, rest.take());
            let Some(p) = press(b, &mut next)? else { return Ok(None) };
            if p != Press::Alt('.') {
                argument = None;
            }
            if matches!(p, Press::Char(_)) && t.l.len() >= LINE && search.is_none() {
                self.long = true;
                drawn = true;
                continue;
            }
            self.long &= !t.l.is_empty();
            if let Some(s) = &mut search {
                match p {
                    Press::Char(c) if s.what.len() < LINE => s.what.push(c),
                    Press::Backspace => drop(s.what.pop()),
                    Press::Ctrl(18) if !s.what.is_empty() && s.i > 0 => s.i -= 1,
                    Press::Ctrl(19) if !s.what.is_empty() => s.i += 1,
                    Press::Ctrl(18 | 19) => {}
                    _ => {
                        if matches!(p, Press::Ctrl(3 | 7)) {
                            t = std::mem::take(&mut s.old);
                        } else {
                            hist = s.i;
                        }
                        search = None;
                        screen.draw(out, prompt, &t)?;
                        if p != Press::Ctrl(7) {
                            // The key does what it does without a search.
                            if let Some(r) = self.edit(p, &mut t, &mut last, &mut undo, &mut hist, &mut draft, &mut argument) {
                                if let Some(l) = self.leave(r, out, &mut screen, prompt, &t)? {
                                    return Ok(l);
                                }
                            }
                        }
                        continue;
                    }
                }
                let forth = p == Press::Ctrl(19);
                if let Some(i) = self.find(&s.what, s.i, !forth) {
                    s.i = i;
                    let l = &self.history[i];
                    t = Text::new(l);
                    t.at = l.find(&s.what).map_or(0, |b| l[..b].chars().count());
                } else if forth {
                    s.i = s.i.saturating_sub(1);
                }
                continue;
            }
            let before = t.l.len();
            match p {
                Press::Ctrl(18 | 19) if !self.history.is_empty() => {
                    search = Some(Search { what: String::new(), i: hist.min(self.history.len() - 1), old: t.clone() });
                    continue;
                }
                // The next key stands for itself.
                Press::Ctrl(22) => {
                    let Some(b) = next()? else { return Ok(None) };
                    if let Some(Press::Char(c)) = press(b, &mut next)?.filter(|_| t.l.len() < LINE) {
                        save(&mut undo, &t);
                        t.insert([c]);
                    }
                    last = Press::Other;
                }
                Press::Ctrl(9) if t.before().trim().is_empty() && last != p => last = p,
                Press::Ctrl(9) | Press::Char('?') => {
                    last = p;
                    let a = complete(&t.before())?;
                    if p == Press::Char('?') || !add(&mut t, &a, &mut undo) {
                        screen.leave(out, prompt, &t, if p == Press::Char('?') { "?" } else { "" })?;
                        out.write_all(choices(&a, self.columns).replace('\n', "\r\n").as_bytes())?;
                    }
                }
                Press::Ctrl(12) => {
                    out.write_all(CLEAR)?;
                    screen.row = 0;
                }
                _ => match self.edit(p, &mut t, &mut last, &mut undo, &mut hist, &mut draft, &mut argument) {
                    Some(r) => {
                        if let Some(l) = self.leave(r, out, &mut screen, prompt, &t)? {
                            return Ok(l);
                        }
                    }
                    None => drawn = matches!(p, Press::Char(_)) && t.l.len() == before + 1 && screen.append(out, prompt, &t)?,
                },
            }
        }
    }

    /// The end of a line.
    fn leave(&mut self, r: End, out: &mut dyn Write, screen: &mut Screen, prompt: &str, t: &Text) -> io::Result<Option<Option<String>>> {
        screen.leave(out, prompt, t, if matches!(r, End::Stop) { "^C" } else { "" })?;
        out.flush()?;
        Ok(Some(match r {
            // What there is of it is another statement.
            End::Enter if self.long => {
                out.write_all(b"% the line is too long\r\n")?;
                Some(String::new())
            }
            End::Enter => {
                let l = t.string();
                self.remember(&l);
                Some(l)
            }
            End::Stop => Some(String::new()),
            End::ToTop => Some("end".into()),
            End::Close => None,
        }))
    }

    /// Everything that only changes the text.
    #[expect(clippy::too_many_arguments, reason = "all of it is the state of one line")]
    fn edit(&mut self, p: Press, t: &mut Text, last: &mut Press, undo: &mut Vec<Text>, hist: &mut usize, draft: &mut Text, argument: &mut Option<(usize, usize)>) -> Option<End> {
        let before = std::mem::replace(last, p);
        // Letters that were typed one after the other are taken back together.
        let word = |p| matches!(p, Press::Char(c) if c != ' ');
        let old = (!word(p) || !word(before)).then(|| t.clone());
        // Several cuts one after the other are one.
        let mut cut = |t: &mut Text, from: usize, to: usize, back: bool| {
            let v: Vec<char> = t.l.drain(from..to).collect();
            t.at = from;
            if !matches!(before, Press::Ctrl(11 | 21 | 23) | Press::Alt('d' | '\x7f')) {
                self.cut.clear();
            }
            let at = if back { 0 } else { self.cut.len() };
            self.cut.splice(at..at, v);
        };
        match p {
            Press::Ctrl(10 | 13) => return Some(End::Enter),
            Press::Ctrl(3) => return Some(End::Stop),
            Press::Ctrl(26) => return Some(End::ToTop),
            Press::Ctrl(4) if t.l.is_empty() => return Some(End::Close),
            Press::Char(c) => t.insert([c]),
            Press::Ctrl(1) | Press::Home => t.at = 0,
            Press::Ctrl(5) | Press::End => t.at = t.l.len(),
            Press::Ctrl(2) | Press::Left => t.at = t.at.saturating_sub(1),
            Press::Ctrl(6) | Press::Right => t.at = (t.at + 1).min(t.l.len()),
            Press::WordLeft | Press::Alt('b') => t.at = t.back(false),
            Press::WordRight | Press::Alt('f') => t.at = t.forward(),
            Press::Ctrl(4) | Press::Delete => {
                if t.at < t.l.len() {
                    t.l.remove(t.at);
                }
            }
            Press::Backspace => {
                if t.at > 0 {
                    t.at -= 1;
                    t.l.remove(t.at);
                }
            }
            Press::Ctrl(11) => cut(t, t.at, t.l.len(), false),
            Press::Ctrl(21) => cut(t, 0, t.at, true),
            Press::Ctrl(23) => cut(t, t.back(true), t.at, true),
            Press::Alt('\x7f') => cut(t, t.back(false), t.at, true),
            Press::Alt('d') => cut(t, t.at, t.forward(), false),
            Press::Ctrl(25) if t.l.len() + self.cut.len() <= LINE => t.insert(self.cut.iter().copied()),
            Press::Ctrl(20) if t.at > 0 && t.l.len() > 1 => {
                let i = t.at.min(t.l.len() - 1);
                t.l.swap(i - 1, i);
                t.at = i + 1;
            }
            Press::Ctrl(31) => {
                if let Some(o) = undo.pop() {
                    *t = o;
                }
                return None;
            }
            Press::Ctrl(14 | 16) | Press::Up | Press::Down | Press::Alt('<' | '>') => {
                let n = self.history.len();
                if *hist >= n {
                    *draft = t.clone();
                }
                *hist = match p {
                    Press::Ctrl(16) | Press::Up => hist.saturating_sub(1),
                    Press::Alt('<') => 0,
                    Press::Alt(_) => n,
                    _ => (*hist + 1).min(n),
                };
                *t = self.history.get(*hist).map_or_else(|| draft.clone(), |l| Text::new(l));
                undo.clear();
                return None;
            }
            // The last word of the line before, and of those before that.
            Press::Alt('.' | '_') => {
                let (i, len) = argument.unwrap_or((self.history.len(), 0));
                if let Some(w) = i.checked_sub(1).and_then(|i| self.history[i].split_whitespace().next_back()).filter(|w| t.l.len() + w.len() <= LINE) {
                    t.l.drain(t.at - len..t.at);
                    t.at -= len;
                    t.insert(w.chars());
                    *argument = Some((i - 1, w.chars().count()));
                    *last = Press::Alt('.');
                }
            }
            _ => {}
        }
        if let Some(o) = old.filter(|o| o.l != t.l) {
            save(undo, &o);
        }
        None
    }
}

/// How somebody ends a line.
enum End {
    Enter,
    Stop,
    ToTop,
    Close,
}

/// The oldest ones go first.
fn save(undo: &mut Vec<Text>, t: &Text) {
    undo.push(t.clone());
    while undo.len() > UNDO || undo.len() * t.l.len() > UNDO_TEXT {
        undo.remove(0);
    }
}

/// Above the line that is being edited.
fn show(out: &mut dyn Write, screen: &mut Screen, notice: &str) -> io::Result<()> {
    if screen.row > 0 {
        write!(out, "\x1b[{}A", screen.row)?;
    }
    screen.row = 0;
    write!(out, "\r\x1b[J*** {notice}\r\n")
}

/// The next byte of a key that has several.
fn byte(input: &mut Input, out: &mut dyn Write, screen: &mut Screen, rest: Option<Duration>) -> io::Result<Option<u8>> {
    loop {
        match input(rest)? {
            None => return Ok(None),
            // Which is in no character.
            Some(Key::Rest) => return Ok(Some(0xff)),
            Some(Key::Byte(b)) => return Ok(Some(b)),
            Some(Key::Notice(n)) => show(out, screen, &n)?,
            Some(Key::Columns(n)) => screen.columns = n,
        }
    }
}

/// Which key begins with this byte. `None` at the end of input.
fn press(b: u8, next: &mut dyn FnMut() -> io::Result<Option<u8>>) -> io::Result<Option<Press>> {
    Ok(Some(match b {
        8 | 127 => Press::Backspace,
        27 => {
            // ESC [ letter, ESC O letter, ESC [ number ~, or a key with Alt.
            let Some(b) = next()? else { return Ok(None) };
            if b != b'[' && b != b'O' {
                return Ok(Some(match b {
                    8 | 127 => Press::Alt('\x7f'),
                    32..127 => Press::Alt(b as char),
                    b'\r' | b'\n' => Press::Ctrl(b),
                    _ => Press::Other,
                }));
            }
            let (mut n, mut with) = (0u32, 0u32);
            loop {
                let Some(c) = next()? else { return Ok(None) };
                match c {
                    b'0'..=b'9' => with = with.wrapping_mul(10).wrapping_add(u32::from(c - b'0')),
                    b';' => n = std::mem::take(&mut with),
                    _ => {
                        // `5` is Ctrl and `3` is Alt.
                        let (n, word) = if n == 0 { (with, false) } else { (n, with == 5 || with == 3) };
                        break match (c, n) {
                            (b'A', _) => Press::Up,
                            (b'B', _) => Press::Down,
                            (b'C', _) if word => Press::WordRight,
                            (b'D', _) if word => Press::WordLeft,
                            (b'C', _) => Press::Right,
                            (b'D', _) => Press::Left,
                            (b'c', _) => Press::WordRight,
                            (b'd', _) => Press::WordLeft,
                            (b'H', _) | (b'~', 1 | 7) => Press::Home,
                            (b'F', _) | (b'~', 4 | 8) => Press::End,
                            (b'~', 3) => Press::Delete,
                            _ => Press::Other,
                        };
                    }
                }
            }
        }
        0..32 => Press::Ctrl(b),
        32..127 => Press::Char(b as char),
        // The rest of a UTF-8 character.
        0xc0.. => {
            let mut v = vec![b];
            for _ in 0..(b.leading_ones() as usize - 1).min(3) {
                v.extend(next()?);
            }
            std::str::from_utf8(&v).ok().and_then(|s| s.chars().next()).map_or(Press::Other, Press::Char)
        }
        _ => Press::Other,
    }))
}

/// One line of an answer of `Session::complete`: what can follow, whether it is to be typed
/// as it is, what it means, and names that fit.
fn parts(l: &str) -> (&str, bool, &str, Vec<&str>) {
    let mut p = l.split('\t');
    let w = p.next().unwrap_or("");
    (w.trim(), !w.starts_with(' '), p.next().unwrap_or(""), p.next().map_or(vec![], |v| v.split(' ').collect()))
}

/// Add what all possibilities have in common. False if that is nothing.
fn add(t: &mut Text, a: &[String], undo: &mut Vec<Text>) -> bool {
    let words: Vec<&str> = a.iter().flat_map(|l| match parts(l) {
        (w, true, ..) => vec![w],
        (.., v) => v,
    }).collect();
    let before = t.before();
    let part = before.rsplit(char::is_whitespace).next().unwrap_or("").len();
    let mut more: String = common_prefix(&words).get(part..).unwrap_or("").into();
    if words.len() == 1 {
        more.push(' ');
    }
    if !more.is_empty() {
        save(undo, t);
        // There is a space already in the middle of a line.
        if more.ends_with(' ') && t.l.get(t.at) == Some(&' ') {
            more.pop();
            t.insert(more.chars());
            t.at += 1;
            return true;
        }
        t.insert(more.chars());
        return true;
    }
    false
}

/// What can follow, for people.
pub fn choices(a: &[String], columns: usize) -> String {
    if a.is_empty() {
        return "% There is no matched command.\n".into();
    }
    let all: Vec<_> = a.iter().map(|l| parts(l)).collect();
    let long = all.iter().map(|w| w.0.len()).max().unwrap_or(0) + 2;
    let columns = if columns == 0 { 80 } else { columns.max(20) };
    let mut s = String::new();
    for (w, _, help, values) in all {
        s += format!("  {w:<long$}{help}").trim_end();
        s.push('\n');
        // Names below it, in lines.
        let mut line = String::new();
        for v in values {
            if !line.is_empty() && 5 + line.len() + 1 + v.len() > columns {
                s += &format!("     {line}\n");
                line.clear();
            }
            line += if line.is_empty() { "" } else { " " };
            line += v;
        }
        if !line.is_empty() {
            s += &format!("     {line}\n");
        }
    }
    s
}

fn common_prefix<'a>(w: &[&'a str]) -> &'a str {
    let Some(first) = w.first() else { return "" };
    let n = w.iter().map(|x| x.bytes().zip(first.bytes()).take_while(|(a, b)| a == b).count()).min().unwrap_or(0);
    first.get(..n).unwrap_or("")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A terminal that understands what we send.
    #[derive(Default)]
    struct Fake {
        columns: usize,
        rows: Vec<Vec<char>>,
        at: (usize, usize),
    }

    impl Fake {
        fn show(&mut self, s: &str) {
            let mut c = s.chars().peekable();
            while let Some(x) = c.next() {
                match x {
                    '\r' => self.at.1 = 0,
                    '\n' => self.at.0 += 1,
                    '\x1b' => {
                        assert_eq!(c.next(), Some('['));
                        let mut n = String::new();
                        while let Some(d) = c.next_if(char::is_ascii_digit) {
                            n.push(d);
                        }
                        let n: usize = n.parse().unwrap_or(0);
                        match c.next() {
                            Some('A') => self.at.0 = self.at.0.checked_sub(n).expect("above the screen"),
                            Some('C') => self.at.1 += n,
                            Some('J') if n == 0 => {
                                self.rows.truncate(self.at.0 + 1);
                                if let Some(r) = self.rows.get_mut(self.at.0) {
                                    r.truncate(self.at.1);
                                }
                            }
                            x => panic!("{x:?}"),
                        }
                    }
                    x => {
                        let w = width(x);
                        if self.at.1 + w > self.columns {
                            self.at = (self.at.0 + 1, 0);
                        }
                        self.rows.resize(self.rows.len().max(self.at.0 + 1), vec![]);
                        let r = &mut self.rows[self.at.0];
                        r.resize(r.len().max(self.at.1 + w), ' ');
                        r[self.at.1] = x;
                        self.at.1 += w;
                    }
                }
            }
        }
        fn text(&self) -> Vec<String> {
            self.rows.iter().map(|r| r.iter().collect()).collect()
        }
    }

    fn keys(e: &mut Editor, columns: usize, typed: &str, answers: &[&str]) -> (Vec<Option<String>>, Fake) {
        let mut out = vec![];
        let mut first = Some(Key::Columns(columns));
        let mut b = typed.bytes().peekable();
        let mut lines = vec![];
        loop {
            let l = e.read("r# ", &mut |rest| Ok(first.take().or_else(|| b.next().map(|b| if b == 0 && rest.is_some() { Key::Rest } else { Key::Byte(b) }))), &mut out, &mut |_| Ok(answers.iter().map(|s| s.to_string()).collect())).unwrap();
            let end = l.is_none();
            lines.push(l);
            if end || b.peek().is_none() {
                break;
            }
        }
        let mut f = Fake { columns, ..Fake::default() };
        f.show(std::str::from_utf8(&out).unwrap());
        (lines, f)
    }

    /// What comes of these keys.
    fn line(typed: &str) -> String {
        let mut e = Editor::with_history(["show ip route".into(), "show bgp summary".into(), "conf t".into()]);
        keys(&mut e, 80, &format!("{typed}\r"), &[]).0.remove(0).unwrap()
    }

    #[test]
    fn keys_of_readline() {
        for (typed, l) in [
            ("abc\x01x\x05y", "xabcy"),
            ("abc\x02\x02x\x06y", "axbyc"),
            ("abc\x1b[D\x1b[Dx\x1b[Cy\x1bOHz\x1b[Fw", "zaxbycw"),
            ("ab cd\x01\x0b", ""),
            ("ab cd\x1b[D\x1b[D\x0bx", "ab x"),
            ("ab cd\x15x", "x"),
            ("ip a.b.c\x17x", "ip x"),
            ("ip a.b.c\x1b\x7fx", "ip a.b.x"),
            ("ab cd\x01\x1bdx", "x cd"),
            ("ab cd ef\x1bb\x1bbx", "ab xcd ef"),
            ("ab cd ef\x1b[1;5D\x1b[1;5Dx\x1b[1;5Cy", "ab xcdy ef"),
            ("ab cd\x01\x1bfx", "abx cd"),
            // Cuts go together, and come back.
            ("ab cd ef\x17\x17x\x19", "ab xcd ef"),
            ("abc\x7f\x08x", "ax"),
            ("abc\x01\x04\x1b[3~", "c"),
            ("sohw\x02\x02\x14", "show"),
            ("ab\x14", "ba"),
            ("ab cd\x1f", "ab "),
            ("ab\x15\x1f", "ab"),
            ("a\x16?b", "a?b"),
            ("x\x10", "conf t"),
            ("x\x1b[A\x1b[A\x1b[B\x1b[By", "xy"),
            ("\x1b<", "show ip route"),
            ("\x12bgp", "show bgp summary"),
            ("\x12show\x12", "show ip route"),
            ("\x12show\x12\x13", "show bgp summary"),
            ("\x12bgp\x05 x", "show bgp summary x"),
            ("ab\x12bgp\x07c", "abc"),
            // Esc ends a search, alone or not.
            ("\x12bgp\x1b\0dx", "show dxbgp summary"),
            ("\x12bgp\x1b", "show bgp summary"),
            ("\x12bgp\x1b[Dx", "showx bgp summary"),
            ("show \x1b.\x12sh\x1b.", "tshow bgp summary"),
            ("ip \x1b.", "ip t"),
            ("ip \x1b.\x1b.\x1b.!", "ip route!"),
            ("\u{e9}\u{4e2d}\x02x", "\u{e9}x\u{4e2d}"),
        ] {
            assert_eq!(line(typed), l, "{typed:?}");
        }
    }

    /// Nobody can fill the memory.
    #[test]
    fn limits() {
        assert!((LINE / 2..=LINE).contains(&line(&("a".to_string() + &"\x15\x19\x19".repeat(40))).len()));
        // What is too long is no line at all, and the next one is not lost.
        let mut e = Editor::default();
        let full = "a".repeat(LINE / 16) + "\x15" + &"\x19".repeat(16);
        let (l, f) = keys(&mut e, 80, &format!("{full}aaa\rb\r{full}a\x15c\r"), &[]);
        assert_eq!(l, ["", "b", "c"].map(|l| Some(l.to_string())));
        assert_eq!(e.history().collect::<Vec<_>>(), ["b", "c"]);
        assert_eq!(f.text().iter().filter(|l| *l == "% the line is too long").count(), 1);
    }

    /// The last step can always be taken back, however long the line is.
    #[test]
    fn undo_of_long_lines() {
        for n in [100, 300, 2000] {
            let l: String = (0..n).map(|i| format!("AS{i:04} ")).collect();
            assert_eq!(line(&format!("{l}x\x17\x1f")), format!("{l}x"));
        }
    }

    #[test]
    fn ends() {
        let mut e = Editor::default();
        let r = keys(&mut e, 80, "ab\x03ab\x1aab\rab\r\r\x04", &[]).0;
        assert_eq!(r, [Some(""), Some("end"), Some("ab"), Some("ab"), Some(""), None].map(|l| l.map(str::to_string)));
        assert_eq!(e.history().collect::<Vec<_>>(), ["ab"]);
        assert_eq!(keys(&mut e, 80, "ab", &[]).0, [None]);
    }

    /// Long lines on narrow terminals, wherever the end or the cursor is.
    #[test]
    fn long_lines() {
        for columns in 5..12 {
            for n in 0..30 {
                let text: String = ('a'..='z').cycle().take(n).collect();
                for back in 0..=n {
                    let all = format!("r# {text}");
                    let typed = format!("{text}{}", "\x02".repeat(back));
                    let (_, f) = keys(&mut Editor::default(), columns, &typed, &[]);
                    assert_eq!(f.text().concat(), all, "{columns} {n} {back}");
                    let at = all.len() - back;
                    assert_eq!(f.at, (at / columns, at % columns), "{columns} {n} {back}");
                    // One more in the middle, and one less.
                    let (_, f) = keys(&mut Editor::default(), columns, &format!("{typed}X"), &[]);
                    assert_eq!(f.text().concat(), format!("{}X{}", &all[..at], &all[at..]));
                    let (_, f) = keys(&mut Editor::default(), columns, &format!("{typed}X\x7f\x01"), &[]);
                    assert_eq!((f.text().concat(), f.at), (all, (0, 3)));
                }
            }
        }
        // A wide character does not fit into the last column.
        let (_, f) = keys(&mut Editor::default(), 6, "ab\u{4e2d}\x02\x02x", &[]);
        assert_eq!((f.text().concat().replace(' ', ""), f.at), ("r#axb\u{4e2d}".into(), (0, 5)));
    }

    #[test]
    fn completion() {
        let one = |typed: &str, a: &[&str]| {
            let (l, f) = keys(&mut Editor::default(), 40, &format!("{typed}\r"), a);
            (l[0].clone().unwrap(), f.text())
        };
        assert_eq!(one("sh\t", &["show\tLook"]).0, "show ");
        assert_eq!(one("sh ip\x01\x06\x06\t", &["show\tLook"]).0, "show ip");
        assert_eq!(one("show i\t", &["interface\t", "isis\t"]), ("show i".into(), ["r# show i", "  interface", "  isis", "r# show i"].map(String::from).into()));
        assert_eq!(one("show i\t", &["interface\t", "interval\t"]).0, "show inter");
        // Names to be filled in.
        assert_eq!(one("interface e\t", &[" IFNAME\tInterface\teth0 eth1"]).0, "interface eth");
        assert_eq!(one("interface eth1\t", &[" IFNAME\tInterface\teth1"]).0, "interface eth1 ");
        assert_eq!(one("x ?", &[" IFNAME\tInterface\teth0 eth1", "json\tFor programs"]).1, ["r# x ?", "  IFNAME  Interface", "     eth0 eth1", "  json    For programs", "r# x "]);
        assert_eq!(one("x?", &[]).1[1], "% There is no matched command.");
        // At the beginning only for the second time: what is pasted can begin with one.
        assert_eq!(one("\tx", &["show\t"]).0, "x");
        assert_eq!(one("\t\t", &["show\t", "write\t"]).1.len(), 4);
        let names: Vec<String> = (0..20).map(|i| format!("eth{i}")).collect();
        assert!(choices(&[format!(" IFNAME\t\t{}", names.join(" "))], 40).lines().all(|l| l.len() <= 40));
    }

    #[test]
    fn notices() {
        let mut out = vec![];
        let mut k = vec![Key::Columns(6), Key::Byte(b'a'), Key::Byte(b'b'), Key::Byte(b'c'), Key::Byte(b'd'), Key::Notice("up".into()), Key::Byte(b'e')].into_iter();
        Editor::default().read("r# ", &mut |_| Ok(k.next()), &mut out, &mut |_| Ok(vec![])).unwrap();
        let mut f = Fake { columns: 6, ..Fake::default() };
        f.show(std::str::from_utf8(&out).unwrap());
        assert_eq!(f.text(), ["*** up", "r# abc", "de"]);
    }
}
