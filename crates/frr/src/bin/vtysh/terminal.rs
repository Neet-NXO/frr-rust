//! Somebody at a terminal: the keys, and answers a screen at a time.

use crate::client::{Client, Status};
use crate::history;
use crate::shell::Shell;
use frr::edit::Key;
use frr::pager::{self, Pager};
use frr::server::{FINISH, KEEP};
use rustix::termios::{tcgetattr, tcgetwinsize, tcsetattr, InputModes, LocalModes, OptionalActions, SpecialCodeIndex, Termios};
use std::cell::RefCell;
use std::collections::VecDeque;
use std::io::{self, Write};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

const CTRL_C: u8 = 3;
/// How long a command may go on after that before we say something.
const PATIENCE: Duration = Duration::from_secs(2);

/// Our own questions are answered in less time than this.
const AT_ONCE: Duration = Duration::from_millis(500);

/// How long a command waits for an `frr` that is just being started.
const BACK: Duration = Duration::from_secs(3);

/// The terminal as it was, and will be again.
pub struct Terminal(Termios);

impl Terminal {
    pub fn new() -> io::Result<Terminal> {
        Ok(Terminal(tcgetattr(io::stdin())?))
    }

    fn set(&self, change: impl FnOnce(&mut Termios)) -> io::Result<()> {
        let mut t = self.0.clone();
        change(&mut t);
        Ok(tcsetattr(io::stdin(), OptionalActions::Drain, &t)?)
    }

    /// Every key comes to us, except that Ctrl-S and Ctrl-Q stop the output while there is
    /// some, and not while a line is edited.
    fn own(&self, editing: bool) -> io::Result<()> {
        self.set(|t| {
            t.local_modes -= LocalModes::ICANON | LocalModes::ECHO | LocalModes::ISIG;
            t.input_modes -= InputModes::ICRNL;
            if editing {
                t.input_modes -= InputModes::IXON;
            }
        })
    }

    /// For another program. If Ctrl-Z stopped that, nobody could let it go on.
    pub fn lend(&self) -> io::Result<()> {
        self.set(|t| t.special_codes[SpecialCodeIndex::VSUSP] = 0)
    }
}

impl Drop for Terminal {
    fn drop(&mut self) {
        let _ = self.set(|_| {});
    }
}

/// What has been typed.
#[derive(Default)]
struct Keys {
    typed: VecDeque<u8>,
    ended: bool,
    /// Width of the terminal that the editor knows.
    columns: usize,
    /// When something was typed last, or could be.
    since: Option<Instant>,
    /// How long nobody may type anything.
    idle: Option<Duration>,
}

impl Keys {
    /// Wait for a key, or the server if there is one to wait for. True if it has something.
    fn wait(&mut self, client: Option<&Client>, time: Option<Duration>) -> bool {
        let mut fds = vec![sys::watch(&io::stdin(), false)];
        fds.extend(client.map(|c| sys::watch(c.rx.get_ref(), false)));
        let said = client.is_some_and(|c| !c.rx.buffer().is_empty());
        // The end of the input would be there again and again.
        sys::poll(&mut fds[self.ended as usize..], if said { Some(Duration::ZERO) } else { time });
        if fds[0].revents != 0 {
            // Not through the buffer of the standard library, whose content `poll` does not know.
            let mut b = [0; 4096];
            let n = rustix::io::retry_on_intr(|| rustix::io::read(io::stdin(), &mut b)).unwrap_or(0);
            self.typed.extend(&b[..n]);
            self.since = Some(Instant::now());
            self.ended = n == 0;
        }
        said || fds.get(1).is_some_and(|f| f.revents != 0)
    }

    /// How long they may still take. An error if that is over.
    fn left(&mut self) -> io::Result<Option<Duration>> {
        let Some(t) = self.idle else { return Ok(None) };
        let left = t.saturating_sub(self.since.get_or_insert_with(Instant::now).elapsed());
        if left.is_zero() && self.typed.is_empty() && !self.ended { Err(io::ErrorKind::TimedOut.into()) } else { Ok(Some(left)) }
    }

    /// The next byte that is typed.
    fn byte(&mut self) -> io::Result<Option<u8>> {
        while self.typed.is_empty() && !self.ended {
            let left = self.left()?;
            self.wait(None, left);
        }
        Ok(self.typed.pop_front())
    }

    /// For the editor. `rest`: how long to wait at most.
    fn next(&mut self, client: &mut Client, rest: Option<Duration>) -> io::Result<Option<Key>> {
        let end = rest.map(|t| Instant::now() + t);
        loop {
            if let Some(n) = client.notices.pop_front() {
                return Ok(Some(Key::Notice(n)));
            }
            let columns = tcgetwinsize(io::stdout()).map_or(0, |s| s.ws_col.into());
            if std::mem::replace(&mut self.columns, columns) != columns {
                return Ok(Some(Key::Columns(columns)));
            }
            if let Some(b) = self.typed.pop_front() {
                return Ok(Some(Key::Byte(b)));
            }
            if self.ended {
                return Ok(None);
            }
            let left = match end.map(|e| e.saturating_duration_since(Instant::now())) {
                Some(Duration::ZERO) => return Ok(Some(Key::Rest)),
                Some(t) => Some(t),
                None => self.left()?,
            };
            // If the server has ended, the next command tells.
            if self.wait(Some(&*client).filter(|c| !c.lost), left) {
                let _ = client.notice();
            }
        }
    }

    /// Somebody has typed or pasted the next command already, and does not want pauses.
    fn command(&self) -> bool {
        let first = self.typed.front().is_some_and(u8::is_ascii_alphabetic);
        first && self.typed.iter().position(|b| matches!(b, b'\r' | b'\n')).is_some_and(|n| n > 1)
    }
}

/// An answer, while somebody waits for it or looks at it. It is read whether they go on or
/// not: what writes it must not have to wait.
struct Arriving<'a> {
    client: &'a mut Client,
    keys: &'a mut Keys,
    text: VecDeque<Vec<u8>>,
    /// What precedes the text has come.
    begun: bool,
    end: bool,
    /// When they have said that they want no more of it.
    stop: Option<Instant>,
    /// They know how to get away.
    told: bool,
}

impl<'a> Arriving<'a> {
    fn new(client: &'a mut Client, keys: &'a mut Keys) -> Arriving<'a> {
        Arriving { client, keys, text: VecDeque::new(), begun: false, end: false, stop: None, told: false }
    }

    /// Wait for more of the answer or a key, or for so long.
    fn step(&mut self, time: Option<Duration>) -> io::Result<()> {
        if self.keys.wait(Some(self.client), self.stop.filter(|_| !self.told).map(|_| PATIENCE).or(time)) {
            if !self.begun {
                self.begun = self.client.begun()?;
            } else {
                match self.client.text()? {
                    Some(t) if self.stop.is_none() => self.text.push_back(t),
                    Some(_) => {}
                    None => self.end = true,
                }
            }
        }
        if !self.end && !self.told && self.stop.is_some_and(|t| t.elapsed() >= PATIENCE) {
            self.told = true;
            println!("The command has not ended yet. Ctrl-C leaves vtysh.");
        }
        Ok(())
    }

    /// Whether they want no more of it. An error if they say so again when it does not end.
    fn stopped(&mut self) -> io::Result<bool> {
        if let Some(n) = self.keys.typed.iter().rposition(|b| *b == CTRL_C) {
            self.keys.typed.drain(..=n);
            if self.told {
                return Err(io::ErrorKind::Interrupted.into());
            }
            if self.stop.is_none() {
                println!("^C");
                self.stop = Some(Instant::now());
                self.text.clear();
            }
        }
        Ok(self.stop.is_some())
    }

    /// A command for this program, if that is the answer.
    fn local(&mut self) -> io::Result<Option<String>> {
        while !self.begun {
            self.stopped()?;
            self.step(None)?;
        }
        let c = self.client.local()?;
        self.end = c.is_some();
        Ok(c)
    }

    fn next(&mut self) -> io::Result<Option<Vec<u8>>> {
        loop {
            // What has come already can be a lot.
            self.keys.wait(None, Some(Duration::ZERO));
            self.stopped()?;
            if let Some(t) = self.text.pop_front() {
                return Ok(Some(t));
            }
            if self.end {
                return Ok(None);
            }
            self.step(None)?;
        }
    }

    /// For the pager.
    fn key(&mut self) -> io::Result<Option<u8>> {
        if self.keys.command() {
            return Ok(Some(b'a'));
        }
        self.keys.since = None;
        while self.keys.typed.is_empty() && !self.keys.ended && !self.end {
            let left = self.keys.left()?;
            self.step(left)?;
        }
        self.keys.byte()
    }
}

/// The whole answer to a question that nobody has typed, and whether they did not want to
/// wait for it any more.
fn ask(client: &mut Client, keys: &mut Keys, line: &str) -> io::Result<(Status, Vec<u8>, bool)> {
    client.send(line)?;
    let mut a = Arriving::new(client, keys);
    let since = Instant::now();
    while !a.begun {
        // What is typed ahead is about what follows.
        if since.elapsed() >= AT_ONCE {
            a.stopped()?;
        }
        a.step(Some(AT_ONCE))?;
    }
    let stopped = a.stop.is_some();
    let mut text = vec![];
    while let Some(b) = client.text()? {
        text.extend(b);
    }
    Ok((client.status()?, text, stopped))
}

/// A screen at a time.
fn show(a: Arriving, height: usize) -> io::Result<()> {
    let a = RefCell::new(a);
    let mut out = io::stdout();
    let mut key = || a.borrow_mut().key();
    let mut p = Pager::new(&mut out, &mut key, height);
    loop {
        let Some(b) = a.borrow_mut().next()? else { break };
        if !p.quit {
            match p.write_all(&b) {
                Err(_) if p.quit => {}
                r => r?,
            }
        }
    }
    out.flush()
}

/// The same with a program such as `less`, if it is more than a screen.
fn show_with(mut a: Arriving, terminal: Option<&Terminal>, program: &str, height: usize) -> io::Result<()> {
    let mut first = vec![];
    let long = |b: &[u8]| b.iter().filter(|b| **b == b'\n').count() > height;
    while !long(&first) {
        let Some(b) = a.next()? else { break };
        first.extend(b);
    }
    if a.stop.is_some() {
        return Ok(());
    }
    let mut p = None;
    if let (true, Some(t)) = (long(&first), terminal) {
        t.lend()?;
        p = Command::new("sh").args(["-c", program]).stdin(Stdio::piped()).spawn().ok();
    }
    let Some((mut p, mut to)) = p.and_then(|mut p| p.stdin.take().map(|i| (p, i))) else {
        let mut out = io::stdout();
        out.write_all(&first)?;
        while let Some(b) = a.next()? {
            out.write_all(&b)?;
        }
        return out.flush();
    };
    let client = a.client;
    std::thread::scope(|s| {
        let (tx, parts) = mpsc::channel::<Vec<u8>>();
        let reader = s.spawn(move || -> io::Result<()> {
            while let Some(b) = client.text()? {
                // Nobody listens any more after the end of the program.
                let _ = tx.send(b);
            }
            Ok(())
        });
        let _ = to.write_all(&first).and_then(|_| parts.iter().try_for_each(|b| to.write_all(&b)));
        drop(to);
        drop(parts);
        p.wait()?;
        reader.join().unwrap_or_else(|_| Err(io::ErrorKind::Other.into()))
    })
}

impl Shell {
    /// One line that somebody has typed.
    fn answer(&mut self, line: &str, keys: &mut Keys) -> io::Result<Status> {
        self.note(line)?;
        self.client.send(line)?;
        let height = if self.file.is_some() || keys.command() { 0 } else { pager::length(line, self.lines.unwrap_or(pager::LINES)) };
        let program = std::env::var("VTYSH_PAGER").ok().filter(|p| !p.is_empty() && height > 0);
        let file = self.file.is_some().then(|| self.out()).transpose()?;
        let mut a = Arriving::new(&mut self.client, keys);
        let local = a.local()?;
        let stopped = a.stop.is_some();
        match (&local, file, &program) {
            (Some(_), ..) => {}
            (None, Some(mut out), _) => {
                while let Some(b) = a.next()? {
                    out.write_all(&b)?;
                }
            }
            (None, None, Some(p)) => {
                let rows = tcgetwinsize(io::stdout()).map_or(0, |s| s.ws_row.into());
                show_with(a, self.terminal.as_ref(), p, if rows > 1 { rows - 1 } else { height })?;
            }
            (None, None, None) => show(a, height)?,
        }
        let status = self.client.status()?;
        if let Some(c) = local.filter(|_| !stopped) {
            if c.starts_with("show") && self.file.is_none() {
                let mut text = vec![];
                self.local(&c, &mut text)?;
                let mut out = io::stdout();
                let mut key = || keys.byte();
                let mut p = Pager::new(&mut out, &mut key, height);
                match p.write_all(&text) {
                    Err(_) if p.quit => {}
                    r => r?,
                }
            } else {
                let mut out = self.out()?;
                self.local(&c, &mut out)?;
                out.flush()?;
            }
        }
        if status == Status::Done {
            self.done(line);
        }
        if status == Status::Follow { self.follow() } else { Ok(status) }
    }

    /// `frr` has ended, and may have been started again. True if the next line can go there.
    fn revive(&mut self) -> bool {
        let top = !self.client.prompt.contains(")# ");
        match self.client.again(BACK) {
            Ok(()) if top => return true,
            Ok(()) => println!("% frr has been started again; you are not in the configuration mode any more"),
            Err(e) => println!("% frr does not answer: {e}"),
        }
        false
    }

    /// Until they leave.
    pub fn interactive(&mut self, history: &history::File, idle: Option<Duration>) -> io::Result<()> {
        self.terminal = Some(Terminal::new()?);
        let own = |s: &Shell, editing| s.terminal.as_ref().map_or(Ok(()), |t| t.own(editing));
        let mut keys = Keys { idle, ..Keys::default() };
        // Whether they know what would be lost.
        let mut warned = false;
        loop {
            own(self, true)?;
            // A command can have taken its time.
            keys.since = None;
            let r = {
                let prompt = self.client.prompt.clone();
                let both = RefCell::new((&mut self.client, &mut keys));
                let mut complete = |before: &str| {
                    let (client, keys) = &mut *both.borrow_mut();
                    match ask(client, keys, &format!("\t{before}")) {
                        Ok((_, a, _)) => Ok(String::from_utf8_lossy(&a).lines().map(str::to_string).collect()),
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => Err(e),
                        // The next command tells.
                        Err(_) => Ok(vec![]),
                    }
                };
                let mut next = |rest| {
                    let (client, keys) = &mut *both.borrow_mut();
                    keys.next(client, rest)
                };
                self.editor.read(&prompt, &mut next, &mut io::stdout(), &mut complete)
            };
            let line = match r {
                Err(e) if e.kind() == io::ErrorKind::TimedOut => {
                    let _ = self.client.limit(BACK).and_then(|()| self.client.ask("end", &mut io::sink()));
                    println!("\nVtysh timed-out, exiting");
                    return Ok(());
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => return Ok(()),
                r => r?,
            };
            own(self, false)?;
            let Some(l) = line else {
                if warned || keys.ended {
                    return Ok(());
                }
                match ask(&mut self.client, &mut keys, FINISH) {
                    Ok((Status::Done, ..)) | Err(_) => return Ok(()),
                    Ok((_, text, _)) => io::stdout().write_all(&text)?,
                }
                warned = true;
                continue;
            };
            warned = false;
            // This also finds out whether `frr` is still there. Only it knows a password that
            // follows an abbreviation.
            let mut kept = None;
            while kept.is_none() {
                kept = match ask(&mut self.client, &mut keys, &format!("{KEEP}{l}")) {
                    Ok((status, _, stopped)) => Some((status == Status::Done && !l.trim().is_empty(), !stopped)),
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => return Ok(()),
                    Err(e) if !self.client.lost => return Err(e),
                    Err(_) if self.revive() => None,
                    // Nothing keeps them here.
                    Err(_) if self.client.lost && matches!(l.trim(), "exit" | "quit" | "q") => return Ok(()),
                    Err(_) => Some((false, false)),
                };
            }
            let (keep, go) = kept.unwrap_or_default();
            if keep {
                history.add(&l);
            }
            if !go {
                continue;
            }
            match self.answer(&l, &mut keys) {
                Ok(Status::Left) => return Ok(()),
                Ok(_) => {}
                Err(_) if self.client.lost => {
                    println!("% frr has ended while it worked on this");
                    self.revive();
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => return Ok(()),
                Err(e) if e.kind() == io::ErrorKind::TimedOut => {
                    println!("\nVtysh timed-out, exiting");
                    return Ok(());
                }
                Err(e) => return Err(e),
            }
        }
    }
}
