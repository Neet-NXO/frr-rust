//! The connection to `frr`. What it says is described in `frr::server`.

use frr::password;
use frr::server::{DONE, FOLLOW, KEEP, LEFT, LOAD, LOCAL, NOTICE, ONLY, TERMINAL, WARNING};
use std::collections::VecDeque;
use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Status {
    Done,
    Warning,
    Failed,
    /// It goes on, see [`FOLLOW`].
    Follow,
    /// After `exit`.
    Left,
}

pub struct Answer {
    pub status: Status,
    /// A command that is to be executed here.
    pub local: Option<String>,
}

pub struct Client {
    path: String,
    /// Somebody sits at a terminal.
    terminal: bool,
    /// The only module that is asked for.
    module: Option<String>,
    /// The command that shows the log here, if one does.
    pub monitor: Option<String>,
    tx: UnixStream,
    pub rx: BufReader<UnixStream>,
    pub prompt: String,
    /// What the server has said without being asked.
    pub notices: VecDeque<String>,
    /// The server has ended.
    pub lost: bool,
}

impl Client {
    pub fn new(path: &str) -> io::Result<Client> {
        let tx = UnixStream::connect(path)?;
        let rx = BufReader::with_capacity(1 << 16, tx.try_clone()?);
        Ok(Client { path: path.into(), terminal: false, module: None, monitor: None, tx, rx, prompt: String::new(), notices: VecDeque::new(), lost: false })
    }

    /// The same for somebody at a terminal.
    pub fn at_terminal(path: &str) -> io::Result<Client> {
        let mut c = Client::new(path)?;
        c.ask(TERMINAL, &mut io::sink())?;
        c.terminal = true;
        Ok(c)
    }

    /// Ask only for this module. False if there is none of that name, which `out` says.
    pub fn only(&mut self, module: &str, out: &mut dyn Write) -> io::Result<bool> {
        self.module = Some(module.into());
        Ok(self.ask(&format!("{ONLY}{module}"), out)?.status == Status::Done)
    }

    /// Whether only looking is allowed.
    fn looks(&self) -> bool {
        self.prompt.ends_with("> ")
    }

    /// In the same state as ours, but not in the configuration mode.
    fn another(&self) -> io::Result<Client> {
        let mut c = if self.terminal { Client::at_terminal(&self.path)? } else { Client::new(&self.path)? };
        if let Some(m) = &self.module {
            c.only(m, &mut io::sink())?;
        }
        if let Some(m) = &self.monitor {
            c.ask(m, &mut io::sink())?;
            c.monitor = Some(m.clone());
        }
        c.ask(if self.looks() { "disable" } else { "" }, &mut io::sink())?;
        Ok(c)
    }

    /// Connect to the one that has taken the place of ours, if there is one within this time.
    /// Ours can still be about to end.
    pub fn again(&mut self, time: Duration) -> io::Result<()> {
        let end = Instant::now() + time;
        loop {
            match self.another() {
                Ok(mut c) => {
                    self.notices.append(&mut c.notices);
                    c.notices = std::mem::take(&mut self.notices);
                    *self = c;
                    return Ok(());
                }
                Err(e) if Instant::now() >= end => return Err(e),
                Err(_) => std::thread::sleep(Duration::from_millis(100)),
            }
        }
    }

    /// Remember that there is nobody any more. This is not the `BrokenPipe` of our output,
    /// which is no error.
    fn check<T>(&mut self, r: io::Result<T>) -> io::Result<T> {
        self.lost |= r.is_err();
        r.map_err(|e| match e.kind() {
            io::ErrorKind::BrokenPipe | io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset => io::Error::new(io::ErrorKind::ConnectionReset, "frr has ended"),
            _ => e,
        })
    }

    /// What has arrived.
    fn buffer(&mut self) -> io::Result<&[u8]> {
        let r = self.rx.fill_buf().and_then(|b| if b.is_empty() { Err(io::ErrorKind::UnexpectedEof.into()) } else { Ok(()) });
        self.check(r)?;
        Ok(self.rx.buffer())
    }

    /// One line that is not part of an answer.
    pub fn notice(&mut self) -> io::Result<()> {
        let mut l = String::new();
        self.buffer()?;
        let r = self.rx.read_line(&mut l);
        self.check(r)?;
        self.notices.push_back(l.trim_matches(|c| c == NOTICE as char || c == '\n').into());
        Ok(())
    }

    pub fn send(&mut self, line: &str) -> io::Result<()> {
        let r = self.tx.write_all(format!("{}\n", line.replace('\n', " ")).as_bytes());
        self.check(r)
    }

    /// Wait for the answer. Notices can come before it. False after one of them.
    pub fn begun(&mut self) -> io::Result<bool> {
        if self.buffer()?.first() != Some(&NOTICE) {
            return Ok(true);
        }
        self.notice()?;
        Ok(false)
    }

    /// The next part of the text of an answer. `None` at its end.
    pub fn text(&mut self) -> io::Result<Option<Vec<u8>>> {
        let b = self.buffer()?;
        let n = b.iter().position(|c| *c == 0).unwrap_or(b.len());
        let part = b[..n].to_vec();
        self.rx.consume(n.max(1));
        Ok((n > 0).then_some(part))
    }

    /// What follows the text.
    pub fn status(&mut self) -> io::Result<Status> {
        self.buffer()?;
        let mut l = String::new();
        let r = self.rx.read_line(&mut l);
        self.check(r)?;
        l.pop();
        let status = l.drain(..l.len().min(1)).next();
        self.prompt = l;
        Ok(match status.map_or(0, |c| c as u8) {
            DONE => Status::Done,
            FOLLOW => Status::Follow,
            WARNING => Status::Warning,
            LEFT => Status::Left,
            _ => Status::Failed,
        })
    }

    /// Instead of an answer, a command for this program.
    pub fn local(&mut self) -> io::Result<Option<String>> {
        if self.buffer()?.first() != Some(&LOCAL) {
            return Ok(None);
        }
        let mut v = vec![];
        while let Some(b) = self.text()? {
            v.extend(b);
        }
        Ok(Some(String::from_utf8_lossy(&v[1..]).into_owned()))
    }

    /// Copies the answer to `out`.
    pub fn ask(&mut self, line: &str, out: &mut dyn Write) -> io::Result<Answer> {
        self.send(line)?;
        self.answer(out)
    }

    fn answer(&mut self, out: &mut dyn Write) -> io::Result<Answer> {
        while !self.begun()? {}
        let local = self.local()?;
        if local.is_none() {
            while let Some(b) = self.text()? {
                out.write_all(&b)?;
            }
        }
        out.flush()?;
        Ok(Answer { status: self.status()?, local })
    }

    /// Whether a line can be kept, since there is no password in it.
    pub fn keeps(&mut self, line: &str) -> bool {
        let known = self.ask(&format!("{KEEP}{line}"), &mut io::sink()).map(|a| a.status == Status::Done);
        known.unwrap_or_else(|_| password::hide(line) == line)
    }

    /// Add statements to the configuration. `name`: where they are from.
    pub fn load(&mut self, name: &str, text: &[u8], out: &mut dyn Write) -> io::Result<Status> {
        self.send(&format!("{LOAD}{} {name}", text.len()))?;
        let r = self.tx.write_all(text);
        self.check(r)?;
        Ok(self.answer(out)?.status)
    }

    /// What can follow, a line for each.
    pub fn complete(&mut self, before: &str) -> io::Result<Vec<String>> {
        let mut a = vec![];
        self.ask(&format!("\t{before}"), &mut a)?;
        Ok(String::from_utf8_lossy(&a).lines().map(str::to_string).collect())
    }
}
