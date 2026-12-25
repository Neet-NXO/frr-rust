//! Executing lines: most in `frr`, and some here.

use crate::client::{Client, Status};
use crate::terminal::Terminal;
use frr::edit::{Editor, CLEAR};
use frr::logging::local_time;
use frr::pager;
use frr::search::Filter;
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime};

/// How long `frr` may be away while another version of it takes its place.
const AWAY: Duration = Duration::from_secs(60);

pub struct Shell {
    pub client: Client,
    pub editor: Editor,
    /// Of `output file`.
    pub file: Option<File>,
    /// Lines at a time, if somebody has said it.
    pub lines: Option<usize>,
    /// Say when each command was executed.
    pub stamp: bool,
    /// Where commands are noted, `VTYSH_LOG`.
    pub log: Option<File>,
    /// If this is one.
    pub terminal: Option<Terminal>,
}

impl Shell {
    pub fn new(client: Client) -> Shell {
        Shell { client, editor: Editor::default(), file: None, lines: None, stamp: false, log: None, terminal: None }
    }

    /// Where the output goes.
    pub fn out(&self) -> io::Result<Box<dyn Write>> {
        Ok(match &self.file {
            Some(f) => Box::new(f.try_clone()?),
            None => Box::new(io::stdout()),
        })
    }

    /// Before each command.
    pub fn note(&mut self, line: &str) -> io::Result<()> {
        if let Some(f) = &mut self.log {
            writeln!(f, "{}:{} {line}", local_time(SystemTime::now()), std::env::var("USER").as_deref().unwrap_or("boot"))?;
        }
        if self.stamp && !line.trim().is_empty() && !line.starts_with("exit") {
            writeln!(self.out()?, "% {}\n", local_time(SystemTime::now()))?;
        }
        Ok(())
    }

    /// One line of a script. What it begins with can have a meaning for `frr`.
    pub fn execute(&mut self, line: &str) -> io::Result<Status> {
        let line = line.trim_start_matches(|c: char| c.is_whitespace() || c.is_control());
        self.note(line)?;
        let a = self.client.ask(line, &mut self.out()?)?;
        if let Some(c) = a.local {
            let mut out = self.out()?;
            self.local(&c, &mut out)?;
            out.flush()?;
        }
        if a.status == Status::Follow { self.follow() } else { Ok(a.status) }
    }

    /// After a command that was executed: what another `frr` must be told again.
    pub fn done(&mut self, line: &str) {
        let w: Vec<&str> = line.split_whitespace().skip_while(|w| *w == "do").collect();
        let monitor = |a: &str, b: &str| "terminal".starts_with(a) && "monitor".starts_with(b);
        let (on, module) = match w[..] {
            ["no", t, m, ref module @ ..] | [t, "no", m, ref module @ ..] if monitor(t, m) => (false, module),
            [t, m, ref module @ ..] if monitor(t, m) => (true, module),
            _ => return,
        };
        // One for all is the last word, one for a module is about that.
        let all = &mut self.client.monitor;
        let line = w.join(" ");
        all.retain(|l| !module.is_empty() && *l != line);
        if on || !module.is_empty() {
            all.push(line);
        }
    }

    /// Tell how something goes on that has begun, across the end of this server.
    pub fn follow(&mut self) -> io::Result<Status> {
        let mut said = 0;
        loop {
            let mut text = vec![];
            match self.client.ask(&format!("upgrade follow {said}"), &mut text) {
                Ok(a) => {
                    self.out()?.write_all(&text)?;
                    said += text.iter().filter(|c| **c == b'\n').count();
                    if a.status != Status::Follow {
                        return Ok(a.status);
                    }
                    std::thread::sleep(Duration::from_millis(200));
                }
                Err(_) => self.client.again(AWAY)?,
            }
        }
    }

    /// A command that `frr` leaves to us, with its words in full. A filter can follow.
    pub fn local(&mut self, command: &str, out: &mut dyn Write) -> io::Result<()> {
        let Some((c, f)) = command.split_once(" | ") else { return self.unfiltered(command, true, out) };
        match Filter::new(f, out) {
            Ok(mut out) => self.unfiltered(c, false, &mut out).and_then(|_| out.finish()),
            Err(e) => writeln!(out, "% {e}"),
        }
    }

    fn unfiltered(&mut self, command: &str, direct: bool, out: &mut dyn Write) -> io::Result<()> {
        if let Some(l) = pager::setting(command) {
            self.lines = l;
            return Ok(());
        }
        let w: Vec<&str> = command.split(' ').collect();
        match w[..] {
            ["clear"] => out.write_all(CLEAR),
            ["show", "history"] => self.editor.history().try_for_each(|l| writeln!(out, "{l}")),
            ["output", "file", f] => {
                match OpenOptions::new().append(true).create(true).open(f) {
                    Ok(f) => self.file = Some(f),
                    Err(e) => writeln!(out, "% {f}: {e}")?,
                }
                Ok(())
            }
            ["no", "output", ..] => {
                self.file = None;
                Ok(())
            }
            _ => match program(&w) {
                Some(w) => self.start(&w, direct && self.file.is_none(), out),
                None => writeln!(out, "% cannot do this: {command}"),
            },
        }
    }

    /// Another program, which Ctrl-C ends.
    fn start(&mut self, w: &[&str], direct: bool, out: &mut dyn Write) -> io::Result<()> {
        out.flush()?;
        let mut c = Command::new(w[0]);
        // Standard input can have more commands for us.
        c.args(&w[1..]).stdin(Stdio::null());
        if !direct {
            c.stdout(Stdio::piped());
        }
        if let Some(t) = &self.terminal {
            t.lend()?;
        }
        match c.spawn() {
            Ok(mut p) => {
                let r = p.stdout.take().map_or(Ok(0), |mut o| io::copy(&mut o, out));
                p.wait()?;
                r.map(drop)
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => writeln!(out, "% {} is not installed", w[0]),
            Err(e) => writeln!(out, "% {}: {e}", w[0]),
        }
    }
}

/// What to start for a command. Nobody can give it options in place of a name.
fn program<'a>(w: &[&'a str]) -> Option<Vec<&'a str>> {
    if w.iter().any(|w| w.starts_with('-')) {
        return None;
    }
    let (six, rest) = match w {
        [_, "ipv6", rest @ ..] if !rest.is_empty() => (true, rest),
        [_, "ip", rest @ ..] if !rest.is_empty() => (false, rest),
        [_, rest @ ..] => (false, rest),
        _ => return None,
    };
    let (to, mut opt) = rest.split_first()?;
    if w[0] == "mtrace" {
        return Some([&["mtracebis", *to], opt].concat());
    }
    let mut v = vec![w[0]];
    if six {
        v.push("-6");
    }
    loop {
        opt = match opt {
            [] => break,
            ["source", a, rest @ ..] => {
                v.extend(["-I", a]);
                rest
            }
            ["count", n, rest @ ..] => {
                v.extend(["-c", n]);
                rest
            }
            ["dontfragment", rest @ ..] => {
                v.extend(["-M", "do"]);
                rest
            }
            _ => return None,
        };
    }
    v.push(*to);
    Some(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn programs() {
        let p = |s: &str| program(&s.split(' ').collect::<Vec<_>>()).map(|v| v.join(" "));
        assert_eq!(p("ping 192.0.2.1").unwrap(), "ping 192.0.2.1");
        assert_eq!(p("ping ip 192.0.2.1 source eth0 count 3 dontfragment").unwrap(), "ping -I eth0 -c 3 -M do 192.0.2.1");
        assert_eq!(p("ping ipv6 2001:db8::1 count 3").unwrap(), "ping -6 -c 3 2001:db8::1");
        assert_eq!(p("traceroute ipv6 host").unwrap(), "traceroute -6 host");
        assert_eq!(p("mtrace 192.0.2.1 239.0.0.1").unwrap(), "mtracebis 192.0.2.1 239.0.0.1");
        assert_eq!(p("ping -f"), None);
    }
}
