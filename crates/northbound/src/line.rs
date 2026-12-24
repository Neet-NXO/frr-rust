//! Connections to the command line, and the lock on the running configuration.
//!
//! The lock is that of the program `frr`, so it also stops its command line and other
//! programs (RFC 6241, section 7.5). It belongs to a connection and ends with it.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard};

struct Line {
    to: BufReader<UnixStream>,
    /// As whom it has the lock.
    name: String,
}

impl Line {
    fn ask(&mut self, line: &str) -> io::Result<Result<String, String>> {
        self.to.get_mut().write_all(format!("{line}\n").as_bytes())?;
        let mut b = vec![];
        self.to.read_until(0, &mut b)?;
        if b.pop() != Some(0) {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        let mut status = [0];
        self.to.read_exact(&mut status)?;
        // The prompt.
        self.to.read_until(b'\n', &mut vec![])?;
        let text = String::from_utf8_lossy(&b).into_owned();
        Ok(if status[0] == b'0' { Ok(text) } else { Err(text.trim().trim_start_matches("% ").into()) })
    }
}

pub struct CommandLine {
    socket: PathBuf,
    /// Has the lock for the session of ours that has it. Changes go through it, or they
    /// would be refused like those of everybody else.
    held: Mutex<Option<Line>>,
}

impl CommandLine {
    pub fn new(socket: PathBuf) -> CommandLine {
        CommandLine { socket, held: Mutex::default() }
    }

    fn held(&self) -> MutexGuard<'_, Option<Line>> {
        self.held.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn failed(&self, e: io::Error) -> String {
        format!("{}: {e}", self.socket.display())
    }

    fn connect(&self, name: &str) -> Result<Line, String> {
        let s = UnixStream::connect(&self.socket).map_err(|e| self.failed(e))?;
        Ok(Line { to: BufReader::with_capacity(1 << 16, s), name: name.into() })
    }

    /// Execute a command and return what it prints.
    pub fn ask(&self, line: &str) -> Result<String, String> {
        self.connect("")?.ask(line).map_err(|e| self.failed(e))?
    }

    /// The same for what changes the configuration. The caller has made sure that no other
    /// session of ours has the lock.
    pub fn change(&self, line: &str) -> Result<String, String> {
        let mut g = self.held();
        let Some(held) = &mut *g else {
            drop(g);
            return self.ask(line);
        };
        // If the management has restarted it has forgotten the lock.
        if held.ask("show configuration status").is_err() {
            *held = self.locked(&held.name)?;
        }
        held.ask(line).map_err(|e| self.failed(e))?
    }

    fn locked(&self, name: &str) -> Result<Line, String> {
        let mut l = self.connect(name)?;
        l.ask(&format!("configuration lock {name} confirming")).map_err(|e| self.failed(e))??;
        Ok(l)
    }

    /// `own`: a commit that waits to be confirmed is that of the same session.
    pub fn lock(&self, name: &str, own: bool) -> Result<(), String> {
        if !own && self.ask("show configuration status")?.contains("unless you enter `commit`") {
            return Err("a commit is to be confirmed".into());
        }
        let l = self.locked(name)?;
        *self.held() = Some(l);
        Ok(())
    }

    /// Let others change the configuration again.
    pub fn unlock(&self) {
        if let Some(mut l) = self.held().take() {
            let _ = l.ask("configuration unlock");
        }
    }
}
