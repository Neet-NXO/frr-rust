//! Command line client. All knowledge about commands is in the server.

use std::collections::VecDeque;
use std::io::{self, BufRead, BufReader, IsTerminal, Read, Write};
use std::os::unix::net::UnixStream;
use std::process::ExitCode;

const USAGE: &str = "\
Usage: vtysh [-s SOCKET] [-c COMMAND]... [-f FILE] [-b]

  -c COMMAND  run commands one after the other, then exit
  -f FILE     apply a file of configuration statements together, then exit
  -b          the same with the startup configuration
  -s SOCKET   default /run/frr/vtysh.sock

Without -c, -f or -b, commands are read from the terminal or standard input.
Tab completes, ? shows what can follow.";

struct Server {
    tx: UnixStream,
    rx: BufReader<UnixStream>,
    prompt: String,
}

impl Server {
    /// Copies the answer to `out`. False if the command failed; an error if the
    /// connection ended, which `exit` does too.
    fn ask(&mut self, line: &str, out: &mut dyn Write) -> io::Result<bool> {
        self.tx.write_all(format!("{}\n", line.replace('\n', " ")).as_bytes())?;
        loop {
            let b = self.rx.fill_buf()?;
            if b.is_empty() {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            let end = b.iter().position(|c| *c == 0);
            let n = end.unwrap_or(b.len());
            out.write_all(&b[..n])?;
            self.rx.consume(n);
            if end.is_some() {
                break;
            }
        }
        let mut status = [0; 2];
        self.rx.read_exact(&mut status)?;
        self.prompt.clear();
        self.rx.read_line(&mut self.prompt)?;
        self.prompt.pop();
        out.flush()?;
        Ok(status[1] == b'0')
    }
}

fn main() -> ExitCode {
    let mut socket = "/run/frr/vtysh.sock".to_string();
    let (mut commands, mut file, mut boot) = (vec![], None, false);
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        let v = if matches!(a.as_str(), "-s" | "-c" | "-f") { args.next() } else { None };
        match (a.as_str(), v) {
            ("-s", Some(v)) => socket = v,
            // As in FRR, one -c can hold several lines.
            ("-c", Some(v)) => commands.extend(v.lines().map(str::to_string)),
            ("-f", Some(v)) => file = Some(v),
            ("-b", _) => boot = true,
            _ => {
                eprintln!("{USAGE}");
                return ExitCode::from(if a == "-h" || a == "--help" { 0 } else { 2 });
            }
        }
    }
    let run = || -> io::Result<bool> {
        let tx = UnixStream::connect(&socket)?;
        let mut s = Server { rx: BufReader::with_capacity(1 << 16, tx.try_clone()?), tx, prompt: String::new() };
        if boot {
            return s.ask("configuration reload", &mut io::stdout());
        }
        if let Some(f) = &file {
            let f = std::path::absolute(f)?;
            return s.ask(&format!("configuration load merge {}", f.display()), &mut io::stdout());
        }
        if !commands.is_empty() {
            return each(&mut s, commands.iter().map(|c| Ok(c.clone())));
        }
        if io::stdin().is_terminal() && io::stdout().is_terminal() {
            return interactive(&mut s).map(|_| true);
        }
        each(&mut s, io::stdin().lock().lines())
    };
    match run() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        // As when piped into head.
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("vtysh: {socket}: {e}");
            ExitCode::FAILURE
        }
    }
}

fn each(s: &mut Server, lines: impl Iterator<Item = io::Result<String>>) -> io::Result<bool> {
    let mut ok = true;
    for l in lines {
        let l = l?;
        match s.ask(&l, &mut io::stdout()) {
            Ok(r) => ok &= r,
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof && !l.trim().is_empty() && ["exit", "quit"].iter().any(|w| w.starts_with(l.trim())) => break,
            Err(e) => return Err(e),
        }
    }
    Ok(ok)
}

// ---- terminal ----

/// Raw mode while a line is edited.
struct Raw(libc::termios);
impl Raw {
    fn new() -> io::Result<Raw> {
        unsafe {
            let mut t = std::mem::zeroed();
            if libc::tcgetattr(0, &mut t) != 0 {
                return Err(io::Error::last_os_error());
            }
            let mut r = t;
            r.c_lflag &= !(libc::ICANON | libc::ECHO | libc::ISIG);
            r.c_iflag &= !(libc::IXON | libc::ICRNL);
            libc::tcsetattr(0, libc::TCSADRAIN, &r);
            Ok(Raw(t))
        }
    }
}
impl Drop for Raw {
    fn drop(&mut self) {
        unsafe { libc::tcsetattr(0, libc::TCSADRAIN, &self.0) };
    }
}

fn byte() -> io::Result<Option<u8>> {
    let mut b = [0];
    Ok((io::stdin().lock().read(&mut b)? == 1).then_some(b[0]))
}

fn interactive(s: &mut Server) -> io::Result<()> {
    s.ask("", &mut io::sink())?;
    let mut history = VecDeque::new();
    while let Some(l) = edit(s, &history)? {
        if !l.trim().is_empty() && history.back() != Some(&l) {
            history.push_back(l.clone());
            if history.len() > 1000 {
                history.pop_front();
            }
        }
        match s.ask(&l, &mut io::stdout()) {
            Ok(_) => {}
            // `exit`, whether abbreviated or not.
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// `None` at the end of input.
fn edit(s: &mut Server, history: &VecDeque<String>) -> io::Result<Option<String>> {
    let _raw = Raw::new()?;
    let mut out = io::stdout();
    let (mut l, mut at): (Vec<char>, usize) = (vec![], 0);
    let mut hist = history.len();
    loop {
        let text: String = l.iter().collect();
        write!(out, "\r{}{text}\x1b[K", s.prompt)?;
        if at < l.len() {
            write!(out, "\x1b[{}D", l.len() - at)?;
        }
        out.flush()?;
        let Some(b) = byte()? else { return Ok(None) };
        match b {
            b'\r' | b'\n' => {
                writeln!(out, "\r")?;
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
            14 | 16 => recall(history, &mut hist, b == 16, &mut l, &mut at),
            27 => {
                // ESC [ letter, ESC O letter or ESC [ number ~
                let Some(b'[' | b'O') = byte()? else { continue };
                let (mut n, mut c) = (0u32, byte()?.unwrap_or(0));
                while c.is_ascii_digit() || c == b';' {
                    n = n.wrapping_mul(10).wrapping_add((c as u32).wrapping_sub(48));
                    c = byte()?.unwrap_or(0);
                }
                match (c, n) {
                    (b'A' | b'B', _) => recall(history, &mut hist, c == b'A', &mut l, &mut at),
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
                let mut a = vec![];
                s.ask(&format!("\t{before}"), &mut a)?;
                let a = String::from_utf8_lossy(&a).into_owned();
                let all: Vec<(&str, &str)> = a.lines().filter_map(|l| l.split_once('\t')).collect();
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
                    v.extend(byte()?);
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
