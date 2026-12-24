use lexopt::prelude::*;
use std::io::{self, BufRead, BufReader, IsTerminal, Read, Write};
use std::os::unix::net::UnixStream;
use std::process::ExitCode;

const USAGE: &str = "\
Usage: zctl [-s SOCKET] [-c COMMAND]...
Runs commands on zebrad, from standard input if there is no -c. Sections work as
in a configuration file:

  zctl -c 'show interface brief'
  zctl -c 'interface eth1' -c 'ip address 192.0.2.1/24' -c 'no shutdown'";

fn main() -> ExitCode {
    let mut socket = "/run/zebra-rs.sock".to_string();
    let mut commands = vec![];
    let mut p = lexopt::Parser::from_env();
    let mut parse = || -> Result<(), lexopt::Error> {
        while let Some(o) = p.next()? {
            match o {
                Short('s') => socket = p.value()?.string()?,
                Short('c') => commands.push(p.value()?.string()?),
                o => return Err(o.unexpected()),
            }
        }
        Ok(())
    };
    if let Err(e) = parse() {
        eprintln!("zctl: {e}\n\n{USAGE}");
        return ExitCode::from(2);
    }
    match run(&socket, commands) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        // As when piped into head.
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("zctl: {socket}: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(socket: &str, commands: Vec<String>) -> io::Result<bool> {
    let mut tx = UnixStream::connect(socket)?;
    let mut rx = BufReader::with_capacity(1 << 16, tx.try_clone()?);
    let mut out = io::stdout().lock();
    let mut ok = true;
    let mut one = |line: &str, out: &mut io::StdoutLock| -> io::Result<()> {
        writeln!(tx, "{}", line.replace('\n', " "))?;
        loop {
            let b = rx.fill_buf()?;
            if b.is_empty() {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "zebrad closed the connection"));
            }
            let end = b.iter().position(|c| *c == 0);
            let n = end.unwrap_or(b.len());
            out.write_all(&b[..n])?;
            rx.consume(n);
            if end.is_some() {
                break;
            }
        }
        let mut status = [0; 3];
        rx.read_exact(&mut status)?;
        ok &= status[1] == b'0';
        out.flush()
    };
    if commands.is_empty() {
        let prompt = io::stdin().is_terminal();
        let mut lines = io::stdin().lock().lines();
        loop {
            if prompt {
                write!(out, "zebra> ")?;
                out.flush()?;
            }
            match lines.next() {
                Some(l) => one(&l?, &mut out)?,
                None => break,
            }
        }
    } else {
        for c in &commands {
            one(c, &mut out)?;
        }
    }
    Ok(ok)
}
