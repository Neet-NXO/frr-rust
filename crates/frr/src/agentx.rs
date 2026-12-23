//! AgentX (RFC 2741): makes what the module of this process has for SNMP a part of the
//! system's SNMP agent, for example net-snmp's snmpd with `master agentx`.

use crate::host::lock;
use module_api::snmp::{self, Mib, Trap, Value};
use module_api::{debug, info, warn};
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::os::unix::net::UnixStream;
use std::sync::mpsc::{sync_channel, Receiver, RecvTimeoutError, SyncSender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Where net-snmp has it.
pub const SOCKET: &str = "/var/agentx/master";
const RETRY: Duration = Duration::from_secs(5);
/// How long the agent may take to answer us.
const ANSWER: Duration = Duration::from_secs(10);
/// How often to see whether it is still there.
const PING: Duration = Duration::from_secs(60);
/// Traps that wait to be sent; more are dropped.
const WAITING: usize = 1000;
/// The most that one answer to GetBulk may hold.
const BULK: usize = 60_000;
const LARGEST: usize = 1 << 20;

const OPEN: u8 = 1;
const REGISTER: u8 = 3;
const GET: u8 = 5;
const GET_NEXT: u8 = 6;
const GET_BULK: u8 = 7;
const TEST_SET: u8 = 8;
const COMMIT_SET: u8 = 9;
const UNDO_SET: u8 = 10;
const NOTIFY: u8 = 12;
const PING_PDU: u8 = 13;
const RESPONSE: u8 = 18;
const CLOSE: u8 = 2;
/// Network byte order.
const ORDER: u8 = 0x10;

const NO_SUCH_OBJECT: u16 = 128;
const END_OF_MIB: u16 = 130;
const NOT_WRITABLE: u16 = 17;
const DUPLICATE: u16 = 263;

const SYS_UP_TIME: [u32; 9] = [1, 3, 6, 1, 2, 1, 1, 3, 0];
const TRAP_OID: [u32; 11] = [1, 3, 6, 1, 6, 3, 1, 1, 4, 1, 0];

// ---- encoding ----

fn put_oid(b: &mut Vec<u8>, oid: &[u32], include: bool) {
    let (prefix, rest) = match oid {
        [1, 3, 6, 1, p @ 1..=255, rest @ ..] => (*p as u8, rest),
        _ => (0, oid),
    };
    b.extend([rest.len() as u8, prefix, include as u8, 0]);
    rest.iter().for_each(|n| b.extend(n.to_be_bytes()));
}

fn put_octets(b: &mut Vec<u8>, s: &[u8]) {
    b.extend((s.len() as u32).to_be_bytes());
    b.extend(s);
    b.resize(b.len().next_multiple_of(4), 0);
}

fn put_varbind(b: &mut Vec<u8>, oid: &[u32], v: Result<&Value, u16>) {
    let kind = match v {
        Ok(Value::Integer(_)) => 2,
        Ok(Value::OctetString(_)) => 4,
        Ok(Value::ObjectId(_)) => 6,
        Ok(Value::IpAddress(_)) => 64,
        Ok(Value::Counter32(_)) => 65,
        Ok(Value::Gauge32(_)) => 66,
        Ok(Value::TimeTicks(_)) => 67,
        Ok(Value::Counter64(_)) => 70,
        Err(e) => e,
    };
    b.extend(kind.to_be_bytes());
    b.extend([0, 0]);
    put_oid(b, oid, false);
    match v {
        Ok(Value::Integer(n)) => b.extend(n.to_be_bytes()),
        Ok(Value::OctetString(s)) => put_octets(b, s),
        Ok(Value::ObjectId(o)) => put_oid(b, o, false),
        Ok(Value::IpAddress(a)) => put_octets(b, a),
        Ok(Value::Counter32(n) | Value::Gauge32(n) | Value::TimeTicks(n)) => b.extend(n.to_be_bytes()),
        Ok(Value::Counter64(n)) => b.extend(n.to_be_bytes()),
        Err(_) => {}
    }
}

struct Parser<'a>(&'a [u8]);
impl<'a> Parser<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (a, b) = self.0.split_at_checked(n)?;
        self.0 = b;
        Some(a)
    }
    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_be_bytes(self.take(2)?.try_into().ok()?))
    }
    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(self.take(4)?.try_into().ok()?))
    }
    /// And whether it is included itself.
    fn oid(&mut self) -> Option<(Vec<u32>, bool)> {
        let h = self.take(4)?;
        let mut o = if h[1] == 0 { vec![] } else { vec![1, 3, 6, 1, h[1] as u32] };
        for _ in 0..h[0] {
            o.push(self.u32()?);
        }
        Some((o, h[2] != 0))
    }
    /// Where to begin, whether with that itself, and where to end.
    fn range(&mut self) -> Option<(Vec<u32>, bool, Vec<u32>)> {
        let (from, include) = self.oid()?;
        Some((from, include, self.oid()?.0))
    }
    fn octets(&mut self) -> Option<()> {
        let n = self.u32()? as usize;
        self.take(n.checked_next_multiple_of(4)?).map(drop)
    }
}

struct Pdu {
    kind: u8,
    flags: u8,
    session: u32,
    transaction: u32,
    packet: u32,
    body: Vec<u8>,
}

fn read_pdu(s: &mut dyn Read) -> io::Result<Pdu> {
    let mut h = [0; 20];
    s.read_exact(&mut h)?;
    let n = |i: usize| u32::from_be_bytes([h[i], h[i + 1], h[i + 2], h[i + 3]]);
    let len = n(16) as usize;
    // We ask for this byte order, and the agent answers in ours.
    if h[0] != 1 || h[2] & ORDER == 0 || len > LARGEST {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "unexpected message from the SNMP agent"));
    }
    let mut body = vec![0; len];
    s.read_exact(&mut body)?;
    Ok(Pdu { kind: h[1], flags: h[2], session: n(4), transaction: n(8), packet: n(12), body })
}

// ---- answers ----

/// Answer a request. `None`: no answer.
fn answer(mib: &dyn Mib, p: &Pdu, up: u32) -> Option<Vec<u8>> {
    let mut b = vec![];
    b.extend(up.to_be_bytes());
    let bad = |code: u16| {
        let mut b = up.to_be_bytes().to_vec();
        b.extend(code.to_be_bytes());
        b.extend([0, 1]);
        Some(b)
    };
    b.extend([0; 4]);
    let mut q = Parser(&p.body);
    // With a context: ours is only the default one.
    if p.flags & 8 != 0 && matches!(p.kind, GET..=TEST_SET) && q.octets().is_none() {
        return bad(PARSE);
    }
    let next = |from: &[u32], include: bool, end: &[u32]| {
        let own = if include { mib.get(from).map(|v| (from.to_vec(), v)) } else { None };
        own.or_else(|| mib.next(from)).filter(|n| end.is_empty() || n.0.as_slice() < end)
    };
    const PARSE: u16 = 266;
    match p.kind {
        GET => {
            while !q.0.is_empty() {
                let Some((oid, _, _)) = q.range() else { return bad(PARSE) };
                match mib.get(&oid) {
                    Some(v) => put_varbind(&mut b, &oid, Ok(&v)),
                    None => put_varbind(&mut b, &oid, Err(NO_SUCH_OBJECT)),
                }
            }
        }
        GET_NEXT => {
            while !q.0.is_empty() {
                let Some((from, include, end)) = q.range() else { return bad(PARSE) };
                match next(&from, include, &end) {
                    Some((o, v)) => put_varbind(&mut b, &o, Ok(&v)),
                    None => put_varbind(&mut b, &from, Err(END_OF_MIB)),
                }
            }
        }
        GET_BULK => {
            let (Some(single), Some(times)) = (q.u16(), q.u16()) else { return bad(PARSE) };
            let mut rest = vec![];
            let mut n = 0;
            while !q.0.is_empty() {
                let Some((from, include, end)) = q.range() else { return bad(PARSE) };
                if n < single {
                    match next(&from, include, &end) {
                        Some((o, v)) => put_varbind(&mut b, &o, Ok(&v)),
                        None => put_varbind(&mut b, &from, Err(END_OF_MIB)),
                    }
                } else {
                    rest.push((from, include, end));
                }
                n = n.saturating_add(1);
            }
            for _ in 0..times {
                let mut more = false;
                for (from, include, end) in &mut rest {
                    match next(from, *include, end) {
                        Some((o, v)) => {
                            put_varbind(&mut b, &o, Ok(&v));
                            (*from, *include, more) = (o, false, true);
                        }
                        None => put_varbind(&mut b, from, Err(END_OF_MIB)),
                    }
                }
                if !more || b.len() > BULK {
                    break;
                }
            }
        }
        TEST_SET => return bad(NOT_WRITABLE),
        COMMIT_SET | UNDO_SET => {}
        // CleanupSet has none, nor have answers.
        _ => return None,
    }
    Some(b)
}

// ---- the connection ----

trait Stream: Read + Write + Send {
    fn wait(&self, d: Duration) -> io::Result<()>;
}
impl Stream for UnixStream {
    fn wait(&self, d: Duration) -> io::Result<()> {
        self.set_read_timeout(Some(d))
    }
}
impl Stream for TcpStream {
    fn wait(&self, d: Duration) -> io::Result<()> {
        self.set_read_timeout(Some(d))
    }
}

struct Client {
    s: Box<dyn Stream>,
    session: u32,
    packet: u32,
    start: Instant,
    mib: Option<Arc<dyn Mib>>,
}

impl Client {
    fn send(&mut self, kind: u8, transaction: u32, packet: u32, body: &[u8]) -> io::Result<()> {
        let mut b = vec![1, kind, ORDER, 0];
        for n in [self.session, transaction, packet, body.len() as u32] {
            b.extend(n.to_be_bytes());
        }
        b.extend(body);
        self.s.write_all(&b)
    }

    fn up(&self) -> u32 {
        (self.start.elapsed().as_millis() / 10) as u32
    }

    fn handle(&mut self, p: &Pdu) -> io::Result<()> {
        if p.kind == CLOSE {
            return Err(io::Error::new(io::ErrorKind::ConnectionAborted, "the SNMP agent closed the session"));
        }
        let up = self.up();
        let a = self.mib.as_deref().and_then(|m| answer(m, p, up));
        match a {
            Some(b) => self.send(RESPONSE, p.transaction, p.packet, &b),
            None => Ok(()),
        }
    }

    /// Send a request of ours; the error code of its answer.
    fn request(&mut self, kind: u8, body: &[u8]) -> io::Result<u16> {
        self.packet += 1;
        self.send(kind, 0, self.packet, body)?;
        let end = Instant::now() + ANSWER;
        loop {
            self.s.wait(ANSWER)?;
            let p = read_pdu(&mut *self.s)?;
            if p.kind == RESPONSE && p.packet == self.packet {
                if kind == OPEN {
                    self.session = p.session;
                }
                let mut q = Parser(&p.body);
                return q.u32().and_then(|_| q.u16()).ok_or(io::ErrorKind::InvalidData.into());
            }
            // It may ask in between.
            self.handle(&p)?;
            if Instant::now() > end {
                return Err(io::ErrorKind::TimedOut.into());
            }
        }
    }

    fn open(&mut self, name: &str) -> io::Result<()> {
        let mut b = vec![0, 0, 0, 0];
        put_oid(&mut b, &[], false);
        put_octets(&mut b, format!("frr-rust {name}").as_bytes());
        let failed = |what: &str, e: u16| io::Error::other(format!("{what}: error {e}"));
        match self.request(OPEN, &b)? {
            0 => {}
            e => return Err(failed("open", e)),
        }
        for r in self.mib.as_ref().map(|m| m.roots()).unwrap_or_default() {
            // Before what the agent has itself, if it has this too.
            for priority in [127, 126] {
                let mut b = vec![0, priority, 0, 0];
                put_oid(&mut b, &r, false);
                match self.request(REGISTER, &b)? {
                    0 => break,
                    DUPLICATE if priority == 127 => {}
                    e => {
                        let oid: Vec<String> = r.iter().map(u32::to_string).collect();
                        warn!("SNMP: cannot register {}: error {e}", oid.join("."));
                        break;
                    }
                }
            }
        }
        Ok(())
    }

    fn notify(&mut self, t: &Trap) -> io::Result<()> {
        let mut b = vec![];
        put_varbind(&mut b, &SYS_UP_TIME, Ok(&Value::TimeTicks(self.up())));
        put_varbind(&mut b, &TRAP_OID, Ok(&Value::ObjectId(t.oid.clone())));
        t.objects.iter().for_each(|(o, v)| put_varbind(&mut b, o, Ok(v)));
        self.request(NOTIFY, &b).map(drop)
    }
}

fn connect(to: &str) -> io::Result<Box<dyn Stream>> {
    match to.strip_prefix("tcp:") {
        Some(a) => {
            use std::net::ToSocketAddrs;
            let a = a.to_socket_addrs()?.next().ok_or(io::ErrorKind::NotFound)?;
            let s = TcpStream::connect_timeout(&a, ANSWER)?;
            s.set_write_timeout(Some(ANSWER))?;
            Ok(Box::new(s))
        }
        None => {
            let s = UnixStream::connect(to)?;
            s.set_write_timeout(Some(ANSWER))?;
            Ok(Box::new(s))
        }
    }
}

// ---- the thread ----

enum Event {
    /// Another agent, or none.
    Change,
    Trap(Trap),
}

/// Started with the first `agentx` statement.
struct Running {
    tx: SyncSender<Event>,
    to: Arc<Mutex<Option<String>>>,
}
static RUNNING: Mutex<Option<Running>> = Mutex::new(None);

/// Where the SNMP agent is; `None` to do without.
pub fn set(module: &'static str, to: Option<String>, mib: impl FnOnce() -> Option<Arc<dyn Mib>>) {
    let mut g = lock(&RUNNING);
    if let Some(r) = &*g {
        let mut old = lock(&r.to);
        if *old != to {
            *old = to;
            drop(old);
            let _ = r.tx.try_send(Event::Change);
        }
        return;
    }
    let Some(to) = to else { return };
    // Modules without anything to show can still have traps.
    let mib = mib();
    let (tx, rx) = sync_channel(WAITING);
    let to = Arc::new(Mutex::new(Some(to)));
    let traps = tx.clone();
    snmp::set_trap_sink(Box::new(move |t| {
        if traps.try_send(Event::Trap(t)).is_err() {
            debug!("SNMP: too many traps");
        }
    }));
    let t = to.clone();
    match std::thread::Builder::new().name("agentx".into()).spawn(move || run(module, &t, &rx, mib)) {
        Ok(_) => *g = Some(Running { tx, to }),
        Err(e) => warn!("SNMP: {e}"),
    }
}

fn run(module: &str, to: &Mutex<Option<String>>, rx: &Receiver<Event>, mib: Option<Arc<dyn Mib>>) {
    let start = Instant::now();
    let mut told = false;
    loop {
        let agent = lock(to).clone();
        if let Some(a) = &agent {
            let r = connect(a).and_then(|s| {
                let mut c = Client { s, session: 0, packet: 0, start, mib: mib.clone() };
                c.open(module)?;
                info!("SNMP: connected to the agent at {a}");
                told = false;
                serve(&mut c, to, &agent, rx)
            });
            if let Err(e) = r {
                if !std::mem::replace(&mut told, true) {
                    warn!("SNMP: {a}: {e}; trying again");
                }
            }
        }
        // Traps are of no use later.
        let end = Instant::now() + RETRY;
        loop {
            let wait = if agent.is_some() { end.saturating_duration_since(Instant::now()) } else { Duration::from_secs(3600) };
            match rx.recv_timeout(wait) {
                Ok(Event::Change) => break,
                Ok(Event::Trap(_)) => {}
                Err(RecvTimeoutError::Timeout) => break,
                Err(RecvTimeoutError::Disconnected) => return,
            }
        }
    }
}

/// Until another agent is configured.
fn serve(c: &mut Client, to: &Mutex<Option<String>>, agent: &Option<String>, rx: &Receiver<Event>) -> io::Result<()> {
    let mut heard = Instant::now();
    loop {
        while let Ok(e) = rx.try_recv() {
            match e {
                Event::Trap(t) => c.notify(&t)?,
                Event::Change if *lock(to) != *agent => {
                    let _ = c.send(CLOSE, 0, 0, &[5, 0, 0, 0]);
                    return Ok(());
                }
                Event::Change => {}
            }
        }
        // Between requests, look for traps.
        c.s.wait(Duration::from_millis(200))?;
        let mut first = [0];
        match c.s.read(&mut first) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(_) => {
                c.s.wait(ANSWER)?;
                let p = read_pdu(&mut (&first[..]).chain(&mut *c.s))?;
                heard = Instant::now();
                c.handle(&p)?;
            }
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted) => {
                if heard.elapsed() > PING {
                    c.request(PING_PDU, &[])?;
                    heard = Instant::now();
                }
            }
            Err(e) => return Err(e),
        }
    }
}
