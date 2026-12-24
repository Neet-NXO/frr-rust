//! One session: the state machine and timing rules of RFC 5880, section 6, and
//! the S-BFD initiator of RFC 7880, section 7.3. Knows nothing of sockets.

use serde::{Deserialize, Serialize};
use crate::packet::*;
use bfd_api::{Diag, SessionState};
use filter::{unix_time, Algo, Filters, Key};
use proto_rt::Rng;
use std::time::{Duration, Instant};

/// Interval while the session is not up (6.8.3).
const SLOW: u32 = 1_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Two routers talking to each other.
    Async,
    /// S-BFD towards a reflector with this discriminator.
    SbfdInit(u32),
    /// Packets that the network brings back to us.
    SbfdEcho,
}

/// Settings in effect. Times are in microseconds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Params {
    pub mult: u8,
    pub min_tx: u32,
    pub min_rx: u32,
    /// Send echo packets.
    pub echo: bool,
    pub echo_tx: u32,
    /// 0: we do not return echo packets.
    pub echo_rx: u32,
    pub shutdown: bool,
    pub passive: bool,
    pub min_ttl: u8,
    pub cpi: bool,
    pub log: bool,
    pub key_chain: Option<String>,
    pub meticulous: bool,
}

impl Default for Params {
    fn default() -> Params {
        Params {
            mult: 3,
            min_tx: 300_000,
            min_rx: 300_000,
            echo: false,
            echo_tx: 50_000,
            echo_rx: 50_000,
            shutdown: false,
            passive: false,
            min_ttl: 254,
            cpi: false,
            log: false,
            key_chain: None,
            meticulous: false,
        }
    }
}

/// What the neighbor said last.
#[derive(Clone, Copy, Debug)]
pub struct Remote {
    pub discr: u32,
    pub state: SessionState,
    pub diag: u8,
    pub mult: u8,
    pub min_tx: u32,
    pub min_rx: u32,
    pub min_echo_rx: u32,
    pub demand: bool,
    pub cpi: bool,
    pub heard: bool,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Stats {
    pub rx: u64,
    pub tx: u64,
    pub rx_bad: u64,
    pub tx_fail: u64,
    pub echo_rx: u64,
    pub echo_tx: u64,
    pub ups: u64,
    pub downs: u64,
    pub notified: u64,
    pub auth_fail: u64,
    pub auth_type: u64,
    pub auth_password: u64,
    pub auth_digest: u64,
    pub auth_seq: u64,
}

/// What a new process needs to go on with a session that is up.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct Saved {
    pub discr: u32,
    pub remote_discr: u32,
    pub remote_diag: u8,
    pub remote_mult: u8,
    pub remote_min_tx: u32,
    pub remote_min_rx: u32,
    pub remote_min_echo_rx: u32,
    pub remote_demand: bool,
    pub remote_cpi: bool,
    pub used_tx: u32,
    pub used_rx: u32,
    pub polling: bool,
    /// Since when it is up, by the system's monotonic clock in nanoseconds.
    pub since: u64,
    pub seq_tx: u32,
    pub how: Digest,
}

/// The key to send with now.
fn sending<'a>(keys: &'a Filters, chain: &str) -> Option<&'a Key> {
    keys.key_chains.get(chain)?.send(unix_time())
}

#[derive(Debug)]
pub enum Out {
    Control(Vec<u8>),
    Echo,
}

#[derive(Clone, Copy, Debug, Default)]
struct AuthSeq {
    tx: u32,
    /// Last accepted number, if known.
    rx: Option<u32>,
    /// As the neighbor does it.
    how: Digest,
}

pub struct Session {
    pub discr: u32,
    pub mode: Mode,
    pub p: Params,
    pub state: SessionState,
    pub diag: Diag,
    pub remote: Remote,
    pub stats: Stats,
    /// Since when the session is up, or else down.
    pub since: Option<Instant>,
    /// What we tell the neighbor; differs from `p` only until a poll sequence
    /// ends.
    used_tx: u32,
    used_rx: u32,
    polling: bool,
    last_tx: Option<Instant>,
    last_rx: Option<Instant>,
    /// Jittered interval, measured from `last_tx`.
    gap: Duration,
    /// Echo packets can be sent: the neighbor's MAC address is known.
    echo_ready: bool,
    pub echo_active: bool,
    echo_last_tx: Option<Instant>,
    echo_last_rx: Option<Instant>,
    echo_gap: Duration,
    rtt: std::collections::VecDeque<u32>,
    seq: AuthSeq,
    rng: Rng,
}

const NOBODY: Remote = Remote {
    discr: 0,
    state: SessionState::Down,
    diag: 0,
    mult: 0,
    min_tx: 0,
    min_rx: 1,
    min_echo_rx: 0,
    demand: false,
    cpi: false,
    heard: false,
};

fn us(v: u32) -> Duration {
    Duration::from_micros(v as u64)
}

impl Session {
    pub fn new(discr: u32, mode: Mode, p: Params, mut rng: Rng) -> Session {
        let state = if p.shutdown {
            SessionState::AdminDown
        } else {
            SessionState::Down
        };
        let (used_tx, used_rx) = (p.min_tx.max(SLOW), p.min_rx);
        let seq = AuthSeq {
            tx: rng.u64() as u32 >> 1,
            rx: None,
            how: Digest::default(),
        };
        let remote = if let Mode::SbfdInit(d) = mode {
            Remote { discr: d, ..NOBODY }
        } else {
            NOBODY
        };
        Session {
            discr,
            mode,
            p,
            state,
            diag: Diag::None,
            remote,
            stats: Stats::default(),
            since: None,
            used_tx,
            used_rx,
            polling: false,
            last_tx: None,
            last_rx: None,
            gap: Duration::ZERO,
            echo_ready: false,
            echo_active: false,
            echo_last_tx: None,
            echo_last_rx: None,
            echo_gap: Duration::ZERO,
            rtt: Default::default(),
            seq,
            rng,
        }
    }

    /// `clock`: the system's monotonic clock at `start`, any point in time.
    pub fn save(&self, start: Instant, clock: u64) -> Option<Saved> {
        let since = self.since.filter(|_| self.state == SessionState::Up)?;
        let r = &self.remote;
        Some(Saved {
            discr: self.discr,
            remote_discr: r.discr,
            remote_diag: r.diag,
            remote_mult: r.mult,
            remote_min_tx: r.min_tx,
            remote_min_rx: r.min_rx,
            remote_min_echo_rx: r.min_echo_rx,
            remote_demand: r.demand,
            remote_cpi: r.cpi,
            used_tx: self.used_tx,
            used_rx: self.used_rx,
            polling: self.polling,
            since: (clock + (since.saturating_duration_since(start)).as_nanos() as u64)
                .saturating_sub(start.saturating_duration_since(since).as_nanos() as u64),
            seq_tx: self.seq.tx,
            how: self.seq.how,
        })
    }

    /// Go on with a session of an earlier process. This one is new and
    /// configured. The neighbor gets a full detection time to be heard.
    pub fn resume(&mut self, o: &Saved, now: Instant, start: Instant, clock: u64) {
        if self.state == SessionState::AdminDown {
            return;
        }
        self.state = SessionState::Up;
        self.diag = Diag::None;
        self.since = Some(
            (start + Duration::from_nanos(o.since.saturating_sub(clock)))
                .checked_sub(Duration::from_nanos(clock.saturating_sub(o.since)))
                .unwrap_or(now)
                .min(now),
        );
        self.remote = Remote {
            discr: o.remote_discr,
            state: SessionState::Up,
            diag: o.remote_diag,
            mult: o.remote_mult,
            min_tx: o.remote_min_tx,
            min_rx: o.remote_min_rx,
            min_echo_rx: o.remote_min_echo_rx,
            demand: o.remote_demand,
            cpi: o.remote_cpi,
            heard: true,
        };
        (self.used_tx, self.used_rx, self.polling) = (o.used_tx, o.used_rx, o.polling);
        self.seq = AuthSeq {
            tx: o.seq_tx,
            rx: None,
            how: o.how,
        };
        self.last_rx = Some(now);
        self.last_tx = None;
        // The configuration may be another one than before.
        self.renegotiate();
        self.adjust_echo(now);
    }

    pub fn configure(&mut self, p: Params, now: Instant, out: &mut Vec<Out>) {
        if p == self.p {
            return;
        }
        let old = std::mem::replace(&mut self.p, p);
        if self.p.key_chain != old.key_chain || self.p.meticulous != old.meticulous {
            self.seq.rx = None;
        }
        if self.p.shutdown != old.shutdown {
            if self.p.shutdown {
                self.go(SessionState::AdminDown, Diag::AdminDown, now);
            } else {
                self.go(SessionState::Down, Diag::None, now);
            }
            out.clear();
            self.last_tx = None;
        }
        self.renegotiate();
        self.adjust_echo(now);
    }

    /// Bring the intervals in use in line with the configuration, by a poll
    /// sequence if the neighbor has to know first.
    fn renegotiate(&mut self) {
        let up = self.state == SessionState::Up;
        let mut tx = if up {
            self.p.min_tx
        } else {
            self.p.min_tx.max(SLOW)
        };
        let mut rx = self.p.min_rx;
        if self.mode != Mode::Async {
            // Nobody to negotiate with; an initiator sends at its rate at once.
            (self.used_tx, self.used_rx) = (self.p.min_tx, rx);
            return;
        }
        if self.echo_active {
            // The echo function does the detection, so control packets can be slow.
            (tx, rx) = (tx.max(SLOW), rx.max(SLOW));
        }
        if tx == self.used_tx && rx == self.used_rx {
            return;
        }
        if up {
            self.polling = true;
        }
        // Up: never slower to send nor quicker to give up before the neighbor
        // has confirmed that it knows (6.8.3).
        if !up || tx < self.used_tx {
            self.used_tx = tx;
        }
        if !up || rx > self.used_rx {
            self.used_rx = rx;
        }
        self.gap = self.gap.min(us(self.interval()));
    }

    fn target(&self) -> (u32, u32) {
        let up = self.state == SessionState::Up;
        let slow = !up || self.echo_active;
        let tx = if slow {
            self.p.min_tx.max(SLOW)
        } else {
            self.p.min_tx
        };
        (
            tx,
            if self.echo_active {
                self.p.min_rx.max(SLOW)
            } else {
                self.p.min_rx
            },
        )
    }

    fn go(&mut self, state: SessionState, diag: Diag, now: Instant) {
        let was = std::mem::replace(&mut self.state, state);
        self.diag = diag;
        if was == state {
            return;
        }
        if state == SessionState::Up {
            self.stats.ups += 1;
            self.since = Some(now);
        } else if was == SessionState::Up {
            self.stats.downs += 1;
            self.since = Some(now);
        }
        if state != SessionState::Up {
            self.polling = false;
            self.stop_echo();
        }
        self.renegotiate();
        self.adjust_echo(now);
        // Tell the neighbor soon.
        self.gap = Duration::ZERO;
    }

    /// The interface is gone, or something else that needs no waiting.
    pub fn path_down(&mut self, now: Instant) {
        if self.state != SessionState::AdminDown && self.state != SessionState::Down {
            self.go(SessionState::Down, Diag::PathDown, now);
            self.forget();
        }
    }

    /// How often we send, before jitter.
    pub fn interval(&self) -> u32 {
        if self.mode == Mode::Async {
            self.used_tx.max(self.remote.min_rx)
        } else {
            self.used_tx
        }
    }

    /// How long without packets until the session goes down (6.8.4).
    pub fn detection_time(&self) -> Duration {
        match self.mode {
            Mode::Async => us(self.used_rx.max(self.remote.min_tx)) * self.remote.mult as u32,
            _ => us(self.used_tx.max(self.p.min_rx)) * self.p.mult as u32,
        }
    }

    pub fn echo_interval(&self) -> u32 {
        self.p.echo_tx.max(self.remote.min_echo_rx)
    }

    fn sends(&self) -> bool {
        match self.mode {
            Mode::Async => {
                (self.remote.discr != 0 || !self.p.passive)
                    && self.remote.min_rx != 0
                    && !(self.remote.demand
                        && self.remote.state == SessionState::Up
                        && self.state == SessionState::Up
                        && !self.polling)
            }
            _ => self.state != SessionState::AdminDown,
        }
    }

    /// When to call [`Session::tick`].
    pub fn deadline(&self, now: Instant) -> Option<Instant> {
        [
            self.sends()
                .then(|| self.last_tx.map_or(now, |t| t + self.gap)),
            self.detect_at(),
            self.echo_active
                .then(|| self.echo_last_tx.map_or(now, |t| t + self.echo_gap)),
            self.echo_detect_at(),
        ]
        .into_iter()
        .flatten()
        .min()
    }

    fn detect_at(&self) -> Option<Instant> {
        self.last_rx.map(|t| t + self.detection_time())
    }
    fn echo_detect_at(&self) -> Option<Instant> {
        self.echo_last_rx
            .filter(|_| self.echo_active)
            .map(|t| t + us(self.echo_interval()) * self.p.mult as u32)
    }

    pub fn tick(&mut self, now: Instant, keys: &Filters, out: &mut Vec<Out>) {
        if self.detect_at().is_some_and(|t| t <= now) {
            if matches!(self.state, SessionState::Init | SessionState::Up) {
                self.go(SessionState::Down, Diag::ControlExpired, now);
            }
            self.forget();
        }
        if self.echo_detect_at().is_some_and(|t| t <= now) && self.state == SessionState::Up {
            self.go(SessionState::Down, Diag::EchoFailed, now);
        }
        if self.sends() && self.last_tx.is_none_or(|t| t + self.gap <= now) {
            self.transmit(0, now, keys, out);
        }
        if self.echo_active && self.echo_last_tx.is_none_or(|t| t + self.echo_gap <= now) {
            self.echo_last_tx = Some(now);
            // Without an answer to the first one, count from its departure.
            self.echo_last_rx.get_or_insert(now);
            self.echo_gap = self.jitter(self.echo_interval());
            self.stats.echo_tx += 1;
            out.push(Out::Echo);
        }
    }

    /// The neighbor has been silent for the detection time (6.8.1: RemoteDiscr).
    fn forget(&mut self) {
        self.last_rx = None;
        self.seq.rx = None;
        if self.mode == Mode::Async {
            self.remote = Remote {
                diag: self.remote.diag,
                ..NOBODY
            };
        }
    }

    fn jitter(&mut self, interval: u32) -> Duration {
        // 6.8.7: reduced by up to 25 %; with a multiplier of 1 by at least 10 %.
        self.rng
            .jitter(us(interval), 75, if self.p.mult == 1 { 90 } else { 100 })
    }

    fn auth_type(&self, k: &Key) -> AuthType {
        match k.algo {
            Some(Algo::Md5) => {
                if self.p.meticulous {
                    AuthType::MeticulousMd5
                } else {
                    AuthType::Md5
                }
            }
            Some(Algo::HmacSha1 | Algo::HmacSha256 | Algo::HmacSha384 | Algo::HmacSha512) => {
                if self.p.meticulous {
                    AuthType::MeticulousSha1
                } else {
                    AuthType::Sha1
                }
            }
            Some(Algo::Clear | Algo::Null) | None => AuthType::Simple,
        }
    }

    /// Name of the algorithm in use, if authentication works.
    pub fn auth_in_use(&self, keys: &Filters) -> Option<&'static str> {
        sending(keys, self.p.key_chain.as_ref()?).map(|k| self.auth_type(k).name())
    }

    fn transmit(&mut self, extra: u8, now: Instant, keys: &Filters, out: &mut Vec<Out>) {
        let (tx, rx) = self.target();
        let mut p = Packet {
            diag: self.diag as u8,
            state: self.state,
            flags: extra,
            mult: self.p.mult,
            my_discr: self.discr,
            your_discr: self.remote.discr,
            min_tx: tx,
            min_rx: rx,
            min_echo_rx: self.p.echo_rx,
        };
        if self.p.cpi {
            p.flags |= CPI;
        }
        match self.mode {
            Mode::Async => {
                // Poll and final are never set together (6.5).
                if self.polling && extra & FINAL == 0 {
                    p.flags |= POLL;
                }
            }
            // RFC 7880, 7.3.2. The state is what we want of the reflector.
            Mode::SbfdInit(d) => {
                (p.flags, p.your_discr, p.state, p.min_rx, p.min_echo_rx) =
                    (extra | DEMAND, d, SessionState::Up, 0, 0)
            }
            Mode::SbfdEcho => (p.your_discr, p.state) = (self.discr, SessionState::Up),
        }
        let bytes = match &self.p.key_chain {
            None => p.write(),
            Some(c) => {
                // Without a valid key we stay silent rather than send unprotected.
                let Some(k) = sending(keys, c) else {
                    self.last_tx = Some(now);
                    self.gap = Duration::from_secs(1);
                    return;
                };
                self.seq.tx = self.seq.tx.wrapping_add(1);
                p.write_signed(
                    self.auth_type(k),
                    k.id as u8,
                    &k.secret,
                    self.seq.tx,
                    self.seq.how,
                )
            }
        };
        // How the peer calculates digests shows in its packets. Before the first one, both
        // ways take turns, as FRR waits for its own if it is passive.
        if self.seq.rx.is_none() {
            self.seq.how = self.seq.how.other();
        }
        self.stats.tx += 1;
        if self.mode == Mode::SbfdEcho {
            self.stats.echo_tx += 1;
        }
        out.push(Out::Control(bytes));
        // A final is an answer and does not count as a periodic packet.
        if extra & FINAL == 0 {
            self.last_tx = Some(now);
            let i = self.interval();
            self.gap = self.jitter(i);
        }
    }

    /// RFC 5880, 6.7.
    fn authentic(&mut self, a: Option<Auth>, whole: &[u8], keys: &Filters) -> bool {
        let Some(chain) = self.p.key_chain.clone() else {
            self.stats.auth_type += a.is_some() as u64;
            return a.is_none();
        };
        let Some(a) = a else {
            self.stats.auth_type += 1;
            return false;
        };
        let (mut type_ok, mut seq) = (false, None);
        let chain = keys.key_chains.get(&chain);
        if let Some(k) = chain.and_then(|c| c.accept(a.key_id as u32, unix_time())) {
            let ty = self.auth_type(k);
            if ty as u8 == a.ty {
                type_ok = true;
                seq = a.verify(ty, whole, &k.secret).map(|(s, how)| (ty, s, how));
            }
        }
        match seq {
            None if !type_ok => self.stats.auth_type += 1,
            None if a.ty == AuthType::Simple as u8 => self.stats.auth_password += 1,
            None => self.stats.auth_digest += 1,
            Some((AuthType::Simple, ..)) => return true,
            Some((ty, s, how)) => {
                if let Some(last) = self.seq.rx {
                    let ahead = s.wrapping_sub(last);
                    let max = 3 * self.remote.mult.max(1) as u32;
                    if ahead > max || (ty.meticulous() && ahead == 0) {
                        self.stats.auth_seq += 1;
                        return false;
                    }
                }
                (self.seq.rx, self.seq.how) = (Some(s), how);
                return true;
            }
        }
        false
    }

    /// A control packet for this session has arrived (6.8.6).
    pub fn receive(
        &mut self,
        p: &Packet,
        a: Option<Auth>,
        whole: &[u8],
        now: Instant,
        keys: &Filters,
        out: &mut Vec<Out>,
    ) {
        if !self.authentic(a, whole, keys) {
            self.stats.auth_fail += 1;
            self.stats.rx_bad += 1;
            return;
        }
        self.stats.rx += 1;
        if self.mode != Mode::Async {
            return self.receive_sbfd(p, now);
        }
        self.remote = Remote {
            discr: p.my_discr,
            state: p.state,
            diag: p.diag,
            mult: p.mult,
            min_tx: p.min_tx,
            min_rx: p.min_rx,
            min_echo_rx: p.min_echo_rx,
            demand: p.flags & DEMAND != 0,
            cpi: p.flags & CPI != 0,
            heard: true,
        };
        if p.flags & FINAL != 0 && self.polling {
            self.polling = false;
            (self.used_tx, self.used_rx) = self.target();
        }
        self.last_rx = Some(now);
        // A neighbor that now accepts packets more often gets them.
        self.gap = self.gap.min(us(self.interval()));
        if self.state == SessionState::AdminDown {
            return;
        }
        use SessionState::*;
        match (p.state, self.state) {
            (AdminDown, Down) => {}
            (AdminDown, _) => self.go(Down, Diag::NeighborDown, now),
            // The reason of the last failure stays until all is well again.
            (Down, Down) => self.go(Init, self.diag, now),
            (Init, Down | Init) | (Up, Init) => self.go(Up, Diag::None, now),
            (Down, Up) => self.go(Down, Diag::NeighborDown, now),
            _ => {}
        }
        self.adjust_echo(now);
        if p.flags & POLL != 0 {
            self.transmit(FINAL, now, keys, out);
        }
    }

    fn receive_sbfd(&mut self, p: &Packet, now: Instant) {
        self.remote.state = p.state;
        self.remote.diag = p.diag;
        self.remote.heard = true;
        if self.mode == Mode::SbfdEcho {
            self.stats.echo_rx += 1;
        }
        if self.state == SessionState::AdminDown {
            return;
        }
        if p.state == SessionState::AdminDown {
            self.last_rx = None;
            if self.state == SessionState::Up {
                self.go(SessionState::Down, Diag::NeighborDown, now);
            }
            return;
        }
        self.last_rx = Some(now);
        if self.state != SessionState::Up {
            self.go(SessionState::Up, Diag::None, now);
            // The rate does not change, so there is no need to hurry.
            self.gap = us(self.interval());
        }
    }

    /// An echo packet of ours came back.
    pub fn echo_returned(&mut self, rtt: Duration, now: Instant) {
        self.stats.echo_rx += 1;
        if self.echo_active {
            self.echo_last_rx = Some(now);
        }
        if self.rtt.len() == 8 {
            self.rtt.pop_front();
        }
        self.rtt
            .push_back(rtt.as_micros().min(u32::MAX as u128) as u32);
    }
    /// Minimum, average and maximum round trip of the last echos, in microseconds.
    pub fn rtt(&self) -> Option<(u32, u32, u32)> {
        let sum: u64 = self.rtt.iter().map(|r| *r as u64).sum();
        Some((
            *self.rtt.iter().min()?,
            (sum / self.rtt.len() as u64) as u32,
            *self.rtt.iter().max()?,
        ))
    }

    pub fn set_echo_ready(&mut self, ready: bool, now: Instant) {
        self.echo_ready = ready;
        self.adjust_echo(now);
    }

    fn stop_echo(&mut self) {
        (self.echo_active, self.echo_last_tx, self.echo_last_rx) = (false, None, None);
    }

    /// Echo runs while the session is up and the neighbor is willing (6.4, 6.8.8).
    fn adjust_echo(&mut self, _now: Instant) {
        let want = self.mode == Mode::Async
            && self.p.echo
            && self.echo_ready
            && self.state == SessionState::Up
            && self.remote.state == SessionState::Up
            && self.remote.min_echo_rx != 0;
        if want != self.echo_active {
            self.stop_echo();
            self.echo_active = want;
            self.renegotiate();
        }
    }
}

/// The answer of an S-BFD reflector (RFC 7880, 7.2.2). It keeps no state.
pub fn reflect(p: &Packet, up: bool) -> Vec<u8> {
    Packet {
        diag: 0,
        state: if up {
            SessionState::Up
        } else {
            SessionState::AdminDown
        },
        flags: if p.flags & POLL != 0 { FINAL } else { 0 },
        mult: p.mult,
        my_discr: p.your_discr,
        your_discr: p.my_discr,
        min_tx: p.min_tx,
        // How much we can take: a packet per millisecond and initiator.
        min_rx: 1000,
        min_echo_rx: 0,
    }
    .write()
}

#[cfg(test)]
mod tests {
    use super::*;
    use SessionState::*;

    /// Two sessions and a lossless or dead link of 1 ms, in simulated time.
    struct Net {
        now: Instant,
        s: [Session; 2],
        keys: Filters,
        wire: Vec<(Instant, usize, Vec<u8>)>,
        cut: bool,
        sent: [u64; 2],
        finals: u32,
    }

    impl Net {
        fn new(a: Params, b: Params) -> Net {
            let s = |d, p| {
                let mut s = Session::new(d, Mode::Async, p, Rng::new(d as u64));
                s.set_echo_ready(true, Instant::now());
                s
            };
            let mut keys = Filters::default();
            for l in module_api::config::parse("key chain k\n key 1\n  key-string s3cret\n  cryptographic-algorithm hmac-sha-1\nkey chain bad\n key 1\n  key-string x\n  cryptographic-algorithm hmac-sha-1") {
                keys.configure(&l).unwrap();
            }
            Net {
                now: Instant::now(),
                s: [s(1, a), s(2, b)],
                keys,
                wire: vec![],
                cut: false,
                sent: [0; 2],
                finals: 0,
            }
        }
        fn put(&mut self, from: usize, out: Vec<Out>) {
            for o in out {
                match o {
                    Out::Control(b) => {
                        self.sent[from] += 1;
                        self.finals += (b[1] & FINAL != 0) as u32;
                        self.wire
                            .push((self.now + Duration::from_millis(1), 1 - from, b));
                    }
                    Out::Echo if !self.cut => {
                        self.s[from].echo_returned(Duration::from_millis(2), self.now)
                    }
                    Out::Echo => {}
                }
            }
        }
        /// Run for some milliseconds, or until the condition holds. Returns the time taken.
        fn run(&mut self, ms: u64, stop: impl Fn(&Net) -> bool) -> u64 {
            let start = self.now;
            let end = start + Duration::from_millis(ms);
            while !stop(self) {
                let t = (0..2)
                    .filter_map(|i| self.s[i].deadline(self.now))
                    .chain(self.wire.iter().map(|w| w.0))
                    .min();
                let Some(t) = t.filter(|t| *t <= end) else {
                    self.now = end;
                    break;
                };
                self.now = self.now.max(t);
                for i in 0..2 {
                    let mut out = vec![];
                    self.s[i].tick(self.now, &self.keys, &mut out);
                    self.put(i, out);
                }
                let (due, rest) = std::mem::take(&mut self.wire)
                    .into_iter()
                    .partition(|w| w.0 <= self.now);
                self.wire = rest;
                let due: Vec<(Instant, usize, Vec<u8>)> = due;
                for (_, to, b) in due {
                    if !self.cut {
                        let mut out = vec![];
                        let (p, a, w) = Packet::parse(&b).unwrap();
                        self.s[to].receive(&p, a, w, self.now, &self.keys, &mut out);
                        self.put(to, out);
                    }
                }
            }
            (self.now - start).as_millis() as u64
        }
        fn states(&self) -> [SessionState; 2] {
            [self.s[0].state, self.s[1].state]
        }
        fn up(&mut self) {
            let t = self.run(5000, |n| n.states() == [Up, Up]);
            assert!(t < 3000, "{t} {:?}", self.states());
            // Let the poll sequences finish.
            self.run(3000, |_| false);
        }
    }

    fn fast(ms: u32, mult: u8) -> Params {
        Params {
            min_tx: ms * 1000,
            min_rx: ms * 1000,
            mult,
            ..Default::default()
        }
    }

    #[test]
    fn up_then_cut() {
        let mut n = Net::new(fast(10, 3), fast(50, 4));
        n.up();
        assert_eq!(n.s[0].detection_time(), Duration::from_millis(200));
        assert_eq!(n.s[1].detection_time(), Duration::from_millis(150));
        let before = n.sent;
        n.run(10_000, |_| false);
        for (after, before) in n.sent.iter().zip(before) {
            // 50 ms, less 0 to 25 % of jitter.
            assert!(
                (200..=267).contains(&(after - before)),
                "{}",
                after - before
            );
        }
        n.cut = true;
        assert!((130..=200).contains(&n.run(1000, |n| n.states() == [Down, Down])));
        assert_eq!(
            (n.s[0].diag, n.s[1].diag),
            (Diag::ControlExpired, Diag::ControlExpired)
        );
        // At most one packet a second while down.
        n.run(1000, |_| false);
        let before = n.sent[0];
        n.run(10_000, |_| false);
        assert!((10..=14).contains(&(n.sent[0] - before)));
        n.cut = false;
        n.up();
    }

    #[test]
    fn one_way_failure_is_signaled() {
        let mut n = Net::new(fast(10, 3), fast(10, 200));
        n.up();
        n.s[0].path_down(n.now);
        assert!(n.run(100, |n| n.s[1].state != Up) <= 2);
        assert_eq!(n.s[1].diag, Diag::NeighborDown);
        n.up();
    }

    #[test]
    fn shutdown_and_back() {
        let mut n = Net::new(fast(10, 3), fast(10, 3));
        n.up();
        let mut out = vec![];
        let t = n.now;
        n.s[0].configure(
            Params {
                shutdown: true,
                ..fast(10, 3)
            },
            t,
            &mut out,
        );
        assert!(n.run(100, |n| n.states() == [AdminDown, Down]) <= 2);
        assert_eq!(
            (n.s[1].diag, n.s[1].remote.state),
            (Diag::NeighborDown, AdminDown)
        );
        n.run(5000, |_| false);
        assert_eq!(n.states(), [AdminDown, Down]);
        let t = n.now;
        n.s[0].configure(fast(10, 3), t, &mut out);
        n.up();
    }

    /// One end is started again and hears nothing meanwhile.
    fn restart(n: &mut Net, ms: u64, p: Params) {
        let saved = n.s[0].save(n.now, 5_000_000_000).unwrap();
        let mut s = Session::new(saved.discr, Mode::Async, Params::default(), Rng::new(9));
        // Silent, but its counterpart goes on.
        n.s[0].p.passive = true;
        n.s[0].forget();
        let end = n.now + Duration::from_millis(ms);
        while n.now < end {
            n.wire.retain(|w| w.1 == 1);
            let left = (end - n.now).as_millis() as u64;
            n.run(left.min(1), |_| false);
            n.s[0].forget();
        }
        n.wire.retain(|w| w.1 == 1);
        s.configure(p, n.now, &mut vec![]);
        s.resume(&saved, n.now, n.now, 5_000_000_000 + ms * 1_000_000);
        s.set_echo_ready(true, n.now);
        n.s[0] = s;
    }

    #[test]
    fn restart_unnoticed() {
        let signed = Params {
            key_chain: Some("k".into()),
            meticulous: true,
            ..fast(50, 3)
        };
        let echo = Params {
            echo: true,
            ..fast(50, 3)
        };
        for p in [fast(50, 3), signed, echo] {
            let mut n = Net::new(p.clone(), p.clone());
            n.up();
            let since = n.s[0].since.unwrap();
            restart(&mut n, 100, p.clone());
            assert_eq!(n.states(), [Up, Up]);
            let off = n.s[0].since.unwrap().max(since) - n.s[0].since.unwrap().min(since);
            assert!(off < Duration::from_millis(2), "{off:?}");
            n.run(5000, |n| n.states() != [Up, Up]);
            assert_eq!(n.states(), [Up, Up]);
            assert_eq!(n.s[1].stats.downs, 0);
            assert_eq!(n.s[1].stats.auth_fail, 0);
            assert_eq!(n.s[0].detection_time(), n.s[1].detection_time());
            // It works as before.
            n.cut = true;
            n.run(3500, |n| n.states() == [Down, Down]);
            assert_eq!(n.states(), [Down, Down]);
        }
    }

    #[test]
    fn restart_with_other_parameters() {
        for new in [fast(20, 3), fast(200, 3)] {
            let mut n = Net::new(fast(50, 3), fast(50, 3));
            n.up();
            restart(&mut n, 60, new.clone());
            n.run(5000, |n| n.states() != [Up, Up]);
            assert_eq!((n.states(), n.s[1].stats.downs), ([Up, Up], 0));
            assert_eq!(n.s[1].remote.min_rx, new.min_rx);
            assert_eq!(n.s[0].used_tx, new.min_tx);
        }
    }

    #[test]
    fn restart_that_takes_too_long() {
        let mut n = Net::new(fast(50, 3), fast(50, 3));
        n.up();
        restart(&mut n, 400, fast(50, 3));
        assert_eq!(n.states(), [Up, Down]);
        // One that is down sends slowly, so silence tells first.
        let t = n.run(1500, |n| n.s[0].state == Down);
        assert!(t <= 151, "{t}");
        n.up();
        // Nobody there any more.
        restart(&mut n, 10, fast(50, 3));
        n.cut = true;
        let t = n.run(1000, |n| n.s[0].state == Down);
        assert!((100..=200).contains(&t), "{t}");
        assert_eq!(n.s[0].diag, Diag::ControlExpired);
    }

    #[test]
    fn passive_waits() {
        let quiet = Params {
            passive: true,
            ..fast(10, 3)
        };
        let mut n = Net::new(quiet.clone(), quiet.clone());
        n.run(10_000, |_| false);
        assert_eq!(n.sent, [0, 0]);
        let mut n = Net::new(quiet, fast(10, 3));
        n.up();
    }

    #[test]
    fn timers_change_without_flapping() {
        let mut n = Net::new(fast(10, 3), fast(10, 3));
        n.up();
        for ms in [500, 20, 1000, 10] {
            let (t, finals) = (n.now, n.finals);
            n.s[0].configure(fast(ms, 3), t, &mut vec![]);
            n.run(5000, |_| false);
            assert_eq!(n.states(), [Up, Up]);
            assert!(n.finals > finals);
            assert_eq!(
                n.s[1].detection_time(),
                Duration::from_millis(3 * ms as u64)
            );
            assert_eq!(n.s[0].interval(), ms * 1000);
        }
        assert_eq!(n.s[0].stats.downs + n.s[1].stats.downs, 0);
    }

    #[test]
    fn authentication() {
        let with = |c: &str, meticulous| Params {
            key_chain: Some(c.into()),
            meticulous,
            ..fast(10, 3)
        };
        for m in [false, true] {
            let mut n = Net::new(with("k", m), with("k", m));
            n.up();
            // A replayed packet is ignored.
            let p = Packet {
                diag: 0,
                state: Down,
                flags: 0,
                mult: 3,
                my_discr: 2,
                your_discr: 1,
                min_tx: 1,
                min_rx: 1,
                min_echo_rx: 0,
            };
            let ty = if m {
                AuthType::MeticulousSha1
            } else {
                AuthType::Sha1
            };
            let old = p.write_signed(ty, 1, "s3cret", n.s[1].seq.tx.wrapping_sub(50), Digest::Rfc);
            let (p, a, w) = Packet::parse(&old).unwrap();
            let t = n.now;
            n.s[0].receive(&p, a, w, t, &n.keys, &mut vec![]);
            assert_eq!((n.s[0].state, n.s[0].stats.auth_seq), (Up, 1));
        }
        for (a, b) in [
            (with("k", false), with("bad", false)),
            (with("k", false), fast(10, 3)),
            (with("k", false), with("k", true)),
        ] {
            let mut n = Net::new(a, b);
            n.run(10_000, |_| false);
            assert_eq!(n.states(), [Down, Down]);
            assert!(n.s[0].stats.auth_fail > 5 && n.s[1].stats.auth_fail > 5);
        }
    }

    /// A peer that waits for our first packet may calculate digests like FRR.
    #[test]
    fn both_kinds_of_digests() {
        let (keys, mut now, mut kinds) = (Net::new(fast(10, 3), fast(10, 3)).keys, Instant::now(), vec![]);
        let p = Params { key_chain: Some("k".into()), ..fast(10, 3) };
        let mut s = Session::new(5, Mode::Async, p, Rng::new(1));
        let mut last = |s: &mut Session, now: Instant| {
            let mut out = vec![];
            s.tick(now, &keys, &mut out);
            for o in out {
                let Out::Control(b) = o else { continue };
                let (_, a, w) = Packet::parse(&b).unwrap();
                kinds.push(a.unwrap().verify(AuthType::Sha1, w, "s3cret").unwrap().1);
            }
            std::mem::take(&mut kinds)
        };
        let mut seen = vec![];
        for _ in 0..40 {
            seen.extend(last(&mut s, now));
            now += Duration::from_millis(100);
        }
        assert!(seen.len() > 2 && seen[0] == Digest::Rfc && seen.windows(2).all(|w| w[0] != w[1]), "{seen:?}");
        for how in [Digest::Hmac, Digest::Rfc] {
            let p = Packet { diag: 0, state: Down, flags: 0, mult: 3, my_discr: 2, your_discr: 5, min_tx: 1_000_000, min_rx: 1, min_echo_rx: 0 };
            let b = p.write_signed(AuthType::Sha1, 1, "s3cret", s.seq.rx.unwrap_or(7) + 1, how);
            let (p, a, w) = Packet::parse(&b).unwrap();
            s.receive(&p, a, w, now, &keys, &mut vec![]);
            now += Duration::from_millis(1100);
            assert!(last(&mut s, now).iter().all(|k| *k == how));
        }
    }

    #[test]
    fn echo_detects_failure() {
        let p = Params {
            echo: true,
            echo_tx: 10_000,
            echo_rx: 10_000,
            ..fast(300, 3)
        };
        let mut n = Net::new(p.clone(), p);
        n.up();
        assert!(n.s[0].echo_active && n.s[0].rtt() == Some((2000, 2000, 2000)));
        // Control packets have become slow.
        assert_eq!(n.s[0].interval(), SLOW);
        n.cut = true;
        assert!(n.run(1000, |n| n.states() == [Down, Down]) <= 30);
        assert_eq!(n.s[0].diag, Diag::EchoFailed);
        assert!(!n.s[0].echo_active);
        n.cut = false;
        n.up();
        assert!(n.s[0].echo_active);
    }

    #[test]
    fn sbfd() {
        let (keys, mut now, mut out) = (Filters::default(), Instant::now(), vec![]);
        let mut s = Session::new(5, Mode::SbfdInit(99), fast(100, 3), Rng::new(1));
        s.tick(now, &keys, &mut out);
        let Some(Out::Control(b)) = out.pop() else {
            panic!()
        };
        let (p, _, _) = Packet::parse(&b).unwrap();
        assert_eq!((p.your_discr, p.flags), (99, DEMAND));
        let r = reflect(&p, true);
        let (p, a, w) = Packet::parse(&r).unwrap();
        s.receive(&p, a, w, now, &keys, &mut out);
        assert_eq!(s.state, Up);
        now += Duration::from_millis(301);
        s.tick(now, &keys, &mut out);
        assert_eq!(
            (s.state, s.diag, s.remote.discr),
            (Down, Diag::ControlExpired, 99)
        );
    }
}
