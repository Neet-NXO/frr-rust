//! One session: the state machine and timing rules of RFC 5880, section 6, and
//! the S-BFD initiator of RFC 7880, section 7.3. Knows nothing of sockets.
//!
//! What a session consists of is also what a new process gets from the old one, by the names
//! of the fields. So fields may be added, with `#[serde(default)]`, but not be renamed or
//! mean something else.

use serde::{Deserialize, Serialize};
use crate::packet::*;
use bfd_api::{Diag, SessionState};
use filter::{unix_time, Algo, Filters, Key};
use module_api::handover::{maybe_time, time};
use proto_rt::Rng;
use std::time::{Duration, Instant};

/// Interval while the session is not up (6.8.3).
const SLOW: u32 = 1_000_000;

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Two routers talking to each other.
    Async,
    /// S-BFD towards a reflector with this discriminator.
    SbfdInit(u32),
    /// Packets that the network brings back to us.
    SbfdEcho,
}

/// Settings in effect. Times are in microseconds.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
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
#[derive(Serialize, Deserialize, Clone, Copy, Debug)]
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

#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default)]
#[serde(default)]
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

/// What a new process needs to go on with a session that is up, if there is no old one any more.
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
    /// Since when it is up.
    #[serde(with = "time")]
    pub since: Instant,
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

#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default)]
struct AuthSeq {
    tx: u32,
    /// Last accepted number, if known.
    rx: Option<u32>,
    how: Digest,
    /// The neighbor does it like that.
    sure: bool,
}

#[derive(Serialize, Deserialize)]
pub struct Session {
    pub discr: u32,
    pub mode: Mode,
    pub p: Params,
    pub state: SessionState,
    pub diag: Diag,
    pub remote: Remote,
    pub stats: Stats,
    /// Since when the session is up, or else down.
    #[serde(with = "maybe_time")]
    pub since: Option<Instant>,
    /// What we tell the neighbor; differs from `p` only until a poll sequence
    /// ends.
    used_tx: u32,
    used_rx: u32,
    polling: bool,
    #[serde(with = "maybe_time")]
    last_tx: Option<Instant>,
    #[serde(with = "maybe_time")]
    last_rx: Option<Instant>,
    /// Jittered interval, measured from `last_tx`.
    pub(crate) gap: Duration,
    /// Echo packets can be sent: the neighbor's MAC address is known.
    echo_ready: bool,
    pub echo_active: bool,
    #[serde(with = "maybe_time")]
    echo_last_tx: Option<Instant>,
    #[serde(with = "maybe_time")]
    echo_last_rx: Option<Instant>,
    echo_gap: Duration,
    rtt: std::collections::VecDeque<u32>,
    seq: AuthSeq,
    /// From here on two processes may send for the session, one after the other, and
    /// neither knows what the other has sent: see [`Session::numbered`].
    #[serde(with = "maybe_time")]
    shared: Option<Instant>,
    #[serde(skip, default = "Rng::from_system")]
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

/// The distance of the points of time at which packets with this interval are sent: a power of
/// two, so that those of all intervals coincide.
fn step(interval: u32) -> u32 {
    1 << (interval / 32).clamp(1, 1 << 13).ilog2()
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
            ..Default::default()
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
            shared: None,
            rng,
        }
    }

    pub fn save(&self) -> Option<Saved> {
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
            since,
            seq_tx: self.last_tx.filter(|_| self.p.key_chain.is_some()).map_or(self.seq.tx, |t| self.numbered(t)),
            how: self.seq.how,
        })
    }

    /// Go on with a session of an earlier process. This one is new and
    /// configured. The neighbor gets a full detection time to be heard.
    pub fn resume(&mut self, o: &Saved, now: Instant) {
        if self.state == SessionState::AdminDown {
            return;
        }
        self.state = SessionState::Up;
        self.diag = Diag::None;
        self.since = Some(o.since.min(now));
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
            sure: true,
        };
        self.last_rx = Some(now);
        self.last_tx = None;
        // With echo at once, the neighbor need not agree to quick control packets first.
        self.echo_active = self.wants_echo();
        // The configuration may be another one than before.
        self.renegotiate();
    }

    /// Another process may take over from here. This one goes on with [`Session::send`] alone.
    pub fn share(&mut self, now: Instant) {
        self.shared = Some(now);
    }

    /// There is only this process now. What has arrived meanwhile is about to be looked at, so
    /// the neighbor gets a full detection time from here. It has not heard of us for nobody
    /// knows how long, so everything is due.
    pub fn go_on(&mut self, now: Instant) {
        // A little later, as the clocks of the two are not read at the same time.
        self.seq.tx = self.numbered(now + Duration::from_micros(50));
        self.shared = None;
        self.last_rx = self.last_rx.map(|_| now);
        self.echo_last_rx = self.echo_last_rx.map(|_| now);
        (self.last_tx, self.echo_last_tx) = (None, None);
    }

    /// The last sequence number that can be in use at this time. The numbers of what is sent
    /// after [`Session::share`] follow from the time: they grow with every packet, as there is
    /// never less than this between two, and only by one or two, as a neighbor accepts no more
    /// than three times the multiplier (6.7.3).
    fn numbered(&self, now: Instant) -> u32 {
        self.shared.map_or(self.seq.tx, |t| {
            let least = self.interval() as u128 * 75 / 100;
            let n = now.saturating_duration_since(t).as_micros() / least.max(1);
            self.seq.tx.wrapping_add(1 + n as u32)
        })
    }

    pub fn configure(&mut self, p: Params, now: Instant, out: &mut Vec<Out>) {
        if p == self.p {
            return;
        }
        let old = std::mem::replace(&mut self.p, p);
        if self.p.key_chain != old.key_chain || self.p.meticulous != old.meticulous {
            (self.seq.rx, self.seq.sure) = (None, false);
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
            // If that is more often now, not only from the next packet on.
            self.gap = self.gap.min(us(self.interval()));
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
        [self.send_at(now), self.detect_at(), self.echo_detect_at()].into_iter().flatten().min()
    }

    /// When to call [`Session::send`].
    pub fn send_at(&self, now: Instant) -> Option<Instant> {
        let control = self.sends().then(|| self.last_tx.map_or(now, |t| t + self.gap));
        let echo = self.echo_active.then(|| self.echo_last_tx.map_or(now, |t| t + self.echo_gap));
        control.into_iter().chain(echo).min()
    }

    /// Nothing has been heard for the detection time, or no echo packet has come back.
    pub fn is_silent(&self, now: Instant) -> bool {
        self.detect_at().into_iter().chain(self.echo_detect_at()).any(|t| t <= now)
    }
    fn detect_at(&self) -> Option<Instant> {
        self.last_rx.map(|t| t + self.detection_time())
    }
    fn echo_detect_at(&self) -> Option<Instant> {
        self.echo_last_rx
            .filter(|_| self.echo_active)
            .map(|t| t + us(self.echo_interval()) * self.p.mult as u32)
    }

    /// Echo packets and those of an S-BFD reflector are answers to ours. For as long as nothing
    /// was sent although it was due, because a command took long or this process did not get
    /// its turn, there is nothing to conclude from their absence.
    fn allow_for_delay(&mut self, now: Instant) {
        let later = |heard: Option<Instant>, sent: Option<Instant>, gap| {
            let late = sent.map_or(Duration::ZERO, |t| now.saturating_duration_since(t + gap));
            heard.map(|t| now.min(t + late))
        };
        self.echo_last_rx = later(self.echo_last_rx, self.echo_last_tx, self.echo_gap);
        if self.mode != Mode::Async {
            self.last_rx = later(self.last_rx, self.last_tx, self.gap);
        }
    }

    pub fn tick(&mut self, now: Instant, keys: &Filters, out: &mut Vec<Out>) {
        self.allow_for_delay(now);
        if self.detect_at().is_some_and(|t| t <= now) {
            if matches!(self.state, SessionState::Init | SessionState::Up) {
                self.go(SessionState::Down, Diag::ControlExpired, now);
            }
            self.forget();
        }
        if self.echo_detect_at().is_some_and(|t| t <= now) && self.state == SessionState::Up {
            self.go(SessionState::Down, Diag::EchoFailed, now);
        }
        self.send(now, keys, out);
    }

    /// Only what is due to be sent. The state stays as it is.
    pub fn send(&mut self, now: Instant, keys: &Filters, out: &mut Vec<Out>) {
        if self.sends() && self.last_tx.is_none_or(|t| t + self.gap <= now) {
            self.transmit(0, now, keys, out);
        }
        if self.echo_active && self.echo_last_tx.is_none_or(|t| t + self.echo_gap <= now) {
            self.echo_last_tx = Some(now);
            // Without an answer to the first one, count from its departure.
            self.echo_last_rx.get_or_insert(now);
            self.echo_gap = self.jitter(self.echo_interval(), now);
            self.stats.echo_tx += 1;
            out.push(Out::Echo);
        }
    }

    /// The neighbor has been silent for the detection time (6.8.1: RemoteDiscr).
    fn forget(&mut self) {
        self.last_rx = None;
        (self.seq.rx, self.seq.sure) = (None, false);
        if self.mode == Mode::Async {
            self.remote = Remote {
                diag: self.remote.diag,
                ..NOBODY
            };
        }
    }

    /// How long to wait for the next packet, from now.
    fn jitter(&mut self, interval: u32, now: Instant) -> Duration {
        // 6.8.7: reduced by up to 25 %; with a multiplier of 1 by at least 10 %.
        let gap = self.rng.jitter(us(interval), 75, if self.p.mult == 1 { 90 } else { 100 });
        // With hundreds of sessions, waking up for each packet takes more time than sending
        // it. So all send at the same points of time, which are a small part of the interval
        // apart.
        let step = us(step(interval));
        let early = Duration::from_nanos((time::to_duration(now + gap).as_nanos() % step.as_nanos()) as u64);
        let gap = gap.saturating_sub(early);
        if gap < us(interval) * 3 / 4 { gap + step } else { gap }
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
                let seq = if self.shared.is_some() {
                    self.numbered(now)
                } else {
                    self.seq.tx = self.seq.tx.wrapping_add(1);
                    self.seq.tx
                };
                p.write_signed(self.auth_type(k), k.id as u8, &k.secret, seq, self.seq.how)
            }
        };
        // How the peer calculates digests shows in its packets. Before the first one, both
        // ways take turns, as FRR waits for its own if it is passive.
        if !self.seq.sure && self.p.key_chain.is_some() {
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
            self.gap = self.jitter(i, now);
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
                (self.seq.rx, self.seq.how, self.seq.sure) = (Some(s), how, true);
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

    /// An echo packet of ours came back. `rtt`: if known.
    pub fn echo_returned(&mut self, rtt: Option<Duration>, now: Instant) {
        self.stats.echo_rx += 1;
        if self.echo_active {
            self.echo_last_rx = Some(now);
        }
        let Some(rtt) = rtt else { return };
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
    fn wants_echo(&self) -> bool {
        self.mode == Mode::Async
            && self.p.echo
            && self.echo_ready
            && self.state == SessionState::Up
            && self.remote.state == SessionState::Up
            && self.remote.min_echo_rx != 0
    }

    fn adjust_echo(&mut self, _now: Instant) {
        let want = self.wants_echo();
        if want != self.echo_active {
            self.stop_echo();
            self.echo_active = want;
            self.renegotiate();
        }
        self.echo_gap = self.echo_gap.min(us(self.echo_interval()));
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
        /// New processes that wait until the old ones have ended.
        next: [Option<Session>; 2],
    }

    thread_local! {
        /// Whether another process goes on after every step.
        static EVERY_STEP: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    /// As another process gets it. Random numbers go on, so that tests can be repeated.
    fn passed_on(s: &mut Session) -> Session {
        let b = rmp_serde::to_vec_named(s).unwrap();
        let mut new: Session = rmp_serde::from_slice(&b).unwrap();
        assert_eq!(rmp_serde::to_vec_named(&new).unwrap(), b);
        std::mem::swap(&mut new.rng, &mut s.rng);
        new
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
                next: [None, None],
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
                        self.s[from].echo_returned(Some(Duration::from_millis(2)), self.now)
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
                if EVERY_STEP.get() {
                    self.s.iter_mut().for_each(|s| *s = passed_on(s));
                }
                let held = [0, 1].map(|i| self.next[i].is_some());
                let due = |i: usize| if held[i] { self.s[i].send_at(self.now) } else { self.s[i].deadline(self.now) };
                let t = (0..2)
                    .filter_map(due)
                    .chain(self.wire.iter().filter(|w| !held[w.1]).map(|w| w.0))
                    .min();
                let Some(t) = t.filter(|t| *t <= end) else {
                    self.now = end;
                    break;
                };
                self.now = self.now.max(t);
                for i in 0..2 {
                    let mut out = vec![];
                    if held[i] {
                        self.s[i].send(self.now, &self.keys, &mut out);
                    } else {
                        self.s[i].tick(self.now, &self.keys, &mut out);
                    }
                    self.put(i, out);
                }
                let (due, rest) = std::mem::take(&mut self.wire)
                    .into_iter()
                    .partition(|w| w.0 <= self.now && !held[w.1]);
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
        /// Another process goes on with one of them, or the old one if that `fails`. For `ms`
        /// both have it: the old one only sends, and what arrives waits.
        fn hand_over(&mut self, i: usize, ms: u64, fails: bool) {
            self.s[i].share(self.now);
            self.next[i] = Some(passed_on(&mut self.s[i]));
            self.run(ms, |_| false);
            let next = self.next[i].take().unwrap();
            if !fails {
                self.s[i] = next;
            }
            self.s[i].go_on(self.now);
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

    /// Many sessions send at the same time, but no one at regular intervals.
    #[test]
    fn jitter() {
        let start = Instant::now();
        for (interval, mult) in [(1000, 1), (10_000, 3), (10_000, 1), (300_000, 3), (1_000_000, 3), (u32::MAX, 3)] {
            let mut s = Session::new(1, Mode::Async, Params { mult, ..Default::default() }, Rng::new(1));
            let (i, max) = (us(interval), us(interval) * if mult == 1 { 9 } else { 10 } / 10);
            let mut all = std::collections::BTreeSet::new();
            for n in 0..200 {
                let now = start + Duration::from_nanos(n * 12_345_678);
                let gap = s.jitter(interval, now);
                assert!(gap >= i * 3 / 4 && gap <= max, "{interval} {mult}: {gap:?}");
                let t = time::to_duration(now + gap).as_nanos();
                assert_eq!(t % us(step(interval)).as_nanos(), 0);
                all.insert(gap.as_micros() * 100 / i.as_micros());
            }
            assert!(*all.first().unwrap() < 78 && *all.last().unwrap() > max.as_micros() * 100 / i.as_micros() - 4, "{interval} {mult}: {all:?}");
        }
        for i in [0, 1] {
            assert!(Session::new(1, Mode::Async, Params::default(), Rng::new(1)).jitter(i, start) <= us(2));
        }
        assert_eq!([0, 63, 10_000, 50_000, 300_000, u32::MAX].map(step), [1, 1, 256, 1024, 8192, 8192]);
    }

    /// What a new process would need is not another thing with every packet.
    #[test]
    fn little_to_save() {
        let mut n = Net::new(fast(10, 3), fast(10, 3));
        n.up();
        let (saved, sent) = (n.s[0].save(), n.sent[0]);
        n.run(1000, |_| false);
        assert!(saved.is_some() && n.s[0].save() == saved && n.sent[0] > sent + 50);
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
        let saved = n.s[0].save().unwrap();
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
        s.resume(&saved, n.now);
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

    /// What the neighbor has agreed to and how it signs is known from the start.
    #[test]
    fn restart_without_questions() {
        let echo = Params { echo: true, ..fast(50, 3) };
        let mut n = Net::new(echo.clone(), echo.clone());
        n.up();
        let (saved, finals) = (n.s[0].save().unwrap(), n.finals);
        let mut s = Session::new(saved.discr, Mode::Async, echo, Rng::new(9));
        s.set_echo_ready(true, n.now);
        s.resume(&saved, n.now);
        assert!(s.echo_active && !s.polling);
        assert_eq!(s.interval(), SLOW);
        n.s[0] = s;
        n.run(5000, |n| n.states() != [Up, Up]);
        assert_eq!((n.states(), n.finals), ([Up, Up], finals));

        let signed = Params { key_chain: Some("k".into()), ..fast(50, 3) };
        for how in [Digest::Rfc, Digest::Hmac] {
            let mut n = Net::new(signed.clone(), signed.clone());
            n.up();
            let saved = Saved { how, ..n.s[0].save().unwrap() };
            let mut s = Session::new(saved.discr, Mode::Async, signed.clone(), Rng::new(9));
            s.resume(&saved, n.now);
            let mut out = vec![];
            for i in 0..5 {
                s.send(n.now + Duration::from_millis(50) * i, &n.keys, &mut out);
            }
            assert_eq!(out.len(), 5);
            for o in out {
                let Out::Control(b) = o else { panic!() };
                let (_, a, w) = Packet::parse(&b).unwrap();
                assert_eq!(a.unwrap().verify(AuthType::Sha1, w, "s3cret").unwrap().1, how);
            }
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

    /// Where the other side only answers, a session does not end because we did not get our turn.
    #[test]
    fn own_delay_is_no_failure() {
        let keys = Filters::default();
        let start = Instant::now();
        let ms = |n| start + Duration::from_millis(n);
        for (mode, echo) in [(Mode::SbfdInit(5), false), (Mode::SbfdEcho, false), (Mode::Async, true)] {
            let mut s = Session::new(1, mode, Params { echo, mult: 3, min_tx: 50_000, min_rx: 50_000, ..Default::default() }, Rng::new(1));
            s.set_echo_ready(true, start);
            let mut p = Packet { diag: 0, state: Init, flags: 0, mult: 3, my_discr: 5, your_discr: 1, min_tx: 1_000_000, min_rx: 1_000_000, min_echo_rx: 50_000 };
            s.receive(&p, None, &[], start, &keys, &mut vec![]);
            p.state = Up;
            s.receive(&p, None, &[], start, &keys, &mut vec![]);
            assert_eq!(s.state, Up);
            // Until `end`, called when it is due, except in `pause`. Returns when it went down.
            let run = |s: &mut Session, begin: u64, end: u64, pause: std::ops::Range<u64>, cut: bool| {
                (begin..end).filter(|t| !pause.contains(t)).find(|t| {
                    let now = ms(*t);
                    if s.deadline(now).is_some_and(|d| d <= now) {
                        let mut out = vec![];
                        s.tick(now, &keys, &mut out);
                        if !cut && s.state == Up {
                            match mode {
                                Mode::Async if out.iter().any(|o| matches!(o, Out::Echo)) => s.echo_returned(None, now),
                                Mode::Async => {}
                                _ if !out.is_empty() => s.receive(&p, None, &[], now, &keys, &mut vec![]),
                                _ => {}
                            }
                        }
                    }
                    s.state != Up
                })
            };
            for (i, long) in [140, 160, 250, 700].into_iter().enumerate() {
                let t = 1000 * i as u64;
                assert_eq!(run(&mut s, t, t + 1000, t + 200..t + 200 + long, false), None, "{mode:?} {long}");
                if mode == Mode::Async {
                    s.receive(&p, None, &[], ms(t + 1000), &keys, &mut vec![]);
                }
            }
            // A real failure is found as before, and later by the delay if there is one then.
            let mut b = passed_on(&mut s);
            let t = run(&mut b, 4000, 5000, 0..0, true).unwrap() - 4000;
            assert!((100..=155).contains(&t), "{mode:?} {t}");
            let t = run(&mut s, 4000, 5000, 4020..4320, true).unwrap() - 4320;
            assert!((50..=155).contains(&t), "{mode:?} {t}");
        }
    }

    /// They wait for an answer no longer than for the next packet that they send.
    #[test]
    fn shorter_intervals_at_once() {
        let keys = Filters::default();
        let start = Instant::now();
        for mode in [Mode::SbfdInit(5), Mode::SbfdEcho, Mode::Async] {
            let with = |ms: u32| Params { echo: true, echo_tx: ms * 1000, min_tx: ms * 1000, min_rx: ms * 1000, ..Default::default() };
            let mut s = Session::new(1, mode, with(1000), Rng::new(1));
            s.set_echo_ready(true, start);
            let p = |state| Packet { diag: 0, state, flags: 0, mult: 3, my_discr: 5, your_discr: 1, min_tx: 1_000_000, min_rx: 1_000_000, min_echo_rx: 10_000 };
            [Init, Up].into_iter().for_each(|x| s.receive(&p(x), None, &[], start, &keys, &mut vec![]));
            let mut now = start;
            let mut sent = 0;
            while now < start + Duration::from_secs(10) {
                if sent == 2 {
                    now += Duration::from_millis(700);
                    s.configure(with(50), now, &mut vec![]);
                    sent += 1;
                }
                let mut out = vec![];
                s.tick(now, &keys, &mut out);
                assert_eq!(s.state, Up, "{mode:?} after {:?}", now - start);
                let late = now + Duration::from_millis(5);
                if mode == Mode::Async {
                    let n = out.iter().filter(|o| matches!(o, Out::Echo)).count();
                    (0..n).for_each(|_| s.echo_returned(None, late));
                    sent += n;
                    s.receive(&p(Up), None, &[], late, &keys, &mut vec![]);
                } else if !out.is_empty() {
                    s.receive(&p(Up), None, &[], late, &keys, &mut vec![]);
                    sent += 1;
                }
                now = s.deadline(now).unwrap().max(late);
            }
            assert!(sent > 100, "{mode:?} {sent}");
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
    fn scenarios_in_many_processes() {
        EVERY_STEP.set(true);
        for f in [
            up_then_cut,
            one_way_failure_is_signaled,
            shutdown_and_back,
            restart_unnoticed,
            restart_without_questions,
            restart_with_other_parameters,
            restart_that_takes_too_long,
            passive_waits,
            timers_change_without_flapping,
            authentication,
            echo_detects_failure,
        ] {
            f();
        }
        EVERY_STEP.set(false);
    }

    /// Whenever another process takes over and however long that takes: the neighbor sees
    /// nothing of it, not even one that expects every single packet.
    #[test]
    fn handed_over() {
        let signed = |meticulous| Params { key_chain: Some("k".into()), meticulous, ..fast(50, 3) };
        let echo = Params { echo: true, ..fast(50, 3) };
        let passive = Params { passive: true, ..fast(50, 3) };
        let single = Params { meticulous: true, key_chain: Some("k".into()), ..fast(50, 1) };
        for p in [fast(10, 3), signed(false), signed(true), echo, passive, single] {
            for (at, ms) in (0..60).step_by(7).flat_map(|at| [0, 1, 40, 400, 2000].map(|ms| (at, ms))) {
                let mut n = Net::new(p.clone(), Params { passive: false, ..p.clone() });
                n.up();
                n.run(at, |_| false);
                let (since, finals) = ([0, 1].map(|i| n.s[i].since), n.finals);
                for (i, fails) in [(0, false), (0, true), (1, false), (0, false), (0, false)] {
                    let tx = n.s[i].stats.tx;
                    n.hand_over(i, ms, fails);
                    assert_eq!((n.states(), n.s[i].echo_active), ([Up, Up], p.echo));
                    n.run(at * 5, |n| n.states() != [Up, Up]);
                    assert!(n.s[i].stats.tx > tx || at * 5 < 50);
                }
                n.run(3000, |n| n.states() != [Up, Up]);
                assert_eq!((n.states(), [0, 1].map(|i| n.s[i].since)), ([Up, Up], since), "{p:?} {at} {ms}");
                // No question either.
                assert_eq!(n.finals, finals);
                for s in &n.s {
                    let c = &s.stats;
                    assert_eq!((c.ups, c.downs, c.rx_bad, c.auth_fail, c.auth_seq), (1, 0, 0, 0, 0), "{p:?} {at} {ms}");
                }
                // One that fails meanwhile is noticed as always, from when the new one begins.
                n.cut = true;
                n.hand_over(0, 10, false);
                let t = n.s[0].detection_time().as_millis() as u64;
                assert!(n.run(t + 1, |n| n.s[0].state == Down) <= t);
            }
        }
    }

    /// The new process has died at once. The next one has only what the old one has saved until
    /// then, with numbers that the neighbor accepts.
    #[test]
    fn dies_after_a_hand_over() {
        let p = Params { key_chain: Some("k".into()), meticulous: true, ..fast(50, 3) };
        let mut n = Net::new(p.clone(), p.clone());
        n.up();
        n.run(1000, |_| false);
        n.s[0].share(n.now);
        n.next[0] = Some(passed_on(&mut n.s[0]));
        n.run(700, |_| false);
        n.next[0] = None;
        restart(&mut n, 30, p);
        n.run(2000, |n| n.states() != [Up, Up]);
        assert_eq!((n.states(), n.s[1].stats.downs, n.s[1].stats.auth_seq), ([Up, Up], 0, 0));
    }

    #[test]
    fn handed_over_during_a_poll() {
        for (ms, i) in (0..60).flat_map(|ms| [(ms, 0), (ms, 1)]) {
            let mut n = Net::new(fast(50, 3), fast(50, 3));
            n.up();
            let t = n.now;
            n.s[0].configure(fast(20, 3), t, &mut vec![]);
            n.run(ms, |_| false);
            n.hand_over(i, 30, false);
            n.run(3000, |n| n.states() != [Up, Up]);
            assert_eq!((n.states(), n.s[0].stats.downs + n.s[1].stats.downs), ([Up, Up], 0));
            assert!(!n.s[0].polling && n.s[0].used_tx == 20_000 && n.s[1].remote.min_rx == 20_000);
        }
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
        let start = now;
        while s.state == Up {
            now = s.deadline(now).unwrap();
            s.tick(now, &keys, &mut out);
        }
        assert_eq!(now - start, Duration::from_millis(300));
        assert_eq!((s.diag, s.remote.discr), (Diag::ControlExpired, 99));
    }
}
