//! Commands and configuration, in the style of frr.conf.

use crate::auth::{sha1, HmacAlgo};
use crate::service::Control;
use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

#[derive(Clone, Debug, PartialEq)]
pub enum Reply {
    /// Done; nothing to say.
    Ok,
    /// Done, and the following lines belong to the section this line opened.
    Enter,
    Text(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CmdError {
    /// Not a command of this protocol, at least not in this context.
    Unknown,
    Failed(String),
}

impl fmt::Display for CmdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CmdError::Unknown => f.write_str("unknown command"),
            CmdError::Failed(s) => f.write_str(s),
        }
    }
}

impl From<String> for CmdError {
    fn from(s: String) -> CmdError {
        CmdError::Failed(s)
    }
}
impl From<&str> for CmdError {
    fn from(s: &str) -> CmdError {
        CmdError::Failed(s.into())
    }
}

pub type CmdResult = Result<Reply, CmdError>;

/// Parse a number within bounds.
pub fn num<T: std::str::FromStr + PartialOrd + fmt::Display>(s: &str, min: T, max: T) -> Result<T, CmdError> {
    match s.parse::<T>() {
        Ok(v) if v >= min && v <= max => Ok(v),
        _ => Err(CmdError::Failed(format!("'{s}' is not a number from {min} to {max}"))),
    }
}

/// Parse anything that can be parsed, such as an address.
pub fn parse<T: std::str::FromStr>(s: &str, what: &str) -> Result<T, CmdError> {
    s.parse().map_err(|_| CmdError::Failed(format!("'{s}' is not a valid {what}")))
}

/// Text or JSON, depending on whether the command ended with `json`.
pub fn show(json: bool, value: impl FnOnce() -> serde_json::Value, text: impl FnOnce() -> String) -> CmdResult {
    Ok(Reply::Text(if json { format!("{}\n", serde_json::to_string_pretty(&value()).unwrap()) } else { text() }))
}

/// Split off a final `json` or `detail`-like word.
pub fn strip<'a, 'b>(w: &'a [&'b str], word: &str) -> (&'a [&'b str], bool) {
    match w.split_last() {
        Some((l, r)) if *l == word => (r, true),
        _ => (w, false),
    }
}

/// One line of configuration and the section it opens, if any.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Conf {
    pub line: String,
    pub sub: Option<Vec<Conf>>,
}

impl Conf {
    pub fn line(s: impl Into<String>) -> Conf {
        Conf { line: s.into(), sub: None }
    }
    pub fn section(s: impl Into<String>, sub: Vec<Conf>) -> Conf {
        Conf { line: s.into(), sub: Some(sub) }
    }
    /// Join the configurations of several protocols: sections with the same
    /// first line become one.
    pub fn merge(all: impl IntoIterator<Item = Conf>) -> Vec<Conf> {
        let mut out: Vec<Conf> = vec![];
        for c in all {
            match out.iter_mut().find(|o| o.line == c.line) {
                Some(o) => {
                    if let (Some(a), Some(b)) = (&mut o.sub, c.sub) {
                        *a = Conf::merge(std::mem::take(a).into_iter().chain(b));
                    }
                }
                None => out.push(c),
            }
        }
        out
    }
    pub fn render(all: &[Conf]) -> String {
        fn go(s: &mut String, all: &[Conf], depth: usize) {
            for c in all {
                *s += &format!("{:depth$}{}\n", "", c.line);
                if let Some(sub) = &c.sub {
                    go(s, sub, depth + 1);
                    *s += &format!("{:depth$}exit\n{}", "", if depth == 0 { "!\n" } else { "" });
                }
            }
        }
        let mut s = String::new();
        go(&mut s, all, 0);
        s
    }
}

/// Feeds lines to several protocols and keeps track of the section. A line that
/// is unknown in the current section is tried in the ones around it.
pub struct Shell {
    protocols: Vec<Arc<dyn Control>>,
    ctx: Vec<String>,
}

impl Shell {
    pub fn new(protocols: Vec<Arc<dyn Control>>) -> Shell {
        Shell { protocols, ctx: vec![] }
    }

    pub fn line(&mut self, line: &str) -> Result<String, CmdError> {
        let line = line.split_whitespace().collect::<Vec<_>>().join(" ");
        match line.as_str() {
            "" => return Ok(String::new()),
            "exit" | "quit" => {
                self.ctx.pop();
                return Ok(String::new());
            }
            "end" => {
                self.ctx.clear();
                return Ok(String::new());
            }
            "show running-config" => {
                return Ok(Conf::render(&Conf::merge(self.protocols.iter().flat_map(|p| p.config()))));
            }
            l if l.starts_with(['!', '#']) => return Ok(String::new()),
            l if l.starts_with("interface ") && l.split(' ').count() == 2 => {
                self.ctx = vec![line];
                return Ok(String::new());
            }
            _ => {}
        }
        for depth in (0..=self.ctx.len()).rev() {
            let (mut known, mut enter, mut text) = (false, false, String::new());
            for p in &self.protocols {
                match p.command(&self.ctx[..depth], &line) {
                    Ok(Reply::Ok) => known = true,
                    Ok(Reply::Enter) => (known, enter) = (true, true),
                    Ok(Reply::Text(t)) => {
                        known = true;
                        text += &t;
                    }
                    Err(CmdError::Unknown) => {}
                    Err(e) => return Err(e),
                }
            }
            if known {
                self.ctx.truncate(depth);
                if enter {
                    self.ctx.push(line);
                }
                return Ok(text);
            }
        }
        Err(CmdError::Unknown)
    }

    /// Execute a configuration file. Goes on after errors and returns them.
    pub fn load(&mut self, text: &str) -> Vec<String> {
        self.ctx.clear();
        let mut errors = vec![];
        for (n, l) in text.lines().enumerate() {
            if let Err(e) = self.line(l) {
                errors.push(format!("line {}: {}: {e}", n + 1, l.trim()));
            }
        }
        self.ctx.clear();
        errors
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyAlgo {
    /// The key itself is sent.
    Clear,
    /// A digest over packet and key, without HMAC (`md5` in FRR).
    Md5,
    Hmac(HmacAlgo),
}

impl KeyAlgo {
    fn name(self) -> &'static str {
        match self {
            KeyAlgo::Clear => "null",
            KeyAlgo::Md5 => "md5",
            KeyAlgo::Hmac(HmacAlgo::Md5) => "md5",
            KeyAlgo::Hmac(HmacAlgo::Sha1) => "hmac-sha-1",
            KeyAlgo::Hmac(HmacAlgo::Sha256) => "hmac-sha-256",
            KeyAlgo::Hmac(HmacAlgo::Sha384) => "hmac-sha-384",
            KeyAlgo::Hmac(HmacAlgo::Sha512) => "hmac-sha-512",
        }
    }
}

/// A period in seconds since the epoch; `None` is unlimited.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Lifetime {
    pub text: String,
    pub start: Option<u64>,
    pub end: Option<u64>,
}

impl Lifetime {
    pub fn covers(&self, t: u64) -> bool {
        self.start.is_none_or(|s| t >= s) && self.end.is_none_or(|e| t < e)
    }
    /// `START END`, `START infinite` or `START duration SECONDS`, where START
    /// and END are `HH:MM:SS (1-31) MONTH YEAR`, in UTC.
    fn parse(w: &[&str]) -> Result<Lifetime, CmdError> {
        if w.len() < 5 {
            return Err("expected: HH:MM:SS DAY MONTH YEAR <infinite|duration SECONDS|HH:MM:SS DAY MONTH YEAR>".into());
        }
        let start = parse_time(&w[..4])?;
        let end = match &w[4..] {
            ["infinite"] => None,
            ["duration", s] => Some(start + num(s, 1u64, 2147483646)?),
            t if t.len() == 4 => Some(parse_time(t)?),
            _ => return Err("invalid end of lifetime".into()),
        };
        Ok(Lifetime { text: w.join(" "), start: Some(start), end })
    }
}

fn parse_time(w: &[&str]) -> Result<u64, CmdError> {
    const MONTHS: [&str; 12] = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"];
    let bad = || CmdError::Failed(format!("invalid time '{}'", w.join(" ")));
    let hms: Vec<u64> = w[0].split(':').map(|x| x.parse().ok()).collect::<Option<_>>().ok_or_else(bad)?;
    let [h, m, s] = hms[..] else { return Err(bad()) };
    // Day and month can come in either order.
    let (d, mon) = if w[1].parse::<u64>().is_ok() { (w[1], w[2]) } else { (w[2], w[1]) };
    let mon = mon.get(..3).and_then(|p| MONTHS.iter().position(|x| x.eq_ignore_ascii_case(p))).ok_or_else(bad)? as i64 + 1;
    let (d, y): (i64, i64) = (d.parse().map_err(|_| bad())?, w[3].parse().map_err(|_| bad())?);
    if h > 23 || m > 59 || s > 60 || !(1..=31).contains(&d) || !(1970..=2200).contains(&y) {
        return Err(bad());
    }
    // Days since 1970-01-01, counting years from March.
    let y = if mon <= 2 { y - 1 } else { y };
    let doy = (153 * (if mon > 2 { mon - 3 } else { mon + 9 }) + 2) / 5 + d - 1;
    let days = y * 365 + y / 4 - y / 100 + y / 400 + doy - 719468;
    Ok(days as u64 * 86400 + h * 3600 + m * 60 + s)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Key {
    pub id: u32,
    pub secret: Option<String>,
    pub algo: Option<KeyAlgo>,
    pub send: Option<Lifetime>,
    pub accept: Option<Lifetime>,
}

/// The `key chain` configuration. Every protocol that uses keys has its own
/// copy, because all protocols see all commands.
#[derive(Clone, Debug, Default)]
pub struct Keychain {
    pub chains: BTreeMap<String, BTreeMap<u32, Key>>,
}

pub fn unix_time() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

impl Keychain {
    /// The key to send with now.
    pub fn sending(&self, chain: &str) -> Option<&Key> {
        let t = unix_time();
        self.chains.get(chain)?.values().find(|k| k.secret.is_some() && k.send.as_ref().is_none_or(|l| l.covers(t)))
    }
    /// The keys acceptable now, all of them or those with a certain id.
    pub fn accepting<'a>(&'a self, chain: &str, id: Option<u32>) -> impl Iterator<Item = &'a Key> + 'a {
        let t = unix_time();
        self.chains.get(chain).into_iter().flat_map(|c| c.values()).filter(move |k| {
            k.secret.is_some() && id.is_none_or(|i| i == k.id) && k.accept.as_ref().is_none_or(|l| l.covers(t))
        })
    }

    pub fn command(&mut self, ctx: &[String], w: &[&str]) -> CmdResult {
        let ctx: Vec<Vec<&str>> = ctx.iter().map(|c| c.split(' ').collect()).collect();
        let ctx: Vec<&[&str]> = ctx.iter().map(|c| &c[..]).collect();
        match (&ctx[..], w) {
            ([], ["key", "chain", name]) => {
                self.chains.entry(name.to_string()).or_default();
                Ok(Reply::Enter)
            }
            ([], ["no", "key", "chain", name]) => {
                self.chains.remove(*name);
                Ok(Reply::Ok)
            }
            ([["key", "chain", chain]], ["key", id]) => {
                let id = num(id, 0, u32::MAX)?;
                self.chains.entry(chain.to_string()).or_default().entry(id).or_insert(Key {
                    id, secret: None, algo: None, send: None, accept: None,
                });
                Ok(Reply::Enter)
            }
            ([["key", "chain", chain]], ["no", "key", id]) => {
                self.chains.entry(chain.to_string()).or_default().remove(&num(id, 0, u32::MAX)?);
                Ok(Reply::Ok)
            }
            ([["key", "chain", chain], ["key", id]], _) => {
                let id = num(id, 0, u32::MAX)?;
                let k = self.chains.get_mut(*chain).and_then(|c| c.get_mut(&id)).ok_or("the key is gone")?;
                match w {
                    ["key-string", s] => k.secret = Some(s.to_string()),
                    ["no", "key-string", ..] => k.secret = None,
                    ["cryptographic-algorithm", a] => {
                        k.algo = Some(match *a {
                            "null" | "none" | "cleartext" => KeyAlgo::Clear,
                            "md5" => KeyAlgo::Md5,
                            "hmac-sha-1" => KeyAlgo::Hmac(HmacAlgo::Sha1),
                            "hmac-sha-256" => KeyAlgo::Hmac(HmacAlgo::Sha256),
                            "hmac-sha-384" => KeyAlgo::Hmac(HmacAlgo::Sha384),
                            "hmac-sha-512" => KeyAlgo::Hmac(HmacAlgo::Sha512),
                            _ => return Err(format!("unknown algorithm '{a}'").into()),
                        })
                    }
                    ["no", "cryptographic-algorithm", ..] => k.algo = None,
                    ["send-lifetime", t @ ..] => k.send = Some(Lifetime::parse(t)?),
                    ["accept-lifetime", t @ ..] => k.accept = Some(Lifetime::parse(t)?),
                    ["no", "send-lifetime", ..] => k.send = None,
                    ["no", "accept-lifetime", ..] => k.accept = None,
                    _ => return Err(CmdError::Unknown),
                }
                Ok(Reply::Ok)
            }
            _ => Err(CmdError::Unknown),
        }
    }

    pub fn config(&self) -> Vec<Conf> {
        let key = |k: &Key| {
            let mut v = vec![];
            if let Some(s) = &k.secret {
                v.push(Conf::line(format!("key-string {s}")));
            }
            if let Some(a) = k.algo {
                v.push(Conf::line(format!("cryptographic-algorithm {}", a.name())));
            }
            for (l, what) in [(&k.accept, "accept"), (&k.send, "send")] {
                if let Some(l) = l {
                    v.push(Conf::line(format!("{what}-lifetime {}", l.text)));
                }
            }
            Conf::section(format!("key {}", k.id), v)
        };
        self.chains.iter().map(|(n, c)| Conf::section(format!("key chain {n}"), c.values().map(key).collect())).collect()
    }
}

/// Pad or cut a key to a fixed size, as several old protocols want it.
pub fn fixed<const N: usize>(key: &str) -> [u8; N] {
    let mut b = [0; N];
    let n = key.len().min(N);
    b[..n].copy_from_slice(&key.as_bytes()[..n]);
    b
}

/// A stable 32-bit number from a name, for identifiers that should survive a
/// restart.
pub fn stable_id(name: &str) -> u32 {
    u32::from_be_bytes(sha1(&[name.as_bytes()])[..4].try_into().unwrap())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct Fake(&'static str, Mutex<Vec<String>>);
    impl Control for Fake {
        fn command(&self, ctx: &[String], line: &str) -> CmdResult {
            self.1.lock().unwrap().push(format!("{}|{line}", ctx.join("/")));
            match (ctx.len(), line) {
                (0, l) if l == self.0 => Ok(Reply::Enter),
                (1, "set") if ctx[0] == self.0 => Ok(Reply::Ok),
                (0, "bad") => Err("no".into()),
                _ => Err(CmdError::Unknown),
            }
        }
        fn config(&self) -> Vec<Conf> {
            vec![Conf::section("interface a", vec![Conf::line(self.0)])]
        }
    }

    #[test]
    fn sections_nest_and_unwind() {
        let a = Arc::new(Fake("router a", Mutex::default()));
        let b = Arc::new(Fake("router b", Mutex::default()));
        let mut s = Shell::new(vec![a, b]);
        assert_eq!(s.load("router a\n set\nrouter b\n set\nexit\n! x\nbad\nset"), ["line 7: bad: no", "line 8: set: unknown command"]);
        assert_eq!(s.line("show running-config").unwrap(), "interface a\n router a\n router b\nexit\n!\n");
    }

    #[test]
    fn keychain() {
        let mut k = Keychain::default();
        let c = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let two = c(&["key chain x", "key 1"]);
        assert_eq!(k.command(&[], &["key", "chain", "x"]), Ok(Reply::Enter));
        assert_eq!(k.command(&two[..1], &["key", "1"]), Ok(Reply::Enter));
        k.command(&two, &["key-string", "s"]).unwrap();
        assert_eq!(k.sending("x").unwrap().id, 1);
        k.command(&two, &"send-lifetime 00:00:00 1 Jan 2000 duration 5".split(' ').collect::<Vec<_>>()).unwrap();
        let l = k.chains["x"][&1].send.clone().unwrap();
        assert_eq!((l.start, l.end), (Some(946684800), Some(946684805)));
        assert!(k.sending("x").is_none());
        assert_eq!(k.accepting("x", Some(1)).count(), 1);
        assert_eq!(parse_time(&["12:30:00", "29", "Feb", "2024"]), Ok(1709209800));
    }
}
