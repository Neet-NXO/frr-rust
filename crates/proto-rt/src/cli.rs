//! Parsing commands, and key chains.

use crate::auth::{sha1, HmacAlgo};
use module_api::{CmdError, ConfigLine, Section};
use std::collections::BTreeMap;
use std::fmt::{self, Write};

/// Parse a number within bounds.
pub fn num<T: std::str::FromStr + PartialOrd + fmt::Display>(
    s: &str,
    min: T,
    max: T,
) -> Result<T, CmdError> {
    match s.parse::<T>() {
        Ok(v) if v >= min && v <= max => Ok(v),
        _ => Err(CmdError::Failed(format!(
            "'{s}' is not a number from {min} to {max}"
        ))),
    }
}

/// Parse anything that can be parsed, such as an address.
pub fn parse<T: std::str::FromStr>(s: &str, what: &str) -> Result<T, CmdError> {
    s.parse()
        .map_err(|_| CmdError::Failed(format!("'{s}' is not a valid {what}")))
}

/// Text or JSON, depending on whether the command ended with `json`.
pub fn show(
    json: bool,
    value: impl FnOnce() -> serde_json::Value,
    text: impl FnOnce() -> String,
) -> Result<String, CmdError> {
    Ok(if json {
        format!("{}\n", serde_json::to_string_pretty(&value()).unwrap())
    } else {
        text()
    })
}

/// Split off a final `json` or `detail`-like word.
pub fn strip<'a, 'b>(w: &'a [&'b str], word: &str) -> (&'a [&'b str], bool) {
    match w.split_last() {
        Some((l, r)) if *l == word => (r, true),
        _ => (w, false),
    }
}

/// The usual `HH:MM:SS`, `1d02h03m` or `01w2d03h`.
pub fn uptime(d: std::time::Duration) -> String {
    let s = d.as_secs();
    let (m, h, days) = (s / 60 % 60, s / 3600 % 24, s / 86400);
    match (days / 7, days % 7) {
        (0, 0) => format!("{h:02}:{m:02}:{:02}", s % 60),
        (0, d) => format!("{d}d{h:02}h{m:02}m"),
        (w, d) => format!("{w:02}w{d}d{h:02}h"),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyAlgo {
    Null,
    /// The key itself is sent.
    Clear,
    /// A digest over packet and key, without HMAC (`md5` in FRR).
    Md5,
    Hmac(HmacAlgo),
}

impl KeyAlgo {
    fn name(self) -> &'static str {
        match self {
            KeyAlgo::Null => "null",
            KeyAlgo::Clear => "cleartext",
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
        Ok(Lifetime {
            text: w.join(" "),
            start: Some(start),
            end,
        })
    }
}

fn parse_time(w: &[&str]) -> Result<u64, CmdError> {
    const MONTHS: [&str; 12] = [
        "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
    ];
    let bad = || CmdError::Failed(format!("invalid time '{}'", w.join(" ")));
    let hms: Vec<u64> = w[0]
        .split(':')
        .map(|x| x.parse().ok())
        .collect::<Option<_>>()
        .ok_or_else(bad)?;
    let [h, m, s] = hms[..] else {
        return Err(bad());
    };
    // Day and month can come in either order.
    let (d, mon) = if w[1].parse::<u64>().is_ok() {
        (w[1], w[2])
    } else {
        (w[2], w[1])
    };
    let mon = mon
        .get(..3)
        .and_then(|p| MONTHS.iter().position(|x| x.eq_ignore_ascii_case(p)))
        .ok_or_else(bad)? as i64
        + 1;
    let (d, y): (i64, i64) = (
        d.parse().map_err(|_| bad())?,
        w[3].parse().map_err(|_| bad())?,
    );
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
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl Keychain {
    /// The key to send with now.
    pub fn sending(&self, chain: &str) -> Option<&Key> {
        let t = unix_time();
        self.chains
            .get(chain)?
            .values()
            .find(|k| k.secret.is_some() && k.send.as_ref().is_none_or(|l| l.covers(t)))
    }
    /// The keys acceptable now, all of them or those with a certain id.
    pub fn accepting<'a>(
        &'a self,
        chain: &str,
        id: Option<u32>,
    ) -> impl Iterator<Item = &'a Key> + 'a {
        let t = unix_time();
        self.chains
            .get(chain)
            .into_iter()
            .flat_map(|c| c.values())
            .filter(move |k| {
                k.secret.is_some()
                    && id.is_none_or(|i| i == k.id)
                    && k.accept.as_ref().is_none_or(|l| l.covers(t))
            })
    }

    pub fn configure(&mut self, l: &ConfigLine) -> Result<(), CmdError> {
        let (no, w) = l.words();
        let name = |depth| {
            l.parent(depth)
                .and_then(|p: &str| p.rsplit(' ').next())
                .unwrap_or_default()
                .to_string()
        };
        match (l.section(), &w[..]) {
            (Section::Top, ["key", "chain", name]) => {
                if no {
                    self.chains.remove(*name);
                } else {
                    self.chains.entry(name.to_string()).or_default();
                }
            }
            (Section::KeyChain, ["key", id]) => {
                let id = num(id, 0, u32::MAX)?;
                let c = self.chains.entry(name(0)).or_default();
                if no {
                    c.remove(&id);
                } else {
                    c.entry(id).or_insert(Key {
                        id,
                        secret: None,
                        algo: None,
                        send: None,
                        accept: None,
                    });
                }
            }
            (Section::Key, _) => {
                let id = num(&name(1), 0, u32::MAX)?;
                let k = self
                    .chains
                    .get_mut(&name(0))
                    .and_then(|c| c.get_mut(&id))
                    .ok_or("the key is gone")?;
                match w[..] {
                    ["key-string", ..] if no => k.secret = None,
                    ["key-string", s] => k.secret = Some(s.to_string()),
                    ["cryptographic-algorithm", ..] if no => k.algo = None,
                    ["cryptographic-algorithm", a] => {
                        k.algo = Some(match a {
                            "null" => KeyAlgo::Null,
                            "cleartext" => KeyAlgo::Clear,
                            "md5" => KeyAlgo::Md5,
                            "hmac-sha-1" => KeyAlgo::Hmac(HmacAlgo::Sha1),
                            "hmac-sha-256" => KeyAlgo::Hmac(HmacAlgo::Sha256),
                            "hmac-sha-384" => KeyAlgo::Hmac(HmacAlgo::Sha384),
                            "hmac-sha-512" => KeyAlgo::Hmac(HmacAlgo::Sha512),
                            _ => return Err(format!("unknown algorithm '{a}'").into()),
                        })
                    }
                    ["send-lifetime", ..] if no => k.send = None,
                    ["accept-lifetime", ..] if no => k.accept = None,
                    ["send-lifetime", ref t @ ..] => k.send = Some(Lifetime::parse(t)?),
                    ["accept-lifetime", ref t @ ..] => k.accept = Some(Lifetime::parse(t)?),
                    _ => return Err(CmdError::Unknown),
                }
            }
            _ => return Err(CmdError::Unknown),
        }
        Ok(())
    }

    pub fn config(&self) -> String {
        let mut o = String::new();
        for (n, c) in &self.chains {
            let _ = writeln!(o, "key chain {n}");
            for k in c.values() {
                let _ = writeln!(o, " key {}", k.id);
                if let Some(s) = &k.secret {
                    let _ = writeln!(o, "  key-string {s}");
                }
                if let Some(a) = k.algo {
                    let _ = writeln!(o, "  cryptographic-algorithm {}", a.name());
                }
                for (l, what) in [(&k.accept, "accept"), (&k.send, "send")] {
                    if let Some(l) = l {
                        let _ = writeln!(o, "  {what}-lifetime {}", l.text);
                    }
                }
                o += " exit\n";
            }
            o += "exit\n!\n";
        }
        o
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

    #[test]
    fn uptimes() {
        let f = |s| uptime(std::time::Duration::from_secs(s));
        assert_eq!(
            [f(3661), f(90000), f(700000)],
            ["01:01:01", "1d01h00m", "01w1d02h"]
        );
    }

    #[test]
    fn keychain() {
        let mut k = Keychain::default();
        let mut load = |t: &str| {
            module_api::config::parse(t)
                .iter()
                .for_each(|l| k.configure(l).unwrap())
        };
        load("key chain x\n key 1\n  key-string s");
        assert_eq!(k.sending("x").unwrap().id, 1);
        let mut load = |t: &str| {
            module_api::config::parse(t)
                .iter()
                .for_each(|l| k.configure(l).unwrap())
        };
        load("key chain x\n key 1\n  send-lifetime 00:00:00 1 Jan 2000 duration 5");
        let l = k.chains["x"][&1].send.clone().unwrap();
        assert_eq!((l.start, l.end), (Some(946684800), Some(946684805)));
        assert!(k.sending("x").is_none());
        assert_eq!(k.accepting("x", Some(1)).count(), 1);
        assert_eq!(
            parse_time(&["12:30:00", "29", "Feb", "2024"]),
            Ok(1709209800)
        );
        let mut again = Keychain::default();
        module_api::config::parse(&k.config())
            .iter()
            .for_each(|l| again.configure(l).unwrap());
        assert_eq!(again.chains, k.chains);
    }
}
