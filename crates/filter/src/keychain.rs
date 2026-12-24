//! Key chains. The digests themselves are up to the protocols.

use crate::{num, Result};
use module_api::CmdError;
use std::collections::BTreeMap;
use std::fmt::Write;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Algo {
    Null,
    /// The key itself is sent, as a password.
    Clear,
    /// Keyed MD5 or HMAC-MD5, as the protocol defines it.
    Md5,
    HmacSha1,
    HmacSha256,
    HmacSha384,
    HmacSha512,
}

impl Algo {
    const ALL: [(&'static str, Algo); 7] = [
        ("null", Algo::Null), ("cleartext", Algo::Clear), ("md5", Algo::Md5), ("hmac-sha-1", Algo::HmacSha1), ("hmac-sha-256", Algo::HmacSha256),
        ("hmac-sha-384", Algo::HmacSha384), ("hmac-sha-512", Algo::HmacSha512),
    ];
    pub fn parse(s: &str) -> Option<Algo> {
        Algo::ALL.iter().find(|a| a.0 == s).map(|a| a.1)
    }
    pub fn name(self) -> &'static str {
        Algo::ALL.iter().find(|a| a.1 == self).map_or("", |a| a.0)
    }
}

/// From `start` until before `end`, in seconds since 1970. `None`: no limit.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Lifetime {
    pub start: Option<i64>,
    pub end: Option<i64>,
}

impl Lifetime {
    pub fn contains(&self, t: i64) -> bool {
        self.start.is_none_or(|s| t >= s) && self.end.is_none_or(|e| t < e)
    }

    /// `START <infinite|duration SECONDS|END>`, in UTC.
    fn parse(w: &[&str]) -> Result<Lifetime> {
        const USE: &str = "expected: HH:MM:SS DAY MONTH YEAR <infinite|duration SECONDS|HH:MM:SS DAY MONTH YEAR>";
        let (start, end) = w.split_at_checked(4).ok_or(USE)?;
        let start = time(start)?;
        let end = match end {
            ["infinite"] => None,
            ["duration", n] => Some(start + num(n, 1i64, 2_147_483_646)?),
            t if t.len() == 4 => Some(time(t)?),
            _ => return Err(USE.into()),
        };
        Ok(Lifetime { start: Some(start), end })
    }
}

fn time(w: &[&str]) -> Result<i64> {
    const MONTHS: [&str; 12] = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"];
    let parse = || {
        let hms: Vec<i64> = w[0].split(':').map(|x| x.parse().ok()).collect::<Option<_>>()?;
        let [h @ 0..=23, m @ 0..=59, s @ 0..=60] = hms[..] else { return None };
        let month = |x: &str| MONTHS.iter().position(|m| x.get(..3).is_some_and(|x| x.eq_ignore_ascii_case(m)));
        // Day and month in either order.
        let (day, month) = month(w[1]).map(|m| (w[2], m)).or_else(|| Some((w[1], month(w[2])?)))?;
        let (day, year): (i64, i64) = (day.parse().ok()?, w[3].parse().ok()?);
        if !(1..=31).contains(&day) || !(1970..=9999).contains(&year) {
            return None;
        }
        // The 31st of a shorter month is a day of the next one.
        let first = jiff::civil::Date::new(year as i16, month as i8 + 1, 1).ok()?.at(h as i8, m as i8, 0, 0).to_zoned_datetime(jiff::tz::TimeZone::UTC).ok()?;
        Some(first.timestamp().as_second() + (day - 1) * 86_400 + s)
    };
    parse().ok_or_else(|| format!("invalid time '{}'", w.join(" ")).into())
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Key {
    pub id: u32,
    /// Empty until configured; such a key is not used.
    pub secret: String,
    pub algo: Option<Algo>,
    pub accept: Lifetime,
    pub send: Lifetime,
    accept_text: String,
    send_text: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeyChain {
    pub keys: BTreeMap<u32, Key>,
}

pub fn unix_time() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}

impl KeyChain {
    /// The key to send with at `t`: the one with the lowest number that is valid.
    pub fn send(&self, t: i64) -> Option<&Key> {
        self.keys.values().find(|k| !k.secret.is_empty() && k.send.contains(t))
    }
    /// The key `id`, if it is accepted at `t`.
    pub fn accept(&self, id: u32, t: i64) -> Option<&Key> {
        self.keys.get(&id).filter(|k| !k.secret.is_empty() && k.accept.contains(t))
    }
    pub fn accepted(&self, t: i64) -> impl Iterator<Item = &Key> {
        self.keys.values().filter(move |k| !k.secret.is_empty() && k.accept.contains(t))
    }

    /// `key`: the statement that opened the key, if within one.
    pub(crate) fn configure(&mut self, key: Option<&str>, no: bool, w: &[&str]) -> Result {
        let Some(key) = key else {
            let ["key", id] = w else { return Err(CmdError::Unknown) };
            let id = num(id, 0, u32::MAX)?;
            if no {
                self.keys.remove(&id);
            } else {
                self.keys.entry(id).or_insert(Key { id, ..Key::default() });
            }
            return Ok(());
        };
        let id = num(key.trim_start_matches("key "), 0, u32::MAX)?;
        let k = self.keys.get_mut(&id).ok_or_else(|| module_api::absent("the key is gone"))?;
        match w {
            [_] if !no && matches!(w[0], "key-string" | "cryptographic-algorithm") => return Err("Command incomplete".into()),
            ["key-string", s @ ..] => k.secret = if no { String::new() } else { s.join(" ") },
            ["cryptographic-algorithm", ..] if no => k.algo = None,
            ["cryptographic-algorithm", a] => k.algo = Some(Algo::parse(a).ok_or_else(|| format!("unknown algorithm '{a}'"))?),
            [what @ ("send-lifetime" | "accept-lifetime"), t @ ..] => {
                let l = if no { Lifetime::default() } else { Lifetime::parse(t)? };
                let text = if no { String::new() } else { t.join(" ") };
                if *what == "send-lifetime" {
                    (k.send, k.send_text) = (l, text);
                } else {
                    (k.accept, k.accept_text) = (l, text);
                }
            }
            _ => return Err(CmdError::Unknown),
        }
        Ok(())
    }

    pub(crate) fn config(&self, s: &mut String) {
        for k in self.keys.values() {
            let _ = writeln!(s, " key {}", k.id);
            let algo = k.algo.map_or("", Algo::name);
            for (what, v) in [
                ("key-string", k.secret.as_str()), ("cryptographic-algorithm", algo),
                ("accept-lifetime", &k.accept_text), ("send-lifetime", &k.send_text),
            ] {
                if !v.is_empty() {
                    let _ = writeln!(s, "  {what} {v}");
                }
            }
            s.push_str(" exit\n");
        }
    }
}
