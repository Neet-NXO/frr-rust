//! Parsing commands, and key chains.

use crate::auth::sha1;
use module_api::CmdError;
use std::fmt;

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
}
