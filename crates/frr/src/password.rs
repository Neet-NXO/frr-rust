//! Passwords of the command line: `password`, `enable password`.

use module_api::warn;

fn hash(password: &str) -> Option<String> {
    const LETTERS: &[u8; 64] = b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let mut b = [0; 16];
    getrandom::fill(&mut b).ok()?;
    let salt: String = b.iter().map(|b| LETTERS[*b as usize % 64] as char).collect();
    sys::crypt(password, &format!("$6${salt}$"))
}

/// In time that does not depend on where they differ.
fn same(a: &str, b: &str) -> bool {
    constant_time_eq::constant_time_eq(a.as_bytes(), b.as_bytes())
}

/// The part before the password, whether it is encrypted, and the password.
fn split(line: &str) -> Option<(&str, bool, &str)> {
    let p = ["password ", "enable password "].into_iter().find(|p| line.starts_with(p))?;
    let rest = &line[p.len()..];
    Some(match rest.strip_prefix("8 ") {
        Some(h) => (p, true, h),
        None => (p, false, rest),
    })
}

/// Whether a password fits a statement of the configuration.
pub fn fits(line: &str, password: &str) -> bool {
    match split(line) {
        Some((_, true, h)) => match sys::crypt(password, h) {
            Some(c) => same(&c, h),
            None => {
                warn!("cannot compare an encrypted password; is libcrypt installed?");
                false
            }
        },
        Some((_, false, p)) => same(p, password),
        None => false,
    }
}

/// The statement with its password encrypted, if it is about one.
pub fn encrypted(line: &str) -> String {
    match split(line) {
        Some((p, false, w)) => match hash(w) {
            Some(h) => format!("{p}8 {h}"),
            None => {
                warn!("cannot encrypt a password; is libcrypt installed?");
                line.into()
            }
        },
        _ => line.into(),
    }
}

/// For the log and the history, a statement without its password. What the keywords stand
/// for must be known, but the beginning of `password` is enough.
pub fn hide(line: &str) -> String {
    let w: Vec<&str> = line.split_whitespace().collect();
    let before = |i: usize, s: &str| i > 0 && w[i - 1] == s;
    let secret = |i: &usize| match w[*i] {
        "authentication-key" | "message-digest-key" | "key-string" | "tcp-md5-auth" => true,
        "key" => w[..*i].contains(&"hash-algo"),
        "string" => before(*i, "authentication"),
        "authentication" => before(*i, "nhrp"),
        k => k.ends_with("password") || k.len() > 3 && "password".starts_with(k),
    };
    match (0..w.len().saturating_sub(1)).find(secret) {
        Some(i) => format!("{} ...", w[..=i].join(" ")),
        None => line.into(),
    }
}

/// A new configuration, where passwords that the old one has encrypted are the same
/// text as there. Encrypting them again would look like a change.
pub fn keep_encrypted(new: &str, old: &str) -> String {
    let known: Vec<&str> = old.lines().filter(|l| split(l).is_some_and(|s| s.1)).collect();
    if known.is_empty() {
        return new.into();
    }
    let one = |l: &str| {
        let l = l.trim_end();
        let (kind, plain, w) = split(l).map(|(k, e, w)| (k, !e, w))?;
        known.iter().find(|o| plain && split(o).is_some_and(|s| s.0 == kind) && fits(o, w)).map(|o| o.to_string())
    };
    new.lines().map(|l| one(l).unwrap_or_else(|| l.into()) + "\n").collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encryption() {
        assert!(fits("password a b", "a b") && !fits("password a", "b") && !fits("hostname a", "a"));
        let e = encrypted("enable password secret");
        assert!(e.starts_with("enable password 8 $6$"));
        assert!(fits(&e, "secret") && !fits(&e, "secres") && !fits(&e, ""));
        assert_eq!(encrypted(&e), e);
        assert_eq!(encrypted("hostname a"), "hostname a");
        // As FRR writes them: sys::crypt("zebra", "ab").
        let des = sys::crypt("zebra", "ab").unwrap();
        assert!(des.len() == 13 && fits(&format!("password 8 {des}"), "zebra"));
        let old = format!("hostname a\n{e}\n");
        assert_eq!(keep_encrypted("enable password secret\npassword secret\n", &old), format!("{e}\npassword secret\n"));
        assert_eq!(keep_encrypted("enable password other\n", &old), "enable password other\n");
        for l in ["neighbor 1.1.1.1 password ", "nei 1.1.1.1 pass ", "enable password ", "area-password ", "isis password ", "ip ospf authentication-key ", "ip ospf message-digest-key ", "ip rip authentication string ", "ip nhrp authentication ", "ipv6 ospf6 authentication key-id 1 hash-algo md5 key ", "key-string ", "tcp-md5-auth "] {
            assert_eq!(hide(&format!("{l}x y")), format!("{l}..."));
        }
        for l in ["key chain a", "key 1", "service password-encryption", "username a nopassword", "ip ospf authentication message-digest", "neighbor a passive"] {
            assert_eq!(hide(l), l);
        }
    }
}
