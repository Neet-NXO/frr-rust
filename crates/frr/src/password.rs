//! Passwords of the command line: `password`, `enable password`.

use crate::host::lock;
use module_api::warn;
use std::ffi::{c_char, CStr, CString};
use std::io::Read;
use std::sync::Mutex;

type Crypt = unsafe extern "C" fn(*const c_char, *const c_char) -> *mut c_char;

/// The C library's `crypt`, which also knows what FRR has written. Not linked, so that
/// the program starts without it.
fn crypt(password: &str, salt: &str) -> Option<String> {
    // It returns a static buffer.
    static ONE: Mutex<()> = Mutex::new(());
    let _g = lock(&ONE);
    let (p, s) = (CString::new(password).ok()?, CString::new(salt).ok()?);
    // SAFETY: that is the function's type, and both strings are valid.
    unsafe {
        let lib = [c"libcrypt.so.1", c"libcrypt.so.2"].iter().map(|n| libc::dlopen(n.as_ptr(), libc::RTLD_NOW)).find(|l| !l.is_null())?;
        let f = libc::dlsym(lib, c"crypt".as_ptr());
        if f.is_null() {
            return None;
        }
        let r = std::mem::transmute::<*mut libc::c_void, Crypt>(f)(p.as_ptr(), s.as_ptr());
        if r.is_null() {
            return None;
        }
        // It says so like this if it does not know the method.
        let r = CStr::from_ptr(r).to_str().ok()?;
        (r.len() > 2 && !r.starts_with('*')).then(|| r.to_string())
    }
}

fn hash(password: &str) -> Option<String> {
    const LETTERS: &[u8; 64] = b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let mut b = [0; 16];
    std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut b)).ok()?;
    let salt: String = b.iter().map(|b| LETTERS[*b as usize % 64] as char).collect();
    crypt(password, &format!("$6${salt}$"))
}

/// In time that does not depend on where they differ.
fn same(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0, |d, (a, b)| d | (a ^ b)) == 0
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
        Some((_, true, h)) => match crypt(password, h) {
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

/// For the log.
pub fn hide(line: &str) -> String {
    let w: Vec<&str> = line.split_whitespace().collect();
    match w.iter().position(|w| w.contains("password") || w.contains("key")) {
        Some(i) if i + 1 < w.len() => format!("{} ...", w[..=i].join(" ")),
        _ => line.into(),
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
        // As FRR writes them: crypt("zebra", "ab").
        let des = crypt("zebra", "ab").unwrap();
        assert!(des.len() == 13 && fits(&format!("password 8 {des}"), "zebra"));
        let old = format!("hostname a\n{e}\n");
        assert_eq!(keep_encrypted("enable password secret\npassword secret\n", &old), format!("{e}\npassword secret\n"));
        assert_eq!(keep_encrypted("enable password other\n", &old), "enable password other\n");
        assert_eq!(hide("neighbor 1.1.1.1 password x"), "neighbor 1.1.1.1 password ...");
    }
}
