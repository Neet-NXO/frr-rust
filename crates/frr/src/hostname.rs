//! The name of the machine: `hostname` is also that of the system.

use module_api::{info, warn};
use std::io;
use std::os::unix::fs::MetadataExt;

const FILE: &str = "/etc/hostname";

/// As the kernel and everything that uses the name need it.
pub fn valid(n: &str) -> bool {
    let label = |l: &str| !l.is_empty() && !l.starts_with('-') && !l.ends_with('-') && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    n.len() <= 64 && n.split('.').all(label)
}

/// Not in a network namespace: several routers can run on one machine like that, and
/// none of them is the machine. A container has a first process of its own.
fn is_the_machine() -> io::Result<bool> {
    let ns = |p: &str| std::fs::metadata(format!("/proc/{p}/ns/net")).map(|m| (m.dev(), m.ino()));
    Ok(ns("self")? == ns("1")?)
}

/// Now and for the next start.
pub fn set(name: &str) {
    match is_the_machine() {
        Ok(true) => {}
        Ok(false) => return,
        Err(e) => return warn!("cannot tell whether this is a network namespace, so the machine is not named {name}: {e}"),
    }
    if std::fs::read_to_string("/proc/sys/kernel/hostname").is_ok_and(|n| n.trim() != name) {
        // SAFETY: a pointer to that many bytes.
        if unsafe { libc::sethostname(name.as_ptr().cast(), name.len()) } == 0 {
            info!("the name of this machine is now {name}");
        } else {
            warn!("cannot name this machine {name}: {}", io::Error::last_os_error());
        }
    }
    if std::fs::read_to_string(FILE).unwrap_or_default().trim() != name {
        // In place: in a container it can be a mount.
        if let Err(e) = std::fs::write(FILE, format!("{name}\n")) {
            warn!("{FILE}: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn names() {
        for n in ["r1", "core-1.example.net", "a_b"] {
            assert!(super::valid(n), "{n}");
        }
        for n in ["", "-a", "a-", "a..b", "a b", "a/b", &"x".repeat(65)] {
            assert!(!super::valid(n), "{n}");
        }
    }
}
