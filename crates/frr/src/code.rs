//! Which processes have to be replaced in an upgrade: those whose code is another one.
//!
//! `build.rs` computes a sum for each kind of process over all that it consists of. The main
//! process remembers the one of the program that it has started a process from.

/// Names of processes and their codes, as they are in one program.
pub type Codes = &'static [(&'static str, &'static str)];

/// Of this program.
pub const CODES: Codes = include!(concat!(env!("OUT_DIR"), "/codes.rs"));

/// That of one kind of process; empty if it is not known, which is like no other.
pub fn of(codes: Codes, name: &str) -> String {
    codes.iter().find(|c| c.0 == name).map_or(String::new(), |c| c.1.into())
}

/// Tests have programs with other versions.
pub fn version(codes: Codes) -> String {
    match of(codes, "version") {
        v if v.is_empty() => env!("CARGO_PKG_VERSION").into(),
        v => v,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_process_has_one() {
        let v: std::collections::BTreeSet<&str> = CODES.iter().map(|c| c.1).collect();
        // Three crates have two modules each, and one of them three processes.
        assert_eq!((CODES.len(), v.len()), (20, 16), "{CODES:?}");
        assert!(CODES.iter().all(|c| c.1.len() == 32));
        assert_eq!(of(CODES, "rip"), of(CODES, "ripng"));
        assert!(!of(CODES, "mgmt").is_empty() && of(CODES, "x").is_empty());
    }
}
