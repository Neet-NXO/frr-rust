//! What outlives the process: the sessions that are up, in a file.
//!
//! A process that is started again goes on with them, with the same
//! discriminators and ports. If that takes less than the detection time, the
//! neighbors notice nothing. If not, the session goes down as it would have.
//!
//! Every session has a place in the file, written when something changes that the
//! next process has to know. It is not synced: it must survive the process, not
//! the system. The next process can be of another version, so records have the names of
//! their fields: some may be added, with a default. For what cannot be done like this
//! there is the version in [`MAGIC`].

use serde::{Deserialize, Serialize};
use crate::session::Saved;
use bfd_api::SessionKey;
use rib_api::{wire, Mac};
use std::collections::{HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io;
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::Path;

/// The first place. Its first byte tells version 1 that there is nothing in it.
const MAGIC: &[u8] = b"\0BFD sessions 2";
/// Size of a place. The first two bytes are the length of what follows, 0 for none.
const PLACE: usize = 512;
/// The same in version 1, with one byte.
const PLACE_1: usize = 128;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Record {
    pub key: SessionKey,
    /// Number of the configured peer: see [`crate::config::PeerKey::number`].
    pub conf: Option<u64>,
    /// Source port.
    pub port: u16,
    pub s: Saved,
    /// The neighbor's address, if echo is running.
    #[serde(default)]
    pub echo: Option<Mac>,
}

pub struct Store {
    file: File,
    /// Places in use, by discriminator, and their content.
    used: HashMap<u32, (u64, Vec<u8>)>,
    free: Vec<u64>,
    end: u64,
}

/// Damaged ones count for nothing.
fn records(b: &[u8]) -> Vec<Record> {
    let (mut all, mut seen) = (vec![], HashSet::new());
    let new = b.starts_with(MAGIC);
    for p in b.chunks(if new { PLACE } else { PLACE_1 }).skip(new as usize) {
        let r = if new {
            let n = p.first_chunk().map_or(0, |n| u16::from_le_bytes(*n) as usize);
            p.get(2..2 + n).filter(|_| n != 0).and_then(|d| rmp_serde::from_slice(d).ok())
        } else {
            let old = p.get(1..=p[0] as usize).and_then(wire::get);
            old.map(|(key, conf, port, s)| Record { key, conf, port, s, echo: None })
        };
        all.extend(r.filter(|r: &Record| r.s.discr != 0 && seen.insert(r.s.discr)));
    }
    all
}

impl Store {
    /// The file, and what the previous process left in it. That stays there until
    /// [`Store::put`] or [`Store::remove`].
    pub fn open(path: &Path, resume: bool) -> io::Result<(Store, Vec<Record>)> {
        let missing = |e: &io::Error| e.kind() == io::ErrorKind::NotFound;
        let found = match std::fs::read(path) {
            Err(e) if !missing(&e) => return Err(e),
            Ok(b) if resume => records(&b),
            _ => vec![],
        };
        if let Some(e) = std::fs::remove_file(path).err().filter(|e| !missing(e)) {
            return Err(e);
        }
        let file = OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?;
        let mut s = Store { file, used: HashMap::new(), free: vec![], end: 1 };
        s.file.write_all_at(MAGIC, 0)?;
        for r in &found {
            s.put(r)?;
        }
        Ok((s, found))
    }

    fn write(&self, place: u64, data: &[u8]) -> io::Result<()> {
        let mut b = [0; PLACE];
        b[..2].copy_from_slice(&(data.len() as u16).to_le_bytes());
        b.get_mut(2..2 + data.len()).ok_or(io::ErrorKind::InvalidData)?.copy_from_slice(data);
        self.file.write_all_at(&b, place * PLACE as u64)
    }

    pub fn put(&mut self, r: &Record) -> io::Result<()> {
        let data = rmp_serde::to_vec_named(r).map_err(io::Error::other)?;
        debug_assert!(data.len() + 2 <= PLACE);
        let place = match self.used.get(&r.s.discr) {
            Some((_, old)) if *old == data => return Ok(()),
            Some((n, _)) => *n,
            None => self.free.pop().unwrap_or_else(|| {
                self.end += 1;
                self.end - 1
            }),
        };
        let done = self.write(place, &data);
        self.used.insert(r.s.discr, (place, data));
        done
    }

    pub fn remove(&mut self, discr: u32) -> io::Result<()> {
        let Some((place, _)) = self.used.remove(&discr) else {
            return Ok(());
        };
        self.free.push(place);
        self.write(place, &[])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::Digest;
    use module_api::handover::time;
    use rib_api::VrfId;
    use std::time::Duration;

    fn record(discr: u32) -> Record {
        let max = u32::MAX;
        Record {
            key: SessionKey::multihop(
                "2001:db8:ffff:ffff:ffff:ffff:ffff:1".parse().unwrap(),
                "2001:db8:ffff:ffff:ffff:ffff:ffff:2".parse().unwrap(),
                VrfId(max),
            ),
            conf: Some(u64::MAX),
            port: 65535,
            s: Saved {
                discr,
                remote_discr: max,
                remote_diag: 255,
                remote_mult: 255,
                remote_min_tx: max,
                remote_min_rx: max,
                remote_min_echo_rx: max,
                remote_demand: true,
                remote_cpi: true,
                used_tx: max,
                used_rx: max,
                polling: true,
                since: time::from_duration(Duration::from_secs(1 << 33)),
                seq_tx: max,
                how: Digest::Rfc,
            },
            echo: Some([255; 6]),
        }
    }

    fn path(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("bfd-{name}-{}", std::process::id()))
    }

    #[test]
    fn comes_back() {
        let path = path("store");
        let (mut s, old) = Store::open(&path, false).unwrap();
        assert_eq!(old, []);
        // Even the largest one fits.
        for d in 1..=3 {
            s.put(&record(u32::MAX - d)).unwrap();
        }
        s.remove(u32::MAX - 2).unwrap();
        s.remove(7).unwrap();
        s.put(&Record {
            port: 5,
            ..record(u32::MAX - 3)
        })
        .unwrap();
        drop(s);

        let (mut s, old) = Store::open(&path, true).unwrap();
        assert_eq!(
            old,
            [
                record(u32::MAX - 1),
                Record {
                    port: 5,
                    ..record(u32::MAX - 3)
                }
            ]
        );
        // The place that is free is used again.
        s.remove(u32::MAX - 1).unwrap();
        s.put(&record(9)).unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().len(), 3 * PLACE as u64);
        drop(s);
        // Garbage is no session.
        let f = OpenOptions::new().write(true).open(&path).unwrap();
        f.write_all_at(&[255; PLACE], 3 * PLACE as u64).unwrap();
        f.write_all_at(&[3; 40], 4 * PLACE as u64).unwrap();
        let (_, old) = Store::open(&path, true).unwrap();
        assert_eq!(
            old.iter().map(|r| r.s.discr).collect::<Vec<_>>(),
            [9, u32::MAX - 3]
        );
        // A new start is new.
        assert_eq!(Store::open(&path, false).unwrap().1, []);
        std::fs::remove_file(&path).unwrap();
    }

    /// Each line without the zeros at the end.
    fn places(size: usize, lines: &str) -> Vec<u8> {
        let byte = |l: &str, i| l.get(2 * i..2 * i + 2).map_or(0, |b| u8::from_str_radix(b, 16).unwrap());
        lines.split('\n').flat_map(|l| (0..size).map(move |i| byte(l, i))).collect()
    }

    /// Version 1.0.0 has written this.
    #[test]
    fn version_1() {
        let path = path("store-1");
        let b = places(
            PLACE_1,
            "30007f00000201007f00000101000000d0860307080103c0843de0a712d086030001c0843de0a71200cb89ec8ff7230001\n\n\
             3a007f00000201007f00000101000001e9f396eeb2eb80e8c201d0860309080103c0843de0a712d086030001c0843de0a71200cb89ec8ff7234d00\n\
             0300010203",
        );
        std::fs::write(&path, &b).unwrap();
        let conf = crate::config::PeerKey::parse(&["127.0.0.2", "local-address", "127.0.0.1", "interface", "lo"]).unwrap();
        let mut one = Record {
            key: SessionKey {
                peer: "127.0.0.2".parse().unwrap(),
                local: Some("127.0.0.1".parse().unwrap()),
                ifindex: 1,
                vrf: VrfId::DEFAULT,
                multihop: false,
            },
            conf: None,
            port: 50000,
            s: Saved {
                discr: 7,
                remote_discr: 8,
                remote_diag: 1,
                remote_mult: 3,
                remote_min_tx: 1_000_000,
                remote_min_rx: 300_000,
                remote_min_echo_rx: 50_000,
                remote_demand: false,
                remote_cpi: true,
                used_tx: 1_000_000,
                used_rx: 300_000,
                polling: false,
                since: time::from_duration(Duration::from_nanos(1_234_567_890_123)),
                seq_tx: 0,
                how: Digest::Rfc,
            },
            echo: None,
        };
        let first = one.clone();
        one.conf = Some(crate::manager::hash(&conf));
        (one.s.discr, one.s.seq_tx, one.s.how) = (9, 77, Digest::Hmac);
        // What is read is there again at once.
        for _ in 0..2 {
            assert_eq!(Store::open(&path, true).unwrap().1, [first.clone(), one.clone()]);
        }
        std::fs::remove_file(&path).unwrap();
    }

    /// The first with names. Later versions have to read it too.
    #[test]
    fn version_2() {
        let path = path("store-2");
        std::fs::write(&path, places(PLACE, include_str!("store.hex").trim())).unwrap();
        assert_eq!(Store::open(&path, true).unwrap().1, [record(5)]);
        std::fs::remove_file(&path).unwrap();
    }
}
