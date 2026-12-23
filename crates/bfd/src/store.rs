//! What outlives the process: the sessions that are up, in a file.
//!
//! A process that is started again goes on with them, with the same
//! discriminators and ports. If that takes less than the detection time, the
//! neighbors notice nothing. If not, the session goes down as it would have.
//!
//! Every session has a place in the file, written when something changes that the
//! next process has to know. It is not synced: it must survive the process, not
//! the system.

use crate::packet::Digest;
use crate::session::Saved;
use bfd_api::SessionKey;
use rib_api::wire::{Reader, Wire};
use rib_api::{wire_enum, wire_struct};
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::Path;

/// Size of a place. The first byte is the length of what follows, 0 for none.
const PLACE: usize = 128;

#[derive(Clone, Debug, PartialEq)]
pub struct Record {
    pub key: SessionKey,
    /// Hash of the configured peer.
    pub conf: Option<u64>,
    /// Source port.
    pub port: u16,
    pub s: Saved,
}

wire_struct! {
    Record { key, conf, port, s }
    Saved {
        discr, remote_discr, remote_diag, remote_mult, remote_min_tx, remote_min_rx,
        remote_min_echo_rx, remote_demand, remote_cpi, used_tx, used_rx, polling, since,
        seq_tx, how,
    }
}
wire_enum! {
    Digest { 0 => Hmac, 1 => Rfc }
}

pub struct Store {
    file: File,
    /// Places in use, by discriminator, and their content.
    used: HashMap<u32, (u64, Vec<u8>)>,
    free: Vec<u64>,
    end: u64,
}

impl Store {
    /// The file, and what the previous process left in it. Its places stay as
    /// they are until [`Store::put`] or [`Store::remove`].
    pub fn open(path: &Path, resume: bool) -> io::Result<(Store, Vec<Record>)> {
        if !resume {
            match std::fs::remove_file(path) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
                _ => {}
            }
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(path)?;
        let end = file.metadata()?.len() / PLACE as u64;
        let mut s = Store {
            file,
            used: HashMap::new(),
            free: vec![],
            end,
        };
        let mut found = vec![];
        for n in 0..end {
            let mut b = [0; PLACE];
            s.file.read_exact_at(&mut b, n * PLACE as u64)?;
            let data = &b[1..=(b[0] as usize).min(PLACE - 1)];
            match Record::get(&mut Reader(data)) {
                Some(r) if r.s.discr != 0 && !s.used.contains_key(&r.s.discr) => {
                    s.used.insert(r.s.discr, (n, data.to_vec()));
                    found.push(r);
                }
                _ => s.free.push(n),
            }
        }
        Ok((s, found))
    }

    fn write(&self, place: u64, data: &[u8]) -> io::Result<()> {
        let mut b = [0; PLACE];
        b[0] = data.len() as u8;
        b[1..=data.len()].copy_from_slice(data);
        self.file.write_all_at(&b, place * PLACE as u64)
    }

    pub fn put(&mut self, r: &Record) -> io::Result<()> {
        let mut data = vec![];
        r.put(&mut data);
        debug_assert!(data.len() < PLACE);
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
    use rib_api::VrfId;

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
                since: u64::MAX,
                seq_tx: max,
                how: Digest::Rfc,
            },
        }
    }

    #[test]
    fn comes_back() {
        let path = std::env::temp_dir().join(format!("bfd-store-{}", std::process::id()));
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
        s.put(&record(9)).unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().len(), 3 * PLACE as u64);
        drop(s);
        // Garbage is no session.
        let f = OpenOptions::new().write(true).open(&path).unwrap();
        f.write_all_at(&[255; PLACE], 0).unwrap();
        f.write_all_at(&[3; 40], 3 * PLACE as u64).unwrap();
        let (_, old) = Store::open(&path, true).unwrap();
        assert_eq!(
            old.iter().map(|r| r.s.discr).collect::<Vec<_>>(),
            [9, u32::MAX - 3]
        );
        // A new start is new.
        assert_eq!(Store::open(&path, false).unwrap().1, []);
        std::fs::remove_file(&path).unwrap();
    }
}
