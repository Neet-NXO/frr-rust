//! The lines that were entered, in the same file as FRR keeps them.

use frr::edit::HISTORY;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;

pub struct File(Option<PathBuf>);

impl File {
    /// `VTYSH_HISTFILE`, else `path`, else that of the user.
    pub fn new(path: Option<String>) -> File {
        let own = || std::env::home_dir().filter(|h| h.is_dir()).map(|h| h.join(".history_frr"));
        File(std::env::var("VTYSH_HISTFILE").ok().or(path).map(PathBuf::from).or_else(own))
    }

    fn lines(&self) -> Vec<String> {
        let b = self.0.as_ref().and_then(|p| fs::read(p).ok()).unwrap_or_default();
        String::from_utf8_lossy(&b).lines().map(str::to_string).collect()
    }

    pub fn load(&self) -> Vec<String> {
        let mut v = self.lines();
        v.drain(..v.len().saturating_sub(HISTORY));
        v
    }

    fn open(p: &PathBuf) -> io::Result<fs::File> {
        OpenOptions::new().append(true).create(true).mode(0o600).open(p)
    }

    /// At once, so that nothing is lost and several users at once are no problem. That it
    /// does not work is no reason to bother anybody.
    pub fn add(&self, line: &str) {
        if let Some(p) = &self.0 {
            let _ = File::open(p).and_then(|mut f| f.write_all(format!("{line}\n").as_bytes()));
        }
    }

    /// Keep it from growing for ever. What is no file, such as /dev/null, stays as it is.
    pub fn trim(&self) {
        let Some(p) = self.0.as_ref().filter(|p| fs::symlink_metadata(p).is_ok_and(|m| m.is_file())) else { return };
        let all = self.lines().len();
        if all > HISTORY {
            let new = p.with_extension(format!("{}", std::process::id()));
            let r = File::open(&new).and_then(|mut f| f.write_all((self.load().join("\n") + "\n").as_bytes())).and_then(|_| fs::rename(&new, p));
            if r.is_err() {
                let _ = fs::remove_file(&new);
            }
        }
    }
}
