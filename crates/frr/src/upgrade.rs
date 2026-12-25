//! Going over to another version of the program while the protocols work.
//!
//! 1. `frr upgrade` asks the main process for it, on a socket that only root can use. That
//!    tries whether the new program could go on here, and then becomes it: the same process
//!    with the same children, which do not notice (`guard`). It ends the management, which
//!    starts again as after a crash.
//! 2. The new management replaces those processes whose code is another one in the new
//!    program ([`crate::code`]), one after the other: it has a second process started, gives
//!    it the configuration, and lets it take over the work of the first one
//!    ([`module_api::handover`]). All others stay as they are.
//! 3. If anything fails, the main process becomes the old program again, and what has been
//!    replaced is replaced once more, in the same way.
//!
//! So for a while processes of both versions work together. What they say to each other is
//! only ever extended: `process::remote`, `rib_api::wire` and what else is a service.

pub mod command;

use crate::host::Host;
use module_api::{error, info};
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

/// What an answer of the main process begins with if something cannot be done.
pub const ERROR: &str = "error: ";
/// Those that others use come before them, so that these have the new one when it is their
/// turn. The rest follows in any order.
const ORDER: [&str; 8] = ["zebra", "bfd", "ospf", "ospf6", "isis", "openfabric", "ldp", "srte"];
/// How long to wait for a process that is not there just now.
const AWAY: Duration = Duration::from_secs(60);
/// How long to try again if it cannot hand over its work at the moment. After a crash or a
/// start the protocols have to be complete first.
const BUSY: Duration = Duration::from_secs(150);

/// What has become of a process that is to be replaced.
pub enum Replaced {
    /// How that went.
    Yes(String),
    /// There is none at the moment.
    Away,
    /// It gave a reason why it cannot be done now, and goes on.
    NotNow(String),
}

/// What the main process says about itself.
#[derive(Clone, Default, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Status {
    pub version: String,
    /// Of the whole program.
    pub code: String,
    /// The last one, or the one that is under way.
    pub upgrade: Option<Report>,
    pub processes: Vec<Process>,
}

#[derive(Clone, Default, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Process {
    pub name: String,
    pub pid: i32,
    /// Of the program that it was started from, which can have the same code for it as others.
    pub version: String,
    pub code: String,
}

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum State {
    #[default]
    Checking,
    Running,
    Done,
    Failed,
}

#[derive(Clone, Default, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Report {
    pub from: String,
    pub to: String,
    /// Seconds since 1970.
    pub began: u64,
    /// Not only processes with other code.
    pub all: bool,
    pub state: State,
    pub steps: Vec<String>,
    /// Why it has failed, which is why the old program goes on.
    pub back: String,
    /// Why that was not possible either.
    pub left: String,
}

/// Ask the main process.
pub fn ask(run_dir: &Path, what: &str) -> Result<String, String> {
    let p = run_dir.join(format!("{}.sock", crate::guard::CONTROL));
    let mut t = String::new();
    let r = UnixStream::connect(&p).and_then(|mut s| {
        s.set_read_timeout(Some(Duration::from_secs(20)))?;
        s.write_all(format!("{what}\n").as_bytes())?;
        s.read_to_string(&mut t)
    });
    r.map_err(|e| format!("{}: {e}", p.display()))?;
    t.strip_prefix(ERROR).map_or(Ok(t.clone()), |e| Err(e.into()))
}

pub fn status(run_dir: &Path) -> Result<Status, String> {
    serde_json::from_str(&ask(run_dir, "status")?).map_err(|e| format!("the main process: {e}"))
}

/// The part of a new management process, if there is one because of an upgrade.
pub fn go_on(host: &Host, run_dir: &Path) {
    let main = |what: &str| ask(run_dir, what);
    // Usually there is none.
    if main("plan").is_err() {
        return;
    }
    match replace_all(host, &main) {
        Ok(()) => drop(main("finished")),
        Err(e) => {
            error!("upgrade: {e}");
            let _ = main(&format!("failed {e}"));
        }
    }
}

fn replace_all(host: &Host, main: &dyn Fn(&str) -> Result<String, String>) -> Result<(), String> {
    let mut last = (String::new(), Instant::now());
    let mut waits = String::new();
    loop {
        let plan = main("plan")?;
        let rank = |n: &&str| ORDER.iter().position(|o| o == n).unwrap_or(ORDER.len());
        let Some(name) = plan.split_whitespace().min_by_key(rank) else { return Ok(()) };
        if last.0 != name {
            last = (name.into(), Instant::now());
        }
        match host.replace_process(name, main).map_err(|e| format!("{name}: {e}"))? {
            Replaced::Yes(how) => {
                info!("{name}: {how}");
                main(&format!("say {name}: {how}"))?;
                // The main process has still to notice.
                let end = Instant::now() + Duration::from_secs(10);
                while main("plan")?.split_whitespace().any(|n| n == name) && Instant::now() < end {
                    std::thread::sleep(Duration::from_millis(2));
                }
            }
            Replaced::Away if last.1.elapsed() > AWAY => return Err(format!("{name}: it does not run")),
            Replaced::Away => std::thread::sleep(Duration::from_millis(100)),
            Replaced::NotNow(why) if last.1.elapsed() > BUSY => return Err(format!("{name}: {why}")),
            // Everything works meanwhile.
            Replaced::NotNow(why) => {
                if why != waits {
                    info!("{name}: not yet: {why}");
                    main(&format!("say {name}: not yet: {why}"))?;
                    waits = why;
                }
                std::thread::sleep((last.1.elapsed() / 4).clamp(Duration::from_millis(500), Duration::from_secs(5)));
            }
        }
    }
}

/// Whether there is room for a second one of this process.
pub fn enough_memory(pid: i32) -> Result<(), String> {
    let of = |p: &str, key: &str| -> Option<u64> {
        let t = std::fs::read_to_string(p).ok()?;
        t.lines().find_map(|l| l.strip_prefix(key)?.split_whitespace().next()?.parse().ok())
    };
    let (Some(need), Some(there)) = (of(&format!("/proc/{pid}/status"), "VmRSS:"), of("/proc/meminfo", "MemAvailable:")) else { return Ok(()) };
    if need + need / 10 < there {
        return Ok(());
    }
    Err(format!("not enough memory for a second process beside it: that needs {} MB, and {} MB are available", (need + need / 10) >> 10, there >> 10))
}
