//! What a protocol implements to be a part of the `frr` program.
//!
//! A protocol is a library crate with a [`Module`]. `frr` runs it in a child
//! process of its own, feeds it configuration and commands, and starts it again
//! if it dies. Modules reach each other through [`Services`] only; what is
//! behind a service is in another process, and nothing else is shared.
//!
//! ```ignore
//! pub struct Rip;
//! impl Module for Rip {
//!     fn name(&self) -> &'static str { "rip" }
//!     fn start(&self, ctx: Context) -> Result<Arc<dyn Instance>, String> {
//!         let (tx, rx) = channel();
//!         ctx.spawn("rip", move || engine(rx)).map_err(|e| e.to_string())?;
//!         Ok(Arc::new(Running { tx }))
//!     }
//! }
//! ```
//!
//! Rules:
//!
//! * Threads are started with [`Context::spawn`]. Threads of an async runtime
//!   call [`Context::enter`] first (tokio: `on_thread_start`). That is how a
//!   panic is noticed: it ends the process, which then starts again.
//! * A module that has a [`Demand`] is started when the configuration needs it, and
//!   stopped when it no longer does. Others always run. Either way, a module without
//!   configuration opens no sockets, and starts no threads and allocates no tables it
//!   can do without: to try a configuration out, all are started.
//! * No process-wide side effects: no signal handlers, no `exit`, no
//!   `#[global_allocator]`, no panic hook, no `chdir`, no `panic = "abort"`.
//!   In tests, several modules share a process.
//! * To check a configuration, `frr` gives it to modules in a process with an empty network.
//!   Files are still those of the machine: see [`context::is_dry_run`].
//! * In a process that is to replace another one ([`Context::takes_over`]) a module neither
//!   opens sockets of its protocol nor sends anything before [`Instance::go`].
//! * Log with [`error!`], [`warn!`], [`info!`] and [`debug!`].

pub mod config;
pub mod context;
pub mod handover;
pub mod kernel;
pub mod log;
mod service;
pub mod snmp;

pub use config::{ConfigLine, Cursor, Section};
pub use context::{Context, Failure, Setup};
pub use rib_api;
pub use rib_api::RibService;
pub use service::{Services, Subscription};

use std::fmt;
use std::io::{self, Write};
use std::sync::{Arc, LazyLock};

/// The version of FRR that has the same features, which is also how ours begins.
pub const REFERENCE: &str = "10.7.1";

/// Of this program: `10.7.1`, and `10.7.1-2` for our second revision of that. In the files
/// of Cargo this one is `10.7.1+2`: with a hyphen it would be a version before 10.7.1.
pub fn version() -> &'static str {
    static V: LazyLock<String> = LazyLock::new(|| env!("CARGO_PKG_VERSION").replace('+', "-"));
    &V
}

/// How programs introduce themselves.
pub fn about() -> String {
    format!("frr-rust {} (feature reference: FRR {REFERENCE})", version())
}

/// A protocol that can be started, and started again after a crash.
pub trait Module: Send + Sync {
    /// Short and lower case: `bgp`, `ospf6`.
    fn name(&self) -> &'static str;

    /// Known commands, for completion, abbreviations and help. Commands that
    /// are missing here still work if typed in full.
    fn commands(&self) -> &'static [Command] {
        &[]
    }

    /// The configuration may change without a command, because it follows the
    /// system. The host then reads it regularly.
    fn follows_system(&self) -> bool {
        false
    }

    /// Needs the RIB: [`Module::start`] is called once it is there.
    fn uses_rib(&self) -> bool {
        true
    }

    /// Goes on when the RIB restarts: watches for [`RibService`], connects again
    /// and sends everything again. Others are restarted together with the RIB.
    fn survives_rib(&self) -> bool {
        false
    }

    /// When its process is needed. `None`: always.
    fn demand(&self) -> Option<Demand> {
        None
    }

    /// The answer to an operational command while there is no process: that of a module
    /// without configuration. [`CmdError::Unknown`]: the host finds words for it.
    fn idle_command(&self, _line: &str) -> Result<String, CmdError> {
        Err(CmdError::Unknown)
    }

    /// The format of what [`Instance::export`] writes, if a new process can go on in the place
    /// of the old one: see [`handover`]. A new number means that older programs cannot read
    /// it; all lower ones have to be written and read as well. 0: that is not possible, and
    /// an upgrade restarts the module.
    fn handover_format(&self) -> u32 {
        0
    }

    /// For how long [`Instance::export`] and [`Instance::adopt`] may take together. After that
    /// the old instance goes on. It has to be less than what neighbours bear.
    fn handover_limit(&self) -> std::time::Duration {
        std::time::Duration::from_secs(30)
    }

    /// Start without configuration. It follows with [`Instance::configure`].
    fn start(&self, ctx: Context) -> Result<Arc<dyn Instance>, String>;
}

/// When a module's process is needed.
#[derive(Clone, Copy)]
pub struct Demand {
    /// What a statement, also one with `no`, means for it.
    pub need: fn(&ConfigLine) -> Need,
    /// A word in the statements of other modules that need what this one provides.
    pub word: Option<&'static str>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Need {
    /// It is not for this module, or others keep it.
    No,
    /// For this module, but others may know it as well. If none does, this one is to
    /// judge and to keep it.
    Shared,
    /// Only this module knows what to say to it. Nothing runs because of it, so the
    /// process can end again; the host keeps the statement.
    Judge,
    /// There is something to do.
    Run,
}

/// A running protocol. Methods are called from any thread, also concurrently.
/// `configure` calls do not overlap.
pub trait Instance: Send + Sync {
    /// Change the configuration. `lines` can be a single typed command or a
    /// whole file; take in all lines first and act on the result once.
    ///
    /// Returns one result per line. A line is offered to every module, so
    /// answer [`CmdError::Unknown`] for whatever is not yours, silently.
    /// Several modules may accept the same line (`interface`, `route-map`).
    /// Setting what is already set succeeds. Lines are independent: one that
    /// fails does not stop the others.
    fn configure(&self, lines: &[ConfigLine]) -> Vec<Result<(), CmdError>>;

    /// After a start, the whole configuration has been given to `configure`; `all`: that of
    /// the other modules as well. Can be called again. The RIB returns only when the kernel
    /// has all rules, and the others get their configuration after that.
    fn loaded(&self, _all: bool) {}

    /// The configuration in effect, in FRR's syntax, without defaults. Given to
    /// `configure` of a fresh instance it must have the same effect. Objects shared
    /// with other modules may be included; the host merges equal lines.
    fn running_config(&self) -> String;

    /// Execute an operational command (`show`, `clear`, `debug`, ...). Runs on
    /// the caller's thread. Write large output piecemeal instead of collecting it,
    /// and do not hold locks that routing needs while writing: the reader may be slow.
    fn command(&self, line: &str, out: &mut dyn Write) -> Result<(), CmdError>;

    /// What SNMP can read, if there is anything. Asked for once, when SNMP is turned on,
    /// so it must also show what is configured later. Traps are sent with [`snmp::trap`].
    fn mib(&self) -> Option<Arc<dyn snmp::Mib>> {
        None
    }

    /// Stop where it is, and write down everything that another process needs to go on from
    /// there, with the sockets. From the call on nothing may change that is written, and
    /// nothing be sent but what keeps neighbours from giving up. See [`handover`].
    fn export(&self, _to: &mut handover::Out) -> Result<(), String> {
        Err("it cannot hand its work over".into())
    }

    /// After `export`, whether it has worked or not: there is no successor. Go on.
    fn resume(&self) {}

    /// After `export`: the successor is about to go on. From the return on nothing may be sent
    /// or received. The process ends then, without [`Instance::stop`].
    fn release(&self) {}

    /// Become what the old instance was. The configuration is complete, and `loaded(true)` has
    /// been called: whatever has to be waited for, such as the interfaces from the RIB, should be
    /// waited for there, as the old one still works then. Nothing may be sent or received until
    /// [`Instance::go`]. If that fails, the old one goes on.
    fn adopt(&self, _from: &mut handover::In) -> Result<(), String> {
        Err("it cannot take over the work of another process".into())
    }

    /// After `adopt`: go on where the old instance has stopped, which is gone.
    fn go(&self) {}

    /// Stop all threads and close all sockets, within a few seconds. After a
    /// panic this is called too, so it must not wait for a dead thread.
    fn stop(&self, why: Stop);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stop {
    /// Tell the neighbours goodbye.
    Shutdown,
    /// Will be started again at once: use graceful restart where the protocol has it.
    Restart,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum CmdError {
    /// Not a command of this module.
    Unknown,
    /// This module's command, but it cannot be done. Without leading `%`.
    Failed(String),
    /// What the command is about does not exist. For a `no` that is no failure: things
    /// may go in any order, and some take others with them.
    Absent(String),
}

/// For `ok_or`.
pub fn absent(what: &str) -> CmdError {
    CmdError::Absent(what.into())
}

impl fmt::Display for CmdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CmdError::Unknown => f.write_str("Unknown command"),
            CmdError::Failed(s) | CmdError::Absent(s) => f.write_str(s),
        }
    }
}
impl std::error::Error for CmdError {}
impl From<String> for CmdError {
    fn from(s: String) -> CmdError {
        CmdError::Failed(s)
    }
}
impl From<&str> for CmdError {
    fn from(s: &str) -> CmdError {
        CmdError::Failed(s.into())
    }
}
impl From<io::Error> for CmdError {
    fn from(e: io::Error) -> CmdError {
        CmdError::Failed(e.to_string())
    }
}

/// The syntax of one command, for the command line.
///
/// `show ip route [vrf NAME] [<A.B.C.D|A.B.C.D/M|summary>] [json]`
///
/// Words with a lower case letter first are keywords, `[...]` is optional and
/// `<a|b>` a choice; both nest and can hold several words. `{a|b}` is one or more
/// of them in any order, and `...` after brackets or an argument is one or more of
/// that. Anything else is an
/// argument: `NAME`, `A.B.C.D`, `X:X::X:X/M`, or `(1-255)` for a checked range. A
/// final `LINE...` takes the rest of the line. Leave out `no`: it is accepted
/// before any configuration command.
#[derive(Clone, Copy, Debug)]
pub struct Command {
    /// Where it is valid; [`Section::Exec`] for operational commands.
    pub section: Section,
    pub syntax: &'static str,
    pub help: &'static str,
}

impl Command {
    pub const fn exec(syntax: &'static str, help: &'static str) -> Command {
        Command { section: Section::Exec, syntax, help }
    }
    pub const fn config(section: Section, syntax: &'static str, help: &'static str) -> Command {
        Command { section, syntax, help }
    }
}
