//! One user of the command line, or one script.

use crate::capabilities;
use crate::grammar::Match;
use crate::host::Host;
use crate::logging::local_time;
use crate::notices::{span, taken_back, Notices};
use crate::check;
use crate::password;
use crate::saving::Change;
use crate::tree::{self, Tree};
use crate::upgrade;
use module_api::*;
use std::io::{self, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// Commands of the host itself.
pub const COMMANDS: &[Command] = {
    use Section::*;
    &[
        Command::exec("configure transaction [exclusive]", "Collect changes that take effect together with `commit`, which saves them; `exclusive`: nobody else can change anything meanwhile"),
        Command::exec("configure [<immediately|terminal>] [exclusive]", "Change the configuration; each statement takes effect at once and is saved, a route map when you leave it; `exclusive`: nobody else can change anything meanwhile"),
        Command::exec("configuration lock [NAME [confirming]]", "Keep others from changing the configuration until `configuration unlock` or the end of the session; for programs"),
        Command::exec("configuration unlock", "Let others change the configuration again"),
        Command::exec("clear configuration lock", "End the lock of somebody else on the configuration"),
        Command::exec("show configuration status", "Whether the configuration is saved, and who has a lock on it"),
        Command::exec("configuration load <merge|replace> FILE", "Add a file to the configuration, or make it the configuration"),
        Command::exec("configuration reload", "Make the startup configuration the running one, changing only what differs"),
        Command::exec("configuration check FILE", "Try a file out where it has no effect"),
        Command::exec("configuration apply FILE [since WORD] [strict] [<check|confirm|confirmed (1-4294967)>]", "Make a file the configuration, all or nothing; `since`: only if the present one has this checksum; `strict`: nothing may be left out because the kernel cannot do it; `confirmed`: take it back after that many seconds unless `commit` follows; `confirm`: this is what follows"),
        Command::exec("rollback configuration (1-4294967295)", "Go back to an archived configuration"),
        Command::exec("commit [<cancel|confirmed [(1-65535)]>]", "Keep the configuration of the last `commit confirmed`, take it back at once, or wait that many minutes from now"),
        Command::exec("show running-config [NAME]", "Configuration in effect, of all modules or one"),
        Command::exec("show startup-config", "Saved configuration"),
        Command::exec("show configuration <running|archive>", "Configuration, or the archived ones"),
        Command::exec("show configuration compare (1-4294967295)", "Changes since an archived configuration"),
        Command::exec("show modules", "Protocols and their state"),
        Command::exec("show version", "Version"),
        Command::exec("show upgrade", "The last upgrade of the program, and the version that each process was started by"),
        Command::exec("upgrade [check]", "Get the newest release, and go over to it without interrupting the protocols; `check`: only say what there is and what would be done"),
        Command::exec("upgrade version WORD", "Get this release, which can be an older one too, and go over to it"),
        Command::exec("upgrade installed [<all|check>]", "Go over to the program that is installed now; `check`: only say what would be done; `all`: replace processes too whose code has not changed"),
        Command::exec("upgrade follow (0-65535)", "What has happened after so many steps, for programs"),
        Command::exec("show memory", "Memory of the processes and of the protocols"),
        Command::exec("module restart NAME", "Restart one protocol"),
        Command::exec("write [<memory|file|terminal>]", "Save the configuration now, also if another program has changed the file; not necessary otherwise"),
        Command::exec("copy running-config startup-config", "The same as write"),
        Command::exec("exit", "Leave"),
        Command::exec("quit", "Leave"),
        Command::exec("enable", "Allow everything; for users of telnet, who can have to enter a password"),
        Command::exec("disable", "Allow only to look, as before `enable`; for users of telnet"),
        Command::exec("terminal monitor [NAME]", "Show log messages here as they come, of all modules or one; `log monitor` says which"),
        Command::exec("terminal no monitor [NAME]", "Show no log messages here"),
        Command::exec("no terminal monitor [NAME]", "Show no log messages here"),
        Command::exec("terminal length (0-512)", "Lines after which long output stops, 0 for no pauses"),
        Command::config(Top, "commit [<confirmed [(1-65535)]|check|cancel>]", "Apply the collected changes; with `confirmed`, take them back after that many minutes (10) unless `commit` follows; with `check`, only try them out where they have no effect; `cancel`: take back at once what is not confirmed"),
        Command::config(Top, "discard", "Forget the collected changes"),
        Command::config(Top, "show configuration candidate", "Collected changes"),
    ]
};

/// Statements that open sections. The modules only list what is inside.
pub const SECTIONS: &[Command] = {
    use Section::*;
    const fn c(s: Section, syntax: &'static str, help: &'static str) -> Command {
        Command::config(s, syntax, help)
    }
    &[
        c(Top, "interface IFNAME [vrf NAME]", "Interface"),
        c(Top, "vrf NAME", "VRF"),
        c(Top, "nexthop-group NAME", "Next hop group"),
        c(Top, "route-map NAME <permit|deny> (1-65535)", "Route map entry"),
        c(Top, "pbr-map NAME seq (1-700)", "Policy routing rule"),
        c(Top, "key chain NAME", "Authentication keys"),
        c(Top, "line vty", "Terminal settings"),
        c(Top, "pseudowire IFNAME", "Static pseudowire"),
        c(Top, "router bgp [ASN] [<vrf|view> NAME] [as-notation <dot|dot+|plain>]", "BGP"),
        c(Top, "router ospf [(1-65535)] [vrf NAME]", "OSPF"),
        c(Top, "router ospf6 [vrf NAME]", "OSPF for IPv6"),
        c(Top, "router isis TAG [vrf NAME]", "IS-IS"),
        c(Top, "router openfabric TAG", "OpenFabric"),
        c(Top, "router rip [vrf NAME]", "RIP"),
        c(Top, "router ripng [vrf NAME]", "RIPng"),
        c(Top, "router eigrp (1-65535) [vrf NAME]", "EIGRP"),
        c(Top, "router babel", "Babel"),
        c(Top, "router pim [vrf NAME]", "PIM"),
        c(Top, "router pim6 [vrf NAME]", "PIM for IPv6"),
        c(Top, "mpls ldp", "LDP"),
        c(Top, "l2vpn NAME type vpls", "Layer 2 VPN"),
        c(Top, "rpki", "RPKI"),
        c(Top, "bfd", "BFD"),
        c(Top, "mlag", "Serve hosts with one bond to this router and another one (MLAG)"),
        c(Top, "segment-routing", "Segment routing"),
        c(Interface, "link-params", "Traffic engineering parameters"),
        c(Vrf, "rpki", "RPKI in this VRF"),
        c(KeyChain, "key (0-4294967295)", "Key"),
        c(Bgp, "address-family <ipv4|ipv6> [<unicast|multicast|vpn|labeled-unicast|flowspec>]", "Address family"),
        c(Bgp, "address-family l2vpn evpn", "Address family"),
        c(Bgp, "address-family link-state link-state", "Address family"),
        c(Bgp, "segment-routing srv6", "SRv6"),
        c(Bgp, "bmp targets NAME", "BGP monitoring"),
        c(BgpAf, "vni (1-16777215)", "VXLAN network"),
        c(Isis, "flex-algo (128-255)", "Flexible algorithm"),
        c(Isis, "segment-routing srv6", "SRv6"),
        c(IsisSrv6, "node-msd", "Maximum SID depths"),
        c(Ldp, "address-family <ipv4|ipv6>", "Address family"),
        c(LdpAf, "interface IFNAME", "Interface"),
        c(L2vpn, "member pseudowire IFNAME", "Pseudowire"),
        c(Bfd, "peer <A.B.C.D|X:X::X:X> [multihop] [local-address <A.B.C.D|X:X::X:X>] [interface IFNAME] [vrf NAME]", "Session"),
        c(Bfd, "profile NAME", "Session settings"),
        c(SegmentRouting, "traffic-eng", "Traffic engineering"),
        c(SegmentRouting, "srv6", "SRv6"),
        c(TrafficEng, "segment-list NAME", "List of segments"),
        c(TrafficEng, "policy color (0-4294967295) endpoint <A.B.C.D|X:X::X:X>", "Policy"),
        c(TrafficEng, "pcep", "Path computation"),
        c(SrPolicy, "candidate-path preference (0-4294967295) name NAME dynamic", "Path computed elsewhere"),
        c(Pcep, "pce-config NAME", "Settings shared by servers"),
        c(Pcep, "pce NAME", "Server"),
        c(Pcep, "pcc", "Client"),
        c(Srv6, "static-sids", "Static SIDs"),
        c(Srv6, "locators", "Locators"),
        c(Srv6, "encapsulation", "Encapsulation"),
        c(Srv6, "formats", "SID formats"),
        c(Srv6Locators, "locator NAME", "Locator"),
        c(Srv6Formats, "format NAME", "Format"),
    ]
};

/// What a user may do.
#[derive(PartialEq, Eq, Clone, Copy, Debug)]
pub enum Level {
    /// Look at the state, not at the configuration, which has passwords in it.
    View,
    Enabled,
}

/// Whether a command, with its words in full, is for everybody.
fn harmless(w: &[&str]) -> bool {
    match w {
        ["show", what, ..] => !matches!(*what, "running-config" | "startup-config" | "configuration" | "logging"),
        ["terminal", "monitor", ..] | ["terminal", "no", "monitor", ..] => false,
        ["exit" | "quit" | "enable" | "show"] | ["terminal", ..] => true,
        _ => false,
    }
}

/// `sh` could be `shutdown`.
fn is_show(w: &str) -> bool {
    w.len() > 2 && "show".starts_with(w)
}

#[derive(PartialEq, Eq, Clone, Copy)]
enum Mode {
    Exec,
    Config,
    /// Statements are collected.
    Transaction,
}

pub struct Session {
    host: Arc<Host>,
    mode: Mode,
    cursor: Cursor,
    candidate: Vec<ConfigLine>,
    /// Statements since a route map was entered. It takes effect as a whole when it is left:
    /// without its `match` an entry would let everything through.
    held: Vec<ConfigLine>,
    /// What was in effect when the first statement was collected.
    began: Option<Tree>,
    /// For the lock on the configuration.
    id: u64,
    /// Who it is, for others.
    pub name: String,
    pub level: Level,
    pub closed: bool,
    /// Somebody sits at a terminal.
    pub interactive: bool,
    /// The last command has begun something that goes on: [`crate::server::FOLLOW`].
    pub follow: bool,
    /// News for them.
    notices: Option<Arc<Notices>>,
}

/// How long `commit confirmed` waits, in minutes.
const CONFIRM: u64 = 10;

const CONFIRMED: &str = "Confirmed: the last commit stays";

/// What follows `commit`, unless it is `check` or `cancel`.
fn minutes(how: &[&str]) -> Result<Option<u64>> {
    match how {
        [] => Ok(None),
        ["confirmed"] => Ok(Some(CONFIRM)),
        ["confirmed", m] => Ok(Some(m.parse().ok().filter(|m| (1..=65535).contains(m)).ok_or("expected: commit confirmed [(1-65535)]")?)),
        _ => Err("expected: commit [confirmed [(1-65535)] | check | cancel]".into()),
    }
}

/// The answer to `configuration apply` if `since` does not fit.
pub const CHANGED: &str = "the configuration has changed meanwhile";

/// Tells configurations apart, for `configuration apply FILE since CHECKSUM`.
pub fn checksum(text: &str) -> String {
    // FNV-1a, so that other programs can compute it.
    format!("{:016x}", text.bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| (h ^ u64::from(b)).wrapping_mul(0x100_0000_01b3)))
}

impl Drop for Session {
    fn drop(&mut self) {
        if !self.held.is_empty() {
            warn!("{} left before the end of '{}', which has no effect", self.name, self.held[0].line);
        }
        self.host.release(Some(self.id));
        if let Some(n) = &self.notices {
            self.host.monitor(n, None, false);
        }
    }
}

type Result<T = ()> = std::result::Result<T, CmdError>;

/// 0 is nobody.
static SESSIONS: AtomicU64 = AtomicU64::new(1);

impl Session {
    pub fn new(host: Arc<Host>) -> Session {
        Session { host, mode: Mode::Exec, cursor: Cursor::default(), candidate: vec![], held: vec![], began: None, id: SESSIONS.fetch_add(1, Ordering::Relaxed), name: "somebody".into(), level: Level::Enabled, closed: false, interactive: false, follow: false, notices: None }
    }

    fn section(&self) -> Section {
        if self.mode == Mode::Exec { Section::Exec } else { self.cursor.section() }
    }

    pub fn prompt(&self) -> String {
        let name = self.host.hostname();
        match self.section().prompt() {
            "" if self.level == Level::View => format!("{name}> "),
            "" => format!("{name}# "),
            p => format!("{name}({p})# "),
        }
    }

    /// News for whoever sits at this terminal.
    pub fn listen(&mut self) -> io::Result<Arc<Notices>> {
        let n = self.host.listen()?;
        self.notices = Some(n.clone());
        Ok(n)
    }

    /// `terminal monitor`
    fn monitor(&self, module: &[&str], on: bool) -> Result {
        let n = self.notices.as_ref().ok_or("only somebody at a terminal can watch")?;
        let module = match module {
            [m] => Some(self.host.module_named(m).ok_or(format!("no module {m}"))?),
            _ => None,
        };
        self.host.monitor(n, module, on);
        Ok(())
    }

    /// While the configuration is changed: that the last commit is still to be confirmed.
    pub fn reminder(&self, line: &str) -> Option<String> {
        if !self.interactive || self.mode == Mode::Exec || line.trim_start().starts_with("comm") {
            return None;
        }
        Some(format!("# {}", taken_back(self.host.to_confirm()?)))
    }

    /// An operational command with its words in full; empty if this is none.
    pub fn resolved(&self, line: &str) -> String {
        let w: Vec<&str> = line.split_whitespace().collect();
        match self.host.grammar.resolve(Section::Exec, &w, false) {
            Match::Complete(l, _) if self.mode == Mode::Exec => l,
            _ if self.mode == Mode::Exec => w.join(" "),
            _ => String::new(),
        }
    }

    /// Execute a line and report success. Errors are written like other output.
    pub fn execute(&mut self, line: &str, out: &mut dyn Write) -> io::Result<bool> {
        let line = line.trim();
        if line.is_empty() || line.starts_with(['!', '#']) {
            return Ok(true);
        }
        if self.host.core_config().lines().any(|l| l == "log commands") {
            info!("command: {}", password::hide(line));
        }
        let config = self.mode != Mode::Exec && !line.starts_with("do ") && !is_show(line.split(' ').next().unwrap_or(""));
        // Pages are the business of whoever has the terminal.
        let line = line.strip_suffix("| more").or(line.strip_suffix("| no-more")).filter(|_| !config).map_or(line, str::trim_end);
        // `|` is a filter only for output; in the configuration it can be part of a regular expression.
        let r = match line.split_once(" | ") {
            Some((l, f)) if !config && f.trim().len() > 2 && "compare".starts_with(f.trim()) => self.compare(l, out),
            Some((l, f)) if !config => match Filter::new(f, out) {
                Ok(mut f) => self.run(l, &mut f).and_then(|_| Ok(f.finish()?)),
                Err(e) => Err(CmdError::Failed(e)),
            },
            _ => self.run(line, out),
        };
        match r {
            Ok(()) => Ok(true),
            Err(e) => {
                writeln!(out, "% {e}")?;
                Ok(false)
            }
        }
    }

    fn run(&mut self, line: &str, out: &mut dyn Write) -> Result {
        let w: Vec<&str> = line.split_whitespace().collect();
        if self.mode == Mode::Exec {
            return self.exec(&w, out);
        }
        match w[..] {
            ["do", ref rest @ ..] if !rest.is_empty() => self.exec(rest, out),
            ["show", "configuration", "candidate"] => {
                for l in self.candidate.iter().chain(&self.held) {
                    writeln!(out, "{}{}", " ".repeat(l.path.len()), l.line)?;
                }
                Ok(())
            }
            [s, ref rest @ ..] if is_show(s) => self.show(rest, out),
            ["end"] => self.leave(out),
            ["exit" | "quit"] if self.cursor.section() == Section::Top => self.leave(out),
            _ => self.statement(&w, out),
        }
    }

    /// `show` while the configuration is changed: this section of it, or what begins with
    /// the words, here or else further out. Words that are no statement anywhere are a
    /// command, which `do show` always is.
    fn show(&mut self, w: &[&str], out: &mut dyn Write) -> Result {
        let path = self.cursor.path();
        let heads: Vec<&str> = path.iter().map(|p| &*p.1).collect();
        let command = [&["show"], w].concat();
        let depth = (0..=path.len()).rev().find(|d| {
            let s = if *d == 0 { Section::Top } else { path[d - 1].0 };
            // What opens a section can go on with words of the statements in it.
            let opens = || (1..w.len()).any(|n| s.opens(&w[..n]).is_some());
            w.is_empty() || !matches!(self.host.grammar.resolve(s, w, true), Match::Unknown(_)) || opens()
        });
        let Some(depth) = depth else { return self.exec(&command, out) };
        let heads = &heads[..depth];
        let t = self.host.settled();
        let t = if w.is_empty() { t.section(heads) } else { t.about(heads, w) };
        let text = t.render();
        if !t.is_empty() {
            out.write_all(text.as_bytes())?;
        }
        // Not committed yet, so not in effect.
        let mut new = Tree::default();
        self.candidate.iter().chain(&self.held).for_each(|l| new.add(l));
        let new = if w.is_empty() { new.section(heads) } else { new.about(heads, w) };
        if !new.is_empty() {
            writeln!(out, "{}", if self.held.is_empty() { "To be committed:" } else { "In effect when you leave the route map:" })?;
            out.write_all(new.render().as_bytes())?;
        } else if t.is_empty() {
            let known = !matches!(self.host.grammar.resolve(Section::Exec, &command, false), Match::Unknown(_) | Match::Incomplete);
            writeln!(out, "Nothing is configured here.{}", if known && !w.is_empty() { format!(" For the state: do {}", command.join(" ")) } else { String::new() })?;
        }
        Ok(())
    }

    fn leave(&mut self, out: &mut dyn Write) -> Result {
        if self.mode == Mode::Transaction && !self.candidate.is_empty() {
            self.cursor.truncate(0);
            return Err("there are changes: `commit` or `discard` them first".into());
        }
        let applied = self.apply_held(out);
        let immediate = std::mem::replace(&mut self.mode, Mode::Exec) == Mode::Config;
        self.cursor.truncate(0);
        self.host.release(Some(self.id));
        // Whoever goes on to switch off the machine can do so.
        if immediate {
            let c = self.host.committing();
            if self.host.to_confirm().is_none() {
                if let Some(e) = self.host.save(&c) {
                    writeln!(out, "Attention: in effect, but {e}")?;
                }
            }
        }
        applied
    }

    /// Whether statements belong to a route map now.
    fn in_route_map(&mut self) -> bool {
        self.cursor.path().iter().any(|p| p.0 == Section::RouteMap)
    }

    /// Put into effect what was entered since a route map began, all or nothing.
    fn apply_held(&mut self, out: &mut dyn Write) -> Result {
        let lines = std::mem::take(&mut self.held);
        if lines.is_empty() {
            return Ok(());
        }
        let _c = self.host.change(self.id).map_err(|e| format!("'{}' has no effect: {e}", lines[0].line))?;
        let old = self.host.running();
        let r = self.host.configure(&lines);
        if let Some((n, e)) = r.errors.first() {
            let mut msg = format!("'{}' has no effect, nor what followed it: '{}': {e}", lines[0].line, lines[*n].line);
            for p in self.host.replace(&old.render()) {
                msg += &format!("\n% cannot take back {p}");
            }
            return Err(msg.into());
        }
        for (_, e) in &r.absent {
            writeln!(out, "Nothing to remove: {e}")?;
        }
        Ok(())
    }

    /// The end of a script, which need not leave the section that it is in.
    pub fn finish(&mut self, out: &mut dyn Write) -> io::Result<bool> {
        let r = self.apply_held(out);
        if let Err(e) = &r {
            writeln!(out, "% {e}")?;
        }
        Ok(r.is_ok())
    }

    /// Full keywords for a statement, looked for in this and the enclosing sections.
    fn expand(&mut self, w: &[&str]) -> Result<String> {
        let (no, body) = match w {
            ["no", rest @ ..] if !rest.is_empty() => (true, rest),
            _ => (false, w),
        };
        let path = self.cursor.path();
        for d in (0..=path.len()).rev() {
            let s = if d == 0 { Section::Top } else { path[d - 1].0 };
            match self.host.grammar.resolve(s, body, no) {
                Match::Complete(l, _) => return Ok(if no { format!("no {l}") } else { l }),
                // It can still be a complete command that the grammar does not know.
                Match::Ambiguous | Match::Incomplete | Match::Unknown(_) => {}
            }
        }
        Ok(w.join(" "))
    }

    fn statement(&mut self, w: &[&str], out: &mut dyn Write) -> Result {
        let line = self.expand(w)?;
        match line.split(' ').collect::<Vec<_>>()[..] {
            ["commit", "check"] => return self.check(out),
            ["commit", "cancel"] => return self.cancel(out),
            ["commit", ref how @ ..] => return self.commit(how, out),
            ["discard"] if self.mode == Mode::Transaction => {
                self.candidate.clear();
                self.began = None;
                self.cursor.truncate(0);
                return Ok(());
            }
            ["discard"] if !self.held.is_empty() => {
                self.held.clear();
                self.cursor.truncate(0);
                return Ok(());
            }
            ["discard"] => return Err("nothing to discard; see `configure transaction`".into()),
            _ => {}
        }
        let before = self.cursor.clone();
        let Some(l) = self.cursor.feed(&line) else {
            return if self.in_route_map() { Ok(()) } else { self.apply_held(out) };
        };
        if let Some(f) = capabilities::lacking(&self.host.grammar, &l) {
            self.cursor = before;
            return Err(capabilities::unknown(&line, f).into());
        }
        if self.mode == Mode::Transaction {
            if self.candidate.is_empty() {
                self.began = Some(self.host.settled());
            }
            self.candidate.push(l);
            return Ok(());
        }
        if self.in_route_map() {
            let depth = self.host.may_change(self.id).map_err(CmdError::from).and_then(|_| self.depth(&l).ok_or_else(|| self.explain(w, format!("Unknown command: {line}"))));
            return match depth {
                Ok(d) => {
                    self.held.push(ConfigLine { path: l.path[..d].into(), ..l });
                    Ok(())
                }
                Err(e) => {
                    self.cursor = before;
                    Err(e)
                }
            };
        }
        // Lists and maps that do not exist permit nothing, so what comes now does no harm.
        let failed = self.apply_held(out);
        let depth = l.path.len();
        let opened = self.cursor.path().len() > depth;
        let r = {
            let _c = self.host.change(self.id)?;
            self.host.configure(&[l])
        };
        for (_, e) in &r.absent {
            writeln!(out, "Nothing to remove: {e}")?;
        }
        match r.errors.into_iter().next() {
            None => failed,
            Some((_, e)) => {
                if opened {
                    self.cursor = before;
                }
                if let Err(e) = failed {
                    writeln!(out, "% {e}")?;
                }
                Err(self.explain(w, e))
            }
        }
    }

    /// In how many sections the innermost one is that has such a statement.
    fn depth(&self, l: &ConfigLine) -> Option<usize> {
        let (no, w) = l.words();
        let section = |d: usize| if d == 0 { Section::Top } else { l.path[d - 1].0 };
        (0..=l.path.len()).rev().find(|d| matches!(self.host.grammar.resolve(section(*d), &w, no), Match::Complete(..)))
    }

    /// Say more than "unknown" if the grammar can.
    fn explain(&self, w: &[&str], e: String) -> CmdError {
        if !e.starts_with("Unknown command") {
            return e.into();
        }
        let body = if w[0] == "no" { &w[1..] } else { w };
        match self.host.grammar.resolve(self.section(), body, false) {
            Match::Ambiguous => format!("Ambiguous command: {}", w.join(" ")).into(),
            Match::Incomplete => format!("Command incomplete: {}", w.join(" ")).into(),
            _ => e.into(),
        }
    }

    /// `show | compare`: what the collected changes do to this section, or with `do` to
    /// everything. Words after `show` choose statements. Without collected changes: what
    /// has not been saved.
    fn compare(&mut self, line: &str, out: &mut dyn Write) -> Result {
        let w: Vec<&str> = line.split_whitespace().collect();
        let (all, w) = match &w[..] {
            ["do", w @ ..] => (true, w),
            w => (self.mode == Mode::Exec, w),
        };
        let [s, w @ ..] = w else { return Err("expected: show | compare".into()) };
        if !is_show(s) {
            return Err("expected: show | compare".into());
        }
        if self.level == Level::View {
            return Err("not allowed before `enable`".into());
        }
        let now = self.host.settled();
        let (old, new, problems) = if self.mode != Mode::Transaction {
            (self.host.saved_tree().0, now, vec![])
        } else if self.candidate.is_empty() {
            (now.clone(), now, vec![])
        } else {
            // Only the modules know what a statement replaces or takes with it.
            let r = check::run(&now.render(), &self.candidate)?;
            if !r.note.is_empty() {
                writeln!(out, "{}", r.note)?;
            }
            (Tree::parse(&r.before), Tree::parse(&r.after), r.problems)
        };
        let path = self.cursor.path();
        let heads: Vec<&str> = path.iter().map(|p| &*p.1).filter(|_| !all).collect();
        let part = |t: &Tree| if w.is_empty() { t.section(&heads) } else { t.about(&heads, w) };
        let d = part(&old).compare(&part(&new));
        if self.mode != Mode::Transaction {
            writeln!(out, "{}", if d.is_empty() { "Everything is saved" } else { "Not saved yet:" })?;
        } else if d.is_empty() {
            writeln!(out, "No differences{}", if all || self.candidate.is_empty() { "" } else { " here. All: do show | compare" })?;
        }
        out.write_all(d.as_bytes())?;
        for (n, e) in problems {
            writeln!(out, "% '{}': {e}", self.candidate[n].line)?;
        }
        Ok(())
    }

    fn check(&self, out: &mut dyn Write) -> Result {
        if self.mode != Mode::Transaction {
            return Err("nothing to check; see `configure transaction`".into());
        }
        if self.candidate.is_empty() {
            return Err("no changes".into());
        }
        let r = check::run(&self.host.settled().render(), &self.candidate)?;
        if !r.note.is_empty() {
            writeln!(out, "{}", r.note)?;
        }
        fail(r.problems.into_iter().map(|(n, e)| format!("'{}': {e}", self.candidate[n].line)).collect())?;
        Ok(writeln!(out, "No errors")?)
    }

    fn cancel(&self, out: &mut dyn Write) -> Result {
        let c = self.host.change(self.id)?;
        let errors = self.host.cancel_confirm(&c).ok_or("nothing to take back")?;
        self.save(&c, out)?;
        fail(errors)
    }

    /// Save after something that is complete, and say if that does not work.
    fn save(&self, c: &Change, out: &mut dyn Write) -> Result {
        if let Some(e) = self.host.save_commit(c) {
            writeln!(out, "Attention: in effect, but {e}")?;
        }
        Ok(())
    }

    /// `commit` without changes: about the one before.
    fn confirm(&self, minutes: Option<u64>, none: &str, out: &mut dyn Write) -> Result {
        let c = self.host.change(self.id)?;
        match minutes {
            None if self.host.set_confirm(None) => {
                writeln!(out, "{CONFIRMED}")?;
                self.save(&c, out)?;
            }
            Some(m) if self.host.extend_confirm(Duration::from_secs(m * 60)) => {
                writeln!(out, "No new changes. What is not confirmed is taken back in {} unless you enter `commit`", span(Duration::from_secs(m * 60)))?;
            }
            _ => return Err(none.into()),
        }
        Ok(())
    }

    fn commit(&mut self, how: &[&str], out: &mut dyn Write) -> Result {
        // Before anything is given up.
        let minutes = minutes(how)?;
        if self.mode != Mode::Transaction {
            if !self.held.is_empty() {
                self.cursor.truncate(0);
                self.apply_held(out)?;
            }
            return self.confirm(minutes, "nothing to commit; see `configure transaction`", out);
        }
        self.cursor.truncate(0);
        if self.candidate.is_empty() {
            return self.confirm(minutes, "no changes", out);
        }
        let host = self.host.clone();
        let c = host.change(self.id)?;
        let old = host.running();
        if let Some(e) = self.overtaken(&old) {
            // Once: they know it now.
            self.began = Some(old);
            return Err(e.into());
        }
        // Until this is confirmed nothing is saved, so what came before must be.
        host.save(&c);
        let old = old.render();
        let lines = std::mem::take(&mut self.candidate);
        let r = host.configure(&lines);
        if let Some((n, e)) = r.errors.first() {
            // All or nothing.
            let mut msg = format!("not committed: '{}': {e}", lines[*n].line);
            for p in host.replace(&old) {
                msg += &format!("\n% cannot take back {p}");
            }
            if let Some(d) = host.to_confirm() {
                msg += &format!("\n% {}", taken_back(d));
            }
            self.candidate = lines;
            return Err(msg.into());
        }
        host.archive(&old);
        host.archive(&host.running().render());
        let before = host.set_confirm(minutes.map(|m| (Duration::from_secs(m * 60), old)));
        match minutes {
            Some(m) => {
                let what = if before { "It is taken back, with the changes before that are not confirmed," } else { "It is taken back" };
                writeln!(out, "In effect, but not saved. {what} in {} unless you enter `commit`", span(Duration::from_secs(m * 60)))?;
                return Ok(());
            }
            None if before => writeln!(out, "{CONFIRMED}")?,
            None => {}
        }
        self.save(&c, out)
    }

    /// Whether these statements would undo what others have changed since the first of them
    /// was collected. Only the modules know what a statement replaces or takes with it, so
    /// that is tried out, but only if others have changed anything at all.
    fn overtaken(&self, now: &Tree) -> Option<String> {
        let began = self.began.as_ref()?;
        if began.diff(now, false).is_empty() {
            return None;
        }
        let (came, gone) = (tree::missing(now, began), tree::missing(began, now));
        let lost: Vec<String> = match check::run(&now.render(), &self.candidate) {
            Ok(r) => {
                let (before, after) = (Tree::parse(&r.before), Tree::parse(&r.after));
                let undone = |l: &&ConfigLine| before.contains(l) && !after.contains(l);
                let back = |l: &&ConfigLine| !before.contains(l) && after.contains(l);
                came.iter().filter(undone).map(|l| format!("+ {}", tree::place(l))).chain(gone.iter().filter(back).map(|l| format!("- {}", tree::place(l)))).collect()
            }
            // Without that, whatever looks like the same.
            Err(_) => {
                let head = |l: &ConfigLine| l.line.trim_start_matches("no ").rsplit_once(' ').map_or(String::new(), |h| h.0.to_string());
                let replaced = |l: &ConfigLine| [&came, &gone].iter().all(|v| v.iter().any(|o| o.path == l.path && head(o) == head(l)));
                let bare = |l: &ConfigLine| l.line.trim_start_matches("no ").to_string();
                let same = |l: &&ConfigLine| self.candidate.iter().any(|c| c.path == l.path && (bare(c) == bare(l) && c.line != l.line || head(c) == head(l) && replaced(l)));
                came.iter().filter(same).map(|l| format!("+ {}", tree::place(l))).chain(gone.iter().filter(same).map(|l| format!("- {}", tree::place(l)))).collect()
            }
        };
        if lost.is_empty() {
            return None;
        }
        let more = if lost.len() > 20 { format!("\n... and {} more", lost.len() - 20) } else { String::new() };
        Some(format!("not committed: since you began, others have changed what this would undo:\n{}{more}\n`show | compare` shows what it does now; a second `commit` goes ahead", lost[..lost.len().min(20)].join("\n")))
    }

    fn exec(&mut self, w: &[&str], out: &mut dyn Write) -> Result {
        // Everybody knows `conf t` from FRR, so it is not ambiguous.
        let w = match w {
            [c, "t"] if "configure".starts_with(c) => &[c, "terminal"],
            w => w,
        };
        let (line, owners) = match self.host.grammar.resolve(Section::Exec, w, false) {
            Match::Complete(l, o) => (l, o),
            m => {
                if let Some(f) = capabilities::lacking_command(&self.host.grammar, w) {
                    return Err(capabilities::unknown(&w.join(" "), f).into());
                }
                // Not in the grammar, but a module may know it.
                let line = w.join(" ");
                if self.level == Level::View && !harmless(w) {
                    return Err(format!("Unknown command: {line}").into());
                }
                return match (self.host.command(&line, &[], out), m) {
                    (Err(CmdError::Unknown), Match::Ambiguous) => Err(format!("Ambiguous command: {line}").into()),
                    (Err(CmdError::Unknown), Match::Incomplete) => Err(format!("Command incomplete: {line}").into()),
                    (Err(CmdError::Unknown), _) => Err(format!("Unknown command: {line}").into()),
                    (r, _) => r,
                };
            }
        };
        if self.level == Level::View && !harmless(&line.split(' ').collect::<Vec<_>>()) {
            return Err("not allowed before `enable`".into());
        }
        if owners.contains(&usize::MAX) {
            return self.own(&line, out);
        }
        match self.host.command(&line, &owners, out) {
            Err(CmdError::Unknown) => Err(format!("Unknown command: {line}").into()),
            r => r,
        }
    }

    fn own(&mut self, line: &str, out: &mut dyn Write) -> Result {
        let h = self.host.clone();
        let w: Vec<&str> = line.split(' ').collect();
        let read = |p: &str| std::fs::read_to_string(p).map_err(|e| format!("{p}: {e}"));
        match w[..] {
            ["configure", ref how @ ..] => {
                // As with `do`.
                self.cursor.truncate(0);
                self.apply_held(out)?;
                let collect = how.first() == Some(&"transaction");
                if how.last() == Some(&"exclusive") {
                    h.reserve(self.id, &self.name, false)?;
                }
                self.mode = if collect { Mode::Transaction } else { Mode::Config };
                if self.interactive {
                    out.write_all(if collect { b"Changes take effect and are saved with `commit`; `show | compare` shows them\n" } else { b"Each statement takes effect at once and is saved, a route map when you leave it; `configure transaction` collects them for `commit`\n" })?;
                    if let Err(e) = h.may_change(self.id) {
                        writeln!(out, "Attention: {e}")?;
                    }
                    if let Some(t) = h.save_trouble() {
                        writeln!(out, "Attention: the configuration is {t}")?;
                    }
                }
            }
            ["exit" | "quit"] => {
                self.apply_held(out)?;
                self.closed = true;
            }
            ["terminal", "monitor", ref m @ ..] => self.monitor(m, true)?,
            ["terminal", "no", "monitor", ref m @ ..] | ["no", "terminal", "monitor", ref m @ ..] => self.monitor(m, false)?,
            ["enable" | "disable"] | ["terminal", ..] => {}
            ["show", "running-config"] | ["show", "configuration", "running"] | ["write", "terminal"] => out.write_all(h.settled().render().as_bytes())?,
            ["show", "configuration", "status"] => h.save_status(out)?,
            ["configuration", "lock", ref o @ ..] => {
                let name = o.first().map_or(self.name.clone(), |n| n.to_string());
                h.reserve(self.id, &name, o.get(1) == Some(&"confirming"))?;
            }
            ["configuration", "unlock"] => {
                if !h.release(Some(self.id)) {
                    return Err("this session has no lock on the configuration".into());
                }
            }
            ["clear", "configuration", "lock"] => {
                let by = h.holder().ok_or("the configuration is not locked")?;
                h.release(None);
                h.announce(&format!("the lock on the configuration has been cleared by {}: {by}", self.name));
            }
            ["show", "running-config", m] => {
                if !h.modules().iter().any(|i| i.name == m) {
                    return Err(format!("no module {m}").into());
                }
                out.write_all(h.running_of(Some(m)).render().as_bytes())?;
            }
            ["show", "startup-config"] => out.write_all(read(&h.opt.config.to_string_lossy())?.as_bytes())?,
            ["write", ..] | ["copy", ..] => out.write_all(h.write()?.as_bytes())?,
            ["commit", "cancel"] => self.cancel(out)?,
            ["commit", ref how @ ..] => self.confirm(minutes(how)?, "nothing to confirm", out)?,
            ["show", "configuration", "archive"] => {
                for (n, t) in h.archived() {
                    writeln!(out, "{n:>6}  {}", local_time(t))?;
                }
            }
            ["show", "configuration", "compare", n] => {
                let old = h.archived_text(n.parse().map_err(|_| "bad number")?)?;
                let d = Tree::parse(&old).diff(&h.running(), false);
                for l in d {
                    writeln!(out, "{}", l.path.iter().map(|p| &*p.1).chain([l.line.as_str()]).collect::<Vec<_>>().join(" / "))?;
                }
            }
            ["configuration", "load", "merge", f] => {
                let (lines, at, skipped) = capabilities::numbered(&h.grammar, &read(f)?);
                if !skipped.is_empty() {
                    writeln!(out, "{skipped}")?;
                }
                let c = h.change(self.id)?;
                let old = h.running().render();
                let errors: Vec<String> = h.configure(&lines).errors.iter().map(|(n, e)| format!("{f} line {}: {e}", at[*n])).collect();
                h.archive(&old);
                self.save_unless_unconfirmed(&c, out)?;
                fail(errors)?;
            }
            ["configuration", "load", "replace", f] => self.replace(&read(f)?, out)?,
            ["configuration", "apply", f, ref opt @ ..] => self.apply(&read(f)?, opt, out)?,
            ["configuration", "check", f] => {
                let (errors, skipped) = check::text(f, &read(f)?)?;
                if !skipped.is_empty() {
                    writeln!(out, "{skipped}")?;
                }
                fail(errors)?;
                writeln!(out, "No errors")?;
            }
            ["configuration", "reload"] => {
                self.skipped(&read(&h.opt.config.to_string_lossy())?, false, out)?;
                fail(h.reload(self.id)?)?;
            }
            ["rollback", "configuration", n] => self.replace(&h.archived_text(n.parse().map_err(|_| "bad number")?)?, out)?,
            ["module", "restart", m] => {
                // Without the lock: the supervisor does it.
                let c = h.committing();
                h.save(&c);
                drop(c);
                h.restart_module(m)?;
            }
            ["show", "version"] => writeln!(out, "{}\n{}", module_api::about(), capabilities::overview())?,
            ["show", "upgrade"] => upgrade::command::show(h.run_dir()?, out)?,
            ["upgrade", "follow", n] => match upgrade::command::steps(h.run_dir()?, n.parse().map_err(|_| "bad number")?, out)? {
                Some(r) => r?,
                None => self.follow = true,
            },
            ["upgrade", ref how @ ..] => {
                // The next management process begins with what is saved.
                h.save(&h.committing());
                upgrade::command::from_vtysh(h.run_dir()?, how)?;
                self.follow = true;
            }
            ["show", "modules"] => {
                writeln!(out, "{:<12}{:<12}{:>8}{:>12}{:>10}  Last failure", "Module", "State", "Process", "Uptime", "Restarts")?;
                let own = std::process::id() as i32;
                for m in h.modules() {
                    let up = m.up.map_or("-".into(), |d| uptime(d.as_secs()));
                    let state = if m.up.is_some() { "running" } else if m.idle { "not in use" } else { "down" };
                    let pid = if m.idle { "-".into() } else { m.pid.unwrap_or(own).to_string() };
                    writeln!(out, "{:<12}{state:<12}{pid:>8}{up:>12}{:>10}  {}", m.name, m.restarts, m.last_failure.as_deref().unwrap_or("-"))?;
                }
            }
            ["show", "memory"] => {
                writeln!(out, "{:<12}{:>8}{:>12}{:>12}{:>9}", "Process", "PID", "Memory kB", "Peak kB", "Threads")?;
                let mine = [("main", Some(std::os::unix::process::parent_id() as i32)), ("mgmt", Some(std::process::id() as i32))];
                for (name, pid) in mine.into_iter().chain(h.modules().into_iter().map(|m| (m.name, m.pid))) {
                    let Some(pid) = pid else { continue };
                    let Ok(t) = std::fs::read_to_string(format!("/proc/{pid}/status")) else { continue };
                    let v = |k: &str| t.lines().find_map(|l| l.strip_prefix(k)?.split_whitespace().nth(1)).unwrap_or("-");
                    writeln!(out, "{name:<12}{pid:>8}{:>12}{:>12}{:>9}", v("VmRSS"), v("VmHWM"), v("Threads"))?;
                }
                match h.command(line, &[], out) {
                    Err(CmdError::Unknown) => {}
                    r => r?,
                }
            }
            _ => return Err(CmdError::Unknown),
        }
        Ok(())
    }

    /// Say what this kernel cannot do and is left out, or refuse it.
    fn skipped(&self, text: &str, strict: bool, out: &mut dyn Write) -> Result {
        let s = capabilities::screened(&self.host.grammar, text).1;
        if strict && !s.is_empty() {
            return Err(s.to_string().into());
        }
        if !s.is_empty() {
            writeln!(out, "{s}")?;
        }
        Ok(())
    }

    /// Unlike `replace`, all or nothing. For programs that change the configuration.
    fn apply(&self, text: &str, mut opt: &[&str], out: &mut dyn Write) -> Result {
        let h = &self.host;
        let c = h.change(self.id)?;
        let old = h.running().render();
        if let ["since", sum, rest @ ..] = opt {
            if *sum != checksum(&old) {
                return Err(CHANGED.into());
            }
            opt = rest;
        }
        let strict = opt.first() == Some(&"strict");
        self.skipped(text, strict, out)?;
        opt = &opt[strict as usize..];
        let confirm = match opt {
            [] | ["confirm"] => None,
            ["check"] => {
                drop(c);
                let lines = Tree::parse(&old).diff(&capabilities::screened(&h.grammar, text).0, true);
                return fail(check::run(&old, &lines)?.problems.into_iter().map(|(n, e)| format!("'{}': {e}", lines[n].line)).collect());
            }
            ["confirmed", s] => Some(Duration::from_secs(s.parse().map_err(|_| "bad number")?)),
            _ => return Err(CmdError::Unknown),
        };
        h.save(&c);
        let mut errors = h.replace(text);
        if !errors.is_empty() {
            errors.extend(h.replace(&old).into_iter().map(|e| format!("cannot take back {e}")));
            return fail(errors);
        }
        h.archive(&old);
        h.archive(&h.running().render());
        // Without a word about it, an earlier commit is still to be confirmed.
        if !opt.is_empty() {
            h.set_confirm(confirm.map(|d| (d, old)));
        }
        if h.to_confirm().is_some() { Ok(()) } else { self.save(&c, out) }
    }

    fn replace(&self, text: &str, out: &mut dyn Write) -> Result {
        self.skipped(text, false, out)?;
        let h = &self.host;
        let c = h.change(self.id)?;
        h.archive(&h.running().render());
        let errors = h.replace(text);
        self.save_unless_unconfirmed(&c, out)?;
        fail(errors)
    }

    fn save_unless_unconfirmed(&self, c: &Change, out: &mut dyn Write) -> Result {
        if self.host.to_confirm().is_some() { Ok(()) } else { self.save(c, out) }
    }

    /// What can follow at the end of `line`: `word<TAB>help` for each possibility,
    /// where words to be filled in rather than typed begin with a space.
    pub fn complete(&mut self, line: &str) -> Vec<String> {
        let part = line.rsplit(char::is_whitespace).next().unwrap_or("");
        let mut w: Vec<&str> = line[..line.len() - part.len()].split_whitespace().collect();
        let mut sections = vec![self.section()];
        if self.mode != Mode::Exec {
            if w.first().is_some_and(|x| is_show(x)) {
                // Statements of this section and those around it, and commands.
                let path = self.cursor.path();
                let mut all = vec![];
                for s in path.iter().rev().map(|p| p.0).chain([Section::Top]) {
                    all.extend(self.host.grammar.complete(s, &w[1..], part));
                }
                all.extend(self.host.grammar.complete(Section::Exec, &w, part));
                let mut seen = std::collections::HashSet::new();
                all.retain(|c| seen.insert(c.0.clone()));
                return all.into_iter().map(|(t, key, h)| format!("{}{t}\t{h}", if key { "" } else { " " })).collect();
            }
            if w.first() == Some(&"do") {
                sections = vec![Section::Exec];
                w.remove(0);
            } else {
                let path = self.cursor.path();
                sections = path.iter().rev().map(|p| p.0).chain([Section::Top]).collect();
                w = w.strip_prefix(&["no"]).map_or(w.clone(), <[_]>::to_vec);
            }
        }
        for s in sections {
            let c = self.host.grammar.complete(s, &w, part);
            if !c.is_empty() {
                let allowed = |t: &str| self.level == Level::Enabled || harmless(&w.iter().copied().chain([t]).collect::<Vec<_>>());
                return c.into_iter().filter(|c| allowed(&c.0)).map(|(t, key, h)| format!("{}{t}\t{h}", if key { "" } else { " " })).collect();
            }
        }
        vec![]
    }
}

fn fail(e: Vec<String>) -> Result {
    if e.is_empty() { Ok(()) } else { Err(e.join("\n% ").into()) }
}

fn uptime(s: u64) -> String {
    match s {
        0..=86_399 => format!("{:02}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60),
        _ => format!("{}d{:02}h{:02}m", s / 86_400, s / 3600 % 24, s / 60 % 60),
    }
}

/// `| include RE`, `exclude`, `begin` or `count`.
struct Filter<'a> {
    out: &'a mut dyn Write,
    kind: char,
    re: regex::Regex,
    line: Vec<u8>,
    began: bool,
    n: usize,
}

impl<'a> Filter<'a> {
    fn new(s: &str, out: &'a mut dyn Write) -> std::result::Result<Filter<'a>, String> {
        let (k, re) = s.trim().split_once(' ').unwrap_or((s.trim(), ""));
        let kind = ["include", "exclude", "begin", "count"].iter().find(|w| !k.is_empty() && w.starts_with(k)).ok_or("expected: | include|exclude|begin|count REGEX")?;
        let re = regex::Regex::new(re.trim()).map_err(|_| format!("bad regular expression '{re}'"))?;
        Ok(Filter { out, kind: kind.chars().next().unwrap_or('i'), re, line: vec![], began: false, n: 0 })
    }
    fn line(&mut self) -> io::Result<()> {
        let hit = self.re.is_match(String::from_utf8_lossy(&self.line).trim_end_matches('\n'));
        self.began |= hit;
        self.n += hit as usize;
        let show = match self.kind {
            'i' => hit,
            'e' => !hit,
            'b' => self.began,
            _ => false,
        };
        if show {
            self.out.write_all(&self.line)?;
        }
        self.line.clear();
        Ok(())
    }
    fn finish(mut self) -> io::Result<()> {
        if !self.line.is_empty() {
            self.line()?;
        }
        if self.kind == 'c' {
            writeln!(self.out, "{}", self.n)?;
        }
        Ok(())
    }
}

impl Write for Filter<'_> {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        for l in b.split_inclusive(|c| *c == b'\n') {
            self.line.extend_from_slice(l);
            if l.ends_with(b"\n") {
                self.line()?;
            }
        }
        Ok(b.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }
}
