//! Packet filters, written with `nft` as whole tables. This takes a while, so a
//! thread of its own does it, always with the latest state.
//!
//! No packet may slip through while one filter takes the place of another. So a table that
//! stays is not removed: its rules are exchanged where they are, in one transaction, and until
//! that is in effect the old ones are. Chains that nobody needs any more have no rules then,
//! and go afterwards.
//!
//! Before Linux 4.9 not even one transaction is without a gap: with 4.1, some packets in a
//! hundred thousand pass between the old rules and the new, and all of them for some
//! milliseconds if the table is a new one. There, a second table with the new rules stands
//! guard until the first one has them ([`guarded`]).

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read, Write};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{channel, Sender};
use std::sync::Arc;

type Done = Box<dyn Fn(String, Option<String>) + Send>;

pub struct Filters {
    /// All tables that this one may create: family and name.
    names: &'static [&'static str],
    /// Called with what has been written, and why it, or a rule of it, could not be.
    done: Option<Done>,
    tx: Option<Sender<(u64, String, Vec<&'static str>)>>,
    thread: Option<std::thread::JoinHandle<()>>,
    /// What was asked for last.
    last: String,
    /// How often something was asked for, and how much of that has been dealt with.
    asked: u64,
    settled: Arc<AtomicU64>,
    /// Tables of a previous run that stay as they are for now.
    keep: Vec<&'static str>,
    pub on_start: super::ThreadStart,
}

/// Without any tables.
impl Default for Filters {
    fn default() -> Filters {
        Filters::new(&[], Default::default(), None)
    }
}

/// Those that follow from the state of the server.
pub const TABLES: [&str; 4] = [EVPN[0], EVPN[1], FLOWS, "inet frr_pbr"];
pub const EVPN: [&str; 2] = ["inet frr_evpn", "bridge frr_evpn"];
pub const FLOWS: &str = "inet frr_flowspec";

/// The tables in the kernel and their chains, without the rules.
fn in_kernel() -> String {
    let list = |what| Command::new("nft").args(["list", what]).output().ok().filter(|o| o.status.success()).map(|o| String::from_utf8_lossy(&o.stdout).into_owned());
    list("chains").or_else(|| list("tables")).unwrap_or_default()
}

/// The names of the tables in `text`, and of the chains of each.
fn contents(text: &str) -> BTreeMap<&str, BTreeSet<&str>> {
    let mut all: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    let mut table = "";
    let name = |l: &'_ str| l.len() - l.trim_end_matches(['{', ' ']).len();
    for l in text.lines() {
        if let Some(t) = l.strip_prefix("table ") {
            table = &t[..t.len() - name(t)];
            all.entry(table).or_default();
        } else if let Some(c) = l.trim_start().strip_prefix("chain ") {
            all.entry(table).or_default().insert(&c[..c.len() - name(c)]);
        }
    }
    all
}

/// `text` without the tables `names`.
fn without(text: &str, names: &[&str]) -> String {
    text.split_inclusive("\n}\n").filter(|t| !names.iter().any(|n| t.starts_with(&format!("table {n} ")))).collect()
}

/// The line that an error message is about, from 0.
fn error_line(error: &str) -> Option<usize> {
    error.split_once("stdin:")?.1.split(':').next()?.parse::<usize>().ok()?.checked_sub(1)
}

/// The rule that an error message is about: its line in the text, from 0.
fn culprit(text: &str, error: &str) -> Option<usize> {
    let n = error_line(error)?;
    // Not the beginning or end of a chain.
    let whole = |l: &str| !l.trim().is_empty() && l.matches('{').count() == l.matches('}').count() && !l.contains("type filter") && !l.contains("table ");
    text.lines().nth(n).filter(|l| whole(l)).map(|_| n)
}

/// `old`: what is there now, as far as known. Returns what the kernel has refused.
fn apply(names: &[&str], tables: &str, old: &str) -> io::Result<Option<String>> {
    let both = {
        let (old, new) = (contents(old), contents(tables));
        new.keys().any(|t| old.contains_key(t))
    };
    if both && *GAPS { guarded(names, tables, old) } else { exchange(names, tables, old).map(|r| r.0) }
}

/// See above. Found with 4.1; 3.10 of CentOS 7, 4.9 and later do not need it.
static GAPS: std::sync::LazyLock<bool> = std::sync::LazyLock::new(|| {
    std::fs::read_to_string("/proc/sys/kernel/osrelease").is_ok_and(|r| has_gaps(&r))
});

fn has_gaps(release: &str) -> bool {
    let mut n = release.split(['.', '-']).map(|n| n.parse::<u32>().unwrap_or(0));
    let v = (n.next().unwrap_or(0), n.next().unwrap_or(0));
    v > (3, 10) && v < (4, 9)
}

const GUARD: &str = "_guard";

/// While both tables are there, packets have to pass the new rules in any case.
fn guarded(names: &[&str], tables: &str, old: &str) -> io::Result<Option<String>> {
    let guards: Vec<String> = names.iter().map(|n| format!("{n}{GUARD}")).collect();
    let guards: Vec<&str> = guards.iter().map(|g| g.as_str()).collect();
    let rename = |text: &str, from: &[&str], to: &[&str]| -> String {
        let head = |l: &str| from.iter().zip(to).find(|(f, _)| l.strip_prefix("table ") == Some(&format!("{f} {{"))).map(|(_, t)| format!("table {t} {{"));
        text.lines().flat_map(|l| [head(l).unwrap_or_else(|| l.into()), "\n".into()]).collect()
    };
    let (refused, left) = exchange(&guards, &rename(tables, names, &guards), "")?;
    let done = exchange(names, &rename(&left, &guards, names), old);
    remove_tables(&contents(&left).into_keys().collect::<Vec<_>>());
    done.map(|r| refused.or(r.0))
}

fn remove_tables(names: &[&str]) {
    let text: String = names.iter().map(|t| format!("delete table {t}\n")).collect();
    if let Err(e) = if text.is_empty() { Ok(()) } else { run(&text) } {
        crate::log!("packet filters: {e}");
    }
}

/// Older kernels cannot do all that rules can say. One that they refuse must not take the
/// others along. Returns the reason, and what has been written.
fn exchange(names: &[&str], tables: &str, old: &str) -> io::Result<(Option<String>, String)> {
    let mut left = tables.to_string();
    let mut refused = None;
    let mut there: Option<String> = None;
    let mut way = Way::Unseen;
    if tables.contains("limit rate over ") && !knows_over() {
        let why = "the kernel cannot drop what is over a rate limit (Linux 4.5 can)";
        crate::log!("packet filters: {why}; such limits have no effect");
        refused = Some(why.to_string());
        left = left.lines().filter(|l| !l.contains("limit rate over ")).flat_map(|l| [l, "\n"]).collect();
    }
    for _ in 0..100 {
        let text = replacement(names, &left, there.as_deref().unwrap_or(old), way);
        let Err(e) = run(&text) else { return Ok((refused, left)) };
        let error = e.to_string();
        let Some(n) = culprit(&text, &error) else {
            if error_line(&error).is_none() {
                return Err(e);
            }
            way = match way {
                Way::Unseen => Way::Seen,
                Way::Seen => {
                    crate::log!("packet filters: rules cannot be exchanged ({error}), so the tables are");
                    Way::Anew
                }
                Way::Anew => return Err(e),
            };
            there = Some(in_kernel());
            continue;
        };
        let bad = text.lines().nth(n).unwrap_or("").trim();
        crate::log!("packet filters: the kernel refuses a rule, which has no effect: {bad} ({error})");
        refused.get_or_insert(format!("the kernel refuses a rule: {error}"));
        // Before the tables there are lines for the old ones.
        let before = text.lines().count() - left.lines().count();
        left = left.lines().enumerate().filter(|(i, _)| i + before != n).flat_map(|(_, l)| [l, "\n"]).collect();
    }
    Err(io::Error::other("too many rules that the kernel does not know"))
}

/// Kernels before 4.5 overlook the `over` in a rate limit, and so would drop what is
/// within the limit.
fn knows_over() -> bool {
    static KNOWS: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *KNOWS.get_or_init(|| {
        let table = "table inet frr_probe";
        if run(&format!("{table} {{\n chain c {{\n  limit rate over 1000/second drop\n }}\n}}\n")).is_err() {
            return true; // Then it refuses such rules.
        }
        let back = Command::new("nft").args(["list", "table", "inet", "frr_probe"]).output();
        let _ = run(&format!("delete {table}\n"));
        back.is_ok_and(|o| String::from_utf8_lossy(&o.stdout).contains("limit rate over"))
    })
}

#[derive(Clone, Copy, PartialEq)]
enum Way {
    /// Somebody may have removed the old tables. Declaring them first makes it safe to refer
    /// to them.
    Unseen,
    /// They have just been looked for. Older kernels do not delete what the same
    /// transaction has created.
    Seen,
    /// What is there cannot be changed into the new, such as a chain of another kind.
    Anew,
}

/// All of this is one transaction.
fn replacement(names: &[&str], tables: &str, old: &str, way: Way) -> String {
    let (new, old) = (contents(tables), contents(old));
    let mut text = String::new();
    // Not all kernels know all families, so leave the others alone.
    for t in names.iter().filter(|t| old.contains_key(*t) || way == Way::Unseen && new.contains_key(*t)) {
        if way == Way::Unseen {
            text += &format!("table {t}\n");
        }
        let verb = if new.contains_key(t) && way != Way::Anew { "flush" } else { "delete" };
        text += &format!("{verb} table {t}\n");
    }
    text + tables
}

/// Chains of tables that are still in use, but not of the present filter. They are empty.
#[derive(Default)]
struct Unused(BTreeSet<(String, String)>);

impl Unused {
    /// `new` has replaced `old`.
    fn update(&mut self, old: &str, new: &str) {
        let (old, new) = (contents(old), contents(new));
        self.0.extend(old.iter().flat_map(|(t, c)| c.iter().map(|c| (t.to_string(), c.to_string()))));
        self.0.retain(|(t, c)| new.get(t.as_str()).is_some_and(|n| !n.contains(c.as_str())));
    }
    /// It does no harm if this fails. Then there is another time.
    fn remove(&mut self) {
        let text: String = self.0.iter().map(|(t, c)| format!("delete chain {t} {c}\n")).collect();
        if !text.is_empty() && run(&text).is_ok() {
            self.0.clear();
        }
    }
}

fn run(text: &str) -> io::Result<()> {
    let mut c = Command::new("nft").args(["-f", "-"]).stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::piped()).spawn()
        .map_err(|e| io::Error::new(e.kind(), format!("cannot run nft: {e}")))?;
    let mut err = String::new();
    // A dropped pipe is explained by the error output.
    let _ = c.stdin.take().expect("piped").write_all(text.as_bytes());
    c.stderr.take().expect("piped").read_to_string(&mut err)?;
    if c.wait()?.success() { Ok(()) } else { Err(io::Error::other(err.lines().next().unwrap_or("nft failed").to_string())) }
}

impl Filters {
    pub fn new(names: &'static [&'static str], on_start: super::ThreadStart, done: Option<Done>) -> Filters {
        Filters { names, done, tx: None, thread: None, last: String::new(), asked: 0, settled: Arc::default(), keep: vec![], on_start }
    }

    /// To be called first, if at all. What a previous run has left goes with the next `set`,
    /// but those of `names` stay until `release`, as what they are made from comes from
    /// elsewhere. Returns those of them that are there.
    pub fn keep_old(&mut self, names: &[&'static str]) -> Vec<&'static str> {
        let old = in_kernel();
        let old = contents(&old);
        self.keep = names.iter().copied().filter(|n| old.contains_key(n)).collect();
        if self.names.iter().any(|n| old.contains_key(n)) {
            self.last = "unknown".into();
        }
        self.keep.clone()
    }

    /// The next `set` replaces these.
    pub fn release(&mut self, names: &[&str]) {
        let n = self.keep.len();
        self.keep.retain(|k| !names.contains(k));
        if self.keep.len() != n {
            self.last = "unknown".into();
        }
    }

    /// Replaces the tables of a previous run.
    pub fn start(&mut self, tables: String) {
        self.replace_next();
        self.set(tables);
    }

    /// The next `set` replaces what a previous run has left, in one step. To be used instead of
    /// `start` if it is not known yet by what: there must not be a moment without a filter.
    pub fn replace_next(&mut self) {
        self.keep.clear();
        self.last = "unknown".into();
    }

    /// What was asked for last, for another process, which goes on from there.
    pub fn last(&self) -> &str {
        &self.last
    }
    pub fn adopt(&mut self, last: String) {
        self.last = last;
    }

    /// The kernel does not have yet what was asked for last.
    pub fn pending(&self) -> bool {
        self.settled.load(Ordering::Acquire) != self.asked
    }

    pub fn is_asked(&self) -> bool {
        self.asked != 0
    }

    pub fn active(&self) -> bool {
        !self.last.is_empty()
    }

    pub fn set(&mut self, tables: String) {
        if tables == self.last {
            return;
        }
        self.last = tables.clone();
        if self.tx.is_none() {
            let (tx, rx) = channel::<(u64, String, Vec<&'static str>)>();
            let (start, names, done, settled) = (self.on_start.clone(), self.names, self.done.take(), self.settled.clone());
            let t = std::thread::Builder::new().name("filters".into()).spawn(move || {
                (start.0)();
                let mut old = in_kernel();
                let mut unused = Unused::default();
                // The process before may have ended at such a moment.
                let guards: Vec<String> = names.iter().map(|n| format!("{n}{GUARD}")).filter(|g| contents(&old).contains_key(g.as_str())).collect();
                remove_tables(&guards.iter().map(|g| g.as_str()).collect::<Vec<_>>());
                while let Ok((mut n, mut t, mut kept)) = rx.recv() {
                    while let Ok(newer) = rx.try_recv() {
                        (n, t, kept) = newer;
                    }
                    let names: Vec<&str> = names.iter().copied().filter(|n| !kept.contains(n)).collect();
                    if !kept.is_empty() {
                        t = without(&t, &kept);
                    }
                    let mut error = None;
                    if names.iter().any(|n| t.contains(n) || old.contains(n)) {
                        let mut result = apply(&names, &t, &old);
                        // Somebody else may be at work there.
                        for _ in 0..3 {
                            if !matches!(&result, Err(e) if e.kind() == io::ErrorKind::Other) {
                                break;
                            }
                            std::thread::sleep(std::time::Duration::from_millis(100));
                            result = apply(&names, &t, &old);
                        }
                        match result {
                            Ok(refused) => {
                                unused.update(&old, &t);
                                old = t.clone() + &kept.iter().map(|k| format!("table {k}\n")).collect::<String>();
                                error = refused;
                            }
                            Err(e) => {
                                crate::log!("packet filters: {e}");
                                error = Some(e.to_string());
                            }
                        }
                    }
                    settled.store(n, Ordering::Release);
                    if let Some(f) = &done {
                        f(t, error);
                    }
                    unused.remove();
                }
            });
            match t {
                Ok(t) => (self.tx, self.thread) = (Some(tx), Some(t)),
                Err(e) => return crate::log!("packet filters: {e}"),
            }
        }
        if let Some(tx) = &self.tx {
            self.asked += 1;
            let _ = tx.send((self.asked, tables, self.keep.clone()));
        }
    }

    /// Remove everything and wait until that is done.
    pub fn stop(&mut self) {
        self.keep.clear();
        if !self.last.is_empty() {
            self.set(String::new());
        }
        self.tx = None;
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_rule_at_fault() {
        let t = "table inet t {\n chain c {\n  type filter hook prerouting priority -150;\n  ip saddr 10.0.0.1 drop\n  meta l4proto { 6, 17 } drop\n }\n}\n";
        let at = |n: u32| culprit(t, &format!("/dev/stdin:{n}:3-9: Error: Could not process rule: Operation not supported"));
        assert_eq!([at(1), at(3), at(4), at(5), at(6), at(9)], [None, None, Some(3), Some(4), None, None]);
        assert_eq!(culprit(t, "nft failed"), None);
    }

    #[test]
    fn tables_that_exist() {
        let names = ["inet a", "inet b", "bridge a"];
        let new = "table inet a {\n}\n";
        assert_eq!(replacement(&names, new, "table bridge a {", Way::Unseen), "table inet a\nflush table inet a\ntable bridge a\ndelete table bridge a\ntable inet a {\n}\n");
        assert_eq!(replacement(&names, new, "table inet a\ntable inet b\ntable inet ab\n", Way::Seen), "flush table inet a\ndelete table inet b\ntable inet a {\n}\n");
        assert_eq!(replacement(&names, new, "table inet a\n", Way::Anew), "delete table inet a\ntable inet a {\n}\n");
    }

    #[test]
    fn kernels_with_gaps() {
        for (r, gaps) in [("3.10.0-1160.el7.x86_64", false), ("3.16.0-6-amd64", true), ("4.1.52-040152-generic", true), ("4.4.0-210-generic", true), ("4.9.0-19-amd64", false), ("4.18.0-348.7.1.el8_5.x86_64", false), ("6.8.0", false), ("10.0-rc1", false)] {
            assert_eq!(has_gaps(r), gaps, "{r}");
        }
    }

    #[test]
    fn chains_that_are_left() {
        let old = "table inet a {\n\tchain in {\n\t\ttype filter hook prerouting priority mangle; policy accept;\n\t}\n\tchain x_0 {\n\t}\n}\ntable inet b {\n chain y {\n }\n}\n";
        let new = "table inet a {\n chain in {\n  jump x_1\n }\n chain x_1 {\n }\n}\n";
        assert_eq!(contents(old), BTreeMap::from([("inet a", BTreeSet::from(["in", "x_0"])), ("inet b", BTreeSet::from(["y"]))]));
        let mut u = Unused::default();
        u.update(old, new);
        assert_eq!(u.0, BTreeSet::from([("inet a".into(), "x_0".into())]));
        // Until it is in use again.
        u.update(new, old);
        assert_eq!(u.0, BTreeSet::from([("inet a".into(), "x_1".into())]));
    }

    #[test]
    fn tables_left_out() {
        let [a, b, c] = ["inet a", "bridge a", "inet b"].map(|n| format!("table {n} {{\n chain x {{\n  drop\n }}\n chain in {{\n  jump x\n }}\n}}\n"));
        let all = format!("{a}{b}{c}");
        assert_eq!(without(&all, &[]), all);
        assert_eq!(without(&all, &["bridge a"]), format!("{a}{c}"));
        assert_eq!(without(&all, &["inet a", "inet b", "inet c"]), b);
    }
}
