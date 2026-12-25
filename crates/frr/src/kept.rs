//! Statements that FRR writes into its configuration and that change nothing here. They are
//! known, so that a configuration of FRR is accepted as it is, they stay in the
//! configuration, and `frr -C` names them. What would make a difference to packets or routes
//! does not belong here: such a statement is refused where it cannot be carried out.

use crate::grammar::{Grammar, Match};
use crate::tree::Tree;
use module_api::{CmdError, Command, ConfigLine, Section};
use std::sync::{Arc, OnceLock};

enum Keep {
    /// A setting: takes the place of another one that begins with as many of the same words.
    One(usize),
    /// Any number of them.
    Each,
    /// On unless there is a `no`, and only that is kept.
    On,
}

struct Entry {
    keep: Keep,
    /// Why it does nothing. Empty if it is always so here.
    why: &'static str,
    command: Command,
}

const LOG: &str = "Log in detail; no effect here";
const QUEUE: &str = "Queue of FRR; no effect here";
const HARDWARE: &str = "Needs forwarding hardware; no effect here, as in FRR on Linux";
const FORMATS: &str = "Functions of SRv6 SIDs; no effect here";
const WIRE: &str = "Pseudowire; Linux has none";
const TARGET: &str = "Another place for messages; no effect here";

const fn e(keep: Keep, why: &'static str, section: Section, syntax: &'static str, help: &'static str) -> Entry {
    Entry { keep, why, command: Command::config(section, syntax, help) }
}
const fn log(syntax: &'static str) -> Entry {
    e(Keep::Each, "there is no such debugging output", Section::Top, syntax, LOG)
}
const fn queue(n: usize, syntax: &'static str) -> Entry {
    e(Keep::One(n), "there is no such queue", Section::Top, syntax, QUEUE)
}
const fn hardware(n: usize, syntax: &'static str) -> Entry {
    e(Keep::One(n), "it needs forwarding hardware", Section::PbrMap, syntax, HARDWARE)
}
const fn format(keep: Keep, section: Section, syntax: &'static str) -> Entry {
    e(keep, "SIDs are taken from the whole range", section, syntax, FORMATS)
}
const fn wire(keep: Keep, section: Section, syntax: &'static str) -> Entry {
    e(keep, "Linux has no pseudowires", section, syntax, WIRE)
}
const fn target(keep: Keep, section: Section, syntax: &'static str) -> Entry {
    e(keep, "`log file` and `log syslog` say where messages go", section, syntax, TARGET)
}

const KEPT: &[Entry] = {
    use Keep::*;
    use Section::*;
    &[
        queue(2, "zebra work-queue (0-10000)"),
        queue(2, "zebra zapi-packets (1-10000)"),
        queue(3, "zebra dplane limit (0-10000)"),
        queue(4, "zebra kernel netlink batch-tx-buf (1-1048576) (1-1048576)"),
        e(One(2), "it is for the DPDK data plane", Top, "pbr nexthop-resolve", "For the DPDK data plane; no effect here"),
        e(One(3), "memory is given back at once", Top, "memory release rate (0-4294967295)", "Memory allocator of FRR; no effect here"),
        e(One(1), "`exec-timeout` in `line vty` is for telnet; others stay", Top, "exec-timeout (0-4294967295)", "Idle time of vtysh; no effect here"),
        e(Each, "vtysh asks for no password", Top, "username NAME nopassword", "Users of vtysh; no effect here"),
        e(On, "", Top, "log error-category", "Error numbers in messages; there are none here"),
        e(On, "links are always watched", Interface, "link-detect", "Follow the state of the link; always the case"),
        log("debug zebra packet [<send|recv>] [detail]"),
        log("debug zebra <fpm|vxlan|mlag|pseudowires|neigh|srv6>"),
        log("debug zebra mpls [detailed]"),
        log("debug zebra evpn mh <es|mac|neigh|nh>"),
        log("debug zebra dplane [dpdk] [detailed]"),
        log("debug zebra nexthop [detail]"),
        log("debug route-map [detail]"),
        log("debug resolver"),
        log("debug mgmt <backend|datastore|frontend|transaction|client <backend|frontend>>"),
        log("debug northbound [<callbacks [<configuration|state|rpc|notify>]|notifications|events|libyang|client sysrepo>]"),
        log("debug unique-id NAME backtrace"),
        log("debug memstats-at-exit"),
        log("debug <isis|openfabric> <adj-packets|tx-queue|snp-packets|spf-events|sr-events|te-events|lfa|update-packets|route-events|events|packet-dump|lsp-gen|lsp-sched|flooding|bfd|ldp-sync>"),
        log("debug spf-delay-ietf"),
        log("debug ospf [(1-65535)] <event|nssa|te|sr|ti-lfa|ldp-sync|graceful-restart|bfd|client-api|opaque-lsa|quick-neighbor|default-information>"),
        log("debug ospf [(1-65535)] <ism|nsm> [<status|events|timers>]"),
        log("debug ospf [(1-65535)] lsa [<generate|flooding|install|refresh|aggregate>]"),
        log("debug ospf [(1-65535)] zebra [<interface|redistribute>]"),
        log("debug ospf [(1-65535)] packet <hello|dd|ls-request|ls-update|ls-ack|all> [<send|recv>] [detail]"),
        log("debug ospf6 <abr|asbr|bfd|event|flooding|graceful-restart|interface|nssa>"),
        log("debug ospf6 authentication [<tx|rx>]"),
        log("debug ospf6 border-routers [<router-id A.B.C.D|area-id A.B.C.D>]"),
        log("debug ospf6 lsa <all|aggregation>"),
        log("debug ospf6 lsa <unknown|router|network|inter-prefix|inter-router|as-external|nssa|link|intra-prefix|grace> [<originate|examine|flooding>]"),
        // Unlike the rest, this is on in FRR.
        e(On, "", Top, "debug ospf6 message unknown [<send|recv>]", "Log unknown packets; no effect here"),
        log("debug ospf6 message unknown <send-hdr|recv-hdr>"),
        log("debug ospf6 message <hello|dbdesc|lsreq|lsupdate|lsack|all> [<send|recv|send-hdr|recv-hdr>]"),
        log("debug ospf6 neighbor [<state|event>]"),
        log("debug ospf6 route <all|table|intra-area|inter-area|memory>"),
        log("debug ospf6 spf <process|time|database>"),
        log("debug ospf6 zebra [<send|recv>]"),
        hardware(2, "set vlan (1-4094)"),
        hardware(2, "set pcp (0-7)"),
        hardware(2, "set queue-id (1-65535)"),
        hardware(2, "strip vlan [any]"),
        format(Each, Srv6, "formats"),
        format(Each, Srv6Formats, "format NAME"),
        format(One(2), Srv6Format, "explicit start (0-65535)"),
        format(One(2), Srv6Format, "local-id-block start (0-65535)"),
        format(One(2), Srv6Format, "local-id-block explicit start (0-65535) end (0-65535)"),
        format(One(2), Srv6Format, "wide-local-id-block start (0-65535) end (0-65535)"),
        format(One(2), Srv6Format, "wide-local-id-block explicit start (0-65535)"),
        wire(Each, Top, "pseudowire NAME"),
        wire(One(2), Section::Pseudowire, "mpls label local (16-1048575) remote (16-1048575)"),
        wire(One(1), Section::Pseudowire, "neighbor <A.B.C.D|X:X::X:X>"),
        wire(One(1), Section::Pseudowire, "control-word <exclude|include>"),
        target(Each, Top, "log extended NAME"),
        target(One(1), LogTarget, "destination <none|stdout|stderr|journald|syslog [supports-rfc5424]|fd <(0-63)|stdout|stderr|envvar WORD>>"),
        target(One(1), LogTarget, "destination <file|fifo> PATH [<no-create|create [{user WORD|group WORD|mode PERMS}]>] [format <rfc5424|rfc3164|local-syslog|journald>]"),
        target(One(1), LogTarget, "destination unix PATH [format <rfc5424|rfc3164|local-syslog|journald>]"),
        target(One(1), LogTarget, "priority <emergencies|alerts|critical|errors|warnings|notifications|informational|debugging>"),
        target(One(1), LogTarget, "facility NAME"),
        target(One(2), LogTarget, "timestamp precision (0-9)"),
        target(On, LogTarget, "timestamp local-time"),
        target(On, LogTarget, "structured-data <code-location|version|unique-id|error-category|format-args>"),
    ]
};

/// For the command line.
pub fn commands() -> impl Iterator<Item = &'static Command> {
    KEPT.iter().map(|k| &k.command)
}

/// The syntax of these alone.
fn grammar() -> &'static Grammar {
    static G: OnceLock<Grammar> = OnceLock::new();
    G.get_or_init(|| {
        let mut g = Grammar::default();
        // Tests see to it that there is no error.
        KEPT.iter().enumerate().for_each(|(i, k)| drop(g.add(i, &k.command)));
        g
    })
}

/// The statement in full words, and what is known of it.
fn find(l: &ConfigLine) -> Option<(String, &'static Entry)> {
    match grammar().resolve(l.section(), &l.words().1, false) {
        Match::Complete(line, by) => Some((line, &KEPT[*by.first()?])),
        _ => None,
    }
}

/// Is it `what` or something more special?
fn begins(line: &str, what: &str) -> bool {
    line.strip_prefix(what).is_some_and(|r| r.is_empty() || r.starts_with(' '))
}

#[derive(Default)]
pub struct Kept(Vec<ConfigLine>);

impl Kept {
    pub fn configure(&mut self, l: &ConfigLine) -> Result<(), CmdError> {
        let (no, w) = l.words();
        if no {
            let n = self.0.len();
            // With a section goes what is in it.
            if l.section().opens(&w).is_some() {
                let (depth, head) = (l.path.len(), w.join(" "));
                self.0.retain(|k| k.path.get(depth).is_none_or(|p| *p.1 != *head) || k.path[..depth] != l.path[..]);
            }
            let found = find(l);
            if let Some((line, Entry { keep: Keep::On, .. })) = &found {
                self.put(l, format!("no {line}"), usize::MAX);
                return Ok(());
            }
            let what = match (found.as_ref().map(|f| f.0.clone()), grammar().resolve(l.section(), &w, true)) {
                (Some(line), _) | (None, Match::Complete(line, _)) => line,
                _ => w.join(" "),
            };
            // `all` and what it stands for.
            let what = what.strip_suffix(" all").unwrap_or(&what);
            self.0.retain(|k| k.path != l.path || !begins(&k.line, what));
            return if found.is_some() || self.0.len() < n { Ok(()) } else { Err(CmdError::Unknown) };
        }
        let (line, e) = find(l).ok_or(CmdError::Unknown)?;
        match e.keep {
            Keep::On => self.0.retain(|k| k.path != l.path || k.line.strip_prefix("no ") != Some(line.as_str())),
            Keep::Each => self.put(l, line, usize::MAX),
            Keep::One(n) => self.put(l, line, n),
        }
        Ok(())
    }

    /// In the place of one with the same first words.
    fn put(&mut self, l: &ConfigLine, line: String, words: usize) {
        let same = |k: &ConfigLine| k.path == l.path && (k.line == line || words != usize::MAX && k.line.split(' ').take(words).eq(line.split(' ').take(words)));
        let new = ConfigLine { path: Arc::clone(&l.path), line: line.clone() };
        match self.0.iter().position(same) {
            Some(i) => self.0[i] = new,
            None => self.0.push(new),
        }
    }

    pub fn config(&self) -> String {
        if self.0.is_empty() {
            return String::new();
        }
        let mut t = Tree::default();
        self.0.iter().for_each(|l| t.add(l));
        t.render()
    }
}

/// Which of these statements do nothing although FRR would do something, and why.
pub fn without_effect(lines: &[ConfigLine]) -> Vec<(String, &'static str)> {
    let idle = |l: &ConfigLine| {
        let (_, e) = find(l)?;
        // One that says what is so anyway.
        let says = !e.why.is_empty() && matches!(e.keep, Keep::On) == l.words().0;
        // The section says it all.
        let inside = l.path.last().is_some_and(|p| matches!(p.0, Section::Pseudowire | Section::LogTarget | Section::Srv6Formats | Section::Srv6Format));
        (says && !inside).then(|| (l.line.clone(), e.why))
    };
    lines.iter().filter_map(idle).collect()
}

/// Whether this is about something that is on in FRR, and that nobody can turn off here.
pub fn is_always_on(l: &ConfigLine) -> bool {
    find(l).is_some_and(|f| matches!(f.1.keep, Keep::On))
}

/// A remark for whoever tries a configuration out.
pub fn note(lines: &[ConfigLine]) -> String {
    const MANY: usize = 12;
    let l = without_effect(lines);
    if l.is_empty() {
        return String::new();
    }
    let mut s: Vec<String> = l.iter().take(MANY).map(|(l, why)| format!("'{l}' ({why})")).collect();
    if l.len() > MANY {
        s.push(format!("and {} more", l.len() - MANY));
    }
    format!("kept without effect: {}", s.join(", "))
}

#[cfg(test)]
mod tests {
    use super::*;
    use module_api::config::parse;

    fn load(k: &mut Kept, t: &str) -> Vec<bool> {
        parse(t).iter().map(|l| k.configure(l).is_ok()).collect()
    }

    #[test]
    fn syntax() {
        let mut g = Grammar::default();
        for k in commands() {
            g.add(0, k).unwrap();
        }
    }

    /// What FRR 10.7.1 writes comes back unchanged.
    #[test]
    fn as_frr_writes_them() {
        let t = "\
!
debug ospf6 lsa grace flooding
debug ospf6 message hello send-hdr
no debug ospf6 message unknown
debug ospf6 border-routers area-id 0.0.0.1
debug ospf packet all detail
debug ospf 1 packet hello recv detail
debug isis lsp-gen
debug zebra dplane dpdk detailed
debug northbound callbacks configuration
debug unique-id H1W2E-ABCDE backtrace
!
zebra zapi-packets 100
zebra work-queue 20
zebra dplane limit 500
zebra kernel netlink batch-tx-buf 65536 32768
pbr nexthop-resolve
username alice nopassword
exec-timeout 600
!
interface eth0
 no link-detect
exit
!
pseudowire pw0
 mpls label local 100 remote 200
 neighbor 192.0.2.4
 control-word exclude
exit
!
pbr-map PM seq 10
 set queue-id 5
 strip vlan any
exit
!
segment-routing
 srv6
  formats
   format usid-f3216
    local-id-block explicit start 65024 end 65279
    wide-local-id-block start 65520 end 65527
   exit
  exit
 exit
exit
!
";
        let mut k = Kept::default();
        // Others know the sections around them.
        let known = load(&mut k, t);
        assert_eq!(known.iter().filter(|r| !**r).count(), 4, "{known:?}");
        assert_eq!(k.config(), t);
        let l = "log extended T1\n destination file /var/log/x create user frr mode 0640 format rfc5424\n priority warnings\n no timestamp local-time\nexit\nno log error-category\n";
        assert_eq!(load(&mut k, l), [true; 5]);
        assert!(k.config().contains("log extended T1\n destination file /var/log/x create user frr mode 0640 format rfc5424\n priority warnings\n no timestamp local-time\nexit\n"), "{}", k.config());
    }

    #[test]
    fn changes() {
        let mut k = Kept::default();
        load(&mut k, "zebra work-queue 20\nzebra work-queue 30\ndebug ospf6 message hello\ndebug ospf6 message lsack send\ndebug ospf6 event\nno log error-category\nno log error-category\nzebra dplane limit 5");
        assert_eq!(k.0.len(), 6);
        assert_eq!(load(&mut k, "no zebra work-queue\nno debug ospf6 message all\nlog error-category\nno zebra dplane limit 9"), [true; 4]);
        assert_eq!(k.config(), "!\ndebug ospf6 event\n!\nzebra dplane limit 5\n!\n");
        // Without a value, or with the one that is set.
        assert_eq!(load(&mut k, "no zebra dplane limit 5\nno debug ospf6\nno debug ospf6"), [true, true, false]);
        assert_eq!(k.config(), "");
        // For somebody else, or for nobody.
        assert_eq!(load(&mut k, "no log\nno debug\ndebug ospf6 lsa routers\nzebra work-queue\nzebra nexthop kernel enable\nlog file /x"), [false; 6]);
        load(&mut k, "pseudowire a\n neighbor 192.0.2.1\nexit\npseudowire b\ninterface eth0\n no link-detect\nexit\ninterface eth1\n no link-detect");
        assert_eq!(load(&mut k, "no pseudowire a\ninterface eth0\n link-detect\nexit\nno interface eth1"), [true, false, true, true]);
        assert_eq!(k.config(), "!\npseudowire b\nexit\n!\n");
    }

    #[test]
    fn remarks() {
        let n = |t| note(&parse(t));
        assert_eq!(n("log error-category\nno log error-category\nno debug ospf6 message unknown\nhostname a\ninterface eth0\n link-detect"), "");
        assert_eq!(n("zebra work-queue 20\ninterface eth0\n no link-detect"),
            "kept without effect: 'zebra work-queue 20' (there is no such queue), 'no link-detect' (links are always watched)");
        assert_eq!(n("pseudowire a\n neighbor 192.0.2.1"), "kept without effect: 'pseudowire a' (Linux has no pseudowires)");
        assert!(n(&"debug zebra fpm\n".repeat(20)).ends_with("and 8 more"));
    }
}
