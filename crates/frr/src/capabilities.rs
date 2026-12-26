//! Commands that the running kernel cannot carry out are hidden: they are not offered,
//! not understood, and not read from files. [`RULES`] says which commands need what.
//!
//! What has to be left out of a configuration is left out as a whole: a section with all
//! that is in it, and an entry of a map if one of its conditions cannot be checked. A
//! statement never gets another meaning, such as that of an enclosing section or of the
//! default VRF. On a kernel that can do everything, nothing here has any effect.

use crate::grammar::Grammar;
use crate::tree;
use module_api::config::Section;
use module_api::kernel::{self, Feature};
use module_api::ConfigLine;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

/// Commands that need a feature.
pub struct Rule {
    /// One of these will do.
    needs: &'static [Feature],
    /// Empty: in any, and operational commands as well.
    sections: &'static [Section],
    /// Keywords from the beginning. `..` stands for any words, `*` for one.
    words: &'static str,
    /// Not for commands that begin like this.
    unless: &'static str,
}

const fn rule(needs: &'static [Feature], sections: &'static [Section], words: &'static str) -> Rule {
    Rule { needs, sections, words, unless: "" }
}

const RULES: &[Rule] = {
    use Feature::{Evpn, EvpnMh, Filters, Mlag, Mpls, Resilient, RulePorts, SegmentsV4, Sources, Srv6, Usid, ViaV6, Vrf, VrfGroups, VrfMulticast, VrfMulticast6};
    use Section::*;
    &[
        // `vrf default` is always there, see `hits`.
        rule(&[Vrf], &[], ".. vrf"),
        rule(&[Vrf], &[], ".. nexthop-vrf"),
        rule(&[Vrf], &[RouteMap], "match source-vrf"),
        rule(&[Vrf], &[Exec, Top], "debug vrf"),

        rule(&[VrfGroups], &[Top], "router ospf .. vrf"),
        rule(&[VrfGroups], &[Top], "router rip vrf"),
        rule(&[VrfGroups], &[Top], "router eigrp .. vrf"),
        rule(&[VrfGroups], &[Exec], "show ip ospf .. vrf"),
        rule(&[VrfGroups], &[Exec], "clear ip ospf .. vrf"),
        rule(&[VrfGroups], &[Exec], "show ip rip .. vrf"),
        rule(&[VrfGroups], &[Exec], "clear ip rip .. vrf"),
        rule(&[VrfGroups], &[Exec], "show ip eigrp .. vrf"),
        rule(&[VrfGroups], &[Exec], "clear ip eigrp .. vrf"),
        rule(&[VrfMulticast], &[Top], "router pim vrf"),
        rule(&[VrfMulticast], &[Section::Vrf], "ip mroute"),
        rule(&[VrfMulticast], &[Section::Vrf], "ip igmp"),
        rule(&[VrfMulticast], &[Exec], "show ip igmp .. vrf"),
        rule(&[VrfMulticast], &[Exec], "show ip mroute .. vrf"),
        rule(&[VrfMulticast], &[Exec], "show ip multicast .. vrf"),
        rule(&[VrfMulticast], &[Exec], "show ip msdp .. vrf"),
        rule(&[VrfMulticast], &[Exec], "show ip pim .. vrf"),
        rule(&[VrfMulticast], &[Exec], "show ip ssmpingd .. vrf"),
        rule(&[VrfMulticast], &[Exec], "clear ip igmp .. vrf"),
        rule(&[VrfMulticast], &[Exec], "clear ip mroute .. vrf"),
        rule(&[VrfMulticast], &[Exec], "clear ip msdp .. vrf"),
        rule(&[VrfMulticast], &[Exec], "clear ip pim .. vrf"),
        rule(&[VrfMulticast6], &[Top], "router pim6 vrf"),
        rule(&[VrfMulticast6], &[Section::Vrf], "ipv6 mld"),
        rule(&[VrfMulticast6], &[Exec], "show ipv6 mld .. vrf"),
        rule(&[VrfMulticast6], &[Exec], "show ipv6 mroute .. vrf"),
        rule(&[VrfMulticast6], &[Exec], "show ipv6 multicast .. vrf"),
        rule(&[VrfMulticast6], &[Exec], "show ipv6 pim .. vrf"),
        rule(&[VrfMulticast6], &[Exec], "clear ipv6 mld .. vrf"),
        rule(&[VrfMulticast6], &[Exec], "clear ipv6 mroute .. vrf"),
        rule(&[VrfMulticast6], &[Exec], "clear ipv6 pim .. vrf"),

        rule(&[Mpls], &[Top, Interface, Ospf, Ospf6, Isis, OpenFabric], "mpls"),
        rule(&[Mpls], &[Exec, Top], "debug mpls"),
        rule(&[Mpls], &[Exec, Top], "debug pathd"),
        rule(&[Mpls], &[Top], "l2vpn"),
        rule(&[Mpls], &[Top], "pseudowire"),
        rule(&[Mpls], &[Top, Section::Vrf], "ip route .. label"),
        rule(&[Mpls], &[Top, Section::Vrf], "ipv6 route .. label"),
        rule(&[Mpls], &[NexthopGroup, PbrMap], ".. label"),
        rule(&[Mpls, Srv6], &[Top], "segment-routing"),
        rule(&[Mpls], &[SegmentRouting], "traffic-eng"),
        Rule { needs: &[Mpls], sections: &[Ospf, Ospf6, Isis, OpenFabric], words: "segment-routing", unless: "segment-routing srv6" },
        rule(&[Mpls], &[Interface, Isis, Ospf], ".. ti-lfa"),
        rule(&[Mpls], &[Bgp], "address-family * labeled-unicast"),
        rule(&[Mpls], &[Bgp], "bgp labeled-unicast"),
        rule(&[Mpls], &[BgpAf], "label vpn"),
        rule(&[Mpls], &[BgpAf], "nexthop vpn"),
        // BGP can still pass VPN routes on; only a VRF's own need labels or segments.
        rule(&[Mpls, Srv6], &[BgpAf], "import vpn"),
        rule(&[Mpls, Srv6], &[BgpAf], "export vpn"),
        rule(&[Mpls, Srv6], &[BgpAf], "rd vpn"),
        rule(&[Mpls, Srv6], &[BgpAf], "rt vpn"),
        rule(&[Mpls, Srv6], &[BgpAf], "route-target vpn"),
        rule(&[Mpls, Srv6], &[BgpAf], "route-map vpn"),
        rule(&[Mpls], &[Exec], ".. mpls"),
        rule(&[Mpls], &[Exec], ".. labeled-unicast"),
        rule(&[Mpls], &[Exec], "show label-table"),
        rule(&[Mpls], &[Exec], "show sr-te"),
        rule(&[Mpls], &[Exec], "show l2vpn"),
        rule(&[Mpls], &[Exec], "show ip ospf .. segment-routing"),
        rule(&[Mpls], &[Exec], "show isis segment-routing node"),

        rule(&[Srv6], &[Top, Section::Vrf], "ip route .. segments"),
        rule(&[Srv6], &[Top, Section::Vrf], "ipv6 route .. segments"),
        rule(&[Srv6], &[SegmentRouting], "srv6"),
        rule(&[Srv6], &[Bgp, Isis, OpenFabric], "segment-routing srv6"),
        rule(&[Srv6], &[Bgp, BgpAf], "sid"),
        rule(&[Srv6], &[BgpAf], "neighbor * encapsulation-srv6"),
        rule(&[Srv6], &[BgpAf], "neighbor * encapsulation-srv6-relax"),
        rule(&[Srv6], &[Exec], ".. srv6"),
        rule(&[Usid], &[Srv6Locator], "behavior usid"),
        rule(&[Usid], &[Srv6Locator], "format usid-f3216"),
        rule(&[Usid], &[Srv6Locator], "format usid-f4816"),
        rule(&[SegmentsV4], &[Srv6Sids], "sid .. uDT4"),
        rule(&[SegmentsV4], &[Srv6Sids], "sid .. uDT46"),
        rule(&[SegmentsV4], &[Bgp], "sid vpn per-vrf"),
        rule(&[SegmentsV4], &[BgpAf], "sid .. dt46"),

        rule(&[Evpn], &[Section::Vrf, BgpAf], "vni"),
        rule(&[Evpn], &[Top], "vni"),
        rule(&[Evpn], &[Top, Interface], "evpn"),
        rule(&[Evpn], &[BgpAf], "advertise-all-vni"),
        rule(&[Evpn], &[BgpAf], "advertise-default-gw"),
        rule(&[Evpn], &[BgpAf], "advertise-svi-ip"),
        rule(&[Evpn], &[BgpAf], "advertise-pip"),
        rule(&[Evpn], &[BgpAf], "dup-addr-detection"),
        rule(&[Evpn], &[BgpAf], "flooding"),
        rule(&[Evpn], &[BgpAf], "mac-vrf"),
        // The more special ones first, for the reason that is given.
        rule(&[EvpnMh], &[Top, Interface], "evpn mh"),
        rule(&[EvpnMh], &[Exec], "show evpn es"),
        rule(&[EvpnMh], &[Exec], "show evpn es-evi"),
        rule(&[EvpnMh], &[Exec], "show evpn l2-nh"),
        rule(&[Evpn], &[Exec], "show evpn"),
        rule(&[Evpn], &[Exec], "clear evpn"),
        rule(&[Evpn], &[Exec], "show bgp l2vpn evpn vni"),
        rule(&[Evpn], &[Exec], "show bgp l2vpn evpn es"),
        rule(&[Evpn], &[Exec], "show bgp l2vpn evpn es-evi"),
        rule(&[Evpn], &[Exec], "show bgp l2vpn evpn es-vrf"),

        rule(&[Mlag], &[Top, Interface], "mlag"),
        rule(&[Mlag], &[Interface], "ip pim active-active"),
        rule(&[Mlag], &[Interface], "ipv6 pim active-active"),
        rule(&[Mlag], &[Exec], "show mlag"),
        rule(&[Mlag], &[Exec], "show debugging mlag"),
        rule(&[Mlag], &[Exec], "clear mlag"),
        rule(&[Mlag], &[Exec, Top], "debug mlag"),

        rule(&[ViaV6], &[Bgp], "neighbor * capability extended-nexthop"),

        rule(&[RulePorts], &[PbrMap], "match ip-protocol"),
        rule(&[RulePorts], &[PbrMap], "match src-port"),
        rule(&[RulePorts], &[PbrMap], "match dst-port"),
        rule(&[Filters], &[PbrMap], "match ecn"),
        rule(&[Filters], &[PbrMap], "set src-ip"),
        rule(&[Filters], &[PbrMap], "set dst-ip"),
        rule(&[Filters], &[PbrMap], "set src-port"),
        rule(&[Filters], &[PbrMap], "set dst-port"),
        rule(&[Filters], &[PbrMap], "set dscp"),
        rule(&[Filters], &[PbrMap], "set ecn"),

        rule(&[Sources], &[Top, Section::Vrf], "ipv6 route .. from"),
        rule(&[Resilient], &[NexthopGroup], "resilient"),
    ]
};

impl Rule {
    /// The rules that hide something on this kernel.
    pub fn active() -> &'static [&'static Rule] {
        static ACTIVE: OnceLock<Vec<&'static Rule>> = OnceLock::new();
        ACTIVE.get_or_init(|| RULES.iter().filter(|r| r.needs.iter().all(|f| kernel::lacks(*f))).collect())
    }
}

/// A word, and whether it is a keyword rather than a name or number.
pub type Word<'a> = (&'a str, bool);

/// `*` is any word, `..` any number of them.
pub fn fits(pattern: &[&str], w: &[Word]) -> bool {
    match pattern {
        [] => true,
        ["..", rest @ ..] => (0..w.len()).any(|i| fits(rest, &w[i..])),
        [p, rest @ ..] => w.first().is_some_and(|(x, key)| (*p == "*" || *key && x == p) && fits(rest, &w[1..])),
    }
}

/// What a command lacks. `typed`: it is complete, not just what could be typed.
pub fn hits(rules: &[&'static Rule], s: Section, w: &[Word], typed: bool) -> Option<Feature> {
    let of = |r: &&&Rule| {
        if !(r.sections.is_empty() || r.sections.contains(&s)) || !r.unless.is_empty() && fits(&r.unless.split(' ').collect::<Vec<_>>(), w) {
            return false;
        }
        let pattern: Vec<&str> = r.words.split(' ').collect();
        if pattern.last() == Some(&"vrf") {
            let there = |i: usize| typed && w.get(i + 1).is_some_and(|n| matches!(n.0, "default" | "all" | "unchanged"));
            return w.iter().enumerate().any(|(i, x)| *x == ("vrf", true) && !there(i) && fits(&pattern, &w[..=i]));
        }
        fits(&pattern, w)
    };
    rules.iter().find(of).map(|r| r.needs[0])
}

/// Whether the last word here hides this and all that could follow. Saves trying what that is.
pub fn stays_hidden(rules: &[&'static Rule], s: Section, w: &[Word]) -> bool {
    let Some((word, true)) = w.last() else { return false };
    rules.iter().any(|r| r.unless.is_empty() && r.words.rsplit(' ').next() == Some(word) && hits(&[*r], s, w, false).is_some())
}

/// The rest of these lines is somebody's text.
const FREE: [&str; 8] = ["description", "remark", "banner", "password", "key-string", "motd", "contact", "location"];

/// Decides about statements of one configuration.
struct Gate<'a> {
    grammar: &'a Grammar,
    rules: &'static [&'static Rule],
    /// Words without which no rule can apply.
    signs: HashSet<&'static str>,
    heads: HashMap<(Section, Arc<str>), Option<Feature>>,
}

impl<'a> Gate<'a> {
    fn new(grammar: &'a Grammar) -> Option<Gate<'a>> {
        let rules = Rule::active();
        let last = |r: &&Rule| r.words.rsplit(' ').next().expect("not empty");
        (!rules.is_empty()).then(|| Gate { grammar, signs: rules.iter().map(last).collect(), rules, heads: HashMap::new() })
    }

    /// What one statement lacks, whatever the sections it is in.
    fn statement(&self, s: Section, line: &str) -> Option<Feature> {
        let line = line.strip_prefix("no ").unwrap_or(line);
        let w: Vec<&str> = line.split_whitespace().collect();
        if !w.iter().any(|w| self.signs.contains(w)) {
            return None;
        }
        // The grammar knows names from keywords. A statement that it does not have is
        // judged by its words.
        self.grammar.lacks(s, &w).unwrap_or_else(|| {
            let end = w.iter().position(|w| FREE.contains(w)).unwrap_or(w.len());
            hits(self.rules, s, &w[..end].iter().map(|w| (*w, true)).collect::<Vec<_>>(), true)
        })
    }

    fn line(&mut self, l: &ConfigLine) -> Option<Feature> {
        let mut outside = Section::Top;
        for (s, head) in l.path.iter() {
            let k = (outside, head.clone());
            let f = match self.heads.get(&k) {
                Some(f) => *f,
                None => {
                    let f = self.statement(outside, head);
                    self.heads.insert(k, f);
                    f
                }
            };
            if f.is_some() {
                return f;
            }
            outside = *s;
        }
        self.statement(outside, &l.line)
    }
}

/// Why this statement does not exist here.
pub fn lacking(g: &Grammar, l: &ConfigLine) -> Option<Feature> {
    Gate::new(g)?.line(l)
}

/// Statements that do not exist here, by their index.
pub fn refused(g: &Grammar, lines: &[ConfigLine]) -> Vec<(usize, String)> {
    let Some(mut gate) = Gate::new(g) else { return vec![] };
    lines.iter().enumerate().filter_map(|(n, l)| Some((n, unknown(&l.line, gate.line(l)?)))).collect()
}

/// Why this operational command does not exist here.
pub fn lacking_command(g: &Grammar, w: &[&str]) -> Option<Feature> {
    Gate::new(g)?.statement(Section::Exec, &w.join(" "))
}

pub fn unknown(line: &str, f: Feature) -> String {
    format!("Unknown command: {line} (this kernel does not support {})", f.title())
}

/// Statements that have been left out, by what they lack.
#[derive(Default, Debug, PartialEq, Eq)]
pub struct Skipped(BTreeMap<Feature, usize>);

impl Skipped {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    pub fn count(&self) -> usize {
        self.0.values().sum()
    }
}

impl std::fmt::Display for Skipped {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        let n = self.count();
        write!(f, "{n} statement{} not read, as this kernel does not support ", if n == 1 { "" } else { "s" })?;
        for (i, (x, n)) in self.0.iter().enumerate() {
            write!(f, "{}{}: {n}", if i > 0 { "; " } else { "" }, x.title())?;
        }
        Ok(())
    }
}

/// Entries of maps, where a condition less would let more through.
fn is_entry(s: Section) -> bool {
    matches!(s, Section::RouteMap | Section::PbrMap)
}

/// Take out what this kernel cannot do. The numbers are those of the lines that stay.
pub fn screen_lines(g: &Grammar, lines: Vec<ConfigLine>) -> (Vec<ConfigLine>, Vec<usize>, Skipped) {
    let mut skipped = Skipped::default();
    let Some(mut gate) = Gate::new(g) else {
        let n = (0..lines.len()).collect();
        return (lines, n, skipped);
    };
    let mut why: Vec<Option<Feature>> = lines.iter().map(|l| gate.line(l)).collect();
    let mut entries: HashMap<Arc<str>, Feature> = HashMap::new();
    for (l, f) in lines.iter().zip(&why) {
        if let ([(s, head)], Some(f)) = (&l.path[..], f) {
            if is_entry(*s) {
                entries.insert(head.clone(), *f);
            }
        }
    }
    if !entries.is_empty() {
        for (l, f) in lines.iter().zip(&mut why) {
            let entry = match &l.path[..] {
                [] => entries.get(l.line.as_str()),
                [(s, head), ..] => entries.get(head).filter(|_| is_entry(*s)),
            };
            *f = f.or(entry.copied());
        }
    }
    let (mut stay, mut at) = (vec![], vec![]);
    for (n, (l, f)) in lines.into_iter().zip(why).enumerate() {
        match f {
            Some(f) => *skipped.0.entry(f).or_default() += 1,
            None => {
                stay.push(l);
                at.push(n);
            }
        }
    }
    (stay, at, skipped)
}

/// Like [`tree::numbered`], without what this kernel cannot do.
pub fn numbered(g: &Grammar, text: &str) -> (Vec<ConfigLine>, Vec<usize>, Skipped) {
    let (lines, at) = tree::numbered(text);
    let (lines, stay, skipped) = screen_lines(g, lines);
    (lines, stay.into_iter().map(|i| at[i]).collect(), skipped)
}

/// A configuration without what this kernel cannot do.
pub fn screened(g: &Grammar, text: &str) -> (tree::Tree, Skipped) {
    if Rule::active().is_empty() {
        return (tree::Tree::parse(text), Skipped::default());
    }
    let (lines, _, skipped) = numbered(g, text);
    let mut t = tree::Tree::default();
    lines.iter().for_each(|l| t.add(l));
    (t, skipped)
}

fn full(file: &Path) -> PathBuf {
    let mut to = file.as_os_str().to_owned();
    to.push(".full");
    to.into()
}

/// All copies that `keep` has made: `.full` and `.full.1` and so on.
fn copies(file: &Path) -> Vec<PathBuf> {
    let first = full(file);
    let (Some(dir), Some(name)) = (first.parent(), first.file_name().and_then(|n| n.to_str())) else { return vec![] };
    let dir = if dir.as_os_str().is_empty() { Path::new(".") } else { dir };
    let mut v: Vec<(u32, PathBuf)> = std::fs::read_dir(dir).into_iter().flatten().flatten().filter_map(|e| {
        let n = match e.file_name().to_str()?.strip_prefix(name)? {
            "" => 0,
            n => n.strip_prefix('.')?.parse().ok()?,
        };
        Some((n, dir.join(e.file_name())))
    }).collect();
    v.sort();
    v.into_iter().map(|c| c.1).collect()
}

/// Which copy has this text?
pub fn kept_at(file: &Path, text: &str) -> Option<PathBuf> {
    copies(file).into_iter().find(|c| std::fs::read(c).is_ok_and(|b| b == text.as_bytes()))
}

/// Give a file another name as well, one that is not taken.
fn also(from: &Path, to: &Path) -> io::Result<()> {
    match std::fs::hard_link(from, to) {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => {
            let r = std::fs::File::open(from).and_then(|mut f| io::copy(&mut f, &mut std::fs::File::create_new(to)?));
            r.map(drop).inspect_err(|e| if e.kind() != io::ErrorKind::AlreadyExists { drop(std::fs::remove_file(to)) })
        }
        r => r,
    }
}

/// Before a file is overwritten: keep it if it has statements that will not be in the new
/// one, only because this kernel cannot do them. Returns what to say. Unlike other copies
/// none of these is ever lost: an earlier one gets a number. The file must not be
/// overwritten if this fails.
pub fn keep(g: &Grammar, file: &Path) -> io::Result<Option<String>> {
    let text = match std::fs::read(file) {
        Ok(b) => String::from_utf8_lossy(&b).into_owned(),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let skipped = numbered(g, &text).2;
    if skipped.is_empty() {
        return Ok(None);
    }
    let say = |to: &Path| format!("{skipped}. They are not in {} any more, but in {}", file.display(), to.display());
    if let Some(at) = kept_at(file, &text) {
        return Ok(Some(say(&at)));
    }
    let to = full(file);
    let name = |end: &str| {
        let mut n = to.as_os_str().to_owned();
        n.push(end);
        PathBuf::from(n)
    };
    let mut said = say(&to);
    match std::fs::read(&to) {
        Ok(old) => {
            let there = copies(file).into_iter().find(|c| *c != to && std::fs::read(c).is_ok_and(|b| b == old));
            let there = match there {
                Some(c) => c,
                None => {
                    let mut n = 1;
                    loop {
                        let c = name(&format!(".{n}"));
                        match also(&to, &c) {
                            Ok(()) => break c,
                            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => n += 1,
                            Err(e) => return Err(e),
                        }
                    }
                }
            };
            said += &format!("; what was there before is in {}", there.display());
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    // At any time there is the old one or the new one.
    let tmp = name(".new");
    let _ = std::fs::remove_file(&tmp);
    also(file, &tmp)?;
    std::fs::rename(&tmp, &to)?;
    Ok(Some(said))
}

/// Are there files with statements that another kernel could not do, and this one can?
pub fn returned(g: &Grammar, file: &Path) -> Vec<String> {
    let mut v = copies(file);
    v.retain(|c| std::fs::read_to_string(c).is_ok_and(|t| numbered(g, &t).2.is_empty()));
    v.iter().map(|to| {
        let to = to.display();
        format!("{to} has statements that an earlier kernel did not support, and this one does: `configuration load merge {to}` brings them back; delete the file if they are not wanted")
    }).collect()
}

/// For `show version`; empty if nothing is missing.
pub fn overview() -> String {
    let m: Vec<&str> = kernel::missing().iter().map(|f| f.title()).collect();
    if m.is_empty() { String::new() } else { format!("This kernel does not support: {}\nCommands that need them are hidden\n", m.join("; ")) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use module_api::Command;

    fn words(s: &str) -> Vec<Word<'_>> {
        s.split(' ').map(|w| (w.trim_start_matches('='), !w.starts_with('='))).collect()
    }

    /// Only what needs it, names apart (here with `=`).
    #[test]
    fn rules() {
        let all: Vec<&'static Rule> = RULES.iter().collect();
        let f = |s, w: &str| hits(&all, s, &words(w), true);
        use Feature::*;
        assert_eq!(f(Section::Top, "router bgp =65000 vrf =RED"), Some(Vrf));
        assert_eq!(f(Section::Top, "router bgp =65000 vrf default"), None);
        assert_eq!(hits(&all, Section::Top, &words("router bgp =65000 vrf"), false), Some(Vrf));
        assert_eq!(f(Section::Top, "route-map =vrf permit =10"), None);
        assert_eq!(f(Section::Exec, "show ip route vrf all"), None);
        assert_eq!(f(Section::Top, "ip route =10.0.0.0/8 =10.0.0.1 label =100"), Some(Mpls));
        assert_eq!(f(Section::Interface, "ip address =10.0.0.1/8 label =x"), None);
        assert_eq!(f(Section::Isis, "segment-routing on"), Some(Mpls));
        assert_eq!(f(Section::Isis, "segment-routing srv6"), Some(Srv6));
        assert_eq!(f(Section::Bgp, "address-family ipv4 labeled-unicast"), Some(Mpls));
        assert_eq!(f(Section::Bgp, "address-family ipv4 vpn"), None);
        assert_eq!(f(Section::Bgp, "address-family l2vpn evpn"), None);
        assert_eq!(f(Section::BgpAf, "vni =100"), Some(Evpn));
        assert_eq!(f(Section::PbrMap, "match dst-port =5"), Some(RulePorts));
        // Labels do without segments, but not the other way around.
        let some: Vec<&'static Rule> = RULES.iter().filter(|r| r.needs.iter().all(|f| *f == Srv6)).collect();
        assert_eq!(hits(&some, Section::Top, &words("segment-routing"), true), None);
    }

    #[test]
    fn nothing_is_hidden_from_a_new_kernel() {
        assert!(kernel::missing().is_empty() && Rule::active().is_empty());
        let mut g = Grammar::default();
        g.add(0, &Command::exec("show ip route [vrf NAME]", "")).unwrap();
        let text = "vrf RED\n vni 5\nexit-vrf\nroute-map M permit 1\n match source-vrf RED\nexit\n";
        let (t, s) = screened(&g, text);
        assert_eq!((t, s.is_empty()), (tree::Tree::parse(text), true));
        assert_eq!(numbered(&g, text).0, tree::numbered(text).0);
        assert_eq!(overview(), "");
    }

    #[test]
    fn vrfs_of_some_commands_only() {
        let rules: Vec<&'static Rule> = RULES.iter().filter(|r| r.needs == [Feature::VrfMulticast]).collect();
        let hit = |s: Section, line: &str, typed: bool| {
            let w: Vec<Word> = line.split(' ').map(|w| (w, w != "RED")).collect();
            hits(&rules, s, &w, typed).is_some()
        };
        for l in ["show ip pim vrf RED neighbor", "show ip pim bsr vrf RED", "show ip mroute vrf RED", "clear ip igmp vrf RED interfaces"] {
            assert!(hit(Section::Exec, l, true), "{l}");
        }
        for l in ["show ip pim neighbor", "show ip pim vrf default neighbor", "show ip route vrf RED", "show ipv6 pim vrf RED neighbor"] {
            assert!(!hit(Section::Exec, l, true), "{l}");
        }
        assert!(hit(Section::Top, "router pim vrf RED", true) && !hit(Section::Top, "router pim", true) && !hit(Section::Top, "router bgp 1 vrf RED", true));
        // Not offered at all.
        assert!(hit(Section::Exec, "show ip pim vrf", false));
    }
}
