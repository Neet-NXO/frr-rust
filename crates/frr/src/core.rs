//! The settings that belong to no protocol: names, logging, access, and the
//! definitions of lists, route maps and keys. Protocols keep copies of these.

use crate::host::lock;
use crate::kept::Kept;
use crate::logging::{self, Target, Targets};
use nix::syslog::Facility;
use filter::Filters;
use module_api::log::Level;
use module_api::*;
use rib_api::Prefix;
use std::io::Write;
use std::sync::{Arc, Mutex};

pub struct Core {
    /// `hostname` names the machine too.
    pub names_machine: bool,
}
pub const NAME: &str = "core";

#[derive(Default)]
struct Running {
    names_machine: bool,
    /// Section (`line vty` or none) and statement.
    lines: Mutex<Vec<(bool, String)>>,
    kept: Mutex<Kept>,
    filters: Mutex<Filters>,
}

const COMMANDS: &[Command] = {
    use Section::*;
    const LEVELS: &str = "Log messages up to this level";
    &[
        Command::exec("show logging", "Where messages go, and the latest ones"),
        Command::exec("show <ip|ipv6> prefix-list [NAME [seq (1-4294967295)]]", "Prefix lists"),
        Command::exec("show <ip|ipv6> prefix-list summary [NAME]", "How long the prefix lists are"),
        Command::exec("show <ip|ipv6> prefix-list detail [NAME]", "Prefix lists, and how long they are"),
        Command::exec("show ip prefix-list NAME A.B.C.D/M [<longer|first-match>]", LOOK),
        Command::exec("show ipv6 prefix-list NAME X:X::X:X/M [<longer|first-match>]", LOOK),
        Command::exec("show <ip|ipv6> access-list [NAME]", "Access lists"),
        Command::exec("show route-map [NAME]", "Route maps"),
        Command::config(Top, "hostname NAME", "Name of this machine, also in the prompt and for neighbours"),
        Command::config(Top, "domainname NAME", "Domain name for neighbours (BGP)"),
        Command::config(Top, "frr version LINE...", "Version that wrote the configuration"),
        Command::config(Top, "frr defaults <traditional|datacenter>", "Set of default settings"),
        Command::config(Top, "log stdout [<emergencies|alerts|critical|errors|warnings|notifications|informational|debugging>]", LEVELS),
        Command::config(Top, "log syslog [<emergencies|alerts|critical|errors|warnings|notifications|informational|debugging>]", LEVELS),
        Command::config(Top, "log file FILE [<emergencies|alerts|critical|errors|warnings|notifications|informational|debugging>]", LEVELS),
        Command::config(Top, "log daemon DAEMON file FILE [<emergencies|alerts|critical|errors|warnings|notifications|informational|debugging>]", "File for the messages of one protocol, by the name of FRR's daemon"),
        Command::config(Top, "log filtered-file FILE [<emergencies|alerts|critical|errors|warnings|notifications|informational|debugging>]", "File for messages that contain one of the texts of `log filter-text`"),
        Command::config(Top, "log filter-text LINE...", "Text of messages for the filtered file; can be repeated"),
        Command::config(Top, "log immediate-mode", "Write each message at once (always the case)"),
        Command::config(Top, "log record-severity", "Write the level of each message"),
        Command::config(Top, "log facility <kern|user|mail|daemon|auth|syslog|lpr|news|uucp|local0|local1|local2|local3|local4|local5|local6|local7>", "Facility for syslog"),
        Command::config(Top, "log record-priority", "Write the level of each message"),
        Command::config(Top, "log timestamp precision (0-6)", "Digits after the second"),
        Command::config(Top, "agentx [SOCKET]", "Show the protocols to SNMP, through the agent at a socket (default /var/agentx/master) or at tcp:ADDRESS:PORT"),
        Command::config(Top, "log commands", "Log all commands"),
        Command::config(Top, "log unique-id", "Write a number that tells which message it is, whatever is filled in"),
        Command::config(Top, "log monitor [<emergencies|alerts|critical|errors|warnings|notifications|informational|debugging>]", "Messages for users with `terminal monitor`, up to this level (debugging)"),
        Command::config(Top, "service integrated-vtysh-config", "One configuration file (always the case)"),
        Command::config(Top, "service password-encryption", "Do not keep passwords of the command line readable"),
        Command::config(Top, "service advanced-vty", "Telnet users may do everything at once, unless there is an `enable password`"),
        Command::config(Top, "service terminal-length (0-512)", "Lines of the screens of telnet users, 0 for no pauses"),
        Command::config(Top, "banner motd line LINE...", "Text shown to telnet users"),
        Command::config(Top, "banner motd file FILE", "Text shown to telnet users"),
        Command::config(Top, "banner motd default", "Text shown to telnet users"),
        Command::config(Top, "password [8] WORD", "Password for telnet; 8: it is encrypted already"),
        Command::config(Top, "enable password [8] WORD", "Password for `enable` over telnet; 8: it is encrypted already"),
        Command::config(LineVty, "exec-timeout (0-35791) [(0-2147483)]", "Minutes and seconds after which idle telnet users are disconnected, 0 for never"),
        Command::config(LineVty, "login", "Telnet users need the password (default)"),
        Command::config(LineVty, "access-class NAME", "Access list for the addresses of telnet users"),
        Command::config(LineVty, "ipv6 access-class NAME", "Access list for the IPv6 addresses of telnet users"),
    ]
};
const LOOK: &str = "Rules for exactly this prefix, or for those in it, or the first one that it fits";

/// FRR's daemons and the modules here.
pub const DAEMONS: &[(&str, &str)] = &[
    ("zebra", "zebra"), ("mgmtd", "mgmt"), ("staticd", "zebra"), ("pbrd", "zebra"), ("bgpd", "bgp"), ("ripd", "rip"), ("ripngd", "ripng"),
    ("ospfd", "ospf"), ("ospf6d", "ospf6"), ("isisd", "isis"), ("fabricd", "openfabric"), ("nhrpd", "nhrp"), ("ldpd", "ldp"), ("babeld", "babel"),
    ("eigrpd", "eigrp"), ("pimd", "pim"), ("pim6d", "pim6"), ("bfdd", "bfd"), ("vrrpd", "vrrp"), ("pathd", "srte"),
];

/// `log monitor`
pub fn monitor_level(conf: &str) -> Level {
    conf.lines().find_map(|l| l.strip_prefix("log monitor")).and_then(|l| level(l.split_whitespace().next().as_ref()).ok()).unwrap_or(Level::Debug)
}

/// What FRR's daemon is here.
pub fn module_of(daemon: &str) -> Option<&'static str> {
    DAEMONS.iter().find(|x| x.0 == daemon).map(|x| x.1)
}

/// Apply `log ...` statements in another process.
pub fn set_log(text: &str) -> Result<(), String> {
    let l: Vec<_> = text.lines().map(|l| (false, l.to_string())).collect();
    logging::set(targets(&l)?)
}

/// The SNMP agent that a statement names.
pub fn agent(l: &str) -> Option<&str> {
    match l.strip_prefix("agentx")? {
        "" => Some(crate::agentx::SOCKET),
        a => a.strip_prefix(' '),
    }
}

impl Module for Core {
    fn uses_rib(&self) -> bool {
        false
    }
    fn name(&self) -> &'static str {
        NAME
    }
    fn commands(&self) -> &'static [Command] {
        COMMANDS
    }
    fn start(&self, _: Context) -> Result<Arc<dyn Instance>, String> {
        Ok(Arc::new(Running { names_machine: self.names_machine, ..Default::default() }))
    }
}

/// How many words identify a setting; `None` if it is not ours.
fn key(vty: bool, w: &[&str]) -> Option<usize> {
    Some(match w {
        ["exec-timeout", ..] | ["login"] | ["access-class", ..] if vty => 1,
        ["ipv6", "access-class", ..] if vty => 2,
        _ if vty => return None,
        ["hostname" | "domainname" | "password" | "agentx", ..] => 1,
        ["frr", "version" | "defaults", ..] | ["enable", "password", ..] => 2,
        ["service", ..] | ["banner", "motd", ..] => 2,
        ["log", "timestamp", "precision", ..] => 3,
        ["log", "stdout" | "syslog" | "file" | "facility" | "record-priority" | "record-severity" | "immediate-mode" | "filtered-file" | "commands" | "unique-id" | "monitor", ..] => 2,
        ["log", "daemon", _, "file", ..] => 4,
        ["log", "filter-text", _, ..] => w.len(),
        ["line", "vty"] | ["allow-reserved-ranges"] => w.len(),
        _ => return None,
    })
}

fn level(w: Option<&&str>) -> Result<Level, String> {
    Ok(match w {
        None => Level::Debug,
        Some(l) => match *l {
            "emergencies" | "alerts" | "critical" | "errors" => Level::Error,
            "warnings" => Level::Warn,
            "notifications" | "informational" => Level::Info,
            "debugging" => Level::Debug,
            l => return Err(format!("unknown level '{l}'")),
        },
    })
}

fn targets(lines: &[(bool, String)]) -> Result<Targets, String> {
    let mut t = Targets::default();
    let mut any = false;
    for (_, l) in lines {
        let w: Vec<&str> = l.split(' ').collect();
        match w[..] {
            ["log", "stdout", ..] => {
                t.stdout = Some(level(w.get(2))?);
                any = true;
                continue;
            }
            ["log", "syslog", ..] => t.syslog = Some(level(w.get(2))?),
            ["log", "file", p, ..] => t.files.push(Target { path: p.into(), level: level(w.get(3))?, module: None, filtered: false }),
            ["log", "filtered-file", p, ..] => t.files.push(Target { path: p.into(), level: level(w.get(3))?, module: None, filtered: true }),
            ["log", "daemon", d, "file", p, ..] => {
                let module = DAEMONS.iter().find(|x| x.0 == d).ok_or(format!("there is no daemon {d}"))?.1;
                t.files.push(Target { path: p.into(), level: level(w.get(5))?, module: Some(module.into()), filtered: false });
            }
            ["log", "filter-text", ..] => t.filters.push(l.split_once("filter-text ").map_or("", |x| x.1).into()),
            ["log", "record-priority" | "record-severity"] => t.priority = true,
            ["log", "unique-id"] => t.unique_id = true,
            ["log", "timestamp", "precision", n] => t.precision = n.parse().ok().filter(|n| *n <= 6).ok_or("precision is 0 to 6")?,
            ["log", "facility", f] => {
                t.facility = match f {
                    "kern" => Facility::LOG_KERN,
                    "user" => Facility::LOG_USER,
                    "daemon" => Facility::LOG_DAEMON,
                    "auth" => Facility::LOG_AUTH,
                    "syslog" => Facility::LOG_SYSLOG,
                    "mail" => Facility::LOG_MAIL,
                    "lpr" => Facility::LOG_LPR,
                    "news" => Facility::LOG_NEWS,
                    "uucp" => Facility::LOG_UUCP,
                    _ => {
                        use Facility::*;
                        let local = [LOG_LOCAL0, LOG_LOCAL1, LOG_LOCAL2, LOG_LOCAL3, LOG_LOCAL4, LOG_LOCAL5, LOG_LOCAL6, LOG_LOCAL7];
                        let n: Option<usize> = f.strip_prefix("local").and_then(|n| n.parse().ok());
                        *n.and_then(|n| local.get(n)).ok_or(format!("unknown facility '{f}'"))?
                    }
                }
            }
            _ => {}
        }
    }
    // Without `log stdout`, only if there is no other place to look.
    if !any && (t.syslog.is_some() || !t.files.is_empty()) {
        t.stdout = None;
    }
    Ok(t)
}

impl Running {
    fn one(lines: &mut Vec<(bool, String)>, l: &ConfigLine) -> Result<(), CmdError> {
        let vty = match l.section() {
            Section::Top => false,
            Section::LineVty => true,
            _ => return Err(CmdError::Unknown),
        };
        let (no, w) = l.words();
        let n = key(vty, &w).ok_or(CmdError::Unknown)?;
        let same = |o: &(bool, String)| {
            let o_w: Vec<&str> = o.1.trim_start_matches("no ").split(' ').collect();
            o.0 == vty && o_w.len() >= n && w.len() >= n && o_w[..n] == w[..n]
        };
        if w.len() < n || (!no && w.len() == 1 && w[0] != "login" && w[0] != "agentx" && w[0] != "allow-reserved-ranges") {
            return Err("Command incomplete".into());
        }
        if let (false, ["hostname", n]) = (no, &w[..]) {
            if !crate::hostname::valid(n) {
                return Err("a host name has letters, digits, '-', '_' and '.', and at most 64 of them".into());
            }
        }
        if let ["log", "monitor", l @ ..] = &w[..] {
            level(l.first())?;
        }
        let at = lines.iter().position(same);
        // Only this one means something when negated.
        let keep = !no || (vty && w[0] == "login");
        match (at, keep) {
            (Some(i), true) => lines[i].1 = l.line.clone(),
            (None, true) => lines.push((vty, l.line.clone())),
            (Some(_), false) => lines.retain(|o| !same(o) && !(w[0] == "line" && o.0)),
            (None, false) => {}
        }
        Ok(())
    }
}

impl Instance for Running {
    fn configure(&self, new: &[ConfigLine]) -> Vec<Result<(), CmdError>> {
        let mut g = lock(&self.lines);
        let (mut filters, mut kept) = (lock(&self.filters), lock(&self.kept));
        let before = targets(&g).unwrap_or_default();
        let name = |g: &[(bool, String)]| g.iter().find_map(|l| l.1.strip_prefix("hostname ").map(String::from));
        let old = name(&g);
        let r = new
            .iter()
            .map(|l| {
                let mut v = g.clone();
                match Running::one(&mut v, l) {
                    Err(CmdError::Unknown) => {
                        let r = kept.configure(l);
                        if r.is_ok() {
                            crate::kept::without_effect(std::slice::from_ref(l)).iter().for_each(|(l, why)| info!("'{l}' has no effect: {why}"));
                        }
                        return match filters.configure(l) {
                            Err(CmdError::Unknown) => r,
                            r => r,
                        };
                    }
                    r => r?,
                }
                let t = targets(&v)?;
                // Open the file now, to answer for it.
                if t.files != before.files && t.files != targets(&g).unwrap_or_default().files {
                    logging::set(t)?;
                }
                *g = v;
                Ok(())
            })
            .collect();
        // Without the statement it keeps the name that it has.
        if let Some(n) = name(&g).filter(|n| self.names_machine && old.as_ref() != Some(n)) {
            crate::hostname::set(&n);
        }
        if g.iter().any(|l| l.1 == "service password-encryption") {
            for l in g.iter_mut().filter(|l| !l.0) {
                l.1 = crate::password::encrypted(&l.1);
            }
        }
        if let Ok(t) = targets(&g) {
            if t != before {
                if let Err(e) = logging::set(t) {
                    warn!("{e}");
                }
            }
        }
        r
    }

    fn running_config(&self) -> String {
        let g = lock(&self.lines);
        let mut s: String = g.iter().filter(|l| !l.0 && l.1 != "line vty").map(|l| format!("{}\n", l.1)).collect();
        if g.iter().any(|l| l.1 == "line vty") {
            s.push_str("line vty\n");
            s.extend(g.iter().filter(|l| l.0).map(|l| format!(" {}\n", l.1)));
            s.push_str("exit\n");
        }
        s + &lock(&self.kept).config() + &lock(&self.filters).config()
    }

    fn command(&self, line: &str, out: &mut dyn Write) -> Result<(), CmdError> {
        let w: Vec<&str> = line.split(' ').collect();
        let mut f = lock(&self.filters).clone();
        let shown = |v6: bool, n: &String, f: &&str, want: Option<&&str>| v6 == (*f == "ipv6") && want.is_none_or(|w| w == n);
        match &w[..] {
            ["show", "logging"] => {}
            ["show", family @ ("ip" | "ipv6"), "prefix-list", how @ ("summary" | "detail"), name @ ..] if name.len() < 2 => {
                for ((v6, n), l) in f.prefix_lists.iter().filter(|(k, _)| shown(k.0, &k.1, family, name.first())) {
                    writeln!(out, "{family} prefix-list {n}: {} entries", l.rules().count())?;
                    if *how == "detail" {
                        let one = Filters { prefix_lists: [((*v6, n.clone()), l.clone())].into(), ..Filters::default() };
                        one.config().lines().try_for_each(|l| writeln!(out, "  {}", l.splitn(4, ' ').last().unwrap_or(l)))?;
                    }
                }
                return Ok(());
            }
            ["show", family @ ("ip" | "ipv6"), "prefix-list", name, which @ ..] if !which.is_empty() => {
                f = Filters { prefix_lists: f.prefix_lists.into_iter().filter(|(k, _)| shown(k.0, &k.1, family, Some(name))).collect(), ..Filters::default() };
                let text = f.config();
                // `ip prefix-list NAME seq N permit PREFIX`
                let entries = text.lines().filter_map(|l| Some((l, l.split(' ').nth(4)?, l.split(' ').nth(6)?.parse::<Prefix>().ok())));
                let found: Vec<&str> = match which {
                    ["seq", n] => entries.filter(|e| e.1 == *n).map(|e| e.0).collect(),
                    [p, how @ ..] => {
                        let p: Prefix = p.parse().map_err(|_| "not a prefix")?;
                        let within = |a: Prefix, b: Prefix| a.len() <= b.len() && a.contains(b.addr());
                        match how {
                            [] => entries.filter(|e| e.2 == Some(p)).map(|e| e.0).collect(),
                            ["longer"] => entries.filter(|e| e.2.is_some_and(|e| within(p, e))).map(|e| e.0).collect(),
                            _ => entries.filter(|e| e.2.is_none_or(|e| within(e, p))).map(|e| e.0).take(1).collect(),
                        }
                    }
                    [] => vec![],
                };
                return Ok(found.iter().try_for_each(|l| writeln!(out, "{l}"))?);
            }
            ["show", family @ ("ip" | "ipv6"), kind @ ("prefix-list" | "access-list"), name @ ..] if name.len() < 2 => {
                f = Filters {
                    prefix_lists: f.prefix_lists.into_iter().filter(|(k, _)| *kind == "prefix-list" && shown(k.0, &k.1, family, name.first())).collect(),
                    access_lists: f.access_lists.into_iter().filter(|(k, _)| *kind == "access-list" && shown(k.0, &k.1, family, name.first())).collect(),
                    ..Filters::default()
                };
                return Ok(out.write_all(f.config().as_bytes())?);
            }
            ["show", "route-map", name @ ..] if name.len() < 2 => {
                f.route_maps.retain(|k, _| name.first().is_none_or(|n| n == k));
                let f = Filters { route_maps: f.route_maps, ..Filters::default() };
                return Ok(out.write_all(f.config().as_bytes())?);
            }
            _ => return Err(CmdError::Unknown),
        }
        let t = targets(&lock(&self.lines))?;
        writeln!(out, "stdout: {}", t.stdout.map_or("off".into(), |l| l.to_string()))?;
        writeln!(out, "syslog: {}", t.syslog.map_or("off".into(), |l| l.to_string()))?;
        if t.files.is_empty() {
            writeln!(out, "file: off")?;
        }
        for f in &t.files {
            let only = f.module.as_ref().map_or(String::new(), |m| format!(", only {m}")) + if f.filtered { ", filtered" } else { "" };
            writeln!(out, "file: {} {}{only}", f.path.display(), f.level)?;
        }
        for x in &t.filters {
            writeln!(out, "filter: {x}")?;
        }
        writeln!(out)?;
        for l in logging::all() {
            writeln!(out, "{l}")?;
        }
        Ok(())
    }

    fn stop(&self, _: Stop) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings() {
        let r = Running::default();
        let c = |t: &str| r.configure(&module_api::config::parse(t));
        assert!(c("hostname a\nhostname b\nlog file /nonexistent/x\nline vty\n exec-timeout 0 0\n no login\nexit\nrouter bgp 1")
            .iter().map(|r| r.is_ok()).eq([true, true, false, true, true, true, false]));
        assert_eq!(r.running_config(), "hostname b\nline vty\n exec-timeout 0 0\n no login\nexit\n");
        assert_eq!(c("no hostname\nno line vty\nhostname"), [Ok(()), Ok(()), Err("Command incomplete".into())]);
        assert_eq!(r.running_config(), "");
        assert_eq!(c("ip prefix-list P permit any\nroute-map M permit 1\n set tag 5\n set community 1:1")[3], Err(CmdError::Unknown));
        assert_eq!(r.running_config(), "ip prefix-list P seq 5 permit any\nroute-map M permit 1\n set tag 5\nexit\n");
        let show = |l| {
            let mut o = vec![];
            r.command(l, &mut o).map(|_| String::from_utf8(o).unwrap())
        };
        assert_eq!(show("show ip prefix-list P").unwrap(), "ip prefix-list P seq 5 permit any\n");
        assert_eq!(show("show ipv6 prefix-list").unwrap(), "");
        assert_eq!(show("show route-map M").unwrap(), "route-map M permit 1\n set tag 5\nexit\n");
        assert!(c("log monitor\nlog monitor errors\nno log unique-id\nno log monitor").iter().all(|r| r.is_ok()));
        assert!(matches!(c("log monitor loud")[0], Err(CmdError::Failed(_))));
        assert!(!r.running_config().contains("log "));
        assert!(c("log unique-id")[0].is_ok() && r.running_config().starts_with("log unique-id\n"));
        assert!(targets(&[(false, "log unique-id".into())]).unwrap().unique_id);
        c("no log unique-id");
        assert_eq!(c("log syslog warnings\nlog stdout loud")[1], Err("unknown level 'loud'".into()));
    }

    #[test]
    fn log_files() {
        let l = |t: &str| t.lines().map(|l| (false, l.to_string())).collect::<Vec<_>>();
        let t = targets(&l("log file /a\nlog daemon bgpd file /b warnings\nlog filtered-file /c\nlog filter-text one two\nlog filter-text x")).unwrap();
        let files: Vec<_> = t.files.iter().map(|f| (f.path.to_str().unwrap(), f.level, f.module.as_deref(), f.filtered)).collect();
        assert_eq!(files, [("/a", Level::Debug, None, false), ("/b", Level::Warn, Some("bgp"), false), ("/c", Level::Debug, None, true)]);
        assert_eq!((t.filters, t.stdout), (vec!["one two".to_string(), "x".into()], None));
        assert!(targets(&l("log daemon nobody file /b")).is_err());
        // Each daemon has a statement of its own.
        let r = Running::default();
        let c = module_api::config::parse("log daemon bgpd file /dev/null\nlog daemon zebra file /dev/null\nlog daemon bgpd file /dev/null debugging\nlog filter-text a b\nlog filter-text c\nno log filter-text a b");
        assert!(r.configure(&c).iter().all(|r| r.is_ok()));
        assert_eq!(r.running_config(), "log daemon bgpd file /dev/null debugging\nlog daemon zebra file /dev/null\nlog filter-text c\n");
    }
}
