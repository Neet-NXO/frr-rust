//! The statements that all processes follow: where log messages go.

use crate::logging::{self, Target, Targets};
use module_api::log::Level;

/// Of syslog, by their numbers.
pub const FACILITIES: [&str; 12] = ["kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news", "uucp", "cron", "authpriv", "ftp"];

/// FRR's daemons and the modules here.
pub const DAEMONS: &[(&str, &str)] = &[
    ("zebra", "zebra"), ("mgmtd", "mgmt"), ("staticd", "zebra"), ("pbrd", "zebra"), ("bgpd", "bgp"), ("ripd", "rip"), ("ripngd", "ripng"),
    ("ospfd", "ospf"), ("ospf6d", "ospf6"), ("isisd", "isis"), ("fabricd", "openfabric"), ("nhrpd", "nhrp"), ("ldpd", "ldp"), ("babeld", "babel"),
    ("eigrpd", "eigrp"), ("pimd", "pim"), ("pim6d", "pim6"), ("bfdd", "bfd"), ("vrrpd", "vrrp"), ("pathd", "srte"),
];

/// What FRR's daemon is here.
pub fn module_of(daemon: &str) -> Option<&'static str> {
    DAEMONS.iter().find(|x| x.0 == daemon).map(|x| x.1)
}

/// Apply `log ...` statements in another process.
pub fn set_log(text: &str) -> Result<(), String> {
    let l: Vec<_> = text.lines().map(|l| (false, l.to_string())).collect();
    logging::set(targets(&l)?)
}

pub fn level(w: Option<&&str>) -> Result<Level, String> {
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

/// What `log ...` statements say, each with whether it is in the section `line vty`.
pub fn targets(lines: &[(bool, String)]) -> Result<Targets, String> {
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
                const LOCAL: usize = 16;
                let local = || f.strip_prefix("local")?.parse().ok().filter(|n| *n < 8).map(|n: usize| n + LOCAL);
                t.facility = FACILITIES.iter().position(|n| n == &f).or_else(local).ok_or(format!("unknown facility '{f}'"))? as i32;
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

