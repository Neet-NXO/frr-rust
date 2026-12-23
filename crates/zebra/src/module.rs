//! Zebra as a part of the single `frr` process.

use crate::server::{Handle, Options, Reply, ThreadStart, Zebra};
use crate::cli;
use crate::config::Sections;
use crate::server;
use module_api::*;
use rib_api::{EventSink, Proto, RibClient, RibClosed};
use std::io::Write;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

pub struct ZebraModule {
    /// Keep the routes of a previous process for this long.
    pub graceful: Duration,
    /// Leave the routes in the kernel at exit.
    pub retain: bool,
}

/// After a crash, how long protocols have to announce their routes again.
const RESTART_TIME: Duration = Duration::from_secs(300);

struct Running {
    h: Handle,
    zebra: Mutex<Option<(Zebra, Subscription)>>,
}

struct Rib(Handle);
impl RibService for Rib {
    fn connect(&self, proto: Proto, sink: EventSink) -> Result<Box<dyn RibClient>, RibClosed> {
        self.0.connect(proto, sink)
    }
}

const COMMANDS: &[Command] = {
    use Section::*;
    &[
        Command::exec("show interface [<brief|IFNAME>]", "Interfaces and their addresses"),
        Command::exec("show vrf", "VRFs"),
        Command::exec("show ip route [vrf NAME] [<summary|kernel|connected|static|bgp|ospf|isis|rip|eigrp|babel|A.B.C.D|A.B.C.D/M>]", "IPv4 routing table"),
        Command::exec("show ipv6 route [vrf NAME] [<summary|kernel|connected|static|bgp|ospf6|isis|ripng|babel|X:X::X:X|X:X::X:X/M>]", "IPv6 routing table"),
        Command::exec("show nexthop-group rib", "Next hop groups of the RIB"),
        Command::exec("show zebra", "Size of the RIB"),
        Command::exec("show mpls table", "MPLS forwarding table"),
        Command::exec("show label-table", "Labels in use"),
        Command::exec("resync", "Compare everything with the kernel and repair differences"),
        Command::config(Top, "ip forwarding", "Forward IPv4 packets"),
        Command::config(Top, "ipv6 forwarding", "Forward IPv6 packets"),
        Command::config(Top, "ip nht resolve-via-default", "Let next hops resolve through the default route"),
        Command::config(Top, "ip route A.B.C.D/M <A.B.C.D [IFNAME]|IFNAME|blackhole> [tag (1-4294967295)] [(1-255)] [vrf NAME] [nexthop-vrf NAME]", "Static IPv4 route"),
        Command::config(Top, "ipv6 route X:X::X:X/M <X:X::X:X [IFNAME]|IFNAME|blackhole> [tag (1-4294967295)] [(1-255)] [vrf NAME] [nexthop-vrf NAME]", "Static IPv6 route"),
        Command::config(Vrf, "table <auto|(1-4294967295)>", "Create the VRF, with this routing table"),
        Command::config(Vrf, "ip route A.B.C.D/M <A.B.C.D [IFNAME]|IFNAME|blackhole> [tag (1-4294967295)] [(1-255)] [nexthop-vrf NAME]", "Static IPv4 route"),
        Command::config(Vrf, "ipv6 route X:X::X:X/M <X:X::X:X [IFNAME]|IFNAME|blackhole> [tag (1-4294967295)] [(1-255)] [nexthop-vrf NAME]", "Static IPv6 route"),
        Command::config(Interface, "ip address A.B.C.D/M", "IPv4 address"),
        Command::config(Interface, "ipv6 address X:X::X:X/M", "IPv6 address"),
        Command::config(Interface, "shutdown", "Take the interface down"),
        Command::config(Interface, "mtu (68-65535)", "Maximum packet size"),
        Command::config(Interface, "mac-address MAC", "Hardware address"),
        Command::config(Interface, "description LINE...", "Description"),
        Command::config(Interface, "master IFNAME", "Join a VRF, bridge or bond"),
        Command::config(Interface, "type <dummy|bridge|bond MODE|vlan (1-4094) parent IFNAME|macvlan parent IFNAME|veth peer IFNAME|vxlan (1-16777215) [local ADDRESS] [port (1-65535)]>", "Create the interface"),
    ]
};

impl Module for ZebraModule {
    fn name(&self) -> &'static str {
        "zebra"
    }
    fn commands(&self) -> &'static [Command] {
        COMMANDS
    }
    fn uses_rib(&self) -> bool {
        false
    }
    fn follows_system(&self) -> bool {
        true
    }
    fn start(&self, ctx: Context) -> Result<Arc<dyn Instance>, String> {
        let c = ctx.clone();
        let zebra = Zebra::start(Options {
            config: None,
            graceful: if ctx.restarted() { RESTART_TIME } else { self.graceful },
            retain: self.retain,
            on_thread_start: ThreadStart(Arc::new(move || c.enter())),
        })
        .map_err(|e| e.to_string())?;
        let h = zebra.handle();
        let s = ctx.services().provide::<dyn RibService>(Arc::new(Rib(h.clone())));
        Ok(Arc::new(Running { h, zebra: Mutex::new(Some((zebra, s))) }))
    }
}

/// A complete command for the server, or `None` if the place is not ours.
fn full(l: &ConfigLine) -> Option<String> {
    use Section::*;
    let ours = match l.path.first() {
        None => !matches!(l.words().1[0], "show" | "write" | "resync"),
        Some((s, _)) => matches!(s, Interface | Vrf | NexthopGroup | PbrMap | SegmentRouting),
    };
    let mut s = Sections::default();
    for (_, head) in l.path.iter().filter(|_| ours) {
        s.command(head);
    }
    ours.then(|| s.command(&l.line)).flatten()
}

fn error(e: server::CmdError) -> CmdError {
    match e {
        server::CmdError::Unknown => CmdError::Unknown,
        server::CmdError::Failed(e) => CmdError::Failed(e),
    }
}

impl Instance for Running {
    fn configure(&self, lines: &[ConfigLine]) -> Vec<Result<(), CmdError>> {
        let full: Vec<Option<String>> = lines.iter().map(full).collect();
        let mut results = self.h.configure(full.iter().flatten().cloned().collect()).into_iter();
        full.iter()
            .map(|f| match f.as_ref().and_then(|_| results.next()) {
                None => Err(CmdError::Unknown),
                // With text if the kernel refused, which was logged. It is tried
                // again when something changes.
                Some(Ok(_)) => Ok(()),
                Some(Err(e)) => Err(error(e)),
            })
            .collect()
    }

    fn running_config(&self) -> String {
        self.h.run("show running-config").unwrap_or_default()
    }

    fn command(&self, line: &str, out: &mut dyn Write) -> Result<(), CmdError> {
        let w: Vec<&str> = line.split_whitespace().collect();
        let line = match w[..] {
            ["show", "interface" | "vrf" | "zebra", ..] | ["show", "ip" | "ipv6", "route", ..] | ["resync"] => line,
            ["show", "mpls", "table"] | ["show", "label-table"] => line,
            ["show", "nexthop-group", "rib"] => "show nexthop-group",
            _ => return Err(CmdError::Unknown),
        };
        match self.h.command(line) {
            Reply::Text(Ok(t)) => out.write_all(t.as_bytes())?,
            Reply::Text(Err(e)) => return Err(error(e)),
            Reply::Routes(v) => {
                let mut b = std::io::BufWriter::with_capacity(1 << 16, out);
                cli::write_routes(&mut b, v)?;
                b.flush()?;
            }
        }
        Ok(())
    }

    fn stop(&self, _: Stop) {
        let z = self.zebra.lock().unwrap_or_else(PoisonError::into_inner).take();
        if let Some((zebra, service)) = z {
            drop(service);
            drop(zebra);
        }
    }
}
