//! What goes on in the network while a test does something else.

use crate::Ns;
use std::collections::BTreeSet;
use std::io::Read;
use std::process::{Child, Command, Stdio};
use std::thread::JoinHandle;
use std::time::Duration;

/// A command that runs inside until it is interrupted, such as `ping` or `ip monitor`.
pub struct Meanwhile {
    child: Child,
    out: Option<JoinHandle<String>>,
}

impl Ns {
    pub fn meanwhile(&self, cmd: &str) -> Meanwhile {
        let mut child = Command::new("ip")
            .args(["netns", "exec", &self.name, "sh", "-c", &format!("exec {cmd}")])
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut o = child.stdout.take().unwrap();
        let out = std::thread::spawn(move || {
            let mut s = String::new();
            let _ = o.read_to_string(&mut s);
            s
        });
        Meanwhile { child, out: Some(out) }
    }
}

impl Meanwhile {
    /// All that it has written.
    pub fn end(mut self) -> String {
        let _ = rustix::process::kill_process(rustix::process::Pid::from_child(&self.child), rustix::process::Signal::INT);
        self.out.take().unwrap().join().unwrap()
    }
}

impl Drop for Meanwhile {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Nobody may notice something, such as [`Host::replace`](crate::Host::replace): all pings are
/// answered, one every 5 ms, and the kernel's routes stay as they are.
pub struct Unnoticed {
    routes: Vec<(String, Meanwhile)>,
    pings: Vec<(String, Meanwhile)>,
}

impl Unnoticed {
    /// `pings`: from where, and the arguments.
    pub fn start(routes: &[&Ns], pings: &[(&Ns, &str)]) -> Unnoticed {
        let u = Unnoticed {
            routes: routes.iter().map(|n| (n.name.clone(), n.meanwhile("ip monitor route"))).collect(),
            pings: pings.iter().map(|(n, a)| (a.to_string(), n.meanwhile(&format!("ping -i 0.005 {a}")))).collect(),
        };
        std::thread::sleep(Duration::from_millis(500));
        u
    }

    /// Returns how many pings there have been.
    #[track_caller]
    pub fn end(self) -> usize {
        std::thread::sleep(Duration::from_millis(500));
        let mut n = 0;
        for (args, p) in self.pings {
            let out = p.end();
            let seqs = out.lines().filter_map(|l| l.split("icmp_seq=").nth(1)?.split(' ').next()?.parse().ok());
            let seqs: BTreeSet<usize> = seqs.collect();
            let last = *seqs.last().unwrap_or_else(|| panic!("ping {args}: no answers"));
            let lost: Vec<usize> = (1..=last).filter(|n| !seqs.contains(n)).collect();
            assert!(lost.is_empty(), "ping {args}: {lost:?} of {last} lost");
            n += last;
        }
        for (name, m) in self.routes {
            // The kernel's own ones, such as those of new link-local addresses, are no matter.
            let out = m.end();
            let out: Vec<&str> = out.lines().filter(|l| !l.contains(" proto kernel ")).collect();
            assert!(out.is_empty(), "routes of {name}:\n{}", out.join("\n"));
        }
        n
    }
}
