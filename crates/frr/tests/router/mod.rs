//! A router: a network namespace with the whole program and its processes.
#![allow(dead_code)] // Not every test needs all of it.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use testnet::{sh, Ns};

pub mod line;

/// The program that is upgraded in the tests of that: this one, or a release, which has to
/// hand over to it and back, in the variable UPGRADE_FROM.
pub fn before() -> String {
    std::env::var("UPGRADE_FROM").unwrap_or_else(|_| env!("CARGO_BIN_EXE_frr").into())
}

pub struct Router {
    pub ns: Ns,
    pub dir: PathBuf,
    pub main: Child,
}

impl Router {
    pub fn start(ns: Ns, conf: &str) -> Router {
        Router::start_with(ns, conf, &[])
    }
    pub fn start_with(ns: Ns, conf: &str, env: &[(&str, &str)]) -> Router {
        let dir = std::env::temp_dir().join(format!("whole-{}", ns.name));
        std::fs::create_dir_all(&dir).unwrap();
        let main = Router::run_with(&ns, &dir, conf, &[], env);
        Router { ns, dir, main }
    }

    /// Stop everything, except for what is in the kernel.
    pub fn stop(&mut self) {
        sh(&format!("kill -TERM {}", self.main.id())).unwrap();
        self.main.wait().unwrap();
    }

    pub fn run(ns: &Ns, dir: &std::path::Path, conf: &str, more: &[&str]) -> Child {
        Router::run_with(ns, dir, conf, more, &[])
    }

    pub fn run_with(ns: &Ns, dir: &std::path::Path, conf: &str, more: &[&str], env: &[(&str, &str)]) -> Child {
        std::fs::write(dir.join("frr.conf"), conf).unwrap();
        // Processes of the last run can still have it.
        let _ = std::fs::remove_file(dir.join("log"));
        let log = std::fs::File::create_new(dir.join("log")).unwrap();
        Command::new("ip")
            .args(["netns", "exec", &ns.name, &before(), "-f"])
            .arg(dir.join("frr.conf"))
            .arg("-R")
            .arg(&dir)
            .arg("-d")
            .arg(dir.join("state"))
            .envs(env.iter().copied())
            .args(more)
            .stdin(Stdio::null())
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .unwrap()
    }

    pub fn show(&self, line: &str) -> String {
        let mut c = Command::new(env!("CARGO_BIN_EXE_vtysh"));
        let o = c
            .arg("-s")
            .arg(self.dir.join("vtysh.sock"))
            .args(["-c", line])
            .output()
            .unwrap();
        String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr)
    }

    pub fn configure(&self, lines: &[&str]) {
        let mut c = Command::new(env!("CARGO_BIN_EXE_vtysh"));
        c.arg("-s").arg(self.dir.join("vtysh.sock")).args(["-c", "configure terminal"]);
        for l in lines {
            c.args(["-c", l]);
        }
        let o = c.output().unwrap();
        assert!(o.status.success(), "{lines:?}: {o:?}");
    }

    /// The processes by the names of their modules.
    pub fn children(&self) -> BTreeMap<String, u32> {
        let list = sh(&format!("pgrep -P {}", self.main.id())).unwrap_or_default();
        let name = |p: u32| Some((std::fs::read_to_string(format!("/proc/{p}/comm")).ok()?.trim().strip_prefix("frr-")?.to_string(), p));
        list.lines().filter_map(|p| name(p.parse().ok()?)).collect()
    }

    /// The process of a module.
    pub fn child(&self, name: &str) -> Option<u32> {
        self.children().remove(name)
    }
}

impl Drop for Router {
    fn drop(&mut self) {
        let _ = sh(&format!("kill -TERM {}", self.main.id()));
        let _ = self.main.wait();
        if std::thread::panicking() {
            eprintln!(
                "---- {}\n{}",
                self.ns.name,
                std::fs::read_to_string(self.dir.join("log")).unwrap_or_default()
            );
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}
