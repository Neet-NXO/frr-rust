//! For each kind of process a sum over all that it is made of, so that an upgrade can leave
//! a process alone whose code is the same in the new program: see `src/code.rs`.
//!
//! That is the source of its crate and of all crates of this workspace below it, the
//! versions of all others, and the compiler. Not the version number of the program. A change
//! that has no effect, as of a comment, counts as one: better that than the other way round.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;

/// Modules by the crate that has them.
const MODULES: [(&str, &[&str]); 16] = [
    ("zebra", &["zebra"]),
    ("bfd", &["bfd"]),
    ("frr-bgp", &["bgp"]),
    ("ldp", &["ldp"]),
    ("rip", &["rip", "ripng"]),
    ("ospf", &["ospf", "ospf6"]),
    ("isis", &["isis", "openfabric"]),
    ("vrrp", &["vrrp"]),
    ("mlag", &["mlag"]),
    ("frr-pim", &["pim", "pim6"]),
    ("nhrp", &["nhrp"]),
    ("eigrp", &["eigrp"]),
    ("babel", &["babel"]),
    ("srte", &["srte"]),
    ("northbound", &["northbound"]),
    // The main process, the management and the command line.
    ("frr", &["mgmt"]),
];
/// What else is in every process.
const ALL: [&str; 2] = ["process", "mimalloc"];
/// Directories and files of a crate that are not in the program.
const ASIDE: [&str; 5] = ["tests", "benches", "examples", "target", "README.md"];

/// FNV-1a with 128 bits.
struct Sum(u128);
impl Sum {
    fn add(&mut self, what: impl AsRef<[u8]>) {
        let b = what.as_ref();
        // With the length, so that nothing can move from one to the next.
        for b in (b.len() as u64).to_le_bytes().iter().chain(b) {
            self.0 = (self.0 ^ u128::from(*b)).wrapping_mul(0x0100_0000_0000_0000_0000_013b);
        }
    }
}

/// A package in `Cargo.lock`.
#[derive(Default)]
struct Package {
    name: String,
    version: String,
    checksum: String,
    /// Not one of ours.
    foreign: bool,
    needs: Vec<String>,
}

fn quoted(l: &str) -> String {
    l.split('"').nth(1).unwrap_or("").into()
}

fn packages(lock: &str) -> Vec<Package> {
    let mut v: Vec<Package> = vec![];
    for l in lock.lines() {
        if l == "[[package]]" {
            v.push(Package::default());
        }
        let Some(p) = v.last_mut() else { continue };
        match l.split(' ').next() {
            Some("name") => p.name = quoted(l),
            Some("version") => p.version = quoted(l),
            Some("source") => p.foreign = true,
            Some("checksum") => p.checksum = quoted(l),
            // Of a list, one in a line.
            Some("") if l.contains('"') => p.needs.push(quoted(l)),
            _ => {}
        }
    }
    v
}

/// What a crate of ours needs, other than for its tests: the lock file does not tell these
/// apart.
fn needs(manifest: &str) -> BTreeSet<String> {
    let mut on = false;
    let mut v = BTreeSet::new();
    for l in manifest.lines().map(str::trim) {
        if let Some(s) = l.strip_prefix('[') {
            let s = s.trim_end_matches(']');
            let (head, name) = s.rsplit_once("dependencies.").map_or((s, None), |(h, n)| (h, Some(n)));
            let kind = head.trim_end_matches("dependencies");
            on = (head.ends_with("dependencies") || name.is_some()) && !kind.ends_with("dev-");
            v.extend(name.filter(|_| on).map(str::to_string));
            on &= name.is_none();
        } else if on {
            if let Some((name, value)) = l.split_once('=').filter(|_| !l.starts_with('#')) {
                assert!(!value.contains("package ="), "a dependency with another name: {l}");
                v.insert(name.trim().into());
            }
        }
    }
    v
}

fn files(dir: &Path, all: &mut Vec<PathBuf>) {
    let mut v: Vec<_> = std::fs::read_dir(dir).unwrap().map(|e| e.unwrap()).collect();
    v.sort_by_key(|e| e.file_name());
    for e in v {
        if e.file_type().unwrap().is_dir() { files(&e.path(), all) } else { all.push(e.path()) }
    }
}

/// Of the files of one crate.
fn source(dir: &Path) -> Sum {
    let mut all = vec![];
    for e in std::fs::read_dir(dir).unwrap().map(|e| e.unwrap()) {
        // The version is that of the workspace, so the manifest does not have it.
        match e.path() {
            _ if ASIDE.iter().any(|a| e.file_name() == *a) => {}
            p if p.is_dir() => files(&p, &mut all),
            p => all.push(p),
        }
    }
    all.sort();
    let mut s = Sum(0x6c62_272e_07bb_0142_62b8_2175_6295_c58d);
    for p in all {
        s.add(p.strip_prefix(dir).unwrap().to_str().unwrap());
        s.add(std::fs::read(&p).unwrap());
    }
    s
}

fn main() {
    let here = PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").unwrap());
    let (crates, root) = (here.parent().unwrap(), here.ancestors().nth(2).unwrap());
    let read = |p: PathBuf| {
        println!("cargo:rerun-if-changed={}", p.display());
        std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
    };
    println!("cargo:rerun-if-changed={}", crates.display());
    let lock = packages(&read(root.join("Cargo.lock")));
    let workspace = read(root.join("Cargo.toml"));
    let compiler = Command::new(std::env::var_os("RUSTC").unwrap()).arg("--version").output().unwrap().stdout;
    let options = std::env::var("CARGO_ENCODED_RUSTFLAGS").unwrap_or_default();
    // How it is built is said at the end.
    let profiles = workspace.split_once("[profile.").map_or("", |p| p.1);

    // Of each crate of ours the files, and what it needs, as positions in the list.
    let find = |n: &str| {
        let mut w = n.split(' ');
        let (name, version) = (w.next().unwrap(), w.next());
        let i = lock.iter().position(|p| p.name == name && version.is_none_or(|v| p.version == v));
        i.unwrap_or_else(|| panic!("{n} is not in Cargo.lock"))
    };
    let mut own: BTreeMap<usize, (Sum, Vec<usize>)> = BTreeMap::new();
    for (i, p) in lock.iter().enumerate().filter(|p| !p.1.foreign) {
        let dir = crates.join(&p.name);
        let wanted = needs(&read(dir.join("Cargo.toml")));
        let needs = p.needs.iter().filter(|n| wanted.contains(n.split(' ').next().unwrap())).map(|n| find(n)).collect();
        own.insert(i, (source(&dir), needs));
    }

    let mut out = String::from("&[\n");
    for (name, modules) in MODULES {
        let mut set = BTreeSet::new();
        let mut todo: Vec<usize> = [name].iter().chain(&ALL).map(|n| find(n)).collect();
        while let Some(i) = todo.pop() {
            if set.insert(i) {
                match own.get(&i) {
                    Some((_, needs)) => todo.extend(needs),
                    None => todo.extend(lock[i].needs.iter().map(|n| find(n))),
                }
            }
        }
        let mut s = Sum(0x6c62_272e_07bb_0142_62b8_2175_6295_c58d);
        s.add(&compiler);
        s.add(&options);
        s.add(profiles);
        for i in set {
            let p = &lock[i];
            s.add(&p.name);
            match own.get(&i) {
                Some((sum, _)) => s.add(sum.0.to_le_bytes()),
                None => {
                    s.add(&p.version);
                    s.add(&p.checksum);
                }
            }
        }
        for m in modules {
            out += &format!("    (\"{m}\", \"{:032x}\"),\n", s.0);
        }
    }
    std::fs::write(PathBuf::from(std::env::var_os("OUT_DIR").unwrap()).join("codes.rs"), out + "]\n").unwrap();
}
