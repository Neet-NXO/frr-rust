//! Backup paths next to the ones that FRR's own unit test expects. Needs FRR's
//! source: `FRR_SRC=/path/to/frr cargo test -p isis --test lfa_frr -- --nocapture`.

mod common;

use common::Net;
use isis::conf::{L1, L2};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

#[derive(Clone, Debug, Default)]
struct Node {
    name: String,
    pseudo: bool,
    /// Its number in FRR's list, networks included, from 1.
    place: usize,
    level: u8,
    v4: bool,
    v6: bool,
    sr: bool,
    rid: String,
    srgb: Option<(u32, u32)>,
    nets: Vec<String>,
    /// Neighbour, whether it is a network, metric.
    adjs: Vec<(String, bool, u32)>,
}

/// The initializers in test_topologies.c, line by line.
fn topologies(text: &str) -> BTreeMap<u32, Vec<Node>> {
    let mut out: BTreeMap<u32, Vec<Node>> = BTreeMap::new();
    let (mut depth, mut number) = (0, 0);
    let mut list = "";
    for l in text[text.find("test_topologies[]").unwrap()..].lines().skip(1) {
        let l = l.trim().trim_end_matches(',');
        let (key, value) = l.trim_start_matches('.').split_once(" = ").unwrap_or(("", l));
        let word = value.trim_matches('"');
        let on = value == "true";
        let num = || value.parse::<u32>().unwrap();
        let nodes = out.entry(number).or_default();
        if depth == 3 && key == "hostname" {
            nodes.push(Node { name: word.into(), place: nodes.len() + 1, ..Default::default() });
        }
        let n = nodes.last_mut();
        match (depth, key) {
            (1, "number") => number = num(),
            (3, "pseudonode_id") => n.unwrap().pseudo = true,
            (3, "level") => n.unwrap().level = [("IS_LEVEL_1", L1), ("IS_LEVEL_2", L2), ("IS_LEVEL_1_AND_2", L1 | L2)].iter().find(|x| x.0 == value).unwrap().1,
            (3, "router_id") => n.unwrap().rid = word.into(),
            (3, "networks" | "adjacencies" | "srgb" | "protocols") => list = key,
            (3, "flags") => n.unwrap().sr = true,
            (4, "ipv4") => n.unwrap().v4 = on,
            (4, "ipv6") => n.unwrap().v6 = on,
            (4, "lower_bound") => n.unwrap().srgb = Some((num(), 8000)),
            (4, "range_size") => n.unwrap().srgb.as_mut().unwrap().1 = num(),
            (4, "") if list == "networks" && value.starts_with('"') => n.unwrap().nets.push(word.into()),
            (5, "hostname") => n.unwrap().adjs.push((word.into(), false, 0)),
            (5, "pseudonode_id") => n.unwrap().adjs.last_mut().unwrap().1 = true,
            (5, "metric") => n.unwrap().adjs.last_mut().unwrap().2 = num(),
            _ => {}
        }
        depth += l.matches('{').count();
        depth -= l.matches('}').count().min(depth);
    }
    out.retain(|n, _| *n > 0);
    out
}

struct Lab {
    net: Net,
    nodes: Vec<Node>,
    /// Ends of each link, and whether it is a network.
    wires: Vec<(BTreeSet<usize>, bool)>,
}

fn build(all: &[Node], frr: &dyn Fn(usize) -> (Option<usize>, bool, &'static str)) -> Lab {
    let at = |n: &str, p: bool| all.iter().position(|x| x.name == n && x.pseudo == p).unwrap();
    let mut wires: Vec<(BTreeSet<usize>, bool)> = vec![];
    for (i, n) in all.iter().enumerate() {
        if n.pseudo {
            wires.push((n.adjs.iter().map(|a| at(&a.0, false)).collect(), true));
        } else {
            wires.extend(n.adjs.iter().filter(|a| !a.1).map(|a| at(&a.0, false)).filter(|j| *j > i).map(|j| (BTreeSet::from([i, j]), false)));
        }
    }
    let nodes: Vec<Node> = all.iter().filter(|n| !n.pseudo).cloned().collect();
    let mut net = Net::new();
    for (i, n) in nodes.iter().enumerate() {
        let (peer, lan, how) = frr(i);
        let family = format!("{}{}", if n.v4 { " ip router isis 1\n" } else { "" }, if n.v6 { " ipv6 router isis 1\n" } else { "" });
        let mut c = format!("interface lo\n{family} isis passive\n");
        for (k, (ends, multi)) in wires.iter().enumerate().filter(|w| w.1 .0.contains(&i)) {
            let m = n.adjs.iter().find(|a| if *multi { a.1 } else { !a.1 && ends.contains(&at(&a.0, false)) }).unwrap().2;
            let p2p = if *multi { "" } else { " isis network point-to-point\n" };
            let mine = peer.is_some_and(|p| ends.contains(&p)) && lan == *multi;
            let _ = write!(c, "interface e{k}\n{family} isis hello-interval 1\n isis metric {m}\n{p2p}{}", if mine { how } else { "" });
        }
        let kind = [("", 0), ("level-1", 1), ("level-2", 2), ("level-1-2", 3)][n.level as usize].0;
        let (first, size) = n.srgb.unwrap_or((16000, 8000));
        let _ = write!(
            c,
            "router isis 1\n net 49.0001.0000.0000.{:04x}.00\n is-type {kind}\n metric-style wide\n lsp-gen-interval 1\n spf-interval 1\n topology ipv6-unicast\n \
             segment-routing global-block {first} {}\n{}",
            i + 1,
            first + size - 1,
            if n.sr { " segment-routing on\n" } else { "" }
        );
        for (k, p) in n.nets.iter().enumerate() {
            let _ = writeln!(c, " segment-routing prefix {p} index {}", n.place * 10 + k);
        }
        let x = net.router(&c);
        net.nodes[x].e.set_router_id(Some(n.rid.parse().unwrap()));
        let nets: Vec<&str> = n.nets.iter().map(|s| &s[..]).collect();
        net.iface(i, "lo", &nets);
    }
    for (k, (ends, _)) in wires.iter().enumerate() {
        let addrs: Vec<(usize, String, String)> = ends.iter().map(|i| (*i, format!("e{k}"), format!("10.1.{k}.{}/24", i + 1))).collect();
        let lists: Vec<[&str; 1]> = addrs.iter().map(|a| [&a.2[..]]).collect();
        net.link(&addrs.iter().zip(&lists).map(|(a, l)| (a.0, &a.1[..], &l[..])).collect::<Vec<_>>());
    }
    net.run(60_000);
    Lab { net, nodes, wires }
}

/// Prefix, metric and for each next hop its name and the labels as `6` for the
/// segment of a router and `>5` for that of a link.
type Table = BTreeMap<String, (u32, BTreeSet<(String, String)>)>;

fn text(segs: Vec<String>, first: &str, dest: Option<&str>) -> String {
    let mut s = segs;
    // Whoever gets the packet first needs no label to know that.
    if s.len() > 1 && s[0] == first {
        s.remove(0);
    }
    // One segment to the destination is as good as another.
    if s.last().map(|s| s.trim_start_matches('>')) == dest {
        s.dedup_by(|a, b| a.trim_start_matches('>') == b.trim_start_matches('>'));
    }
    s.join(" ")
}

fn ours(lab: &Lab, root: usize, l: u8, v6: bool) -> Table {
    let e = &lab.net.nodes[root].e;
    let mut out = Table::new();
    for t in e.lv(l).trees.iter().filter(|t| t.v6 == v6) {
        // Networks between routers are not in FRR's test.
        for (p, b) in t.backup.routes.iter().filter(|p| owner(lab, &p.0.to_string()).is_some()) {
            let mut set = BTreeSet::new();
            for w in &b.ways {
                let first = w.nh.sys[5] as usize - 1;
                let mut at = first;
                let mut segs = vec![];
                for x in w.stack(false).iter().flat_map(|s| s.as_slice()) {
                    if *x >= 50000 {
                        at = lab.nodes.iter().position(|n| n.rid.ends_with(&format!(".{}", (x - 50000) / 100))).unwrap();
                        segs.push(format!("ldp-{}", lab.nodes[at].name));
                    } else if (15000..16000).contains(x) {
                        let to = lab.net.nodes[at].e.circuits.values().flat_map(|c| c.adjs.values()).find(|a| a.sids.contains(&Some(*x))).unwrap().sys;
                        at = to[5] as usize - 1;
                        segs.push(format!(">{}", lab.nodes[at].name));
                    } else {
                        at = place(lab, *x);
                        segs.push(lab.nodes[at].name.clone());
                    }
                }
                let dest = owner(lab, &p.to_string());
                set.insert((lab.nodes[first].name.clone(), text(segs, &lab.nodes[first].name, dest)));
            }
            out.insert(p.to_string(), (b.cost, set));
        }
    }
    out
}

fn owner<'a>(lab: &'a Lab, p: &str) -> Option<&'a str> {
    let mut on = lab.nodes.iter().filter(|n| n.nets.iter().any(|x| x == p));
    on.next().filter(|_| on.next().is_none()).map(|n| &n.name[..])
}

/// The router that a label is for: all blocks start at a full thousand.
fn place(lab: &Lab, x: u32) -> usize {
    lab.nodes.iter().position(|n| n.place == x as usize % 1000 / 10).unwrap()
}

/// A routing table of FRR's output.
fn theirs(lab: &Lab, all: &[Node], text_: &str) -> Table {
    let mut out = Table::new();
    let mut last = String::new();
    if !text_.lines().nth(3).is_some_and(|l| l.contains("----")) {
        return out;
    }
    for l in text_.lines().skip(4).take_while(|l| !l.trim().is_empty()) {
        let w: Vec<&str> = l.split_whitespace().collect();
        if w.len() == 5 {
            last = w[0].into();
            out.insert(last.clone(), (w[1].parse().unwrap(), BTreeSet::new()));
        }
        let [.., hop, labels] = w[..] else { continue };
        let mut at = hop.to_string();
        let mut segs = vec![];
        for x in labels.split('/').filter(|x| *x != "implicit-null" && *x != "-").map(|x| x.parse::<u32>().unwrap()) {
            if x >= 50000 {
                at = all[(x as usize - 50000) / 100 - 1].name.clone();
                segs.push(format!("ldp-{at}"));
            } else if x < 1000 {
                // Numbered in the order of the list, IPv4 and IPv6.
                let n = all.iter().find(|n| n.name == at && !n.pseudo).unwrap();
                let speaks = |a: &(String, bool, u32)| {
                    let o = all.iter().find(|x| x.name == a.0 && x.pseudo == a.1).unwrap();
                    [a.1 || n.v4 && o.v4, a.1 || n.v6 && o.v6]
                };
                let list: Vec<&str> = n.adjs.iter().flat_map(|a| speaks(a).map(|s| (s, &a.0[..]))).filter(|a| a.0).map(|a| a.1).collect();
                at = list[x as usize - 16].to_string();
                segs.push(format!(">{at}"));
            } else {
                at = lab.nodes[place(lab, x)].name.clone();
                segs.push(at.clone());
            }
        }
        // FRR has the segment's label after LDP's, which both lead to the prefix.
        if segs.first().is_some_and(|s| s.starts_with("ldp")) {
            segs.truncate(1);
        }
        let dest = owner(lab, &last);
        out.get_mut(&last).unwrap().1.insert((hop.into(), text(segs, hop, dest)));
    }
    out
}

/// Where we differ on purpose, by the number of the topology and the failure.
const OK: [(&str, &str); 5] = [
    // With a network as the primary path FRR asks how far its next router is, not
    // the network itself, and so finds fewer alternates.
    ("2 root rt4 lfa", "of networks"),
    ("14 root rt1 lfa system-id rt1", "of networks"),
    ("2 root rt5 remote-lfa", "of networks: an alternate instead of a tunnel"),
    // Router 5 needs no segment to send packets over its link to 6.
    ("4 root", "one label less"),
    // FRR's packets go to router 3, which sends half of them back to the failure.
    ("7 root rt6 ti-lfa", "around the failure on all paths"),
];

#[test]
fn same_as_frr() {
    let Ok(src) = std::env::var("FRR_SRC") else { return };
    let read = |f: &str| std::fs::read_to_string(format!("{src}/tests/isisd/{f}")).unwrap();
    let all = topologies(&read("test_topologies.c"));
    let expected = read("test_isis_spf.refout");
    let (mut same, mut other) = (0, 0);
    for block in expected.split("test# ").skip(1) {
        let (line, body) = block.split_once('\n').unwrap();
        let w: Vec<&str> = line.split_whitespace().collect();
        let how = match w.get(6) {
            Some(&"lfa") => " isis fast-reroute lfa\n",
            Some(&"remote-lfa") => " isis fast-reroute lfa\n isis fast-reroute remote-lfa tunnel mpls-ldp\n",
            Some(&"ti-lfa") => " isis fast-reroute ti-lfa\n",
            _ => continue,
        };
        let nodes = &all[&w[3].parse().unwrap()];
        let routers: Vec<&Node> = nodes.iter().filter(|n| !n.pseudo).collect();
        let at = |n: &str| routers.iter().position(|x| x.name == n).unwrap();
        let (root, lan) = (at(w[5]), w.contains(&"pseudonode-id"));
        let peer = at(w[8]);
        // The failure of a network that the root itself speaks for.
        let peer = if lan && peer == root { nodes.iter().find(|n| n.pseudo).unwrap().adjs.iter().map(|a| at(&a.0)).find(|x| *x != root).unwrap() } else { peer };
        let lab = build(nodes, &|i| if i == root { (Some(peer), lan, how) } else { (None, false, "") });
        assert!(lab.wires.iter().all(|w| w.0.len() > 1));
        for (l, v6) in [L1, L2].into_iter().flat_map(|l| [(l, false), (l, true)]) {
            let head = format!("IS-IS L{l} IPv{} routing table:", if v6 { 6 } else { 4 });
            // The last one is the table of backups.
            let Some(t) = body.rfind(&head) else { continue };
            let (a, b) = (theirs(&lab, nodes, &body[t..]), ours(&lab, root, l, v6));
            if a == b {
                same += a.len();
                continue;
            }
            for p in a.keys().chain(b.keys()).collect::<BTreeSet<_>>() {
                if a.get(p) == b.get(p) {
                    same += 1;
                } else if let Some((_, why)) = OK.iter().find(|o| line.contains(&format!("topology {}", o.0))) {
                    println!("{line}: {p}: {why}");
                } else {
                    other += 1;
                    println!("{line}: {p}\n  FRR  {:?}\n  ours {:?}", a.get(p), b.get(p));
                }
            }
        }
    }
    println!("{same} the same, {other} different");
    assert!(same > 200 && other == 0);
}
