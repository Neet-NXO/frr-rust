//! What neighbours get follows from the configuration and the routes, whatever they were
//! before: a process that has gone through changes is compared with a new one.

use super::*;

const PEERS: [u8; 6] = [2, 3, 4, 11, 12, 13];
const NETS: [&str; 5] = ["10.1.0.0/16", "10.1.1.0/24", "10.1.2.0/24", "10.2.0.0/16", "0.0.0.0/0"];

struct Dice(u64);

impl Dice {
    fn roll(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 20) as usize % n
    }
    fn of<'a>(&mut self, v: &[&'a str]) -> &'a str {
        v[self.roll(v.len())]
    }
    fn peer(&mut self) -> u8 {
        PEERS[self.roll(PEERS.len())]
    }
}

/// A random statement.
fn statement(r: &mut Dice) -> String {
    let no = if r.roll(3) == 0 { "no " } else { "" };
    let (map, value, net) = (r.of(&["A", "B", "C"]), r.of(&["1:1", "2:2", "3:3"]), r.of(&NETS));
    let who = if r.roll(5) == 0 { r.of(&["GI", "GE"]).to_string() } else { ip(r.peer()).to_string() };
    let af = |s: String| format!("router bgp 65000\naddress-family ipv4 unicast\n{no}{s}");
    match r.roll(12) {
        0..=2 => {
            let set = r.of(&["community V", "community V additive", "community none", "comm-list L delete", "large-community 1:V", "extcommunity rt V", "local-preference 200", "metric 7"]);
            format!("route-map {map} permit {}\n{no}set {}", r.of(&["10", "20"]), set.replace('V', value))
        }
        3 => format!("route-map {map} permit {}\n{no}{}", r.of(&["10", "20"]), r.of(&["match community L", "match ip address prefix-list P", "on-match next", "call B"])),
        4 => format!("no route-map {map}{}", r.of(&["", " permit 10", " permit 20"])),
        5 => format!("{no}bgp community-list standard L seq {} {} {value}", r.of(&["5", "10"]), r.of(&["permit", "deny"])),
        6 => format!("{no}ip prefix-list P seq {} {} {net}", r.of(&["5", "10"]), r.of(&["permit", "deny"])),
        7 | 8 => af(format!("neighbor {who} route-map {map} {}", r.of(&["in", "out", "out"]))),
        9 => af(format!("neighbor {who} {}", r.of(&["send-community", "send-community extended", "send-community both", "next-hop-self", "soft-reconfiguration inbound", "route-reflector-client", "unsuppress-map A", "default-originate route-map B", "default-originate"]))),
        10 => af(format!("network {net}{}", r.of(&["", " route-map A", " route-map B"]))),
        _ => af(format!("aggregate-address {}{}", r.of(&["10.1.0.0/16", "10.0.0.0/8"]), r.of(&["", " as-set", " summary-only", " route-map C", " as-set route-map A", " suppress-map B"]))),
    }
}

fn head() -> String {
    let mut s = conf(&PEERS, " bgp bestpath compare-routerid\n bgp route-reflector allow-outbound-policy\n neighbor GI peer-group\n neighbor GE peer-group\n");
    for (n, g) in [(3, "GI"), (4, "GI"), (12, "GE"), (13, "GE")] {
        s += &format!(" neighbor 10.0.0.{n} peer-group {g}\n");
    }
    s
}

#[derive(Clone, Debug)]
enum Op {
    Send(u8, &'static str, &'static str),
    Withdraw(u8, &'static str),
    Conf(String),
}

fn walk(seed: u64, steps: usize) -> Vec<Op> {
    let mut r = Dice(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
    let route = |r: &mut Dice| (r.peer(), NETS[r.roll(4)]);
    let attrs = ["", "comm=1:1", "comm=1:1,2:2", "comm=3:3 lcomm=1:1:1", "rt=1:1", "comm=2:2 med=5"];
    (0..steps)
        .map(|_| {
            let (p, net) = route(&mut r);
            match r.roll(6) {
                0 | 1 => Op::Send(p, net, attrs[r.roll(attrs.len())]),
                2 => Op::Withdraw(p, net),
                _ => Op::Conf(statement(&mut r)),
            }
        })
        .collect()
}

/// The first difference, if any, after one of the steps.
fn differs(ops: &[Op], each: bool) -> Option<String> {
    let mut n = Net::new(None, &head());
    PEERS.iter().for_each(|p| n.up(*p));
    let mut sent: BTreeMap<(u8, &str), &str> = BTreeMap::new();
    for (k, o) in ops.iter().enumerate() {
        match o {
            Op::Send(p, net, a) => {
                n.send(*p, net, a);
                sent.insert((*p, net), a);
            }
            Op::Withdraw(p, net) => {
                if sent.remove(&(*p, *net)).is_some() {
                    n.withdraw(*p, net);
                }
            }
            Op::Conf(s) => {
                // Not all of them make sense.
                let _ = n.e.configure(s);
                n.run();
            }
        }
        // Some statements end sessions, others need the routes once more.
        for p in PEERS {
            let s = n.sims.get_mut(&p).unwrap();
            let asked = std::mem::take(&mut s.refresh).iter().any(|x| x.1 == 0);
            if s.closed.is_some() {
                n.sims.remove(&p);
                n.up(p);
            } else if !asked {
                continue;
            }
            for ((_, net), a) in sent.iter().filter(|x| x.0.0 == p) {
                n.send(p, net, a);
            }
        }
        n.e.tick();
        n.run();
        if !each && k + 1 < ops.len() {
            continue;
        }
        let mut m = Net::new(None, &n.e.tree.to_text());
        PEERS.iter().for_each(|p| m.up(*p));
        for ((p, net), a) in &sent {
            m.send(*p, net, a);
        }
        m.e.tick();
        m.run();
        for p in PEERS {
            if n.sims[&p].adj != m.sims[&p].adj {
                return Some(format!("step {k}, neighbour {p}:\n has {:?}\n new {:?}\nroutes: {sent:?}", n.sims[&p].adj, m.sims[&p].adj));
            }
        }
    }
    None
}

#[test]
fn as_a_new_process() {
    let env = |n: &str, d: u64| std::env::var(n).map_or(d, |s| s.parse().unwrap());
    let from = env("ANEW_FROM", 1);
    for seed in from..from + env("ANEW", 20) {
        let mut ops = walk(seed, 40);
        if differs(&ops, true).is_none() {
            continue;
        }
        // Leave out what does not matter.
        let mut k = ops.len();
        while k > 0 {
            k -= 1;
            let mut fewer = ops.clone();
            fewer.remove(k);
            if differs(&fewer, true).is_some() {
                ops = fewer;
                k = k.min(ops.len());
            }
        }
        panic!("seed {seed}: {}\n{ops:#?}", differs(&ops, true).unwrap());
    }
}
