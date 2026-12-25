//! What the RIB says about where addresses are, with longest prefix match.

use rib_api::Prefix;
use std::collections::HashMap;
use std::net::IpAddr;

/// Gateway and interface (0: not known).
pub type Route = (Option<IpAddr>, u32);

pub struct Routes {
    map: HashMap<Prefix, Route>,
    /// How many prefixes there are of each length, so that lookups only try those.
    lengths: [[u32; 129]; 2],
}

impl Default for Routes {
    fn default() -> Routes {
        Routes { map: HashMap::new(), lengths: [[0; 129]; 2] }
    }
}

impl Routes {
    pub fn set(&mut self, p: Prefix, r: Option<Route>) {
        let n = &mut self.lengths[p.is_ipv6() as usize][p.len() as usize];
        match r {
            Some(r) => *n += self.map.insert(p, r).is_none() as u32,
            None => *n -= self.map.remove(&p).is_some() as u32,
        }
    }
    pub fn get(&self, p: &Prefix) -> Option<Route> {
        self.map.get(p).copied()
    }
    #[cfg(test)]
    pub fn iter(&self) -> impl Iterator<Item = (&Prefix, &Route)> {
        self.map.iter()
    }
    pub fn lookup(&self, a: IpAddr) -> Option<(Prefix, Route)> {
        let n = &self.lengths[a.is_ipv6() as usize];
        (0..=if a.is_ipv6() { 128 } else { 32 }).rev().filter(|l| n[*l as usize] > 0).find_map(|l| {
            let p = Prefix::new(a, l);
            Some((p, *self.map.get(&p)?))
        })
    }
}

#[test]
fn longest_match() {
    let p = |s: &str| s.parse::<Prefix>().unwrap();
    let mut r = Routes::default();
    r.set(p("0.0.0.0/0"), Some((None, 1)));
    r.set(p("10.0.0.0/8"), Some((None, 2)));
    r.set(p("10.1.0.0/16"), Some((None, 3)));
    r.set(p("10.1.0.0/16"), Some((None, 4)));
    let at = |r: &Routes, a: &str| r.lookup(a.parse().unwrap()).map(|r| r.1 .1);
    assert_eq!((at(&r, "10.1.2.3"), at(&r, "10.2.2.3"), at(&r, "9.9.9.9"), at(&r, "::1")), (Some(4), Some(2), Some(1), None));
    r.set(p("10.1.0.0/16"), None);
    r.set(p("10.1.0.0/16"), None);
    r.set(p("0.0.0.0/0"), None);
    assert_eq!((at(&r, "10.1.2.3"), at(&r, "9.9.9.9")), (Some(2), None));
}
