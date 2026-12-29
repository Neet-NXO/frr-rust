//! What finds the rules that can match a prefix, so that it is not compared with all of them:
//! lists and route maps made from the registries have thousands.

use foldhash::fast::FixedState;
use std::collections::HashMap;
use std::hash::Hash;
use std::net::IpAddr;

pub type Map<K, V> = HashMap<K, V, FixedState>;

/// Several numbers for each key, ascending.
#[derive(Clone, Debug)]
pub struct Multi<K> {
    at: Map<K, (u32, u32)>,
    all: Vec<u32>,
}

impl<K: Hash + Eq + Ord + Copy> Multi<K> {
    pub fn new(mut v: Vec<(K, u32)>) -> Multi<K> {
        v.sort_unstable();
        v.dedup();
        let mut at = Map::default();
        for (i, (k, _)) in v.iter().enumerate() {
            at.entry(*k).or_insert((i as u32, 0)).1 = i as u32 + 1;
        }
        Multi { at, all: v.into_iter().map(|x| x.1).collect() }
    }
    pub fn is_empty(&self) -> bool {
        self.all.is_empty()
    }
    pub fn get(&self, k: &K) -> &[u32] {
        self.at.get(k).map_or(&[], |r| &self.all[r.0 as usize..r.1 as usize])
    }
}

/// Numbers by prefix, to be found by all that is within it.
#[derive(Clone, Debug)]
pub struct ByPrefix {
    v4: Multi<u64>,
    v6: Multi<(u128, u8)>,
    /// The lengths that there are, ascending.
    lengths: [Vec<u8>; 2],
}

fn key4(a: u32, len: u8) -> u64 {
    u64::from(a) & !(u64::from(u32::MAX) >> len) | u64::from(len) << 32
}
fn key6(a: u128, len: u8) -> (u128, u8) {
    (a & !u128::MAX.checked_shr(len.into()).unwrap_or(0), len)
}

impl ByPrefix {
    /// Address and length, and the number.
    pub fn new(of: impl Iterator<Item = (IpAddr, u8, u32)>) -> ByPrefix {
        let (mut v4, mut v6, mut lengths) = (vec![], vec![], [vec![], vec![]]);
        for (a, len, n) in of {
            lengths[a.is_ipv6() as usize].push(len);
            match a {
                IpAddr::V4(a) => v4.push((key4(a.into(), len), n)),
                IpAddr::V6(a) => v6.push((key6(a.into(), len), n)),
            }
        }
        for l in &mut lengths {
            l.sort_unstable();
            l.dedup();
        }
        ByPrefix { v4: Multi::new(v4), v6: Multi::new(v6), lengths }
    }

    /// Those of each prefix that contains this one.
    pub fn around(&self, a: IpAddr, len: u8) -> impl Iterator<Item = &[u32]> {
        let lengths = self.lengths[a.is_ipv6() as usize].iter().copied().take_while(move |l| *l <= len);
        lengths.map(move |l| match a {
            IpAddr::V4(a) => self.v4.get(&key4(a.into(), l)),
            IpAddr::V6(a) => self.v6.get(&key6(a.into(), l)),
        })
    }

    /// The first of those that `fits`, if it comes before `first`.
    pub fn first(&self, a: IpAddr, len: u8, mut first: Option<u32>, fits: impl Fn(u32) -> bool) -> Option<u32> {
        for all in self.around(a, len) {
            let found = all.iter().copied().take_while(|n| first.is_none_or(|f| *n < f)).find(|n| fits(*n));
            first = found.or(first);
        }
        first
    }
}

/// The numbers of the entries of a route map, which are known by their places among these.
#[derive(Clone, Debug)]
pub struct Numbers(pub Vec<u32>);

impl Numbers {
    pub fn len(&self) -> usize {
        self.0.len()
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    /// Of the first entry with this number or a higher one.
    pub fn place(&self, number: u32) -> usize {
        self.0.partition_point(|n| *n < number)
    }
}
