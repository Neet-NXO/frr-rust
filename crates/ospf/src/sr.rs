use crate::engine::*;
use crate::lsa::*;
use crate::spf::{Nh, Route};
use rib_api::{NextHop, Prefix};
use std::collections::BTreeMap;

#[derive(Default)]
pub struct Sr {}

impl Engine {
    pub fn opaque_changed(&mut self, _k: &DbKey) {}
    pub fn opaque_lsas(&mut self, _want: &mut BTreeMap<DbKey, (u8, Vec<u8>)>) {}
    pub fn sr_encap(&self, _p: &Prefix, _r: &Route, _n: &Nh, _h: &mut NextHop) {}
    pub fn sr_labels(&mut self) {}
    pub fn compute_backups(&self) -> BTreeMap<Prefix, Vec<NextHop>> {
        BTreeMap::new()
    }
}
