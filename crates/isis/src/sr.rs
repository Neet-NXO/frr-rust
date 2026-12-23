use crate::engine::*;
use crate::spf::{Nh, Route};
use rib_api::{NextHop, Prefix};

impl Engine {
    pub fn capability_subs(&self) -> Vec<u8> {
        vec![]
    }
    pub fn prefix_subs(&self, _p: &Prefix) -> Vec<u8> {
        vec![]
    }
    pub fn lan_subs(&self, _c: &Circuit, _l: u8) -> Vec<u8> {
        vec![]
    }
    pub fn p2p_subs(&self, _c: &Circuit, _a: &Adj) -> Vec<u8> {
        vec![]
    }
    pub fn locator_items(&self, _l: u8, _f: impl FnMut(u8, Vec<u8>, Vec<u8>, Vec<u8>)) {}
    pub fn sr_encap(&self, _l: u8, _p: &Prefix, _r: &Route, _n: &Nh, _h: &mut NextHop) {}
    pub fn sr_labels(&mut self) {}
    pub fn backups(&self, _l: u8, _p: &Prefix) -> Vec<NextHop> {
        vec![]
    }
}
