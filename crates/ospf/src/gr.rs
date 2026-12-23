use crate::engine::*;
use crate::lsa::*;

impl Engine {
    pub fn helper_end(&mut self, _i: IfId, _n: NbrId, _why: &str) {}
    pub fn restart_end(&mut self, _why: &str) {}
    pub fn gr_topology_change(&mut self, _k: &DbKey) {}
    pub fn nbr_full(&mut self, _i: IfId, _n: NbrId) {}
}
