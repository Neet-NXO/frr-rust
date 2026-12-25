//! What an area leaves to the process that takes its place, see [`module_api::handover`]:
//! a record `area`, then the others. The points of time are those of [`igp::rt::now`],
//! which are the same for both.

use crate::engine::*;
use crate::fabric::{Flooding, Sync};
use crate::srv6::Hop;
use crate::tlv::*;
use igp::sr::Blocks;
use igp::timer::Ms;
use module_api::handover::{Out, Record};
use rib_api::*;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io;
use std::net::Ipv6Addr;

/// LSPs in one record.
const LSPS: usize = 200;

/// What there is once. The fields are a format, as in `engine`.
#[derive(Serialize, Deserialize)]
pub(crate) struct Area {
    pub tag: String,
    pub vrf: String,
    vrf_id: VrfId,
    sys: SysId,
    areas: Vec<Vec<u8>>,
    is_type: u8,
    lsp_mtu: u16,
    started: Ms,
    starting: bool,
    was_overloaded: bool,
    next_num: u32,
    #[serde(deserialize_with = "known")]
    timers: Vec<(T, Ms)>,
    stats: Stats,
    names: BTreeMap<SysId, (String, u8)>,
    told: BTreeMap<u32, Ms>,
    installed: Vec<(RouteAttrs, Vec<Prefix>)>,
    blocks: Blocks,
    labels: BTreeMap<u32, LabelAction>,
    locator: Option<Locator>,
    hops: BTreeMap<Hop, Ipv6Addr>,
    sids: BTreeMap<Ipv6Addr, SidAction>,
    asked: BTreeSet<ldp_api::Tunnel>,
    remote: BTreeMap<ldp_api::Tunnel, ldp_api::RemoteLabels>,
    sync: Sync,
    tier: Option<u8>,
    waiting: Option<u8>,
}

pub(crate) fn invalid(e: impl ToString) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e.to_string())
}

impl Engine {
    /// Everything that is due has to be done before.
    pub fn export(&self, to: &mut Out) -> io::Result<()> {
        let mut groups: Vec<(RouteAttrs, Vec<Prefix>)> = vec![];
        let mut index: HashMap<&RouteAttrs, usize> = HashMap::new();
        for (p, a) in &self.installed {
            let i = *index.entry(a).or_insert(groups.len());
            if i == groups.len() {
                groups.push((a.clone(), vec![]));
            }
            groups[i].1.push(*p);
        }
        let (c, s) = (&self.conf, &self.srv6);
        to.put("area", &Area {
            tag: c.tag.clone(), vrf: c.vrf.clone(), vrf_id: self.vrf, sys: c.sys, areas: c.areas.clone(), is_type: c.is_type, lsp_mtu: c.lsp_mtu,
            started: self.started, starting: self.starting, was_overloaded: self.was_overloaded, next_num: self.next_num,
            // The end of each LSP is in the LSP.
            timers: self.timers.iter().filter(|(t, _)| !matches!(t, T::Expire(..))).collect(),
            stats: self.stats.clone(), names: self.names.clone(), told: self.told.clone(), installed: groups,
            blocks: self.sr.blocks.clone(), labels: self.sr.labels.clone(), locator: s.locator.clone(), hops: s.hops.clone(), sids: s.sids.clone(),
            asked: self.asked.clone(), remote: self.remote.clone(), sync: self.fabric.sync, tier: self.fabric.tier, waiting: self.fabric.waiting,
        })?;
        for c in self.circuits.values() {
            to.put("circuit", c)?;
        }
        for (l, x) in (1u8..).zip(&self.levels) {
            to.put("level", &(l, x))?;
            for part in x.db.values().collect::<Vec<_>>().chunks(LSPS) {
                to.put("lsps", &(l, part))?;
            }
        }
        if !self.fabric.log.is_empty() {
            to.put("?log", &self.fabric.log)?;
        }
        Ok(())
    }

    /// For one that has nothing but its configuration, interfaces, and what else others tell it.
    pub(crate) fn adopt_area(&mut self, a: Area) -> io::Result<()> {
        let c = &self.conf;
        if (a.vrf_id, a.sys, &a.areas, a.is_type, a.lsp_mtu) != (self.vrf, c.sys, &c.areas, c.is_type, c.lsp_mtu) {
            return Err(invalid(format!("area {} is another one here", a.tag)));
        }
        (self.started, self.starting, self.was_overloaded, self.next_num) = (a.started, a.starting, a.was_overloaded, a.next_num);
        (self.timers, self.stats, self.names, self.told) = (a.timers.into_iter().collect(), a.stats, a.names, a.told);
        self.installed = a.installed.into_iter().flat_map(|(a, to)| to.into_iter().map(move |p| (p, a.clone()))).collect();
        (self.sr.blocks, self.sr.labels) = (a.blocks, a.labels);
        (self.srv6.locator, self.srv6.hops, self.srv6.sids) = (a.locator, a.hops, a.sids);
        (self.asked, self.remote) = (a.asked, a.remote);
        (self.fabric.sync, self.fabric.tier, self.fabric.waiting) = (a.sync, a.tier, a.waiting);
        Ok(())
    }

    /// Any of the records of [`Engine::export`].
    pub fn adopt(&mut self, r: &Record) -> io::Result<()> {
        let level = |l: u8| if matches!(l, 1 | 2) { Ok(l) } else { Err(invalid(format!("level {l}"))) };
        match r.kind() {
            "area" => self.adopt_area(r.get()?)?,
            "circuit" => {
                let mut c: Circuit = r.get()?;
                c.conf = self.conf.ifs.get(&c.name).cloned().ok_or_else(|| invalid(format!("no configuration for {}", c.name)))?;
                self.circuits.insert(c.ifindex, c);
            }
            "level" => {
                let (l, x) = r.get()?;
                *self.lv_mut(level(l)?) = x;
            }
            "lsps" => {
                let (l, all): (u8, Vec<Lsp>) = r.get()?;
                let kind = if level(l)? == 1 { LSP_L1 } else { LSP_L2 };
                for x in all {
                    if !check_header(&x.pdu).is_ok_and(|h| h.0 == kind) || !x.view().tlvs().valid() {
                        return Err(invalid("an LSP that is none"));
                    }
                    let id = x.view().id();
                    self.timers.set(T::Expire(l, id), x.gone_at.unwrap_or(x.expires));
                    self.lv_mut(l).db.insert(id, x);
                }
            }
            "?log" => self.fabric.log = r.get::<BTreeMap<LspId, Flooding>>()?,
            _ => r.unknown()?,
        }
        Ok(())
    }

    /// What follows from the rest: after the last record.
    pub fn derive(&mut self, now: Ms) {
        self.now = now;
        for l in [1, 2] {
            self.lv_mut(l).ext = self.externals(l);
        }
        for l in self.each_level().collect::<Vec<_>>() {
            self.compute(l);
        }
        self.fabric_hops();
    }

    /// Go on, with interfaces and other things as they are now. Whatever is as it should be
    /// stays as it is.
    pub fn go(&mut self, now: Ms) {
        self.now = now;
        self.sync_circuits();
        self.sr_configure();
        self.sync_ext();
        self.ask_remote();
        for l in self.each_level().collect::<Vec<_>>() {
            let lans = self.circuits.values().filter(|c| c.lv[l as usize - 1].is_dis).map(|c| c.id);
            for pn in [0].into_iter().chain(lans) {
                self.timers.set_min(T::Gen(l, pn), now + 50);
            }
        }
        (self.sr.check, self.rib_dirty) = (true, true);
        self.timers.set_min(T::Spf(0), now);
    }

    /// Between `export` and the end: neighbours hear of us.
    pub fn overlap(&mut self, now: Ms) {
        self.now = now;
        while let Some((t @ T::Hello(i, l), _)) = self.next_hello().filter(|(_, at)| *at <= now) {
            self.timers.cancel(t);
            self.send_hello(i, l);
        }
    }

    pub fn overlap_deadline(&self) -> Option<Ms> {
        self.next_hello().map(|x| x.1)
    }

    fn next_hello(&self) -> Option<(T, Ms)> {
        self.timers.iter().find(|(t, _)| matches!(t, T::Hello(..)))
    }
}

/// Timers of a kind that only the other version has are left out.
fn known<'a, D: serde::Deserializer<'a>>(d: D) -> Result<Vec<(T, Ms)>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Perhaps {
        Known(T, Ms),
        Other(serde::de::IgnoredAny),
    }
    let all: Vec<Perhaps> = Vec::deserialize(d)?;
    Ok(all.into_iter().filter_map(|p| if let Perhaps::Known(t, at) = p { Some((t, at)) } else { None }).collect())
}

/// `Some(None)` alone would be read as `None`.
pub(crate) mod twice {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<T: Serialize, S: Serializer>(v: &Option<Option<T>>, s: S) -> Result<S::Ok, S::Error> {
        v.as_ref().map(|v| (v,)).serialize(s)
    }
    pub fn deserialize<'a, T: Deserialize<'a>, D: Deserializer<'a>>(d: D) -> Result<Option<Option<T>>, D::Error> {
        Ok(Option::<(Option<T>,)>::deserialize(d)?.map(|v| v.0))
    }
}

pub(crate) mod boxed {
    pub use module_api::handover::bytes::serialize;

    pub fn deserialize<'a, D: serde::Deserializer<'a>>(d: D) -> Result<Box<[u8]>, D::Error> {
        module_api::handover::bytes::deserialize(d).map(Into::into)
    }
}
