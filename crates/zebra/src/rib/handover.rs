//! What the next process needs to go on with the routes of this one: all of them, and what the
//! kernel has of them. It then writes nothing but what changes from there on.
//!
//! Positions in the slabs stay the same, as the ids of the kernel's objects follow from them.
//! What can be derived, such as use counts, is not written.

use super::*;
use module_api::handover::{bytes, maybe_time, Out, Record};
use serde::{Deserialize, Serialize};
use std::io;

#[derive(Serialize, Deserialize)]
struct General {
    range: u32,
    caps: Caps,
    generation: Vec<(Proto, bool)>,
    no_default: HashSet<(u32, bool)>,
    resilient: HashMap<u32, Resilient>,
    topology: Topology,
    #[serde(default)]
    failed: u64,
    failed_groups: bool,
    failed_routes: bool,
    failed_labels: Vec<u32>,
}

#[derive(Serialize, Deserialize)]
struct GroupRecord {
    id: u32,
    vrf: u32,
    v6: bool,
    nhs: NextHopGroup,
    #[serde(default)]
    fec: Option<Vec<FecLabel>>,
    #[serde(default)]
    mtu: Option<u32>,
    #[serde(default)]
    skip: u64,
    #[serde(default)]
    resilient: Option<Resilient>,
    resolved: Vec<Rnh>,
    kernel: Option<Vec<(u32, u8)>>,
    #[serde(default)]
    lost: bool,
    #[serde(default, with = "maybe_time")]
    dies: Option<Instant>,
    #[serde(default = "seconds")]
    since: u32,
}

#[derive(Serialize, Deserialize)]
struct SingleRecord {
    id: u32,
    key: Rnh,
    #[serde(default)]
    overlay: Option<Overlay>,
    installed: bool,
    #[serde(default = "seconds")]
    since: u32,
}

#[derive(Serialize, Deserialize)]
struct VrfRecord {
    id: u32,
    table: u32,
    #[serde(default)]
    source: Option<(u32, Prefix)>,
    /// Number of routes by family and length, to make room for them.
    #[serde(default)]
    routes: Vec<(bool, u8, usize)>,
    /// They come in the order of a table with this one.
    #[serde(default)]
    seed: Option<u64>,
}

/// Routes of a VRF, one after the other: flags, length and significant bytes of the prefix,
/// the number of candidates, and the position of each in four bytes, the lowest first.
#[derive(Serialize, Deserialize)]
struct Routes {
    vrf: u32,
    ipv6: bool,
    #[serde(with = "bytes")]
    routes: Vec<u8>,
    /// Since when each candidate is there, in the same order: four bytes with the seconds
    /// since the start of the system.
    #[serde(default, with = "bytes")]
    times: Vec<u8>,
}
const R_QUEUED: u8 = 1;
const R_INSTALLED: u8 = 2;
const R_FAILED: u8 = 4;

#[derive(Serialize, Deserialize)]
struct LabelRecord {
    label: u32,
    from: Vec<(Proto, Lfe, bool)>,
    installed: bool,
    dirty: bool,
}

#[derive(Serialize, Deserialize)]
struct PolicyRecord {
    color: u32,
    endpoint: IpAddr,
    group: u32,
    up: Option<bool>,
}

#[derive(Serialize, Deserialize)]
struct TrackedRecord {
    vrf: u32,
    addr: IpAddr,
    color: u32,
    refs: u32,
    status: Option<NextHopStatus>,
}

pub fn invalid(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what)
}

/// A long list, in several records.
pub fn put_all<T: Serialize>(out: &mut Out, kind: &str, all: impl IntoIterator<Item = T>) -> io::Result<()> {
    let mut v = Vec::with_capacity(1000);
    for x in all {
        v.push(x);
        if v.len() == v.capacity() {
            out.put(kind, &v)?;
            v.clear();
        }
    }
    if v.is_empty() { Ok(()) } else { out.put(kind, &v) }
}

impl<T> Slab<T> {
    /// To be [closed](Slab::close) after the last one.
    fn put(&mut self, i: u32, t: T) -> io::Result<()> {
        // Nothing has so many. This would only need all memory.
        if i >= 1 << 27 {
            return Err(invalid("a position out of range"));
        }
        if self.v.len() <= i as usize {
            self.v.resize_with(i as usize + 1, || None);
        }
        self.v[i as usize] = Some(t);
        Ok(())
    }
    /// Find what is free.
    fn close(&mut self) {
        self.free = (0..self.v.len() as u32).rev().filter(|i| self.v[*i as usize].is_none()).collect();
    }
}

impl VrfRib {
    fn export(&self, core: &Core, out: &mut Out) -> io::Result<()> {
        out.put("vrf", &VrfRecord { id: self.id, table: self.table_id, source: self.source, routes: self.table.sizes(), seed: Some(self.table.seed()) })?;
        let mut blocks = [false, true].map(|ipv6| Routes { vrf: self.id, ipv6, routes: vec![], times: vec![] });
        let mut r = Ok(());
        self.table.for_each_at(|p, slot, since| {
            let r6 = &mut blocks[p.is_ipv6() as usize];
            let b = &mut r6.routes;
            b.push([(QUEUED, R_QUEUED), (INSTALLED, R_INSTALLED), (FAILED, R_FAILED)].iter().filter(|f| slot & f.0 != 0).map(|f| f.1).sum());
            b.push(p.len());
            let n = p.len().div_ceil(8) as usize;
            match p.addr() {
                IpAddr::V4(a) => b.extend(&a.octets()[..n]),
                IpAddr::V6(a) => b.extend(&a.octets()[..n]),
            }
            // In their order, which decides between equals.
            let one = [(slot & ID, since)];
            let c: &[(u32, u32)] = match () {
                _ if slot & MULTI != 0 => &core.multis[slot & ID],
                _ if slot & ID == NONE => &[],
                _ => &one,
            };
            // One of each protocol, and those of the kernel and the administrator.
            b.extend((c.len() as u16).to_le_bytes());
            c.iter().for_each(|i| b.extend(i.0.to_le_bytes()));
            c.iter().for_each(|i| r6.times.extend(i.1.to_le_bytes()));
            if b.len() > 1 << 18 && r.is_ok() {
                r = out.put("routes", r6);
                r6.routes.clear();
                r6.times.clear();
            }
        });
        r?;
        blocks.iter().filter(|b| !b.routes.is_empty()).try_for_each(|b| out.put("routes", b))
    }
}

impl Rib {
    /// See [`Rib::new`].
    pub fn range(&self) -> u32 {
        self.core.id_base / LOW - 1
    }

    /// Whether the kernel has got everything that has been said about it here, apart from
    /// routes and labels that are known to be missing, and clients have been told.
    pub fn is_written(&self) -> bool {
        self.nh_events.is_empty() && self.policy_events.is_empty() && self.label_errors.is_empty() && self.core.redist.is_empty() && self.core.there.is_empty()
            && !self.core.nh_dirty && !self.core.cover_dirty && self.core.sealed.is_empty() && self.core.cur.keys.is_empty() && self.dying.is_empty()
    }

    pub fn is_dying(&self) -> bool {
        !self.dying.is_empty()
    }

    /// The rest of what is waiting for the kernel already, and nothing new.
    pub fn next_sealed(&mut self) -> Option<Batch> {
        if self.core.sealed.is_empty() {
            self.core.seal();
        }
        self.core.sealed.pop_front()
    }

    /// Write down everything, once it [is written](Rib::is_written).
    pub fn export(&self, out: &mut Out) -> io::Result<()> {
        let c = &self.core;
        out.put("rib", &General {
            range: self.range(),
            caps: c.caps,
            generation: Proto::ALL.iter().map(|p| (*p, self.generation(*p))).collect(),
            no_default: self.no_default.clone(),
            resilient: self.resilient.clone(),
            topology: self.topo.clone(),
            failed: self.failed,
            failed_groups: self.failed_groups,
            failed_routes: self.failed_routes,
            failed_labels: self.failed_labels.clone(),
        })?;
        put_all(out, "singles", c.singles.iter().map(|(id, s)| SingleRecord { id, key: s.key, overlay: s.overlay, installed: s.installed, since: s.since }))?;
        put_all(out, "groups", c.groups.iter().map(|(id, g)| {
            let k = &g.key;
            GroupRecord {
                id, vrf: k.vrf, v6: k.v6, nhs: k.nhs.clone(), fec: k.fec.as_deref().cloned(), mtu: k.mtu, skip: k.skip, resilient: k.resilient,
                resolved: g.resolved.clone(), kernel: g.kernel.clone(), lost: g.lost, dies: g.dies, since: g.since,
            }
        }))?;
        put_all(out, "paths", c.paths.iter().map(|(id, p)| (id, p.key)))?;
        put_all(out, "labels", c.labels.iter().map(|(l, e)| LabelRecord { label: *l, from: e.from.clone(), installed: e.installed, dirty: c.dirty_labels.contains(l) }))?;
        put_all(out, "policies", c.policies.iter().map(|((color, endpoint), p)| PolicyRecord { color: *color, endpoint: *endpoint, group: p.group, up: p.up }))?;
        put_all(out, "fecs", c.fecs.iter().map(|(p, l)| (*p, l.to_vec())))?;
        put_all(out, "tracked", self.tracked.iter().map(|((vrf, addr, color), t)| TrackedRecord { vrf: *vrf, addr: *addr, color: *color, refs: t.refs, status: t.status.clone() }))?;
        put_all(out, "placed", c.placed.all())?;
        self.vrfs.values().try_for_each(|v| v.export(c, out))
    }

    /// Take over what the old process has written. `false`: this is not about routes. Nothing
    /// may be done with them before [`Rib::adopted`].
    pub fn adopt(&mut self, r: &Record) -> io::Result<bool> {
        let core = &mut self.core;
        match r.kind() {
            "rib" => {
                let g: General = r.get()?;
                if g.range > 1 {
                    return Err(invalid("another range of ids"));
                }
                (core.id_base, core.caps) = (LOW * (g.range + 1), g.caps);
                for (p, on) in g.generation {
                    core.generation[p as usize] = on;
                }
                core.l3vnis.clone_from(&g.topology.l3vnis);
                (self.no_default, self.resilient, self.topo) = (g.no_default, g.resilient, g.topology);
                (self.failed, self.failed_groups, self.failed_routes, self.failed_labels) = (g.failed, g.failed_groups, g.failed_routes, g.failed_labels);
            }
            "singles" => for s in r.get::<Vec<SingleRecord>>()? {
                core.single_ids.insert(s.key, s.id);
                core.singles.put(s.id, Single { key: s.key, overlay: s.overlay, refs: 0, installed: s.installed, since: s.since })?;
            },
            "groups" => for g in r.get::<Vec<GroupRecord>>()? {
                if g.id >= BRIDGE_OFFSET - GROUP_OFFSET {
                    return Err(invalid("a group out of range"));
                }
                let key = Rc::new(GroupKey { vrf: g.vrf, v6: g.v6, nhs: g.nhs, fec: g.fec.map(Rc::new), mtu: g.mtu, skip: g.skip, resilient: g.resilient });
                core.group_ids.insert(key.clone(), g.id);
                core.by_label |= key.nhs.nexthops().iter().any(|n| by_label(n).is_some());
                core.watch_group(&key, true);
                let was_active = !g.resolved.is_empty();
                let told = told(&key.nhs, &g.resolved);
                core.groups.put(g.id, Group { key, refs: 0, resolved: g.resolved, told, was_active, kernel: g.kernel, lost: g.lost, dies: g.dies, since: g.since })?;
            },
            "paths" => for (id, key) in r.get::<Vec<(u32, PathKey)>>()? {
                core.path_ids.insert(key, id);
                core.paths.put(id, Path { key, refs: 0 })?;
            },
            "labels" => for l in r.get::<Vec<LabelRecord>>()? {
                if l.dirty {
                    core.dirty_labels.insert(l.label);
                }
                core.labels.insert(l.label, Label { from: l.from, installed: l.installed });
            },
            "policies" => core.policies.extend(r.get::<Vec<PolicyRecord>>()?.into_iter().map(|p| ((p.color, p.endpoint), Policy { group: p.group, up: p.up }))),
            "fecs" => core.fecs.extend(r.get::<Vec<(Prefix, Vec<FecLabel>)>>()?.into_iter().map(|(p, l)| (p, Rc::new(l)))),
            "tracked" => for t in r.get::<Vec<TrackedRecord>>()? {
                core.watch(t.vrf, t.addr, true);
                self.tracked.insert((t.vrf, t.addr, t.color), Tracked { refs: t.refs, status: t.status });
            },
            "placed" => r.get::<Vec<(u32, Prefix, Vec<inline::Leg>)>>()?.into_iter().for_each(|(t, p, l)| core.placed.set(t, &p, l)),
            "vrf" => {
                let v: VrfRecord = r.get()?;
                if let Some((base, _)) = v.source {
                    self.maps.alias.insert(v.id, base);
                }
                let mut table = v.seed.map_or_else(PrefixTable::new, PrefixTable::seeded);
                table.reserve(&v.routes);
                self.vrfs.insert(v.id, VrfRib { source: v.source, table, ..VrfRib::new(v.id, v.table) });
            }
            "routes" => {
                let b: Routes = r.get()?;
                let v = self.vrfs.get_mut(&b.vrf).ok_or_else(|| invalid("routes of an unknown VRF"))?;
                let mut at = &b.routes[..];
                let mut times = b.times.as_chunks().0.iter().map(|t| u32::from_le_bytes(*t));
                while !at.is_empty() {
                    at = core.adopt_route(v, b.ipv6, at, &mut times).ok_or_else(|| invalid("a route that is not understood"))?;
                }
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    /// That was all: put it together, if it fits.
    pub fn adopted(&mut self) -> io::Result<()> {
        let core = &mut self.core;
        let mut users: Vec<u32> = core.paths.iter().map(|(_, p)| p.key.group).chain(core.policies.values().map(|p| p.group)).collect();
        users.extend(core.labels.values().flat_map(|e| &e.from).filter_map(|f| if let Lfe::Forward(g) = f.1 { Some(g) } else { None }));
        for g in users {
            core.groups.v.get_mut(g as usize).and_then(|g| g.as_mut()).ok_or_else(|| invalid("a group is missing"))?.refs += 1;
        }
        for (id, _) in core.groups.v.iter().flatten().flat_map(|g| g.kernel.iter().flatten()) {
            // Not all are ours if somebody has changed a group.
            if let Some(Some(s)) = core.singles.v.get_mut(*id as usize) {
                s.refs += 1;
            }
        }
        if core.paths.v.iter().flatten().any(|p| p.refs == 0) || !self.vrfs.contains_key(&0) {
            return Err(invalid("routes are missing"));
        }
        core.dead_groups = core.groups.iter().filter(|(_, g)| g.refs == 0).map(|(i, _)| i).collect();
        core.paths.close();
        core.groups.close();
        core.singles.close();
        // Whatever this program sees in another way than the old one shows now.
        core.nh_dirty = true;
        core.cover_dirty = self.vrfs.values().any(|v| v.source.is_some());
        Ok(())
    }

    /// The route maps that the routes have been through already.
    pub fn adopt_maps(&mut self, m: Maps) {
        self.maps = Maps { alias: std::mem::take(&mut self.maps.alias), ..m };
    }
}

impl Core {
    /// Returns what follows.
    fn adopt_route<'a>(&mut self, v: &mut VrfRib, ipv6: bool, b: &'a [u8], times: &mut impl Iterator<Item = u32>) -> Option<&'a [u8]> {
        let (&[flags, len], b) = b.split_first_chunk()?;
        let n = len.div_ceil(8) as usize;
        let (a, b) = b.split_at_checked(n)?;
        let mut octets = [0; 16];
        octets.get_mut(..n)?.copy_from_slice(a);
        let p = match ipv6 {
            true if len <= 128 => Prefix::v6(u128::from_be_bytes(octets), len),
            false if len <= 32 => Prefix::v4(u32::from_be_bytes([octets[0], octets[1], octets[2], octets[3]]), len),
            _ => return None,
        };
        let (count, b) = b.split_first_chunk()?;
        let (ids, b) = b.split_at_checked(4 * u16::from_le_bytes(*count) as usize)?;
        // An older version does not say since when: from now on.
        let mut since = self.now;
        let ids: Vec<(u32, u32)> = ids.as_chunks().0.iter().map(|c| (u32::from_le_bytes(*c), times.next().unwrap_or(since))).collect();
        for i in &ids {
            self.paths.v.get_mut(i.0 as usize)?.as_mut()?.refs += 1;
        }
        let mut slot = match ids[..] {
            [] => NONE,
            [(id, t)] => {
                since = t;
                id
            }
            _ => MULTI | self.multis.insert(ids),
        };
        slot |= [(QUEUED, R_QUEUED), (INSTALLED, R_INSTALLED), (FAILED, R_FAILED)].iter().filter(|f| flags & f.1 != 0).map(|f| f.0).sum::<u32>();
        if slot & QUEUED != 0 {
            Queue { q4: &mut v.q4, q6: &mut v.q6 }.push(p);
        }
        v.table.update_at(&p, |s, t| (*s, *t) = (Some(slot), since));
        Some(b)
    }
}
