//! Two routers that share their links to hosts (MLAG, `active-active`): for each
//! entry they agree on one of them, the designated forwarder (DF), that sends to these
//! links. The other does everything else, so that it can take over at once.
//!
//! Another module knows about the pair and carries the messages, see [`crate::mlag`]. The
//! rules for the election are FRR's. Both routers come to the same result.
//!
//! The pair can also share the address of a VXLAN endpoint. What comes from there then
//! has to be sent to the other router over the link between them (`peerlink`).

use super::*;

/// Added to the cost of a way that leads over the other router.
const OVER_PEER: u32 = 10;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Role {
    #[default]
    None,
    Primary,
    Secondary,
}

impl Role {
    pub fn name(self) -> &'static str {
        match self {
            Role::None => "NONE",
            Role::Primary => "PRIMARY",
            Role::Secondary => "SECONDARY",
        }
    }
}

/// What is known about the pair.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Pair {
    pub role: Role,
    /// The other router is there.
    pub peer: bool,
    /// Its PIM runs and has told its entries. Without the peer link it cannot.
    pub peer_frr: bool,
    /// Interface to the other router.
    pub peerlink: String,
    /// Both have the same VXLAN endpoint.
    pub shared: bool,
    /// The address of the VXLAN endpoint that only we have.
    pub local: Option<IpAddr>,
    /// The addresses of the other router.
    pub others: Vec<IpAddr>,
}

/// `mlag INTERFACE role ... state ... addr ...`: the part about VXLAN, without MLAG.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MlagConfig {
    pub peerlink: String,
    pub role: Role,
    pub up: bool,
    pub addr: IpAddr,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Mlag {
    /// None: there is no pair, or nothing is known yet.
    pub pair: Option<Pair>,
    /// Entries of the other router, with its cost.
    pub peers: BTreeMap<(IpAddr, IpAddr), u32>,
    /// What it was told about ours: cost, and whether we forward.
    pub told: BTreeMap<(IpAddr, IpAddr), (u32, bool)>,
    // Computed.
    /// Links that both routers have, if somebody decides who forwards.
    #[serde(skip)]
    pub(super) shared: VifSet,
    /// Where packets for VXLAN tunnels are taken off.
    #[serde(skip)]
    pub(super) term: VifSet,
    #[serde(skip)]
    peerlink: Option<u8>,
    /// It takes copies of what our VXLAN endpoint sends.
    #[serde(skip)]
    copies: bool,
}

impl Engine {
    /// There is news about the pair, or it is none any more.
    pub fn mlag_pair(&mut self, p: Option<Pair>) {
        if self.mlag.pair == p {
            return;
        }
        if p.is_none() {
            for (s, g) in std::mem::take(&mut self.mlag.peers).into_keys() {
                self.mlag_source(s, g, false);
            }
        }
        self.mlag.pair = p;
        self.all_changed = true;
        self.settle();
    }

    /// The other router has an entry, or no longer. The source is unspecified for (*,G).
    pub fn mlag_peer(&mut self, s: IpAddr, g: IpAddr, cost: Option<u32>) {
        if !g.is_multicast() || is_link_scope(&g) {
            return;
        }
        let k = (s, g);
        let old = match cost {
            Some(c) => self.mlag.peers.insert(k, c),
            None => self.mlag.peers.remove(&k),
        };
        if old != cost {
            self.mlag_source(s, g, cost.is_some());
            self.settle();
        }
    }

    /// A source that the other router knows is one for us, too: both have to say what
    /// it costs them.
    fn mlag_source(&mut self, s: IpAddr, g: IpAddr, on: bool) {
        if s.is_unspecified() {
            return self.touch_star(g);
        }
        if on {
            self.sg(s, g).peer = true;
        } else if let Some(x) = self.find_mut(s, g) {
            x.peer = false;
        }
        self.touch(s, g);
    }

    /// Follow the interfaces.
    pub(super) fn mlag_vifs(&mut self) {
        let of = |f: &dyn Fn(&Vif) -> bool| self.active().filter(|x| f(x)).fold(0, |s, x| s | bit(x.vif));
        let shared = if self.mlag.pair.is_some() { of(&|x| x.conf.active_active) } else { 0 };
        let term = of(&|x| x.link.name == super::vxlan::DEVICE);
        let copies = self.anycast().is_some();
        let name = self.anycast().map(|a| a.0.to_string()).or(self.mlag.pair.as_ref().map(|p| p.peerlink.clone()));
        let peerlink = name.and_then(|n| self.active().find(|x| x.link.name == n).map(|x| x.vif));
        (self.mlag.shared, self.mlag.term, self.mlag.peerlink, self.mlag.copies) = (shared, term, peerlink, copies);
    }

    /// If the pair shares a VXLAN endpoint: the interface to the other router, and the
    /// address to register sources from.
    pub(super) fn anycast(&self) -> Option<(&str, Option<IpAddr>)> {
        match (&self.mlag.pair, &self.conf.mlag) {
            (Some(p), _) if p.shared => Some((&p.peerlink, p.local)),
            (_, Some(c)) => Some((&c.peerlink, Some(c.addr).filter(|a| !a.is_unspecified()))),
            _ => None,
        }
    }

    /// The other router's link, for packets that a VXLAN endpoint of ours sends.
    pub(super) fn mlag_origin(&self, s: IpAddr, g: IpAddr) -> Option<u8> {
        self.mlag.peerlink.filter(|_| self.mlag.copies && self.vxlan.contains_key(&(s, g)))
    }

    /// What a way costs us, for the comparison.
    pub(super) fn mlag_cost(&self, rpf: &Rpf, me: bool) -> u32 {
        match rpf.vif {
            _ if me => 0,
            None => u32::MAX,
            v if v == self.mlag.peerlink => rpf.metric.saturating_add(OVER_PEER),
            _ => rpf.metric,
        }
    }

    /// Do we forward this entry to the shared links? `cost`: none if it has none of
    /// them. The other router is told.
    pub(super) fn mlag_elect(&mut self, s: Option<IpAddr>, g: IpAddr, cost: Option<u32>) -> bool {
        let k = (s.unwrap_or(self.any()), g);
        let (Some(p), Some(cost)) = (&self.mlag.pair, cost) else {
            if self.mlag.told.remove(&k).is_some() {
                self.io.mlag(k.0, g, None);
            }
            return true;
        };
        let first = p.role == Role::Primary;
        let df = match self.mlag.peers.get(&k) {
            _ if !p.peer => first,
            _ if !p.peer_frr => true,
            // Rather nobody for a moment than both. It answers with an entry.
            None => false,
            Some(c) if *c == cost => first,
            Some(c) => cost < *c,
        };
        if self.mlag.told.insert(k, (cost, df)) != Some((cost, df)) {
            self.io.mlag(k.0, g, Some((cost, df)));
        }
        df
    }

    /// Entries of the pair, for `show`: those of the VXLAN tunnels or of shared links,
    /// ours or the other router's. Source, group, our cost, that of the other, DF.
    pub fn mlag_entries(&self) -> Vec<(IpAddr, IpAddr, Option<u32>, Option<u32>, bool)> {
        let keys: BTreeSet<_> = self.mlag.told.keys().chain(self.mlag.peers.keys()).map(|k| (k.1, k.0)).collect();
        keys.into_iter().map(|(g, s)| {
            let told = self.mlag.told.get(&(s, g));
            (s, g, told.map(|t| t.0), self.mlag.peers.get(&(s, g)).copied(), told.is_none_or(|t| t.1))
        }).collect()
    }
}
