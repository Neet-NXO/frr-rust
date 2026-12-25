//! Capabilities that change during a session (draft-ietf-idr-dynamic-cap), if
//! both sides have `capability dynamic`. Without it, a change of what only
//! concerns the OPEN message counts from the next session on.

use super::*;
use crate::session::open_message;
use crate::wire::open::{negotiate, Open, CAP_FQDN, CAP_MP, CAP_ORF, CAP_VERSION};

const SET: u8 = 0;
const UNSET: u8 = 1;

type Entry = (u8, u8, Vec<u8>);

fn message(list: &[Entry]) -> Out {
    let mut m = wire::begin(wire::MSG_CAPABILITY);
    for (action, code, v) in list {
        m.extend_from_slice(&[*action, *code, v.len() as u8]);
        m.extend_from_slice(v);
    }
    wire::finish(&mut m, 0);
    Out::Own(m)
}

/// What turns one OPEN message into another.
fn difference(old: &Open, new: &Open) -> Vec<Entry> {
    // These come once for each address family.
    let key = |c: &(u8, Vec<u8>)| (c.0, if matches!(c.0, CAP_MP | CAP_ORF) { c.1[..4].to_vec() } else { vec![] });
    let (old, new) = (old.capabilities(), new.capabilities());
    let gone = old.iter().filter(|o| !new.iter().any(|n| key(n) == key(o))).map(|o| (UNSET, o.0, o.1.clone()));
    let set = new.iter().filter(|n| !old.contains(n)).map(|n| (SET, n.0, n.1.clone()));
    gone.chain(set).collect()
}

impl Engine {
    /// Do both sides understand changes during a session?
    pub(super) fn changes_capabilities(&self, id: PeerId) -> bool {
        self.peer(id).sess.as_ref().is_some_and(|s| s.neg.dynamic)
    }

    /// A neighbour changed its capabilities.
    pub(super) fn capabilities(&mut self, id: PeerId, caps: Vec<(bool, u8, Vec<u8>)>) {
        let Some((ours, mut theirs)) = Self::opens(self.peer(id)) else { return };
        for (set, code, v) in caps {
            if !theirs.change(set, code, &v) {
                dbg_peer!(debug::EVENTS, self.peer(id).name(), "{}: capability {code} cannot change during a session", self.peer(id).name());
            }
        }
        self.renegotiate(id, ours, theirs);
    }

    /// The configuration changed: sessions that go on have to know.
    pub(super) fn update_sessions(&mut self) {
        for id in self.live_peers().map(|p| p.id).collect::<Vec<_>>() {
            let p = self.peer(id);
            let Some(given) = &p.given else { continue };
            let kind = match (given.1.ebgp, given.1.confed) {
                (true, _) => PeerKind::Ebgp,
                (_, true) => PeerKind::Confed,
                _ => PeerKind::Ibgp,
            };
            let new = Box::new((PeerConf { addr: given.0.addr, ..p.conf.clone() }, self.session_conf(p.inst, &p.conf, kind)));
            if *given == new {
                continue;
            }
            let _ = self.ctl.send(Ctl::Update { peer: id, conf: new.clone() });
            let mut want = open_message(&new.0, &new.1);
            self.peer_mut(id).given = Some(new);
            let Some((mut ours, theirs)) = Self::opens(self.peer(id)).filter(|_| self.changes_capabilities(id)) else { continue };
            // That we have restarted was only of interest at the beginning, as is whether
            // we went on to forward packets.
            if let (Some(a), Some(b)) = (&mut want.gr, &ours.gr) {
                a.restarting = b.restarting;
                for x in &mut a.families {
                    x.1 = b.families.iter().find(|o| o.0 == x.0).map_or(x.1, |o| o.1);
                }
            }
            for x in &mut want.llgr {
                x.1 = ours.llgr.iter().find(|o| o.0 == x.0).map_or(x.1, |o| o.1);
            }
            let list: Vec<Entry> = difference(&ours, &want).into_iter().filter(|(a, code, v)| ours.change(*a == SET, *code, v)).collect();
            if list.is_empty() {
                continue;
            }
            let s = self.peer(id).sess.as_ref().expect("has a session");
            // The routes of a new family can be here before this function ends, and nobody
            // would send them again.
            let more = negotiate(&ours, &theirs).families;
            let mut families = s.out.families.lock().unwrap_or_else(|e| e.into_inner());
            families.extend(more.into_iter().filter(|f| !s.neg.families.contains(f)));
            drop(families);
            s.out.send(message(&list));
            self.renegotiate(id, ours, theirs);
        }
    }

    /// Tell a neighbour our name and version again (`clear bgp ... capabilities`).
    pub(super) fn send_capabilities(&self, id: PeerId) {
        let Some((ours, _)) = Self::opens(self.peer(id)).filter(|_| self.changes_capabilities(id)) else { return };
        let list: Vec<Entry> = ours.capabilities().into_iter().filter(|c| matches!(c.0, CAP_FQDN | CAP_VERSION)).map(|(c, v)| (SET, c, v)).collect();
        if let (Some(s), false) = (&self.peer(id).sess, list.is_empty()) {
            s.out.send(message(&list));
        }
    }

    fn renegotiate(&mut self, id: PeerId, ours: Open, theirs: Open) {
        let Some(s) = &self.peer(id).sess else { return };
        let old = s.neg.clone();
        let new = negotiate(&ours, &theirs);
        if new.families.is_empty() {
            return self.restart_peer(id, Notification::cease(6, ""));
        }
        // The format of messages does not change.
        let new = Negotiated {
            hold: old.hold,
            as4: old.as4,
            refresh: old.refresh,
            enhanced_refresh: old.enhanced_refresh,
            ext_msg: old.ext_msg,
            addpath_rx: old.addpath_rx.clone(),
            addpath_tx: old.addpath_tx.clone(),
            dynamic: true,
            opens: Arc::new((ours.encode(), theirs.encode())),
            ..new
        };
        let lost = |a: &[Family], b: &[Family]| -> Vec<Family> { a.iter().copied().filter(|f| !b.contains(f)).collect() };
        let (gone, more) = (lost(&old.families, &new.families), lost(&new.families, &old.families));
        let no_filter = lost(&old.orf_rx, &new.orf_rx);
        let filter: Vec<Family> = new.orf_tx.iter().copied().filter(|f| more.contains(f) || !old.orf_tx.contains(f)).collect();
        for f in &gone {
            self.leave_groups(id, *f);
            self.purge(id, Some(*f), |_| true);
        }
        let refresh = new.refresh;
        let p = self.peer_mut(id);
        p.gr_cap = new.gr.iter().flat_map(|g| &g.families).map(|f| f.0).collect();
        p.llgr_cap = new.llgr.clone();
        for f in more.iter().chain(&gone) {
            p.count[*f as usize].eor = false;
        }
        for f in &no_filter {
            p.orf[*f as usize] = Default::default();
        }
        // Those that waited for a filter that does not come.
        let mut join = more;
        join.extend(p.orf_wait.iter().filter(|f| no_filter.contains(f) && !gone.contains(f)));
        p.orf_wait.retain(|f| !no_filter.contains(f) && !gone.contains(f));
        let s = p.sess.as_mut().expect("has a session");
        *s.out.families.lock().unwrap_or_else(|e| e.into_inner()) = new.families.clone();
        s.neg = new;
        let inst = p.inst;
        for f in filter {
            if refresh && self.peer(id).af(f).is_some_and(|a| a.orf_send) {
                self.send_orf(id, f, true);
            }
        }
        for f in join {
            self.tab(inst, f);
            self.join_group(id, f);
        }
        self.regroup(&Changes::default());
        self.mark();
    }
}
