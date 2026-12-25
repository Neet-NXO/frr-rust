//! For the proofs in `../sim/proof.rs`.

use super::*;
use std::collections::VecDeque;
use std::hash::{Hash, Hasher};

impl Engine {
    /// How often our only bond has gone up or down.
    pub fn seq(&self) -> u32 {
        self.bonds.values().next().map_or(0, |b| b.seq)
    }

    pub fn pim_here(&self) -> [bool; 2] {
        self.pim.each_ref().map(|f| f.here)
    }
    /// What PIM would be told is not handed over, but follows from the rest.
    pub fn same_for_pim(&self, other: &Engine) -> bool {
        [0, 1].iter().all(|i| self.pim[*i].sent == other.pim[*i].sent)
    }

    /// For so long nothing has been heard of the other router.
    pub fn silence(&self, now: Instant) -> Duration {
        now - self.session.as_ref().map_or(self.lost_at, |s| s.heard)
    }

    /// Write all that later decisions depend on. `peer`: the other router; `line`:
    /// what is on its way to it. Counters matter only in comparison to where they are now.
    pub fn state(&self, peer: &Engine, line: &VecDeque<Message>, age: impl Fn(Instant) -> u128, h: &mut impl Hasher) {
        assert!(self.farewell.is_none() && self.refused.is_none() && self.filter_error.is_none(), "not in the model");
        let (seq, there) = (self.seq(), peer.seq());
        let generation = self.setup.as_ref().map_or(0, |s| s.generation);
        (self.verdict as u8, self.role as u8, self.serving, self.rejoin, self.forgotten).hash(h);
        self.ports.as_ref().map(|p| (p.peer_link.as_ref().map(|l| l.up), p.bonds.iter().map(|b| (b.up, b.bond.map(|b| (b.enabled, b.system)))).collect::<Vec<_>>())).hash(h);
        self.session.as_ref().map(|s| (age(s.heard), age(s.sent), s.synced, s.told, s.new, s.bonds.values().next().map(|x| *x == seq))).hash(h);
        // How long ago something happened, as far as `judge` looks at it.
        if self.session.is_none() {
            let hold = if self.verdict == Verdict::Unknown { 10 } else { 5 };
            age(self.lost_at).min(hold).hash(h);
            (self.link_up() && self.link_at > self.lost_at).then(|| age(self.link_at).min(hold)).hash(h);
            (self.back_at > self.lost_at).then(|| age(self.back_at).min(hold)).hash(h);
            self.backup.as_ref().filter(|b| b.0 > self.lost_at && age(b.0) < 5).map(|b| (age(b.0), b.1.role as u8)).hash(h);
        }
        (self.known == peer.instance).hash(h);
        self.bonds.values().for_each(|b| (b.up, b.acked.map(|a| a == seq)).hash(h));
        // What is remembered of a session that has ended is not compared by number any more.
        let new = self.session.as_ref().is_none_or(|s| s.new);
        self.peer_bonds.as_ref().map(|b| b.values().map(|b| (b.up, b.partner, (!new).then(|| there.wrapping_sub(b.seq)))).collect::<Vec<_>>()).hash(h);
        (self.peer_state.is_some(), self.told_state.as_ref().map(|s| s.serving), &self.shut).hash(h);
        self.told_bonds.as_ref().map(|b| b.iter().map(|b| (b.up, b.partner, b.seq == seq)).collect::<Vec<_>>()).hash(h);
        // Begins anew with each session.
        self.owed.iter().filter(|_| self.session.is_some()).map(|o| (generation.wrapping_sub(o.0), there.wrapping_sub(o.2))).collect::<Vec<_>>().hash(h);
        self.setup.as_ref().map(|s| (s.ask, s.first, s.system, s.bonds.iter().map(flags).collect::<Vec<_>>())).hash(h);
        // Those of the processes before are lower.
        (self.applied > self.first, (self.applied >= self.first).then(|| generation.wrapping_sub(self.applied)), generation >= self.first).hash(h);
        // PIM only listens to what is decided here.
        for m in line.iter().filter(|m| !matches!(m, Message::Pim(..))) {
            std::mem::discriminant(m).hash(h);
            match m {
                Message::State(s) => s.serving.hash(h),
                Message::Bonds(b) => b.iter().for_each(|b| (b.up, b.partner, seq.wrapping_sub(b.seq)).hash(h)),
                Message::Closed(l) => l.iter().for_each(|c| there.wrapping_sub(c.1).hash(h)),
                Message::Shut(l) => l.hash(h),
                Message::Alive | Message::Complete => {}
                _ => unreachable!("not in the model: {m:?}"),
            }
        }
        0xffu8.hash(h);
    }

    /// The same for a setup that is about to be in effect.
    pub fn state_of(&self, s: &MlagSetup, h: &mut impl Hasher) {
        let generation = self.setup.as_ref().map_or(0, |s| s.generation);
        (s.ask, s.system, generation.wrapping_sub(s.generation), s.bonds.iter().map(flags).collect::<Vec<_>>()).hash(h);
    }
}

pub fn flags(b: &MlagBond) -> [bool; 4] {
    [b.hold, b.shared, b.quiet, b.alone]
}
