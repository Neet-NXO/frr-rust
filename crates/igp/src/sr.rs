//! Labels of segment routing, as far as it is the same for all protocols.

use rib_api::LabelAction;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// The label blocks that the RIB keeps for us, as first label and size.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Blocks {
    want: Vec<(u32, u32)>,
    held: BTreeSet<(u32, u32)>,
    /// First and last label of one that the RIB has refused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    refused: Option<(u32, u32)>,
}

impl Blocks {
    /// There are some, and all of them are ours.
    pub fn ready(&self) -> bool {
        !self.want.is_empty() && self.held.len() == self.want.len()
    }

    /// Blocks of the first and last label. Returns what to give back and what to
    /// ask for, if anything is to change.
    pub fn set(&mut self, blocks: &[(u32, u32)]) -> Option<(BTreeSet<(u32, u32)>, Vec<(u32, u32)>)> {
        let want: Vec<_> = blocks.iter().map(|(a, b)| (*a, b - a + 1)).collect();
        if want == self.want && self.held.len() == want.len() {
            return None;
        }
        self.want.clone_from(&want);
        self.refused = None;
        Some((std::mem::take(&mut self.held), want))
    }

    /// The RIB's answer for one of them; without a size it refuses. The error is
    /// the first and last label.
    pub fn answer(&mut self, start: u32, size: u32) -> Option<Result<(), (u32, u32)>> {
        let r = *self.want.iter().find(|r| r.0 == start)?;
        if size == 0 {
            self.refused = Some((start, start + r.1 - 1));
            return self.refused.map(Err);
        }
        self.held.insert(r);
        Some(Ok(()))
    }

    /// Why there is no segment routing although it is configured.
    pub fn problem(&self) -> String {
        match self.refused {
            Some((a, b)) => format!("Segment Routing is not active: labels {a} to {b} are in use by another protocol\n"),
            None => "Segment Routing is not active: waiting for its labels\n".into(),
        }
    }

    /// Everything that we have or wait for.
    pub fn all(&self) -> &[(u32, u32)] {
        &self.want
    }
}

/// Replaces the actions for labels; returns what is new, and what is gone.
pub fn replace(old: &mut BTreeMap<u32, LabelAction>, new: BTreeMap<u32, LabelAction>) -> Vec<(u32, Option<LabelAction>)> {
    let mut diff: Vec<_> = old.keys().filter(|l| !new.contains_key(l)).map(|l| (*l, None)).collect();
    diff.extend(new.iter().filter(|(l, a)| old.get(l) != Some(a)).map(|(l, a)| (*l, Some(a.clone()))));
    *old = new;
    diff
}

/// `Pop(16001)`, `Swap(16001, 17001)` and so on.
pub fn operation(from: Option<u32>, to: Option<u32>) -> String {
    match (from, to) {
        (Some(i), Some(3)) => format!("Pop({i})"),
        (Some(i), Some(0 | 2)) => format!("Swap({i}, null)"),
        (Some(i), Some(o)) => format!("Swap({i}, {o})"),
        _ => "no-op.".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks() {
        let mut b = Blocks::default();
        assert!(!b.ready() && b.set(&[]).is_none());
        assert_eq!(b.set(&[(16000, 16999), (15000, 15099)]), Some((BTreeSet::new(), vec![(16000, 1000), (15000, 100)])));
        assert_eq!((b.answer(15000, 100), b.answer(15000, 100), b.ready()), (Some(Ok(())), Some(Ok(())), false));
        assert_eq!((b.answer(16000, 0), b.answer(1, 1)), (Some(Err((16000, 16999))), None));
        assert_eq!((b.answer(16000, 1000), b.ready()), (Some(Ok(())), true));
        assert!(b.set(&[(16000, 16999), (15000, 15099)]).is_none());
        assert_eq!(b.set(&[]).unwrap().0.len(), 2);
        assert!(!b.ready());
    }
}
