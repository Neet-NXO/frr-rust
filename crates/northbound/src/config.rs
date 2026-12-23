//! The configuration of the program as YANG data, and a new one from changed data.

use crate::data::{self, differences, Node, Tree};
use crate::map::{self, meaning, statements, Line, Meaning};
use crate::rules;
use std::collections::HashSet;
use yang5::data::DataValidationFlags;

/// A configuration, and what of it can be said in YANG.
pub struct Config {
    pub lines: Vec<Line>,
    meaning: Meaning,
    own: Vec<Line>,
    pub tree: Tree,
}

impl Config {
    pub fn read(text: &str) -> Config {
        let lines = map::parse(text);
        let mut without = HashSet::new();
        loop {
            let m = meaning(&lines, rules::get(), &without);
            let (tree, bad) = m.data.write();
            let own = statements(&Node::read(&tree), rules::get(), &m);
            let odd = m.odd(&lines, &own);
            // Leaving some out can make others odd, but there are always fewer.
            if odd.is_empty() || odd.is_subset(&without) {
                bad.iter().for_each(|b| eprintln!("no place in YANG: {b}"));
                return Config { lines, meaning: m, own, tree };
            }
            without.extend(odd);
        }
    }

    /// The configuration that has the data of `t`, and everything of this one that
    /// has no place in YANG.
    pub fn with(&self, t: &Tree) -> Result<String, Vec<String>> {
        let mut t = t.duplicate().map_err(|e| vec![data::describe(&e)])?;
        t.validate(DataValidationFlags::NO_STATE).map_err(|e| vec![data::describe(&e)])?;
        let want = Node::read(&t);
        let new = statements(&want, rules::get(), &self.meaning);
        let (back, _) = meaning(&new, rules::get(), &HashSet::new()).data.write();
        let lost = differences(&want, &Node::read(&back));
        if !lost.is_empty() {
            return Err(lost.into_iter().map(|l| format!("{l}: not supported")).collect());
        }
        Ok(map::render(&self.meaning.edit(&self.lines, &self.own, &new)))
    }

    /// Statements that have no place in YANG.
    pub fn others(&self) -> Vec<String> {
        self.meaning.others(&self.lines)
    }
}
