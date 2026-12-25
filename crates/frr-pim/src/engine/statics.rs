//! Entries of the forwarding cache that the configuration makes (`ip mroute`).
//! They win over what PIM finds out about the same source and group.

use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fixed {
    pub iif: u8,
    pub oifs: VifSet,
    pub installed: bool,
}

impl Engine {
    /// By source and group; the source is unspecified for (*,G).
    pub fn static_routes(&self) -> impl Iterator<Item = (&(IpAddr, IpAddr), &Fixed)> {
        self.fixed.iter()
    }

    /// Follow the configuration and the interfaces that exist.
    pub(super) fn statics_sync(&mut self) {
        let mut want: BTreeMap<(IpAddr, IpAddr), Fixed> = BTreeMap::new();
        for x in self.active() {
            for (oif, g, s) in &x.conf.mroutes {
                let Some(o) = self.active().find(|o| o.link.name == *oif) else { continue };
                let e = want.entry((s.unwrap_or(self.any()), *g)).or_insert(Fixed { iif: x.vif, oifs: 0, installed: false });
                if e.iif == x.vif {
                    e.oifs |= bit(o.vif);
                }
            }
        }
        if want.is_empty() && self.fixed.is_empty() {
            return;
        }
        let old = std::mem::take(&mut self.fixed);
        for ((s, g), f) in &mut want {
            if old.get(&(*s, *g)).is_some_and(|o| (o.iif, o.oifs, o.installed) == (f.iif, f.oifs, true)) {
                f.installed = true;
                continue;
            }
            let star = if s.is_unspecified() { bit(f.iif) } else { 0 };
            match self.io.mfc_set(*s, *g, f.iif, f.oifs | star) {
                Ok(()) => f.installed = true,
                Err(e) => self.last_error = Some(format!("static ({s},{g}): {e}")),
            }
        }
        for (s, g) in old.keys().filter(|k| !want.contains_key(k)) {
            // Back to what PIM wants, if anything.
            let src = Some(*s).filter(|s| !s.is_unspecified());
            match self.entry_mut(src, *g).and_then(|e| e.mfc.take()) {
                Some(m) => self.install(src, *g, Some(m)),
                None => self.io.mfc_del(*s, *g),
            }
        }
        self.fixed = want;
    }
}
