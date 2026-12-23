//! What the `clear` commands do.

use super::*;

impl Engine {
    /// Restart PIM on all interfaces.
    pub fn neighbors_clear(&mut self) {
        for v in vifs(self.pim_set) {
            let Some(x) = self.vif(v) else { continue };
            let (link, conf, addr) = (x.link.clone(), x.conf.clone(), x.addr);
            self.vif_down(v);
            self.vif_up(link, conf, addr);
        }
    }

    pub fn traffic_clear(&mut self) {
        self.vifs.iter_mut().flatten().for_each(|x| x.stats = IfStats { bsm_refused: x.stats.bsm_refused, ..IfStats::default() });
    }

    pub fn bsm_stats_clear(&mut self) {
        (self.bsr.received, self.bsr.sent, self.bsr.dropped) = (0, 0, 0);
        self.vifs.iter_mut().flatten().for_each(|x| x.stats.bsm_refused = [0; 3]);
    }

    pub fn msdp_counters_clear(&mut self, peer: Option<IpAddr>) {
        for (_, p) in self.msdp.peers.iter_mut().filter(|p| peer.is_none_or(|a| a == *p.0)) {
            (p.attempts, p.flaps, p.sa_tx, p.sa_rx, p.ka_tx, p.ka_rx) = (0, 0, 0, 0, 0, 0);
            (p.unknown_rx, p.rpf_failures, p.filtered_in, p.filtered_out) = (0, 0, 0, 0);
        }
    }

    /// Tell the kernel all entries again.
    pub fn reinstall(&mut self) {
        let any = self.any();
        let all: Vec<_> = self.groups.iter().flat_map(|(g, e)| {
            let star = e.star.iter().filter_map(move |s| Some((any, *g, s.e.mfc?)));
            star.chain(e.sources.iter().filter_map(move |(s, x)| Some((*s, *g, x.e.mfc?))))
        }).collect();
        for (s, g, (iif, oifs)) in all.into_iter().filter(|k| !self.fixed.contains_key(&(k.0, k.1))) {
            if let Err(e) = self.io.mfc_set(s, g, iif, oifs) {
                self.last_error = Some(format!("({s},{g}): {e}"));
            }
        }
    }

    /// Forget all sources, and members until they answer again.
    pub fn clear(&mut self) {
        self.gm_clear();
        let l: Vec<(IpAddr, IpAddr)> = self.groups.iter().flat_map(|(g, e)| e.sources.keys().map(move |s| (*s, *g))).collect();
        for (s, g) in l {
            if self.vxlan.contains_key(&(s, g)) {
                continue;
            }
            self.find_mut(s, g).expect("listed").forget();
            self.touch(s, g);
        }
        self.settle();
    }

    /// Restart the keepalive timer of a source.
    pub fn keep_alive_reset(&mut self, s: IpAddr, g: IpAddr) -> bool {
        let t = self.now + self.conf.keep_alive as Ms * 1000;
        let Some(x) = self.find_mut(s, g) else { return false };
        if x.kat != Ms::MAX {
            x.kat = t;
        }
        self.touch(s, g);
        self.settle();
        true
    }
}
