//! Rules come before routes. After the start, no route goes to the RIB or to a neighbour
//! before all neighbours have sent their Flowspec rules, and these are given to the RIB as
//! a whole. Later, a rule goes to the RIB before the routes that came along with it.

use super::*;
use serde::{Deserialize, Serialize};

/// For neighbours that do not say when they have sent everything.
const SILENT: Duration = Duration::from_secs(10);
/// For VRFs that are configured to appear.
const VRFS: Duration = Duration::from_secs(5);

/// Its fields are a format: see `handover`.
#[derive(Serialize, Deserialize)]
pub(super) struct Gate {
    /// Whether there was one at the start.
    pub used: bool,
    #[serde(with = "handover::time")]
    since: Instant,
    pub open: bool,
    /// The RIB knows that the rules are complete.
    told: bool,
    /// Rules are in use: routes wait in `later` until those have been given to the RIB.
    ordered: bool,
    #[serde(skip)]
    later: std::cell::RefCell<Vec<RouteBatch>>,
}

impl Gate {
    pub fn new(open: bool) -> Gate {
        Gate { used: !open, since: Instant::now(), open, told: false, ordered: false, later: Default::default() }
    }
}

impl Engine {
    /// To be called before the configuration: do not wait for rules, or do.
    pub fn wait_for_rules(&mut self, on: bool) {
        self.gate = Gate::new(!on);
    }

    /// Neighbours whose rules are missing.
    fn without_rules(&self) -> Vec<&Peer> {
        let missing = |p: &&Peer| {
            let x = &self.insts[p.inst];
            let mut want = FAMILIES.into_iter().filter(|f| f.flowspec() && p.af(*f).is_some()).peekable();
            if want.peek().is_none() || p.conf.shutdown.is_some() || x.conf.shutdown || !x.vrf_ready && self.gate.since.elapsed() > VRFS {
                return false;
            }
            let Some(s) = &p.sess else { return true };
            let silent = s.neg.gr.is_none() && s.since.elapsed() > SILENT;
            !silent && want.any(|f| s.neg.families.contains(&f) && !p.count[f as usize].eor)
        };
        self.live_peers().filter(missing).collect()
    }

    /// As long as the neighbours keep our routes.
    fn patience(&self) -> Duration {
        Duration::from_secs(self.insts.iter().map(|x| x.conf.gr_restart_time).max().unwrap_or(0) as u64)
    }

    /// Before the decision process.
    pub(super) fn gate_prepare(&mut self) {
        let rules = |x: &Inst| FAMILIES.iter().any(|f| f.flowspec() && x.tabs[*f as usize].as_ref().is_some_and(|t| !t.t.is_empty()));
        self.gate.ordered = self.insts.iter().any(rules);
    }

    /// After the decision process: rules first, then the routes.
    pub(super) fn gate_pass(&mut self) {
        let mut opens = false;
        if !self.gate.open && !self.insts.is_empty() {
            let missing: Vec<String> = self.without_rules().iter().map(|p| p.name()).collect();
            let time = self.gate.since.elapsed();
            opens = missing.is_empty() || time >= self.patience();
            if opens && !missing.is_empty() {
                module_api::warn!("no complete Flowspec rules from {} after {} s; going on with the routes", missing.join(", "), time.as_secs());
            }
            self.gate.open = opens;
        }
        if self.gate.open {
            self.flow_update();
            self.tell_complete();
        }
        if opens {
            self.resend_routes();
        }
        self.gate.ordered = false;
        for b in self.gate.later.take() {
            self.submit(b);
        }
    }

    fn tell_complete(&mut self) {
        if !self.insts.is_empty() && !std::mem::replace(&mut self.gate.told, true) {
            if let Some(r) = &self.rib {
                let _ = r.flows_complete();
            }
        }
    }

    /// For a RIB that knows nothing yet.
    pub(super) fn gate_rejoin(&mut self, r: &dyn RibClient) {
        self.gate.told = false;
        if self.gate.open {
            for x in self.insts.iter().filter(|x| !x.flows.1.is_empty()) {
                let _ = r.set_flows(x.flows.0, x.flows.1.clone());
            }
            self.tell_complete();
            self.resend_routes();
        }
    }

    pub(super) fn gate_tick(&mut self) {
        if !self.gate.open {
            self.mark();
        }
    }

    pub(super) fn submit(&self, b: RouteBatch) {
        let Some(tx) = self.fib_tx.as_ref().filter(|_| !b.is_empty()) else { return };
        if !self.gate.open {
            // All are sent when it opens.
        } else if self.gate.ordered {
            self.gate.later.borrow_mut().push(b);
        } else {
            let _ = tx.send(rejoin::Fib::Routes(b));
        }
    }
}
