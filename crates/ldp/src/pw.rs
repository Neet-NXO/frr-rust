//! Pseudowires (RFC 4447) of the `l2vpn` configuration. Only the signaling: Linux
//! has no data plane for them.

use crate::config::{Config, L2vpn, PwConf};
use crate::engine::{Id, Ldp};
use crate::packet::{status, *};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::time::Instant;

/// Bit of the PW status: not forwarding.
const NOT_FORWARDING: u32 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Remote {
    pub label: u32,
    pub fec: PwFec,
    pub status: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sent {
    pub label: u32,
    pub fec: PwFec,
    pub status: Option<u32>,
}

/// A pseudowire with a complete configuration.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Pw {
    pub l2vpn: String,
    pub name: String,
    pub conf: PwConf,
    pub lsr: Id,
    pub id: u32,
    pub ty: u16,
    pub mtu: u16,
    /// Kept while the other side may use it.
    pub label: Option<u32>,
    pub sent: Option<Sent>,
    /// Withdrawn, but not released yet.
    withdrawn: bool,
    pub remote: Option<Remote>,
    /// Use a control word, as agreed.
    pub control_word: bool,
    /// Announce changes of the status rather than withdrawing the label.
    status_tlv: bool,
}

impl Pw {
    pub fn address(&self) -> IpAddr {
        self.conf.addr.unwrap_or(self.lsr.into())
    }
}

/// Label, FEC and status as received.
type Mapping = (u32, PwFec, Option<u32>);

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(crate) struct Pws {
    pub list: Vec<Pw>,
    /// Mappings for pseudowires that are not configured here (yet).
    unclaimed: BTreeMap<(Id, u16, u32), Mapping>,
}

fn complete(v: &L2vpn) -> impl Iterator<Item = (&String, &PwConf, Id, u32)> {
    v.pws
        .iter()
        .filter_map(|(n, p)| Some((n, p, p.lsr?, p.id?)))
}

impl Ldp {
    pub(crate) fn pw_addresses(&self) -> BTreeSet<IpAddr> {
        if !self.conf.enabled {
            return BTreeSet::new();
        }
        let all = self.conf.l2vpns.values().flat_map(complete);
        all.map(|(_, p, lsr, _)| p.addr.unwrap_or(lsr.into()))
            .collect()
    }

    pub(crate) fn refresh_pws(&mut self, old: &Config, now: Instant) {
        if old.l2vpns == self.conf.l2vpns && old.enabled == self.conf.enabled {
            return;
        }
        let mut before = std::mem::take(&mut self.pws.list);
        let mut list = vec![];
        for (l2vpn, v) in self.conf.l2vpns.iter().filter(|_| self.conf.enabled) {
            for (name, p, lsr, id) in complete(v) {
                let same = |x: &Pw| {
                    x.conf == *p
                        && x.name == *name
                        && x.l2vpn == *l2vpn
                        && (x.ty, x.mtu) == (v.ty, v.mtu)
                };
                if let Some(i) = before.iter().position(same) {
                    list.push(before.swap_remove(i));
                    continue;
                }
                list.push(Pw {
                    l2vpn: l2vpn.clone(),
                    name: name.clone(),
                    conf: *p,
                    lsr,
                    id,
                    ty: v.ty,
                    mtu: v.mtu,
                    label: None,
                    sent: None,
                    withdrawn: false,
                    remote: None,
                    control_word: p.control_word,
                    status_tlv: p.status,
                });
            }
        }
        for mut p in before {
            self.withdraw_pw(&mut p, None, now);
            if let Some(r) = p.remote {
                self.pws
                    .unclaimed
                    .insert((p.lsr, p.ty, p.id), (r.label, r.fec, Some(r.status)));
            }
            if let Some(l) = p.label {
                self.return_label(l);
            }
        }
        self.pws.list = list;
        for i in 0..self.pws.list.len() {
            let p = &self.pws.list[i];
            let k = (p.lsr, p.ty, p.id);
            if p.remote.is_none() {
                if let Some((label, fec, s)) = self.pws.unclaimed.remove(&k) {
                    self.pw_mapping(i, label, fec, s, now);
                }
            }
        }
    }

    fn withdraw_pw(&mut self, p: &mut Pw, why: Option<u32>, now: Instant) {
        let Some(s) = p.sent.take() else { return };
        let mut m = LabelMsg::new(
            LabelOp::Withdraw,
            Fec::Pw(PwFec { mtu: None, ..s.fec }),
            Some(s.label),
        );
        m.status = why;
        p.withdrawn = true;
        self.send(p.lsr, Body::Label(m), now);
    }

    /// Send the mappings and status changes that are due.
    pub(crate) fn update_pws(&mut self, now: Instant) {
        let mut list = std::mem::take(&mut self.pws.list);
        for p in &mut list {
            if self.nbrs.get(&p.lsr).is_none_or(|n| !n.operational()) {
                continue;
            }
            if p.label.is_none() {
                p.label = self.take_label();
            }
            let Some(label) = p.label else { continue };
            let status = if self.has_path(p.address()) {
                0
            } else {
                NOT_FORWARDING
            };
            let fec = PwFec {
                ty: p.ty,
                control_word: p.control_word,
                group: 0,
                id: Some(p.id),
                mtu: Some(p.mtu),
            };
            let want = Sent {
                label,
                fec,
                status: p.status_tlv.then_some(status),
            };
            match p.sent {
                Some(s) if s == want => {}
                Some(s)
                    if (s.label, s.fec) == (want.label, want.fec)
                        && s.status.is_some()
                        && want.status.is_some() =>
                {
                    let n = Notification {
                        status: status::PW_STATUS,
                        pw_status: want.status,
                        fecs: vec![Fec::Pw(PwFec { mtu: None, ..fec })],
                        ..Default::default()
                    };
                    self.send(p.lsr, Body::Notification(n), now);
                    p.sent = Some(want);
                }
                Some(s) if (s.label, s.fec) == (want.label, want.fec) => p.sent = Some(want),
                _ => {
                    self.withdraw_pw(p, Some(status::WRONG_CBIT), now);
                    let mut m = LabelMsg::new(LabelOp::Mapping, Fec::Pw(fec), Some(label));
                    m.pw_status = want.status;
                    self.send(p.lsr, Body::Label(m), now);
                    p.sent = Some(want);
                }
            }
        }
        self.pws.list = list;
    }

    pub(crate) fn pw_session_gone(&mut self, id: Id) {
        let mut free = vec![];
        for p in self.pws.list.iter_mut().filter(|p| p.lsr == id) {
            free.extend(p.label.take());
            p.sent = None;
            p.withdrawn = false;
            p.remote = None;
            p.control_word = p.conf.control_word;
            p.status_tlv = p.conf.status;
        }
        free.into_iter().for_each(|l| self.return_label(l));
        self.pws.unclaimed.retain(|k, _| k.0 != id);
    }

    fn pw_mapping(&mut self, i: usize, label: u32, fec: PwFec, status: Option<u32>, now: Instant) {
        let p = &mut self.pws.list[i];
        // RFC 4447, section 6.2: use a control word only if both want it.
        if fec.control_word && !p.conf.control_word {
            // It will notice from our mapping, and send another one.
            let mut m = LabelMsg::new(
                LabelOp::Release,
                Fec::Pw(PwFec { mtu: None, ..fec }),
                Some(label),
            );
            m.status = Some(status::WRONG_CBIT);
            let lsr = p.lsr;
            self.send(lsr, Body::Label(m), now);
            return;
        }
        p.control_word = fec.control_word;
        p.status_tlv = p.conf.status && status.is_some();
        p.remote = Some(Remote {
            label,
            fec,
            status: status.unwrap_or(0),
        });
    }

    pub(crate) fn pw_message(&mut self, id: Id, msg: u32, m: &LabelMsg, f: &Fec, now: Instant) {
        let hit = |ty: u16, pwid: u32, group: u32| match f {
            Fec::Pw(x) => x.ty == ty && x.id.map_or(x.group == group, |i| i == pwid),
            Fec::AllPws(t) => *t == ty || *t == 0x7fff,
            _ => true,
        };
        match m.op {
            LabelOp::Mapping => {
                let (Fec::Pw(x), Some(label)) = (f, m.label) else {
                    return;
                };
                let Some(pwid) = x.id else { return };
                match self
                    .pws
                    .list
                    .iter()
                    .position(|p| (p.lsr, p.ty, p.id) == (id, x.ty, pwid))
                {
                    Some(i) => self.pw_mapping(i, label, *x, m.pw_status, now),
                    None => drop(
                        self.pws
                            .unclaimed
                            .insert((id, x.ty, pwid), (label, *x, m.pw_status)),
                    ),
                }
            }
            LabelOp::Withdraw => {
                if !matches!(f, Fec::Wildcard) {
                    self.send(
                        id,
                        Body::Label(LabelMsg::new(LabelOp::Release, *f, m.label)),
                        now,
                    );
                }
                self.pws
                    .unclaimed
                    .retain(|k, v| !(k.0 == id && hit(k.1, k.2, v.1.group)));
                for p in self.pws.list.iter_mut().filter(|p| p.lsr == id) {
                    if p.remote.is_some_and(|r| hit(p.ty, p.id, r.fec.group)) {
                        p.remote = None;
                    }
                }
            }
            LabelOp::Release => {
                for p in self
                    .pws
                    .list
                    .iter_mut()
                    .filter(|p| p.lsr == id && hit(p.ty, p.id, 0))
                {
                    p.withdrawn = false;
                }
            }
            LabelOp::Request => {
                let mut l: Vec<Sent> = vec![];
                l.extend(
                    self.pws
                        .list
                        .iter()
                        .filter(|p| p.lsr == id && hit(p.ty, p.id, 0))
                        .filter_map(|p| p.sent),
                );
                if l.is_empty() && matches!(f, Fec::Pw(_)) {
                    self.notify(id, status::NO_ROUTE, msg, 0x0401, now);
                }
                for s in l {
                    let mut r = LabelMsg::new(LabelOp::Mapping, Fec::Pw(s.fec), Some(s.label));
                    r.pw_status = s.status;
                    r.request = matches!(f, Fec::Pw(_)).then_some(msg);
                    self.send(id, Body::Label(r), now);
                }
            }
            LabelOp::Abort => {}
        }
    }

    pub(crate) fn pw_status(&mut self, id: Id, n: &Notification) {
        let Some(s) = n.pw_status else { return };
        for f in &n.fecs {
            let Fec::Pw(x) = f else { continue };
            for p in self
                .pws
                .list
                .iter_mut()
                .filter(|p| p.lsr == id && p.ty == x.ty)
            {
                if let Some(r) = &mut p.remote {
                    if x.id.map_or(x.group == r.fec.group, |i| i == p.id) {
                        r.status = s;
                    }
                }
            }
        }
    }

    pub fn pws(&self) -> &[Pw] {
        &self.pws.list
    }

    /// Why a pseudowire does not work; `Ok` if it does.
    pub fn pw_state(&self, p: &Pw) -> Result<(), &'static str> {
        let Some(r) = p.remote else {
            return Err("no remote label");
        };
        if r.fec.mtu.is_some_and(|m| m != p.mtu) {
            Err("mtu mismatch between peers")
        } else if r.status != 0 {
            Err("remote not forwarding")
        } else if !self.has_path(p.address()) {
            Err("local not forwarding")
        } else {
            Ok(())
        }
    }
}
