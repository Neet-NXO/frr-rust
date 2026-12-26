use crate::Ifaces;
use rib_api::{Proto, RibEvent, RouteAttrs, VrfId, Prefix};
use std::collections::BTreeMap;

/// For a successor: what the RIB has said, until it can be compared with what the old process
/// knew. At the time of the handover either can know something that the other does not know
/// yet, and nothing may happen because of that. So it goes on with what the old one knew, and
/// collects this from its start until the answer to a [`RibClient::sync`] that it has sent
/// when it went on.
///
/// [`RibClient::sync`]: rib_api::RibClient::sync
#[derive(Default, Debug)]
pub struct News {
    pub ifaces: Ifaces,
    pub routes: BTreeMap<(VrfId, Prefix, Proto), RouteAttrs>,
}

impl News {
    pub fn update(&mut self, e: RibEvent) {
        let RibEvent::Redistribute { vrf, routes } = e else { return self.ifaces.update(&e) };
        for r in routes {
            let k = (vrf, r.prefix, r.proto);
            match r.route {
                Some(a) => drop(self.routes.insert(k, a)),
                None => drop(self.routes.remove(&k)),
            }
        }
    }

    /// What is to be done about the routes of a VRF if there have been those of `had` so far:
    /// first those that are gone, then all others.
    pub fn changes(&self, vrf: VrfId, had: impl IntoIterator<Item = (Prefix, Proto)>) -> Vec<(Prefix, Proto, Option<&RouteAttrs>)> {
        let gone = had.into_iter().filter(|h| !self.routes.contains_key(&(vrf, h.0, h.1))).map(|h| (h.0, h.1, None));
        let all = self.routes.iter().filter(|(k, _)| k.0 == vrf).map(|(k, a)| (k.1, k.2, Some(a)));
        gone.chain(all).collect()
    }
}

#[test]
fn news() {
    use rib_api::{NextHopGroup, RedistributedRoute};
    let p = |n: u32| Prefix::v4(n << 24, 8);
    let a = RouteAttrs::new(NextHopGroup::new(vec![], false), 1);
    let mut n = News::default();
    let mut say = |vrf, prefix, proto, route: Option<&RouteAttrs>| {
        n.update(RibEvent::Redistribute { vrf: VrfId(vrf), routes: vec![RedistributedRoute { prefix, proto, route: route.cloned() }] });
    };
    say(0, p(1), Proto::Static, Some(&a));
    say(0, p(2), Proto::Static, Some(&a));
    say(0, p(2), Proto::Bgp, Some(&a));
    say(0, p(2), Proto::Static, None);
    say(7, p(3), Proto::Static, Some(&a));
    let had = [(p(1), Proto::Static), (p(2), Proto::Static), (p(3), Proto::Static)];
    let want = [(p(2), Proto::Static, None), (p(3), Proto::Static, None), (p(1), Proto::Static, Some(&a)), (p(2), Proto::Bgp, Some(&a))];
    assert_eq!(n.changes(VrfId(0), had), want);
}
