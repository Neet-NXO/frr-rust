//! Rules come before routes.

use super::rib::{nh, Mock};
use super::*;

const AF: &str = " address-family ipv4 flowspec
  neighbor 10.0.0.2 activate
  neighbor 10.0.0.11 activate
";
const DROP: Option<&str> = Some("ecomm=8006000000000000");

/// BGP has just started.
fn fresh(peers: &[u8], more: &str) -> (Net, Arc<Mock>) {
    let m = Arc::new(Mock::default());
    (Net::with(Some(m.clone()), &conf(peers, more), |e| e.wait_for_rules(true)), m)
}

/// What came since the last call.
fn order(m: &Mock) -> Vec<String> {
    // The submitting thread runs behind the engine.
    std::thread::sleep(Duration::from_millis(30));
    std::mem::take(&mut *m.order.lock().unwrap())
}

fn to(p: [u8; 2]) -> [u8; 7] {
    [1, 16, p[0], p[1], 5, 0x81, 80]
}

#[test]
fn nothing_goes_out_before_the_rules_are_complete() {
    let (mut n, m) = fresh(&[2, 11, 12], AF);
    n.up(12);
    n.up(2);
    n.send(12, "10.1.0.0/16", "");
    nh(&mut n, 0, 12, true, true, 0);
    n.send(12, "10.2.0.0/16", "");
    n.withdraw(12, "10.2.0.0/16");
    n.rule(2, V4Flowspec, &to([10, 1]), DROP);
    n.eor(12, V4Unicast);
    n.eor(2, V4Unicast);
    n.eor(2, V4Flowspec);
    // One neighbour is not even there.
    n.e.tick();
    n.run();
    assert_eq!(order(&m), [""; 0]);
    assert_eq!((n.adv(2, "10.1.0.0/16"), n.sims[&2].eor.contains(&V4Unicast)), ("-", false));
    // The rules do not wait, or two routers that start would wait for each other.
    n.up(11);
    n.run();
    assert_eq!(n.sims[&11].eor, [V4Flowspec]);
    n.rule(11, V4Flowspec, &to([10, 3]), DROP);
    n.eor(11, V4Flowspec);
    // That of 11 is about addresses that it has no route to.
    assert_eq!(order(&m), ["1 rules", "complete", "+10.1.0.0/16"]);
    assert_ne!(n.adv(2, "10.1.0.0/16"), "-");
    assert!(n.sims[&2].eor.contains(&V4Unicast));

    // A rule that counts because of a route is there before the route.
    n.send(11, "10.5.0.0/16", "");
    nh(&mut n, 0, 11, true, true, 0);
    assert_eq!(order(&m), ["+10.5.0.0/16"]);
    n.send(11, "10.3.0.0/16", "");
    assert_eq!(order(&m), ["2 rules", "+10.3.0.0/16"]);
    // This does not close again.
    n.lost(11);
    assert_eq!(order(&m)[0], "1 rules");
    n.send(12, "10.4.0.0/16", "");
    assert_eq!(order(&m), ["+10.4.0.0/16"]);
    // Another RIB.
    let m = n.replace_rib().unwrap();
    let o = order(&m);
    assert_eq!((&o[..2], o.len()), (&["1 rules".to_string(), "complete".into()][..], 4), "{o:?}");
    n.finish();
}

#[test]
fn a_neighbour_that_does_not_answer() {
    let (mut n, m) = fresh(&[2, 11, 12], &(" bgp graceful-restart restart-time 1\n".to_string() + AF));
    n.up(12);
    n.send(12, "10.1.0.0/16", "");
    nh(&mut n, 0, 12, true, true, 0);
    assert_eq!(order(&m), [""; 0]);
    std::thread::sleep(Duration::from_secs(1));
    n.e.tick();
    n.run();
    assert_eq!(order(&m), ["complete", "+10.1.0.0/16"]);
    n.finish();
}

#[test]
fn only_neighbours_with_rules_are_waited_for() {
    // None at all.
    let (mut n, m) = fresh(&[12], "");
    assert_eq!(order(&m), ["complete"]);
    n.conf("router bgp 65000\n neighbor 10.0.0.13 remote-as 65013\n");
    assert_eq!(order(&m), [""; 0], "once");
    n.finish();
    // One does not have them, the other is shut down.
    let (mut n, m) = fresh(&[2, 11], &(AF.to_string() + " exit\n neighbor 10.0.0.2 shutdown\n"));
    assert_eq!(order(&m), [""; 0]);
    n.up_with(11, |o| o.families.retain(|f| *f != V4Flowspec));
    n.run();
    assert_eq!(order(&m), ["complete"]);
    n.finish();
}

/// Neighbours keep sending packets only if we say that these get through.
#[test]
fn forwarding_is_not_claimed_after_a_break() {
    let text = conf(&[11], " bgp graceful-restart\n bgp graceful-restart preserve-fw-state\n");
    let claims = |n: &Net| {
        let id = n.e.by_addr[&(0, ip(11))];
        let c = &n.started[&id];
        let o = crate::session::open_message(&c.0, &c.1);
        (o.gr.unwrap().families, o.llgr[0].1)
    };
    for kept in [true, false] {
        let mut n = Net::with(None, &text, |e| e.kept_forwarding = kept);
        assert_eq!(claims(&n), (vec![(V4Unicast, kept)], kept));
        n.up(11);
        n.lost(11);
        // This process itself was there all the time.
        assert_eq!(claims(&n), (vec![(V4Unicast, true)], true));
        n.up(11);
        n.e.stop(kept);
        n.run();
        assert_eq!(n.sims[&11].closed.is_none(), kept);
    }
}

/// Neighbours and the RIB see either the old policy or the new one.
#[test]
fn a_policy_changes_as_a_whole() {
    let policy = |a: &str, b: &str| format!("ip prefix-list P seq 5 permit {a}\nroute-map M permit 10\n match ip address prefix-list P\n set metric {b}\n");
    for dir in ["in", "out"] {
        let af = format!(" address-family ipv4 unicast\n  neighbor 10.0.0.12 soft-reconfiguration inbound\n  neighbor 10.0.0.{} route-map M {dir}\n", if dir == "in" { 12 } else { 2 });
        let (mut n, m) = fresh(&[2, 12], &af);
        n.up(2);
        n.up(12);
        for p in ["10.1.0.0/16", "10.2.0.0/16", "10.3.0.0/16"] {
            n.send(12, p, "");
        }
        nh(&mut n, 0, 12, true, true, 0);
        // The map does not exist yet, and denies.
        assert_eq!(n.log(2), [""; 0]);
        n.conf(&policy("10.1.0.0/16", "1"));
        nh(&mut n, 0, 12, true, true, 0);
        assert_eq!(n.log(2), ["+10.1.0.0/16"]);
        order(&m);
        n.conf(&("no ip prefix-list P\nno route-map M\n".to_string() + &policy("10.2.0.0/16", "2")));
        let mut l = n.log(2);
        l.sort();
        assert_eq!(l, ["+10.2.0.0/16", "-10.1.0.0/16"], "{dir}");
        let o = order(&m);
        assert!(!o.iter().any(|x| x.contains("10.3.0.0")), "{o:?}");
        n.conf(&policy("10.2.0.0/16", "3"));
        assert_eq!(n.log(2), ["+10.2.0.0/16"], "{dir}");
        n.finish();
    }
}

/// Without one in the configuration it comes from the RIB. A session that began with
/// another one would have to end.
#[test]
fn sessions_wait_for_the_router_id() {
    let text = conf(&[2], "").replace(" bgp router-id 10.0.0.1\n", "");
    assert!(!text.contains("router-id"));
    let mut n = Net::with(Some(Arc::new(Mock::default())), &text, |e| e.wait_for_rules(true));
    n.run();
    assert!(n.started.is_empty());
    let id = Ipv4Addr::new(10, 9, 9, 9);
    n.e.handle(Event::Rib(RibEvent::Vrf(rib_api::VrfInfo { id: rib_api::VrfId(0), name: "default".into(), table: 254, router_id: Some(id) })));
    n.run();
    assert_eq!(n.started.values().map(|s| s.1.router_id).collect::<Vec<_>>(), [id.octets()]);
}
