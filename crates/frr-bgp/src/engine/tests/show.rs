//! Long answers come in parts (of three destinations here), and much can happen in between.

use super::*;
use crate::wire::nlri::vpn_key;

/// The whole answer, if something happens after so many parts.
fn parts(n: &mut Net, line: &str, after: usize, what: &dyn Fn(&mut Net)) -> String {
    let (mut o, mut from) = (String::new(), None);
    for i in 1..100 {
        let p = n.e.page(line, from);
        o += &p.text;
        from = p.more;
        if from.is_none() {
            return o;
        }
        if i == after {
            what(n);
        }
    }
    panic!("{line}: no end\n{o}");
}

/// The routes come from the last one, which has an update group of its own, like the third.
fn table() -> Net {
    let mut n = net(&[11, 12, 13, 14], "route-map RM permit 10\nroute-map LAST permit 10\n");
    n.conf("router bgp 65000\n address-family ipv4 unicast\n  neighbor 10.0.0.13 route-map RM out\n  neighbor 10.0.0.14 route-map LAST out");
    for i in 0..20 {
        n.send(14, &format!("10.1.{i}.0/24"), "");
    }
    n
}

/// Each command ends, also if what it is about has gone.
#[test]
fn long_answers_end() {
    for json in ["", " json"] {
        // There is no second group any more, and then none at all.
        for (line, lost) in [("show bgp update-groups 2 advertised-routes", &[13, 14][..]), ("show bgp update-groups advertised-routes", &[11, 12, 13, 14])] {
            let line = format!("{line}{json}");
            assert!(parts(&mut table(), &line, 99, &|_| ()).contains("10.1.19.0/24"));
            assert!(!parts(&mut table(), &line, 1, &|n| lost.iter().for_each(|i| n.lost(*i))).contains("10.1.19.0/24"));
        }
        for what in ["routes", "bestpath-routes", "received-routes", "advertised-routes"] {
            for all in ["", "vrf all "] {
                let line = format!("show bgp {all}neighbors 10.0.0.14 {what}{json}");
                let mut n = table();
                n.conf("router bgp 65000 vrf RED\n neighbor 10.9.9.9 remote-as 65001");
                let o = parts(&mut n, &line, 1, &|n| n.conf("router bgp 65000\n no neighbor 10.0.0.14"));
                // As text it goes on with the next VRF here, but a command ends with an error.
                assert_eq!(o.matches("% No such neighbor").count(), if all.is_empty() || !json.is_empty() { 1 } else { 2 }, "{line}: {o}");
                assert!(!o.contains("bgpNoSuchNeighbor"), "{line}: {o}");
            }
        }
    }
    // An error about a table that is not the first one.
    let mut n = net(&[11], "route-map RM permit 10\n");
    n.conf("router bgp 65000 vrf RED\n no bgp ebgp-requires-policy\n neighbor 10.0.0.11 remote-as 65011");
    n.lost(11);
    n.up_in(11, 1, |_| {});
    for i in 0..20 {
        n.send(11, &format!("10.1.{i}.0/24"), "");
    }
    let line = "show bgp vrf all neighbors 10.0.0.11 received-routes route-map RM json";
    let o = parts(&mut n, line, 2, &|n| n.conf("no route-map RM permit 10"));
    assert!(o.ends_with("% RM is not a valid route-map name\n"), "{o}");
}

/// What is sent to a neighbour or a group: if that has gone, this is an error and not the end.
#[test]
fn advertised_to_whom() {
    let make = || {
        let mut n = net(&[11, 12, 13, 14], "ip prefix-list ONE permit 10.1.0.0/16 le 24\nip prefix-list TWO permit 10.2.0.0/16 le 24\n");
        n.conf("router bgp 65000\n address-family ipv4 unicast\n  neighbor 10.0.0.11 prefix-list ONE out\n  neighbor 10.0.0.12 prefix-list TWO out\n  neighbor 10.0.0.13 prefix-list TWO out");
        for i in 0..6 {
            n.send(14, &format!("10.1.{i}.0/24"), "");
            n.send(14, &format!("10.2.{i}.0/24"), "");
        }
        n
    };
    for json in ["", " json"] {
        let ask = |what: &str, lost: &[u8]| parts(&mut make(), &format!("show bgp {what} advertised-routes{json}"), 1, &|n| lost.iter().for_each(|i| n.lost(*i)));
        let whole = |o: &str, net: &str, not: &str| {
            assert!((0..6).all(|i| o.contains(&format!("{net}.{i}.0/24"))) && !o.contains(not), "{o}");
            assert!(o.contains(if json.is_empty() { "Total number of prefixes 6," } else { "\"totalPrefixCounter\": 6," }), "{o}");
            assert!(json.is_empty() || serde_json::from_str::<serde_json::Value>(o).is_ok(), "{o}");
        };
        whole(&ask("neighbors 10.0.0.11", &[]), "10.1", "10.2.");
        whole(&ask("update-groups 1", &[]), "10.1", "10.2.");
        // Another number, or another first member.
        whole(&ask("update-groups 2", &[11]), "10.2", "10.1.");
        whole(&ask("update-groups 2", &[12]), "10.2", "10.1.");
        for (what, end) in [("neighbors 10.0.0.11", "% Nothing is advertised to this neighbor any more\n"), ("update-groups 1", "% This update group does not exist any more\n"), ("update-groups", "% This update group does not exist any more\n")] {
            let o = ask(what, &[11]);
            assert!(o.ends_with(end) && !o.contains("10.2.") && !o.contains("otal"), "{what}: {o}");
        }
    }
    // None from the beginning.
    let mut n = make();
    n.conf("router bgp 65000 vrf RED\n bgp router-id 10.0.0.1");
    for line in ["show bgp vrf all update-groups advertised-routes json", "show bgp update-groups 9 advertised-routes json"] {
        let o = n.cmd(line);
        assert!(serde_json::from_str::<serde_json::Value>(&o).is_ok(), "{line}: {o}");
    }
}

/// A command about all tables is about those that there were at its beginning.
#[test]
fn tables_that_come_meanwhile() {
    let json = |o: &str| serde_json::from_str::<serde_json::Value>(o).unwrap_or_else(|e| panic!("{e}: {o}"));
    for after in 1..5 {
        let mut n = net(&[2, 3], " address-family ipv4 vpn\n  neighbor 10.0.0.2 activate\n exit-address-family\n");
        n.send(2, "10.1.0.0/16", "");
        for i in 0..8 {
            let r = Nlri { key: vpn_key("65009:9".parse().unwrap(), &format!("10.3.{i}.0/24").parse().unwrap()), path_id: 0, label: 55 << 4 | 1 };
            let d = n.encode(2, V4Vpn, std::slice::from_ref(&r), Some(&attrs(2, false, "rt=65000:100 path=7")));
            n.feed(2, &d);
            n.run();
        }
        let o = parts(&mut n, "show bgp all json", after, &|n| {
            n.conf("router bgp 65000\n address-family ipv6 unicast\n  neighbor 10.0.0.3 activate");
            n.lost(3);
            n.up(3);
            n.run();
        });
        assert!(n.e.insts[0].tabs[V6Unicast as usize].is_some());
        assert_eq!((json(&o).as_object().unwrap().len(), o.matches("ipv4Vpn").count()), (3, 1), "{o}");
        assert!((0..8).all(|i| o.contains(&format!("10.3.{i}.0/24"))), "{o}");
    }
    for line in ["show bgp vrf all json", "show bgp vrf all all json"] {
        let mut n = table();
        json(&parts(&mut n, line, 1, &|n| n.conf("router bgp 65000 vrf RED\n bgp router-id 10.0.0.1\n address-family ipv4 unicast\n  network 1.0.0.0/8")));
    }
}
