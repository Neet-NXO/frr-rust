use northbound::data::{differences, Node};
use northbound::map::{meaning, parse, statements, Line};
use northbound::rules;
use std::collections::HashSet;

const SAMPLE: &str = include_str!("sample.conf");

fn flat(l: &[Line]) -> Vec<String> {
    fn f(l: &[Line], at: &str, out: &mut Vec<String>) {
        for l in l {
            let p = format!("{at}{}", l.text.replace("interface eth1 vrf RED", "interface eth1"));
            out.push(p.clone());
            f(&l.sub, &format!("{p} / "), out);
        }
    }
    let mut v = vec![];
    f(l, "", &mut v);
    v
}

/// What stays outside of YANG.
const NOT: &[&str] = &[
    "hostname r1", "vrf RED / table 10", "interface eth0 / mtu 1400", "interface eth0 / ip ospf area 0", "route-map RM permit 10 / match community CL",
    "route-map RM permit 30 / set local-preference 200", "segment-routing / srv6 / locators", "segment-routing / srv6 / locators / locator LOC",
    "segment-routing / srv6 / locators / locator LOC / prefix fcbb:bbbb:1::/48", "router ospf", "router ospf / network 10.0.0.0/8 area 0",
];

#[test]
fn there_and_back() {
    let lines = parse(SAMPLE);
    let m = meaning(&lines, rules::get(), &HashSet::new());
    let (mut t, bad) = m.data.write();
    assert_eq!(bad, Vec::<String>::new());
    t.validate(yang5::data::DataValidationFlags::NO_STATE).unwrap_or_else(|e| panic!("{}", northbound::data::describe(&e)));
    let data = Node::read(&t);
    let own = statements(&data, rules::get(), &m);
    let (a, b): (HashSet<_>, HashSet<_>) = (flat(&lines).into_iter().collect(), flat(&own).into_iter().collect());
    let mut lost: Vec<_> = a.difference(&b).filter(|l| !NOT.contains(&l.as_str())).collect();
    let mut new: Vec<_> = b.difference(&a).collect();
    lost.sort();
    new.sort();
    assert!(lost.is_empty() && new.is_empty(), "lost {lost:#?}\nnew {new:#?}");
    let again = meaning(&own, rules::get(), &HashSet::new());
    let (t2, _) = again.data.write();
    assert_eq!(differences(&data, &Node::read(&t2)), Vec::<String>::new());
}
