//! UPDATEs that are damaged on the way, or made to do harm. Whatever they say, the engine goes on.

use super::*;
use crate::testing::item;

const FAMILIES: &str = " neighbor 10.0.0.12 capability extended-nexthop
 bgp cluster-id 9.9.9.9
 no neighbor 10.0.0.13 activate
 address-family ipv4 unicast
  neighbor 10.0.0.2 route-reflector-client
  neighbor 10.0.0.11 route-map M in
  aggregate-address 20.0.0.0/8 as-set
 address-family ipv6 unicast
  neighbor 10.0.0.2 activate
  neighbor 10.0.0.11 activate
  neighbor 10.0.0.12 activate
 address-family ipv4 multicast
  neighbor 10.0.0.2 activate
  neighbor 10.0.0.11 activate
 address-family ipv4 labeled-unicast
  neighbor 10.0.0.13 activate
 address-family ipv4 vpn
  neighbor 10.0.0.2 activate
  neighbor 10.0.0.11 activate
 address-family l2vpn evpn
  neighbor 10.0.0.2 activate
  neighbor 10.0.0.11 activate
  advertise-all-vni
 address-family ipv4 flowspec
  neighbor 10.0.0.2 activate
  neighbor 10.0.0.11 activate
 exit-address-family
exit
bgp as-path access-list A permit _70_
bgp community-list expanded C permit _1:1_
route-map M permit 10
 match as-path A
 set as-path prepend 5
 on-match next
route-map M permit 20
 match community C
 set comm-list C delete
route-map M permit 30
";

const ROUTES: [&str; 14] = [
    "20.1.0.0/16", "20.2.3.0/24", "2001:db8:1::/48", "v4m|20.1.0.0/16", "lab4|20.4.0.0/16,100", "vpn4|1:1,10.1.0.0/16,200", "vpn4|10.0.0.9:1,0.0.0.0/0,201",
    "evpn|mac,1:1,00:00:5e:00:53:01,192.0.2.1,10,20,00:11:22:33:44:55:66:77:88:99", "evpn|flood,1:1,192.0.2.9", "evpn|ead,1:1,00:11:22:33:44:55:66:77:88:99,0,30",
    "evpn|es,1:1,00:11:22:33:44:55:66:77:88:99,192.0.2.9", "evpn|prefix,1:1,10.7.0.0/16,192.0.2.3,40,-", "flow4|01180a000003810605910fa0", "flow4|0118140100",
];
const ATTRIBUTES: [&str; 5] = [
    "", "path=65011,70,80,{90,91} med=5 comm=1:1,no-export,65535:0 lcomm=1:2:3", "nh=fd00::11 rt=1:1,2:2 ecomm=030c000000000008 otc=7 aigp=9",
    "orig=1.2.3.4 cluster=5.6.7.8 lp=300 other=200 rt=65000:10", "psid=010007000000000000a003000600003e80001f40 ecomm=0600010000000005 rt=1:10",
];

#[test]
fn damaged_updates() {
    let mut x = 88172645463325252u64;
    let mut below = |n: usize| {
        (x ^= x << 13, x ^= x >> 7, x ^= x << 17);
        x as usize % n
    };
    let mut n = net(&[2, 11, 12, 13], FAMILIES);
    let (mut refused, mut taken) = (0, 0);
    for round in 0..40_000 {
        let from = [2, 11, 12, 13][below(4)];
        let (f, r) = item(ROUTES[below(ROUTES.len())]).unwrap();
        if !n.sims[&from].neg.families.contains(&f) {
            continue;
        }
        let a = attrs(from, from > 9, ATTRIBUTES[below(ATTRIBUTES.len())]);
        let mut d = n.encode(from, f, &[r], (below(8) > 0).then_some(&a));
        d.drain(..crate::wire::HEADER_LEN);
        let changes = below(4);
        for _ in 0..changes {
            let at = below(d.len().max(1)).min(d.len());
            let many = (1 + below(12)).min(d.len() - at);
            match below(8) {
                0 => d.truncate(at),
                1 => drop(d.splice(at..at, (0..many).map(|_| below(256) as u8))),
                2 => drop(d.drain(at..at + many)),
                3 => d.splice(at..at, d[at..at + many].to_vec()).for_each(drop),
                _ if at == d.len() => {}
                4 => d[at] = 0,
                5 => d[at] = 255,
                6 => d[at] ^= 1 << below(8),
                _ => d[at] = below(256) as u8,
            }
        }
        let mut m = vec![0xff; 16];
        m.extend((d.len() as u16 + 19).to_be_bytes());
        m.push(2);
        m.extend(d);
        let s = &n.sims[&from];
        let sc = &n.started[&s.id].1;
        let ctx = ParseCtx { as4: s.neg.as4, ebgp: sc.ebgp, ..Default::default() };
        let mut batch = Batch::default();
        if m.len() < 23 || parse(&m, &ctx, &s.neg.families, &s.neg.addpath_rx, &mut batch).is_err() {
            assert!(changes > 0, "{f:?} {m:02x?}");
            refused += 1;
            continue;
        }
        taken += 1;
        n.e.handle(Event::Updates { peer: s.id, epoch: s.epoch, batch, permit: None });
        if round % 16 == 0 {
            // What goes to the others is well formed: they read all of it.
            n.run();
        }
        if round % 2000 == 0 {
            for c in ["show bgp ipv4 unicast json detail", "show bgp l2vpn evpn", "show bgp ipv4 vpn", "show bgp ipv4 flowspec detail"] {
                n.cmd(c);
            }
        }
    }
    n.run();
    assert!(refused > 5_000 && taken > 8_000, "{refused} {taken}");
    n.finish();
}
