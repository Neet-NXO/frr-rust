//! Two routers with real bridges, bonds and hosts. Runs where the kernel has them:
//!
//!   tools/uml.sh PROGRAM, which `cargo test --no-run -p mlag --test system` names
//!
//! crates/frr/tests/mlag.rs has the same with the whole program.

use std::time::Duration;
use testnet::pair::*;
use testnet::*;

const MODULES: &[&dyn module_api::Module] = &[&mlag::MODULE];

fn conf(i: usize, extra: &str) -> String {
    format!("mlag\n peer-link peer0\n backup-address 192.0.2.{}\n system-mac {SYSTEM}\n startup-delay 1\n{extra}exit\ninterface bond1\n mlag id 1\nexit\n", 2 - i)
}

/// Both processes are replaced, in every state. Neither the hosts nor the other router notice.
#[test]
fn processes_are_replaced() {
    if !supported() {
        return;
    }
    let n = net(false);
    // The shortest times there are; half a second of silence is too much.
    let hold = if slow() { 1500 } else { 500 };
    let extra = format!(" timers 100 {hold}\n password secret\n");
    let h = [0, 1].map(|i| Host::start(&n.r[i], MODULES, &conf(i, &extra)));
    let show = |i: usize| h[i].show("show mlag");
    let together = |what: &str| {
        eventually(what, 60, || (0..2).all(|i| show(i).contains("MLAG: together") && show(i).contains("Session: up") && show(i).contains("Bonds: in service")) && n.ports() == 2);
        eventually("filters", 20, || (0..2).all(|i| n.closed(i) && !n.quiet(i)));
    };
    together("together");
    n.o.iter().for_each(|o| drop(o.sh("ping -q -c 1 -W 5 10.0.0.9")));
    // Everything that has ever been counted, but for signs of life.
    let counted = |i: usize| -> Vec<String> { h[i].show("show mlag statistics").lines().filter(|l| !["Messages received", "Backup"].iter().any(|n| l.starts_with(n))).map(String::from).collect() };
    let hosts = |i: usize| h[i].show("show mlag hosts");
    let all = || (0..2).map(|i| (counted(i), hosts(i), n.nft(i), show(i).lines().take(3).map(String::from).collect::<Vec<_>>())).collect::<Vec<_>>();
    let mut before = all();
    eventually("nothing new", 20, || {
        std::thread::sleep(Duration::from_secs(1));
        std::mem::replace(&mut before, all()) == before
    });
    let a = send(&n.o[0], "eth0", 1, [2, 0, 0, 0, 0, 1], BROADCAST, 5);
    let b = send(&n.host, "bond0", 2, HOST, BROADCAST, 5);
    let (ra, rb) = (receive(&n.host, "bond0", 1), [0, 1].map(|i| receive(&n.o[i], "eth0", 2)));
    wait(300);
    let once = |what: &str, f: &mut dyn FnMut()| once(what, &a, &ra, 0, || once(what, &b, &rb[0], 0, || once(what, &b, &rb[1], 0, f)));
    let before = all();
    once("processes are replaced", &mut || {
        for _ in 0..5 {
            for h in &h {
                h.replace(&mlag::MODULE);
                // The next one fails, after longer than the other router waits.
                let r = h.try_replace(&mlag::MODULE, || {
                    wait(2 * hold);
                    Err("no".into())
                });
                assert_eq!(r, Err("no".into()));
                // One that takes that long is still not too late.
                h.try_replace(&mlag::MODULE, || {
                    wait(2 * hold);
                    Ok(())
                }).unwrap();
            }
            // Neither knows more of the other than what it has got.
            wait(2 * hold);
        }
    });
    assert_eq!(all(), before);

    // They are still two that look after each other: without the link one lets the hosts down.
    let roles = || [0, 1].map(|i| show(i).contains("This router: primary"));
    let was = roles();
    n.r[0].ip("link set peer0 down");
    let apart = || (0..2).all(|i| show(i).contains("MLAG: apart") && show(i).contains("Bonds: in service") == was[i]);
    eventually("without the link", 20, apart);
    for h in &h {
        h.replace(&mlag::MODULE);
    }
    wait(2 * hold);
    assert!(apart() && roles() == was, "{}\n{}", show(0), show(1));
    n.r[0].ip("link set peer0 up");
    together("again");
    assert_eq!(roles(), was);

    // Something is changed, and the process ends in good order.
    h[0].replace(&mlag::MODULE);
    h[0].conf("mlag\n password other\nexit");
    eventually("another password", 30, || show(1).contains("password"));
    h[0].replace(&mlag::MODULE);
    h[1].replace(&mlag::MODULE);
    h[1].conf("mlag\n password other\nexit");
    together("the same again");
    h[0].replace(&mlag::MODULE);
    h[0].conf("no mlag");
    eventually("alone", 20, || show(1).contains("MLAG: alone"));
    // After it has said goodbye.
    eventually("no filters", 5, || !n.nft(0).contains("frr_mlag"));
}
