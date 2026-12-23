use crate::module::Member;
use igp::timer::Ms;
use igp::wire::ip4;
use std::fmt::Write;

pub fn show(_v3: bool, ms: &mut [Member], a: &[&str], now: Ms) -> Option<String> {
    let mut o = String::new();
    for m in ms {
        let e = &mut m.e;
        e.now = now;
        match a {
            ["neighbor"] => {
                for f in e.ifs.values() {
                    for n in f.nbrs.values() {
                        let _ = writeln!(o, "{} {:?} {} {}", ip4(n.rid), n.state, n.addr, f.name);
                    }
                }
            }
            ["route"] => {
                for (p, r) in &e.routes.table {
                    let _ = writeln!(o, "{p} {:?} {} {} {:?}", r.kind, r.cost, r.cost2, r.nhs);
                }
            }
            ["stats"] => {
                let _ = writeln!(o, "{:?}", e.stats);
            }
            _ => return None,
        }
    }
    Some(o)
}
