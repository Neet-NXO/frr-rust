//! Reads a configuration and lists what of it has no place in YANG.
fn main() {
    let t = std::io::read_to_string(std::io::stdin()).unwrap();
    northbound::config::Config::read(&t).others().iter().for_each(|l| println!("{l}"));
}
