use std::fmt::Write;

/// `files`: how versions have written one and the same state for their successors, the oldest
/// first, as hexadecimal digits. All of that has to be understood for ever. `again` reads it
/// and writes it. If the format has got something new, the message shows what to put into
/// another file.
#[track_caller]
pub fn formats(files: &[&str], again: impl Fn(&[u8]) -> Vec<u8>) {
    let last: String = files.last().expect("a file").split_whitespace().collect();
    for f in files {
        let f: String = f.split_whitespace().collect();
        let b: Vec<u8> = (0..f.len() / 2).map(|i| u8::from_str_radix(&f[2 * i..2 * i + 2], 16).unwrap()).collect();
        let mut now = String::new();
        again(&b).iter().for_each(|b| write!(now, "{b:02x}").unwrap());
        assert!(now == last, "this version writes:\n{now}");
    }
}
